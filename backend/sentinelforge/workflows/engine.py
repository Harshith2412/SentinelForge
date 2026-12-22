"""Remediation orchestrator: plan -> approve -> queue -> execute -> verify -> (rollback | escalate).

Safeguards
- plan_hash binds approval to the exact steps, params, before-state and version
- separation of duties: approver != requester, approver must cover the plan's department
- staleness: execution recomputes the before-state; any difference supersedes the plan
- per-target lock row (unique) prevents concurrent conflicting changes
- idempotency key: duplicate submissions return the existing job, never re-run a change
- bounded retries for transient connector failures
- independent verification re-evaluates controls from fresh state; failure triggers rollback
  for reversible workflows, otherwise needs_attention + incident escalation
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import secrets
import shutil
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from .. import audit, evidence, findings
from ..controls.engine import build_ctx, run_assessment
from ..models import (Approval, Asset, AssetLock, Finding, Job, JobStep, PolicyException, RemediationPlan,
                      RollbackRecord)
from ..providers.simulator import get_path, set_path
from ..timeutil import iso, utcnow
from .defs import WORKFLOWS, PlanError

INJECTIONS = {"postcondition_failure", "rollback_failure", "connector_timeout", "postcondition_and_rollback_failure"}
_MISSING = "__missing__"


class WorkflowError(Exception):
    def __init__(self, msg, status=409):
        super().__init__(msg)
        self.status = status


class ConnectorTimeout(Exception):
    pass


class StepError(Exception):
    pass


def _canon(o) -> str:
    return json.dumps(o, sort_keys=True, separators=(",", ":"), default=str)


def plan_hash(wf_id, target, params, steps, before, version) -> str:
    return hashlib.sha256(_canon([wf_id, target, params, steps, before, version]).encode()).hexdigest()


def _dept(ctx, target):
    kind, key = target.split(":", 1)
    st = ctx.state
    if kind == "asset" and key in ctx.inventory:
        return ctx.inventory[key].department
    if kind == "identity" and key in st["identities"]:
        return st["identities"][key]["department"]
    if kind == "grant" and key in st["grants"]:
        return st["identities"].get(st["grants"][key]["username"], {}).get("department")
    if kind == "vpn" and key in st["vpn"]["peers"]:
        return st["identities"].get(st["vpn"]["peers"][key]["identity"], {}).get("department")
    if kind == "secret" and key in st["secrets"]:
        return st["identities"].get(st["secrets"][key]["owner"], {}).get("department")
    if kind == "finding":
        f = ctx.db.get(Finding, int(key))
        return f.department if f else None
    return None  # environment-wide targets need a globally scoped approver


# ---------------- before-state capture ----------------
def capture(platform, db, ctx, steps) -> list:
    out = []
    for s in steps:
        if s["op"] == "set":
            try:
                out.append(get_path(ctx.state, s["path"]))
            except (KeyError, TypeError):
                out.append(_MISSING)
        elif s["action"] == "chmod":
            out.append(platform.live.labfs.mode(s["args"]["file"]))
        elif s["action"] == "cert_renew":
            out.append(platform.live.pki.inspect(s["args"]["name"]).get("serial"))
        elif s["action"] == "secret_rotate":
            out.append(ctx.state["secrets"][s["args"]["secret"]]["version"])
        elif s["action"] == "backup_restore":
            out.append(s["args"]["snapshot"])
        elif s["action"] == "asset_owner":
            a = db.scalars(select(Asset).where(Asset.hostname == s["args"]["hostname"])).first()
            out.append(a.owner if a else _MISSING)
        elif s["action"] in ("finding_ticket", "finding_proof_of_fix"):
            f = db.get(Finding, s["args"]["finding_id"])
            if f is None:
                raise PlanError("unknown finding")
            out.append({"status": f.status, "owner": f.owner, "ticket": f.ticket})
        elif s["action"] == "exceptions_reevaluate":
            out.append({"exceptions": {str(e.id): e.status for e in db.scalars(select(PolicyException))},
                        "escalated": {str(f.id): f.escalated for f in db.scalars(select(Finding))}})
        else:
            raise PlanError(f"unknown step action {s.get('action')}")
    return out


# ---------------- plans ----------------
def create_plan(platform, db, requester: str, wf_id: str, target: str, params: dict | None = None,
                finding_id: int | None = None) -> RemediationPlan:
    wf = WORKFLOWS.get(wf_id)
    if wf is None:
        raise WorkflowError("unknown workflow", 404)
    if not target.startswith(wf.target_prefix):
        raise WorkflowError(f"{wf_id} targets must start with {wf.target_prefix}", 422)
    params = dict(params or {})
    inj = {k for k in params if k.startswith("_")}
    if inj and not platform.settings.simulation:
        raise WorkflowError("fault injection parameters are only accepted in the simulation profile", 422)
    if params.get("_inject") and params["_inject"] not in INJECTIONS:
        raise WorkflowError("unknown fault injection", 422)
    ctx = build_ctx(platform, db)
    try:
        steps = wf.build(ctx, target, params)
    except PlanError as e:
        raise WorkflowError(str(e), 422) from None
    if wf.preapproved:
        params["_preapproved_low_risk"] = True
    before = capture(platform, db, ctx, steps)
    now = ctx.now
    plan = RemediationPlan(workflow_id=wf_id, target_id=target, lock_key=target, department=_dept(ctx, target),
                           params=params, steps=steps, before_state={"values": before}, impact=wf.impact,
                           plan_hash="", version=1, risk=wf.risk, reversible=wf.reversible,
                           status="pending_approval", requested_by=requester, created_at=now,
                           expires_at=now + timedelta(hours=platform.settings.plan_ttl_hours), finding_id=finding_id)
    plan.plan_hash = plan_hash(wf_id, target, params, steps, plan.before_state, 1)
    db.add(plan)
    db.flush()
    audit.append(db, requester, "plan.create", "remediation_plan", plan.id,
                 {"workflow": wf_id, "target": target, "hash": plan.plan_hash, "risk": wf.risk})
    if wf.preapproved:
        db.add(Approval(plan_id=plan.id, plan_hash=plan.plan_hash, plan_version=1,
                        approver="policy:preapproved-low-risk", decision="approved",
                        comment="lab policy: pre-approved low-risk action", created_at=now,
                        expires_at=now + timedelta(hours=platform.settings.approval_ttl_hours)))
        plan.status = "approved"
        audit.append(db, "policy:preapproved-low-risk", "plan.approve", "remediation_plan", plan.id,
                     {"hash": plan.plan_hash})
    db.flush()
    return plan


def describe(platform, plan: RemediationPlan) -> dict:
    wf = WORKFLOWS[plan.workflow_id]
    return {"id": plan.id, "workflow": plan.workflow_id, "title": wf.title, "target": plan.target_id,
            "department": plan.department, "risk": plan.risk, "reversible": plan.reversible,
            "safety_scope": wf.scope, "impact": wf.impact, "rollback_strategy": wf.rollback,
            "timeout_s": wf.timeout_s, "status": plan.status, "version": plan.version, "plan_hash": plan.plan_hash,
            "requested_by": plan.requested_by, "created_at": iso(plan.created_at), "expires_at": iso(plan.expires_at),
            "params": {k: v for k, v in plan.params.items()},
            "dry_run": [{"seq": i + 1, "desc": s["desc"], "op": s["op"], "before": b,
                         "after": s.get("value") if s["op"] == "set" else "(live/db action)"}
                        for i, (s, b) in enumerate(zip(plan.steps, plan.before_state["values"], strict=False))],
            "verification": [{"control": c, "target": t} for c, t in wf.verify(plan.target_id)]}


def revise_plan(platform, db, plan_id: int, actor: str, params: dict, expected_version: int) -> RemediationPlan:
    plan = db.get(RemediationPlan, plan_id)
    if plan is None:
        raise WorkflowError("plan not found", 404)
    if plan.version != expected_version:
        raise WorkflowError("plan version conflict", 409)
    if plan.status not in ("pending_approval", "approved"):
        raise WorkflowError(f"plan in state {plan.status} cannot be revised")
    wf = WORKFLOWS[plan.workflow_id]
    ctx = build_ctx(platform, db)
    try:
        steps = wf.build(ctx, plan.target_id, params)
    except PlanError as e:
        raise WorkflowError(str(e), 422) from None
    plan.params, plan.steps = dict(params), steps
    plan.before_state = {"values": capture(platform, db, ctx, steps)}
    plan.version += 1
    plan.plan_hash = plan_hash(plan.workflow_id, plan.target_id, plan.params, steps, plan.before_state, plan.version)
    plan.status = "pending_approval"
    audit.append(db, actor, "plan.revise", "remediation_plan", plan.id, {"version": plan.version, "hash": plan.plan_hash})
    db.flush()
    return plan


def approve(platform, db, plan_id: int, principal, decision: str, plan_hash_seen: str, comment: str = "") -> Approval:
    plan = db.get(RemediationPlan, plan_id)
    if plan is None:
        raise WorkflowError("plan not found", 404)
    if decision not in ("approved", "rejected"):
        raise WorkflowError("decision must be approved or rejected", 422)
    if principal.sub == plan.requested_by:
        raise WorkflowError("separation of duties: requester cannot approve own plan", 403)
    if plan.department is None and "*" not in principal.departments:
        raise WorkflowError("environment-wide plan requires globally scoped approver", 403)
    if not principal.can_see_dept(plan.department):
        raise WorkflowError("approver scope does not include plan department", 403)
    if plan.status != "pending_approval":
        raise WorkflowError(f"plan is {plan.status}")
    if plan_hash_seen != plan.plan_hash:
        raise WorkflowError("plan changed since it was reviewed (hash mismatch)", 409)
    now = platform.now(db)
    if now > plan.expires_at:
        plan.status = "expired"
        raise WorkflowError("plan expired", 409)
    a = Approval(plan_id=plan.id, plan_hash=plan.plan_hash, plan_version=plan.version, approver=principal.sub,
                 decision=decision, comment=comment[:500], created_at=now,
                 expires_at=now + timedelta(hours=platform.settings.approval_ttl_hours))
    db.add(a)
    plan.status = "approved" if decision == "approved" else "rejected"
    db.flush()
    audit.append(db, principal.sub, f"plan.{decision}", "remediation_plan", plan.id,
                 {"hash": plan.plan_hash, "version": plan.version, "approval_id": a.id})
    return a


def valid_approval(db, plan: RemediationPlan, now) -> Approval | None:
    for a in db.scalars(select(Approval).where(Approval.plan_id == plan.id, Approval.decision == "approved")
                        .order_by(Approval.id.desc())):
        if a.plan_hash == plan.plan_hash and a.plan_version == plan.version and a.expires_at > now:
            return a
    return None


def submit(platform, db, plan_id: int, principal, idem_key: str) -> tuple[Job, bool]:
    if not idem_key or len(idem_key) > 100:
        raise WorkflowError("Idempotency-Key header required (<=100 chars)", 422)
    key = f"{plan_id}:{idem_key}"
    existing = db.scalars(select(Job).where(Job.idempotency_key == key)).first()
    if existing:
        return existing, False
    plan = db.get(RemediationPlan, plan_id)
    if plan is None:
        raise WorkflowError("plan not found", 404)
    if not principal.can_see_dept(plan.department) or (plan.department is None and "*" not in principal.departments):
        raise WorkflowError("operator scope does not include plan department", 403)
    prior = db.scalars(select(Job).where(Job.plan_id == plan_id, Job.status.in_(
        ("queued", "running", "succeeded")))).first()
    if prior:
        raise WorkflowError(f"plan already has job {prior.id} ({prior.status}); duplicate change refused", 409)
    now = platform.now(db)
    if plan.status != "approved" or valid_approval(db, plan, now) is None:
        raise WorkflowError("no valid approval for this exact plan version", 403)
    job = Job(plan_id=plan.id, idempotency_key=key, status="queued", attempts=0, requested_by=principal.sub,
              created_at=utcnow(), result={})
    db.add(job)
    plan.status = "queued"
    db.flush()
    audit.append(db, principal.sub, "job.submit", "job", job.id, {"plan": plan.id, "idempotency_key": idem_key})
    return job, True


# ---------------- execution ----------------
def _step(db, job, seq, name, status, detail):
    db.add(JobStep(job_id=job.id, seq=seq, name=name, status=status, detail=evidence.redact(detail), at=utcnow()))
    db.flush()


def _apply(platform, db, job, state, s, attempts_log) -> dict:
    if s["op"] == "set":
        conn = s.get("connector")
        if conn:
            c = state["connectors"].get(conn, {})
            if not c.get("available", True):
                raise ConnectorTimeout(f"{conn} unavailable")
            if c.get("fail_next", 0) > 0:
                c["fail_next"] -= 1
                raise ConnectorTimeout(f"{conn} timed out after {platform.settings.connector_timeout_s}s")
        set_path(state, s["path"], s["value"])
        return {"path": s["path"]}
    a, args = s["action"], s["args"]
    if a == "chmod":
        platform.live.labfs.chmod(args["file"], args["mode"])
        return {"mode": platform.live.labfs.mode(args["file"])}
    if a == "cert_renew":
        info = platform.live.pki.issue(args["name"], args["cn"], args["days"])
        return {"not_after": info["not_after"], "chain_valid": info["chain_valid"], "serial": info["serial"]}
    if a == "secret_rotate":
        vault = platform.settings.var_dir / "vault-sim"
        vault.mkdir(parents=True, exist_ok=True)
        os.chmod(vault, 0o700)
        p = vault / f"{args['secret']}.secret"
        if p.exists():
            shutil.copy2(p, vault / f"{args['secret']}.secret.retired")
        value = secrets.token_urlsafe(32)
        p.write_text(value)
        os.chmod(p, 0o600)
        return {"version": args["version"], "fingerprint": hashlib.sha256(value.encode()).hexdigest()[:12]}
    if a == "backup_restore":
        dest = platform.settings.var_dir / "restore-tests" / f"{args['snapshot']}-job{job.id}"
        res = platform.live.backup.restore(args["snapshot"], dest)
        idx = platform.live.backup.list()
        for r in idx:
            if r["id"] == args["snapshot"]:
                r["restore_test"] = res
        platform.live.backup._save(idx)
        if not res.get("ok"):
            raise StepError(f"restore verification failed: {res}")
        return res
    if a == "asset_owner":
        asset = db.scalars(select(Asset).where(Asset.hostname == args["hostname"])).first()
        asset.owner = args["owner"]
        asset.version += 1
        return {"owner": asset.owner}
    if a == "finding_ticket":
        f = db.get(Finding, args["finding_id"])
        f.owner = args["owner"]
        f.ticket = {"id": f"TKT-{f.id:05d}", "state": "open", "owner": args["owner"]}
        if f.status in ("open", "reopened"):
            f.status = "in_progress"
        f.history = f.history + [{"at": iso(platform.now(db)), "status": f.status, "note": f"ticket {f.ticket['id']} opened"}]
        return {"ticket": f.ticket}
    if a == "finding_proof_of_fix":
        return proof_of_fix(platform, db, args["finding_id"], f"job:{job.id}", state)
    if a == "exceptions_reevaluate":
        now = platform.now(db)
        expired = []
        for e in db.scalars(select(PolicyException).where(PolicyException.status == "active")):
            if e.expires_at <= now:
                e.status = "expired"
                expired.append(e.id)
        escalated = []
        for f in db.scalars(select(Finding).where(Finding.status.in_(("open", "in_progress", "reopened")))):
            if f.due_at and f.due_at < now and not f.escalated:
                f.escalated = True
                f.history = f.history + [{"at": iso(now), "status": f.status, "note": "SLA breached; escalated"}]
                escalated.append(f.id)
        return {"expired_exceptions": expired, "escalated_findings": escalated}
    raise StepError(f"unknown action {a}")


def _invert(platform, db, state, s, before):
    if s["op"] == "set":
        if before == _MISSING:
            raise StepError("cannot restore a path that did not exist")
        set_path(state, s["path"], before)
        return
    a, args = s["action"], s["args"]
    if a == "chmod":
        platform.live.labfs.chmod(args["file"], before)
    elif a == "cert_renew":
        if not platform.live.pki.rollback(args["name"]):
            raise StepError("previous certificate not available")
    elif a == "backup_restore":
        for d in (platform.settings.var_dir / "restore-tests").glob(f"{args['snapshot']}-job*"):
            shutil.rmtree(d, ignore_errors=True)
    elif a == "asset_owner":
        asset = db.scalars(select(Asset).where(Asset.hostname == args["hostname"])).first()
        asset.owner = before
    elif a in ("finding_ticket", "finding_proof_of_fix"):
        f = db.get(Finding, args["finding_id"])
        f.status, f.owner, f.ticket = before["status"], before["owner"], before["ticket"]
    elif a == "exceptions_reevaluate":
        for e in db.scalars(select(PolicyException)):
            if str(e.id) in before["exceptions"]:
                e.status = before["exceptions"][str(e.id)]
        for f in db.scalars(select(Finding)):
            if str(f.id) in before["escalated"]:
                f.escalated = before["escalated"][str(f.id)]
    else:
        raise StepError(f"{a} is irreversible")


def proof_of_fix(platform, db, finding_id: int, ref: str, state=None) -> dict:
    f = db.get(Finding, finding_id)
    st = state or platform.state(db)
    fc = f.fix_check or {}
    if not fc.get("package") or not f.asset_id or not f.asset_id.startswith("asset:"):
        return {"closed": False, "reason": "no machine-checkable fix criterion; manual reassessment required"}
    host = f.asset_id.split(":", 1)[1]
    have = st["assets"].get(host, {}).get("packages", {}).get(fc["package"])
    from ..controls.evaluators import _ver
    if have is not None and _ver(have) >= _ver(fc["min_version"]):
        findings.close_verified(db, f, platform.now(db), f"fixcheck:{ref}",
                                f"{fc['package']} {have} >= {fc['min_version']} observed")
        if f.ticket:
            f.ticket = {**f.ticket, "state": "closed"}
        return {"closed": True, "observed": have, "required": fc["min_version"]}
    return {"closed": False, "observed": have, "required": fc["min_version"], "reason": "fix not yet observed"}


def _verify(platform, db, plan) -> dict:
    wf = WORKFLOWS[plan.workflow_id]
    checks = wf.verify(plan.target_id)
    if not checks and not wf.postcheck:
        return {"ok": True, "checks": [], "note": "verification by step postconditions"}
    from ..models import ControlEvaluation
    run = {"run_id": None}
    evals = []
    if checks:
        controls = sorted({c for c, _ in checks})
        targets = sorted({t for _, t in checks})
        run = run_assessment(platform, db, "verifier", controls=controls, targets=targets)
        evals = db.scalars(select(ControlEvaluation).where(ControlEvaluation.run_id == run["run_id"])).all()
    got = {(e.control_id, e.target_id): e for e in evals}
    res = []
    fresh = platform.state(db)
    for c, t in checks:
        e = got.get((c, t))
        if e is None and _absent(fresh, t):
            res.append({"control": c, "target": t, "status": "absent", "evaluation_id": None,
                        "reason": "target object no longer exists in fresh environment state (removed)"})
            continue
        res.append({"control": c, "target": t, "status": e.status if e else "missing",
                    "reason": e.reason if e else "no evaluation", "evaluation_id": e.id if e else None})
    ok = all(r["status"] in ("pass", "not_applicable", "absent") for r in res)
    post = wf.postcheck(fresh, plan.target_id) if wf.postcheck else []
    if post:
        ok = False
        res.append({"control": "postcondition", "target": plan.target_id, "status": "fail", "reason": "; ".join(post)})
    return {"ok": ok, "checks": res, "assessment_run": run["run_id"]}


def _absent(state, target) -> bool:
    kind, key = target.split(":", 1)
    coll = {"grant": state["grants"], "vpn": state["vpn"]["peers"], "secret": state["secrets"]}.get(kind)
    return coll is not None and key not in coll


def _save_env(platform, db, state):
    row = platform.state_row(db)
    platform.save_state(db, state, row.version)
    from ..core import sync_identities
    sync_identities(db, state, platform.now(db))


def process_job(platform, db, job_id: int) -> Job:
    job = db.get(Job, job_id)
    if job is None or job.status != "queued":
        return job
    plan = db.get(RemediationPlan, job.plan_id)
    now = platform.now(db)
    # re-validate approval and freshness at execution time
    if valid_approval(db, plan, now) is None or now > plan.expires_at:
        job.status, job.result = "failed", {"error": "approval missing or expired at execution time"}
        plan.status = "expired"
        audit.append(db, "worker", "job.refused", "job", job.id, job.result)
        db.commit()
        return job
    ctx = build_ctx(platform, db)
    current = capture(platform, db, ctx, plan.steps)
    if _canon(current) != _canon(plan.before_state["values"]):
        job.status, job.result = "failed", {"error": "environment changed since plan was approved; plan superseded"}
        plan.status = "superseded"
        audit.append(db, "worker", "job.refused", "job", job.id, job.result)
        db.commit()
        return job
    try:
        db.add(AssetLock(lock_key=plan.lock_key, job_id=job.id, acquired_at=utcnow()))
        db.flush()
    except IntegrityError:
        db.rollback()
        job = db.get(Job, job_id)
        job.result = {"error": "target locked by another job; retry later"}
        db.commit()
        raise WorkflowError("target locked by another job", 409) from None
    import time as _t
    t_exec = _t.perf_counter()
    job.status, job.started_at, plan.status = "running", utcnow(), "executing"
    db.commit()
    state = copy.deepcopy(ctx.state)
    inj = plan.params.get("_inject")
    if inj == "connector_timeout":
        for c in state["connectors"].values():
            c["fail_next"] = int(plan.params.get("_timeouts", 2))
    _step(db, job, 0, "precheck", "ok", {"approval": valid_approval(db, plan, now).id, "before_state": "matches plan"})
    applied: list[int] = []
    failure = None
    max_attempts = platform.settings.max_job_attempts
    for i, s in enumerate(plan.steps):
        attempts = 0
        while True:
            attempts += 1
            try:
                out = _apply(platform, db, job, state, s, None)
                _step(db, job, i + 1, f"apply:{i + 1}", "ok", {"desc": s["desc"], "attempts": attempts, "result": out})
                applied.append(i)
                break
            except ConnectorTimeout as e:
                _step(db, job, i + 1, f"apply:{i + 1}", "retry" if attempts < max_attempts else "error",
                      {"desc": s["desc"], "attempt": attempts, "error": str(e)})
                if attempts >= max_attempts:
                    failure = f"step {i + 1} failed after {attempts} attempts: {e}"
                    break
            except Exception as e:  # noqa: BLE001 - any step error triggers compensation
                _step(db, job, i + 1, f"apply:{i + 1}", "error", {"desc": s["desc"], "error": f"{type(e).__name__}: {e}"})
                failure = f"step {i + 1} error: {e}"
                break
        if failure:
            break
        job.attempts = max(job.attempts, attempts)
    if not failure and inj in ("postcondition_failure", "postcondition_and_rollback_failure") and applied:
        cands = [i for i in applied if plan.steps[i]["op"] == "set" or plan.steps[i].get("action") == "chmod"]
        if cands:
            i0 = cands[0]
            _invert(platform, db, state, plan.steps[i0], plan.before_state["values"][i0])
            _step(db, job, 90, "fault-injection", "injected",
                  {"note": f"simulated component reverted step {i0 + 1} after apply"})
        else:
            _step(db, job, 90, "fault-injection", "skipped", {"note": "no invertible step to perturb"})
    _save_env(platform, db, state)
    db.commit()
    verification = {"ok": False, "skipped": "apply failed"} if failure else _verify(platform, db, plan)
    _step(db, job, 100, "verify", "ok" if verification["ok"] else "failed", verification)
    if verification["ok"]:
        job.status, plan.status = "succeeded", "completed"
        job.result = {"verification": verification}
        if plan.finding_id:
            f = db.get(Finding, plan.finding_id)
            if f and f.status != "closed" and verification["checks"]:
                pass  # closure happens through the verifying assessment (VUL-06)
    else:
        _rollback(platform, db, job, plan, state, applied, inj, reason=failure or "post-condition verification failed")
    job.finished_at = utcnow()
    db.delete(db.get(AssetLock, plan.lock_key))
    rec = {"job": job.id, "plan": describe(platform, plan), "status": job.status,
           "steps": [{"seq": s.seq, "name": s.name, "status": s.status, "detail": s.detail}
                     for s in db.scalars(select(JobStep).where(JobStep.job_id == job.id).order_by(JobStep.seq, JobStep.id))],
           "approvals": [{"approver": a.approver, "decision": a.decision, "hash": a.plan_hash, "version": a.plan_version}
                         for a in db.scalars(select(Approval).where(Approval.plan_id == plan.id))]}
    ev = evidence.write(db, platform.settings, "jobs", f"job-{job.id:05d}", rec, "MIXED", {"plan": plan.id})
    job.result = {**job.result, "evidence": ev.relpath,
                  "elapsed_ms": round((_t.perf_counter() - t_exec) * 1000, 2)}
    audit.append(db, "worker", f"job.{job.status}", "job", job.id, {"plan": plan.id, "evidence": ev.relpath})
    db.commit()
    return job


def _rollback(platform, db, job, plan, state, applied, inj, reason):
    if not plan.reversible:
        job.status, plan.status = "needs_attention", "needs_attention"
        db.add(RollbackRecord(job_id=job.id, status="not_possible", created_at=utcnow(),
                              detail={"reason": reason, "note": WORKFLOWS[plan.workflow_id].rollback}))
        _escalate(platform, db, job, plan, reason)
        job.result = {"error": reason}
        return
    try:
        if inj in ("rollback_failure", "postcondition_and_rollback_failure"):
            raise StepError("injected rollback failure")
        for i in reversed(applied):
            _invert(platform, db, state, plan.steps[i], plan.before_state["values"][i])
        _save_env(platform, db, state)
        db.flush()
        ctx = build_ctx(platform, db)
        restored = _canon(capture(platform, db, ctx, plan.steps)) == _canon(plan.before_state["values"])
        recheck = _verify(platform, db, plan)
        db.add(RollbackRecord(job_id=job.id, status="rolled_back" if restored else "partial", created_at=utcnow(),
                              detail={"reason": reason, "before_state_restored": restored,
                                      "post_rollback_checks": recheck["checks"]}))
        _step(db, job, 110, "rollback", "ok" if restored else "partial", {"restored": restored, "reason": reason})
        if restored:
            job.status, plan.status = "rolled_back", "rolled_back"
        else:
            job.status, plan.status = "needs_attention", "needs_attention"
            _escalate(platform, db, job, plan, "rollback did not restore before-state")
    except Exception as e:  # noqa: BLE001
        db.add(RollbackRecord(job_id=job.id, status="failed", created_at=utcnow(),
                              detail={"reason": reason, "rollback_error": str(e)}))
        _step(db, job, 110, "rollback", "error", {"error": str(e)})
        job.status, plan.status = "needs_attention", "needs_attention"
        _escalate(platform, db, job, plan, f"rollback failed: {e}")
    job.result = {"error": reason}


def _escalate(platform, db, job, plan, reason):
    from ..incidents import open_incident
    inc = open_incident(platform, db, "worker", title=f"Failed change on {plan.target_id} ({plan.workflow_id})",
                        itype="failed_change", severity="high", department=plan.department,
                        detail={"job": job.id, "plan": plan.id, "reason": reason})
    _step(db, job, 120, "escalate", "ok", {"incident": inc.id})


def manual_rollback(platform, db, job_id: int, principal) -> Job:
    job = db.get(Job, job_id)
    if job is None:
        raise WorkflowError("job not found", 404)
    plan = db.get(RemediationPlan, job.plan_id)
    if job.status != "succeeded":
        raise WorkflowError("only succeeded jobs can be rolled back manually")
    if not plan.reversible:
        raise WorkflowError("workflow is irreversible; use the documented compensation procedure")
    if not principal.can_see_dept(plan.department):
        raise WorkflowError("scope", 403)
    state = platform.state(db)
    _rollback(platform, db, job, plan, state, list(range(len(plan.steps))), None, reason=f"manual rollback by {principal.sub}")
    audit.append(db, principal.sub, "job.rollback", "job", job.id, {"status": job.status})
    db.commit()
    return job
