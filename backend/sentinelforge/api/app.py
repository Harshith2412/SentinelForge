"""SentinelForge control-plane HTTP API (OpenAPI at /api/docs/openapi.json)."""

import csv
import io
import threading
import time
import uuid
from collections import defaultdict, deque
from datetime import timedelta
from typing import Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response
from pydantic import BaseModel, Field
from sqlalchemy import func, select

from .. import __version__, audit, evidence, findings, reporting
from ..auth.rbac import allowed
from ..auth.tokens import SIM_USERS, AuthError, Principal
from ..config import ROOT
from ..controls.engine import run_assessment
from ..core import ConflictError, Platform, import_inventory, load_fixture, load_json_fixture, netbox_to_records
from ..events import EventIn, heartbeat_sweep, ingest, parse_suricata_eve
from ..incidents import RULE_TO_TYPE, IncidentError, open_incident, transition
from ..models import (AccessGrant, Alert, Asset, AssessmentRun, ControlEvaluation, Event, Evidence, Finding,
                      Identity, Incident, Integration, Job, JobStep, PolicyException, RemediationPlan, RollbackRecord)
from ..providers import simulator
from ..risk import latest_risk, sort_key
from ..timeutil import iso, utcnow
from ..workflows import engine as wfe
from ..workflows.defs import WORKFLOWS

MAX_BODY = 2_000_000


class RateLimiter:
    def __init__(self, limit: int, window_s: float):
        self.limit, self.window = limit, window_s
        self.hits: dict[str, deque] = defaultdict(deque)
        self.lock = threading.Lock()

    def check(self, key: str) -> bool:
        now = time.monotonic()
        with self.lock:
            q = self.hits[key]
            while q and now - q[0] > self.window:
                q.popleft()
            if len(q) >= self.limit:
                return False
            q.append(now)
            return True


class Metrics:
    def __init__(self):
        self.lock = threading.Lock()
        self.requests: dict[tuple, int] = defaultdict(int)
        self.latency_sum: dict[str, float] = defaultdict(float)
        self.started = time.time()

    def observe(self, route: str, status: int, dt: float):
        with self.lock:
            self.requests[(route, status // 100)] += 1
            self.latency_sum[route] += dt


def page(q, limit, offset):
    return q.limit(limit).offset(offset)


def create_app(platform: Platform | None = None) -> FastAPI:
    platform = platform or Platform()
    platform.create_schema()
    from ..providers.demoprobe import attach
    attach(platform)
    app = FastAPI(title="SentinelForge Control Plane", version=__version__, docs_url=None, redoc_url=None,
                  openapi_url="/api/docs/openapi.json")
    app.state.platform = platform
    metrics = Metrics()
    token_limiter = RateLimiter(30, 60)
    write_limiter = RateLimiter(300, 60)
    app.add_middleware(CORSMiddleware, allow_origins=list(platform.settings.cors_origins), allow_credentials=False,
                       allow_methods=["GET", "POST", "PATCH"], allow_headers=["Authorization", "Content-Type",
                                                                              "Idempotency-Key", "X-Correlation-ID"])

    @app.middleware("http")
    async def guard(request: Request, call_next):
        t0 = time.perf_counter()
        cid = request.headers.get("x-correlation-id") or uuid.uuid4().hex
        if not all(c.isalnum() or c == "-" for c in cid) or len(cid) > 64:
            cid = uuid.uuid4().hex
        request.state.cid = cid
        cl = request.headers.get("content-length")
        if cl and cl.isdigit() and int(cl) > MAX_BODY:
            return JSONResponse({"error": "request too large"}, status_code=413)
        try:
            resp = await call_next(request)
        except Exception:  # never leak internals
            resp = JSONResponse({"error": "internal error", "correlation_id": cid}, status_code=500)
        resp.headers.update({
            "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
            "Cache-Control": "no-store", "X-Correlation-ID": cid, "X-SentinelForge-Profile": platform.settings.profile,
            "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                                       "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
            "Permissions-Policy": "geolocation=(), camera=(), microphone=()"})
        route = request.scope.get("route")
        metrics.observe(getattr(route, "path", "unmatched"), resp.status_code, time.perf_counter() - t0)
        return resp

    @app.exception_handler(RequestValidationError)
    async def _val(request, exc):
        return JSONResponse({"error": "validation failed",
                             "details": [{"loc": e["loc"], "msg": e["msg"]} for e in exc.errors()][:20]}, 422)

    @app.exception_handler(HTTPException)
    async def _http(request, exc):
        return JSONResponse({"error": exc.detail}, exc.status_code)

    # ---------------- dependencies ----------------
    def db():
        s = platform.Session()
        try:
            yield s
            s.commit()
        except Exception:
            s.rollback()
            raise
        finally:
            s.close()

    def principal(request: Request) -> Principal:
        auth = request.headers.get("authorization", "")
        if not auth.lower().startswith("bearer "):
            raise HTTPException(401, "authentication required")
        try:
            p = platform.verifier.verify(auth[7:].strip())
        except AuthError as e:
            raise HTTPException(e.status, str(e)) from None
        request.state.principal = p
        if request.method != "GET" and not write_limiter.check(p.sub):
            raise HTTPException(429, "rate limit exceeded")
        return p

    def need(perm: str):
        def dep(p: Principal = Depends(principal)):
            if not allowed(p, perm):
                raise HTTPException(403, f"permission '{perm}' required")
            return p
        return dep

    def sim_only():
        if not platform.settings.simulation:
            raise HTTPException(404, "not available outside simulation profile")

    def scoped(q, col, p: Principal):
        if "*" in p.departments:
            return q
        return q.where(col.in_(list(p.departments)))

    def wf_err(e):
        raise HTTPException(e.status, str(e))

    # ---------------- health / auth ----------------
    @app.get("/health")
    def health():
        return {"status": "ok", "version": __version__, "profile": platform.settings.profile}

    @app.get("/ready")
    def ready(s=Depends(db)):
        try:
            seeded = platform.state_row(s) is not None
        except RuntimeError:
            seeded = False
        return JSONResponse({"ready": seeded, "database": platform.settings.db_backend},
                            status_code=200 if seeded else 503)

    class TokenReq(BaseModel):
        model_config = {"extra": "forbid"}
        username: str = Field(max_length=64)

    @app.post("/sim-idp/token", dependencies=[Depends(sim_only)])
    def sim_token(req: TokenReq, request: Request):
        if not token_limiter.check(request.client.host if request.client else "unknown"):
            raise HTTPException(429, "rate limit exceeded")
        try:
            tok = platform.idp.issue(req.username)
        except AuthError as e:
            raise HTTPException(e.status, str(e)) from None
        return {"access_token": tok, "token_type": "Bearer", "expires_in": 900,
                "notice": "SIMULATION-ONLY IdP. Disabled outside SF_PROFILE=simulation."}

    @app.get("/sim-idp/users", dependencies=[Depends(sim_only)])
    def sim_users():
        return [{"username": u, **{k: v for k, v in d.items()}} for u, d in SIM_USERS.items()]

    @app.get("/api/v1/me")
    def me(p=Depends(principal)):
        return {"sub": p.sub, "roles": sorted(p.roles), "departments": sorted(p.departments)}

    # ---------------- overview ----------------
    @app.get("/api/v1/status")
    def status(p=Depends(need("read")), s=Depends(db)):
        from ..reporting import latest_full_run
        last = latest_full_run(s)
        assets_q = scoped(select(func.count()).select_from(Asset), Asset.department, p)
        by_class = dict(s.execute(scoped(select(Asset.classification, func.count()), Asset.department, p)
                                  .group_by(Asset.classification)).all())
        open_f = scoped(select(Finding).where(Finding.status.in_(("open", "in_progress", "reopened"))),
                        Finding.department, p)
        fl = s.scalars(open_f).all()
        prio = defaultdict(int)
        for f in fl:
            r = latest_risk(s, f.id)
            prio[r.priority if r else "unscored"] += 1
        return {"profile": platform.settings.profile, "database": platform.settings.db_backend,
                "sim_clock": iso(platform.now(s)), "assets": s.scalar(assets_q), "assets_by_classification": by_class,
                "last_assessment": {"run_id": last.id, "finished_at": iso(last.finished_at), "counts": last.counts}
                if last else None,
                "open_findings": len(fl), "open_findings_by_priority": dict(prio),
                "open_incidents": s.scalar(scoped(select(func.count()).select_from(Incident).where(
                    Incident.status != "closed"), Incident.department, p)),
                "jobs": dict(s.execute(select(Job.status, func.count()).group_by(Job.status)).all()),
                "plans_pending_approval": s.scalar(select(func.count()).select_from(RemediationPlan).where(
                    RemediationPlan.status == "pending_approval")),
                "open_alerts": s.scalar(select(func.count()).select_from(Alert).where(Alert.status == "open")),
                "audit_chain": audit.verify_chain(s)}

    # ---------------- inventory ----------------
    def asset_dict(a: Asset):
        return {"id": a.id, "external_id": a.external_id, "hostname": a.hostname, "ip": a.ip,
                "department": a.department, "owner": a.owner, "criticality": a.criticality, "zone": a.zone,
                "asset_type": a.asset_type, "os": a.os, "os_version": a.os_version, "environment": a.environment,
                "lifecycle": a.lifecycle, "classification": a.classification, "sources": a.sources,
                "first_seen": iso(a.first_seen), "last_seen": iso(a.last_seen), "version": a.version}

    @app.get("/api/v1/assets")
    def assets(p=Depends(need("read")), s=Depends(db), department: str | None = None, zone: str | None = None,
               asset_type: str | None = None, q: str | None = Query(None, max_length=64),
               unowned: bool | None = None, limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0)):
        stmt = scoped(select(Asset), Asset.department, p)
        if department:
            stmt = stmt.where(Asset.department == department)
        if zone:
            stmt = stmt.where(Asset.zone == zone)
        if asset_type:
            stmt = stmt.where(Asset.asset_type == asset_type)
        if q:
            stmt = stmt.where(Asset.hostname.contains(q))
        if unowned:
            stmt = stmt.where(Asset.owner.is_(None))
        total = s.scalar(select(func.count()).select_from(stmt.subquery()))
        items = s.scalars(page(stmt.order_by(Asset.id), limit, offset)).all()
        return {"total": total, "limit": limit, "offset": offset, "items": [asset_dict(a) for a in items]}

    @app.get("/api/v1/assets/{hostname}")
    def asset(hostname: str, p=Depends(need("read")), s=Depends(db)):
        a = s.scalars(select(Asset).where(Asset.hostname == hostname)).first()
        if a is None or not p.can_see_dept(a.department):
            raise HTTPException(404, "not found")
        st = platform.state(s)["assets"].get(hostname, {})
        evals = s.scalars(select(ControlEvaluation).where(ControlEvaluation.target_id == f"asset:{hostname}")
                          .order_by(ControlEvaluation.id.desc()).limit(200)).all()
        latest = {}
        for e in evals:
            latest.setdefault(e.control_id, {"status": e.status, "reason": e.reason, "evaluation_id": e.id,
                                             "source": e.source_type})
        fs = s.scalars(select(Finding).where(Finding.asset_id == f"asset:{hostname}")).all()
        return {**asset_dict(a), "observations": evidence.redact(st), "controls": latest,
                "findings": [finding_dict(s, f) for f in fs]}

    class ImportReq(BaseModel):
        model_config = {"extra": "forbid"}
        source: Literal["sim-discovery", "netbox"]
        fixture: str | None = Field(None, pattern=r"^[A-Za-z0-9._-]+\.json$")
        payload: dict | None = None

    @app.post("/api/v1/inventory/import")
    def inv_import(req: ImportReq, p=Depends(need("inventory:import")), s=Depends(db)):
        now = platform.now(s)
        if req.source == "sim-discovery":
            from ..core import discovery_records
            recs = discovery_records(platform.state(s))
        else:
            payload = req.payload if req.payload is not None else load_json_fixture(req.fixture or "netbox-devices.json")
            recs = netbox_to_records(payload)
        res = import_inventory(s, recs, req.source, now)
        audit.append(s, p.sub, "inventory.import", "inventory", req.source, res)
        return res

    @app.get("/api/v1/identities")
    def identities(p=Depends(need("read")), s=Depends(db), limit: int = Query(100, ge=1, le=500),
                   offset: int = Query(0, ge=0)):
        stmt = scoped(select(Identity), Identity.department, p).order_by(Identity.username)
        st = platform.state(s)
        out = []
        for i in s.scalars(page(stmt, limit, offset)):
            raw = st["identities"].get(i.username, {})
            out.append({"username": i.username, "department": i.department, "kind": i.kind, "enabled": i.enabled,
                        "owner": i.owner, "groups": i.groups, "last_login": iso(i.last_login), "mfa": raw.get("mfa"),
                        "sessions": raw.get("sessions"), "approved": raw.get("approved")})
        grants = [{"id": g.id, "username": g.username, "resource": g.resource, "privileged": g.privileged,
                   "approval_ref": g.approval_ref, "expires_at": iso(g.expires_at)} for g in s.scalars(select(AccessGrant))]
        return {"items": out, "grants": [g for g in grants if any(o["username"] == g["username"] for o in out)]}

    # ---------------- controls / assessment ----------------
    @app.get("/api/v1/controls")
    def controls(p=Depends(need("read")), s=Depends(db)):
        from ..reporting import latest_full_run
        last = latest_full_run(s)
        agg = defaultdict(lambda: defaultdict(int))
        if last:
            stmt = scoped(select(ControlEvaluation).where(ControlEvaluation.run_id == last.id),
                          ControlEvaluation.department, p) if "*" not in p.departments else \
                select(ControlEvaluation).where(ControlEvaluation.run_id == last.id)
            for e in s.scalars(stmt):
                agg[e.control_id][e.status] += 1
        return {"policy_version": platform.catalog["policy_version"], "run_id": last.id if last else None,
                "items": [{**{k: c.get(k) for k in ("id", "title", "domain", "severity", "targets", "evidence",
                                                     "remediation", "csf", "sp800_53")},
                           "latest": dict(agg.get(c["id"], {}))} for c in platform.catalog["controls"]]}

    @app.get("/api/v1/evaluations")
    def evaluations(p=Depends(need("read")), s=Depends(db), run_id: int | None = None, status: str | None = None,
                    control: str | None = None, target: str | None = None,
                    limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0)):
        if run_id is None:
            run_id = s.scalar(select(func.max(AssessmentRun.id)))
        stmt = select(ControlEvaluation).where(ControlEvaluation.run_id == run_id)
        if "*" not in p.departments:
            stmt = stmt.where(ControlEvaluation.department.in_(list(p.departments)))
        for col, v in ((ControlEvaluation.status, status), (ControlEvaluation.control_id, control),
                       (ControlEvaluation.target_id, target)):
            if v:
                stmt = stmt.where(col == v)
        total = s.scalar(select(func.count()).select_from(stmt.subquery()))
        return {"run_id": run_id, "total": total, "items": [
            {"id": e.id, "control": e.control_id, "target": e.target_id, "department": e.department, "status": e.status,
             "reason": e.reason, "observed": e.observed, "source": e.source_type, "observed_at": iso(e.observed_at),
             "evidence_hash": e.evidence_hash} for e in s.scalars(page(stmt.order_by(ControlEvaluation.id), limit, offset))]}

    class AssessReq(BaseModel):
        model_config = {"extra": "forbid"}
        controls: list[str] | None = Field(None, max_length=100)
        targets: list[str] | None = Field(None, max_length=500)

    @app.post("/api/v1/assess")
    def assess(req: AssessReq | None = None, p=Depends(need("assess")), s=Depends(db)):
        req = req or AssessReq()
        if req.controls and any(c not in platform.catalog["by_id"] for c in req.controls):
            raise HTTPException(422, "unknown control id")
        return run_assessment(platform, s, p.sub, controls=req.controls, targets=req.targets)

    @app.get("/api/v1/runs")
    def runs(p=Depends(need("read")), s=Depends(db), limit: int = Query(20, ge=1, le=200)):
        return [{"id": r.id, "started_at": iso(r.started_at), "finished_at": iso(r.finished_at), "profile": r.profile,
                 "policy_version": r.policy_version, "counts": r.counts, "actor": r.actor}
                for r in s.scalars(select(AssessmentRun).order_by(AssessmentRun.id.desc()).limit(limit))]

    # ---------------- findings / risk ----------------
    def finding_dict(s, f: Finding):
        r = latest_risk(s, f.id)
        return {"id": f.id, "fingerprint": f.fingerprint, "schema_version": f.schema_version, "source": f.source,
                "source_ref": f.source_ref, "asset": f.asset_id, "department": f.department, "control": f.control_id,
                "title": f.title, "severity": f.severity, "cvss": f.cvss, "epss": f.epss, "kev": f.kev,
                "attribute_provenance": f.attr_provenance, "status": f.status, "owner": f.owner,
                "due_at": iso(f.due_at), "escalated": f.escalated, "ticket": f.ticket, "first_seen": iso(f.first_seen),
                "last_seen": iso(f.last_seen), "occurrences": f.occurrences, "verification_ref": f.verification_ref,
                "risk": {"score": r.score, "priority": r.priority, "components": r.components,
                         "policy_version": r.policy_version} if r else None, "history": f.history}

    @app.get("/api/v1/findings")
    def list_findings(p=Depends(need("read")), s=Depends(db), status: str | None = None, source: str | None = None,
                      priority: str | None = None, asset: str | None = None, overdue: bool | None = None,
                      limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0)):
        stmt = scoped(select(Finding), Finding.department, p)
        if status == "active":
            stmt = stmt.where(Finding.status.in_(("open", "in_progress", "reopened")))
        elif status:
            stmt = stmt.where(Finding.status == status)
        if source:
            stmt = stmt.where(Finding.source == source)
        if asset:
            stmt = stmt.where(Finding.asset_id == asset)
        rows = s.scalars(stmt).all()
        now = platform.now(s)
        pairs = [(f, latest_risk(s, f.id)) for f in rows]
        if priority:
            pairs = [x for x in pairs if x[1] and x[1].priority == priority]
        if overdue:
            pairs = [x for x in pairs if x[0].due_at and x[0].due_at < now and x[0].status != "closed"]
        pairs.sort(key=lambda x: sort_key(*x))
        return {"total": len(pairs), "items": [finding_dict(s, f) for f, _ in pairs[offset:offset + limit]]}

    def get_finding(s, fid, p):
        f = s.get(Finding, fid)
        if f is None or not p.can_see_dept(f.department):
            raise HTTPException(404, "not found")
        return f

    @app.get("/api/v1/findings/{fid}")
    def one_finding(fid: int, p=Depends(need("read")), s=Depends(db)):
        f = get_finding(s, fid, p)
        from ..models import RiskAssessment
        hist = [{"score": r.score, "priority": r.priority, "at": iso(r.created_at), "components": r.components}
                for r in s.scalars(select(RiskAssessment).where(RiskAssessment.finding_id == fid).order_by(RiskAssessment.id))]
        return {**finding_dict(s, f), "risk_history": hist}

    class FindingImport(BaseModel):
        model_config = {"extra": "forbid"}
        format: Literal["nuclei", "openvas", "suricata"]
        fixture: str | None = Field(None, pattern=r"^[A-Za-z0-9._-]+$")
        content: str | None = Field(None, max_length=1_500_000)
        exploit_fixture: str | None = Field(None, pattern=r"^[A-Za-z0-9._-]+\.json$")

    @app.post("/api/v1/findings/import")
    def import_findings(req: FindingImport, p=Depends(need("findings:import")), s=Depends(db)):
        if (req.fixture is None) == (req.content is None):
            raise HTTPException(422, "provide exactly one of fixture or content")
        raw = load_fixture(req.fixture) if req.fixture else req.content.encode()
        now = platform.now(s)
        ref = f"{req.format}-{evidence.sha256_bytes(raw)[:12]}"
        if req.format == "suricata":
            inv = {a.ip: a.hostname for a in s.scalars(select(Asset))}
            envs, rejected = parse_suricata_eve(raw, inv)
            res = {"events": [ingest(s, e, now, p.sub) for e in envs], "rejected": rejected}
            evidence.write(s, platform.settings, "ids_report", ref, {"records": len(envs), "rejected": rejected},
                           "CONTRACT_TESTED", {"observed_at": iso(now)})
            audit.append(s, p.sub, "events.import", "report", ref, {"count": len(envs)})
            return res
        fixmap = load_json_fixture("fixcheck-map.json")
        exploit = load_json_fixture(req.exploit_fixture) if req.exploit_fixture else None
        fn = findings.ingest_nuclei if req.format == "nuclei" else findings.ingest_openvas
        try:
            res = fn(s, now, raw, report_ref=ref, fixcheck_map=fixmap, exploit_fixture=exploit)
        except (findings.ReportError, UnicodeDecodeError) as e:
            raise HTTPException(422, f"report rejected: {e}") from None
        evidence.write(s, platform.settings, "scan_report", ref,
                       {"format": req.format, "sha256": evidence.sha256_bytes(raw), "result": res},
                       "CONTRACT_TESTED", {"assets": res["assets"], "observed_at": iso(now), "format": req.format})
        audit.append(s, p.sub, "findings.import", "report", ref, {"created": res["created"], "updated": res["updated"]})
        return {**res, "report_ref": ref}

    class Triage(BaseModel):
        model_config = {"extra": "forbid"}
        owner: str | None = Field(None, max_length=64)
        status: Literal["in_progress", "open"] | None = None

    @app.patch("/api/v1/findings/{fid}")
    def triage(fid: int, req: Triage, p=Depends(need("findings:triage")), s=Depends(db)):
        f = get_finding(s, fid, p)
        if req.owner:
            if req.owner not in platform.state(s)["identities"]:
                raise HTTPException(422, "owner must be a known identity")
            f.owner = req.owner
        if req.status:
            if f.status == "closed":
                raise HTTPException(409, "closed findings reopen only through reassessment")
            f.status = req.status
        f.history = f.history + [{"at": iso(platform.now(s)), "status": f.status, "note": f"triaged by {p.sub}"}]
        audit.append(s, p.sub, "finding.triage", "finding", fid, req.model_dump())
        return finding_dict(s, f)

    @app.post("/api/v1/findings/{fid}/verify-fix")
    def verify_fix(fid: int, p=Depends(need("findings:triage")), s=Depends(db)):
        f = get_finding(s, fid, p)
        res = wfe.proof_of_fix(platform, s, f.id, f"api:{p.sub}")
        audit.append(s, p.sub, "finding.verify_fix", "finding", fid, res)
        return res

    @app.get("/api/v1/risk/sla-queue")
    def sla_queue(p=Depends(need("read")), s=Depends(db)):
        now = platform.now(s)
        rows = s.scalars(scoped(select(Finding).where(Finding.status.in_(("open", "in_progress", "reopened"))),
                                Finding.department, p)).all()
        over = [f for f in rows if f.due_at and f.due_at < now]
        return {"sim_clock": iso(now), "overdue": [finding_dict(s, f) for f in over]}

    # ---------------- remediation ----------------
    @app.get("/api/v1/workflows")
    def workflows(p=Depends(need("read"))):
        return [{"id": w.id, "title": w.title, "targets": list(w.target_prefix), "risk": w.risk,
                 "reversible": w.reversible, "preapproved": w.preapproved, "scope": w.scope, "impact": w.impact,
                 "rollback": w.rollback} for w in WORKFLOWS.values()]

    class PlanReq(BaseModel):
        model_config = {"extra": "forbid"}
        workflow: str = Field(pattern=r"^WF-\d{2}$")
        target: str = Field(max_length=96)
        params: dict = Field(default_factory=dict)
        finding_id: int | None = None

    def plan_scope(p, plan):
        if not p.can_see_dept(plan.department) or (plan.department is None and "*" not in p.departments):
            raise HTTPException(404, "not found")

    @app.post("/api/v1/plans", status_code=201)
    def mk_plan(req: PlanReq, p=Depends(need("plan:create")), s=Depends(db)):
        try:
            plan = wfe.create_plan(platform, s, p.sub, req.workflow, req.target, req.params, req.finding_id)
        except wfe.WorkflowError as e:
            wf_err(e)
        plan_scope(p, plan)
        return wfe.describe(platform, plan)

    @app.get("/api/v1/plans")
    def plans(p=Depends(need("read")), s=Depends(db), status: str | None = None, limit: int = Query(100, le=500)):
        stmt = select(RemediationPlan).order_by(RemediationPlan.id.desc())
        if status:
            stmt = stmt.where(RemediationPlan.status == status)
        out = [wfe.describe(platform, x) for x in s.scalars(stmt.limit(limit))
               if p.can_see_dept(x.department) and (x.department is not None or "*" in p.departments)]
        return {"items": out}

    @app.get("/api/v1/plans/{pid}")
    def plan(pid: int, p=Depends(need("read")), s=Depends(db)):
        x = s.get(RemediationPlan, pid)
        if x is None:
            raise HTTPException(404, "not found")
        plan_scope(p, x)
        from ..models import Approval
        return {**wfe.describe(platform, x), "approvals": [
            {"id": a.id, "approver": a.approver, "decision": a.decision, "plan_hash": a.plan_hash,
             "plan_version": a.plan_version, "at": iso(a.created_at), "expires_at": iso(a.expires_at)}
            for a in s.scalars(select(Approval).where(Approval.plan_id == pid))]}

    class Revise(BaseModel):
        model_config = {"extra": "forbid"}
        params: dict
        version: int

    @app.patch("/api/v1/plans/{pid}")
    def revise(pid: int, req: Revise, p=Depends(need("plan:create")), s=Depends(db)):
        x = s.get(RemediationPlan, pid)
        if x is None:
            raise HTTPException(404, "not found")
        plan_scope(p, x)
        try:
            return wfe.describe(platform, wfe.revise_plan(platform, s, pid, p.sub, req.params, req.version))
        except wfe.WorkflowError as e:
            wf_err(e)

    class ApproveReq(BaseModel):
        model_config = {"extra": "forbid"}
        decision: Literal["approved", "rejected"]
        plan_hash: str = Field(min_length=64, max_length=64)
        comment: str = Field("", max_length=500)

    @app.post("/api/v1/plans/{pid}/approve")
    def approve(pid: int, req: ApproveReq, p=Depends(need("plan:approve")), s=Depends(db)):
        try:
            a = wfe.approve(platform, s, pid, p, req.decision, req.plan_hash, req.comment)
        except wfe.WorkflowError as e:
            s.commit()  # persist expiry transitions
            wf_err(e)
        return {"approval_id": a.id, "decision": a.decision, "plan_hash": a.plan_hash, "expires_at": iso(a.expires_at)}

    def job_dict(s, j: Job):
        return {"id": j.id, "plan_id": j.plan_id, "status": j.status, "attempts": j.attempts,
                "requested_by": j.requested_by, "created_at": iso(j.created_at), "started_at": iso(j.started_at),
                "finished_at": iso(j.finished_at), "result": j.result,
                "steps": [{"seq": x.seq, "name": x.name, "status": x.status, "detail": x.detail, "at": iso(x.at)}
                          for x in s.scalars(select(JobStep).where(JobStep.job_id == j.id).order_by(JobStep.seq, JobStep.id))],
                "rollback": [{"status": r.status, "detail": r.detail} for r in
                             s.scalars(select(RollbackRecord).where(RollbackRecord.job_id == j.id))]}

    @app.post("/api/v1/plans/{pid}/execute", status_code=202)
    def execute(pid: int, p=Depends(need("job:execute")), s=Depends(db), wait: bool = False,
                idempotency_key: str = Header(..., alias="Idempotency-Key", max_length=100)):
        try:
            job, created = wfe.submit(platform, s, pid, p, idempotency_key)
            s.commit()
            if wait and job.status == "queued":
                job = wfe.process_job(platform, s, job.id)
        except wfe.WorkflowError as e:
            wf_err(e)
        return {**job_dict(s, job), "duplicate_submission": not created}

    @app.post("/api/v1/worker/run-once")
    def worker(p=Depends(need("job:execute")), s=Depends(db), max_jobs: int = Query(10, ge=1, le=100)):
        done = []
        for j in s.scalars(select(Job).where(Job.status == "queued").order_by(Job.id).limit(max_jobs)).all():
            try:
                done.append(wfe.process_job(platform, s, j.id).status)
            except wfe.WorkflowError as e:
                done.append(f"deferred: {e}")
        return {"processed": done}

    @app.get("/api/v1/jobs")
    def jobs(p=Depends(need("read")), s=Depends(db), limit: int = Query(50, le=500)):
        out = []
        for j in s.scalars(select(Job).order_by(Job.id.desc()).limit(limit)):
            plan = s.get(RemediationPlan, j.plan_id)
            if p.can_see_dept(plan.department) and (plan.department is not None or "*" in p.departments):
                out.append({**job_dict(s, j), "workflow": plan.workflow_id, "target": plan.target_id})
        return {"items": out}

    @app.get("/api/v1/jobs/{jid}")
    def job(jid: int, p=Depends(need("read")), s=Depends(db)):
        j = s.get(Job, jid)
        if j is None:
            raise HTTPException(404, "not found")
        plan_scope(p, s.get(RemediationPlan, j.plan_id))
        return job_dict(s, j)

    @app.post("/api/v1/jobs/{jid}/rollback")
    def rollback(jid: int, p=Depends(need("job:rollback")), s=Depends(db)):
        try:
            return job_dict(s, wfe.manual_rollback(platform, s, jid, p))
        except wfe.WorkflowError as e:
            wf_err(e)

    # ---------------- exceptions ----------------
    class ExcReq(BaseModel):
        model_config = {"extra": "forbid"}
        control_id: str
        target_id: str = Field(min_length=3, max_length=96)
        owner: str = Field(max_length=64)
        justification: str = Field(min_length=10, max_length=2000)
        days: int = Field(ge=1, le=180)

    @app.post("/api/v1/exceptions", status_code=201)
    def mk_exc(req: ExcReq, p=Depends(need("exception:create")), s=Depends(db)):
        if req.control_id not in platform.catalog["by_id"]:
            raise HTTPException(422, "unknown control")
        if "*" in req.target_id:
            raise HTTPException(422, "exceptions must be scoped to a single target")
        now = platform.now(s)
        e = PolicyException(control_id=req.control_id, target_id=req.target_id, owner=req.owner,
                            justification=req.justification, expires_at=now + timedelta(days=req.days),
                            created_by=p.sub, approved_by=None, status="active", created_at=now)
        s.add(e)
        s.flush()
        audit.append(s, p.sub, "exception.create", "policy_exception", e.id, req.model_dump())
        return exc_dict(e)

    def exc_dict(e):
        return {"id": e.id, "control_id": e.control_id, "target_id": e.target_id, "owner": e.owner,
                "justification": e.justification, "expires_at": iso(e.expires_at), "created_by": e.created_by,
                "approved_by": e.approved_by, "status": e.status}

    @app.post("/api/v1/exceptions/{eid}/approve")
    def approve_exc(eid: int, p=Depends(need("exception:approve")), s=Depends(db)):
        e = s.get(PolicyException, eid)
        if e is None:
            raise HTTPException(404, "not found")
        if e.created_by == p.sub:
            raise HTTPException(403, "separation of duties: creator cannot approve")
        e.approved_by = p.sub
        audit.append(s, p.sub, "exception.approve", "policy_exception", eid, {})
        return exc_dict(e)

    @app.get("/api/v1/exceptions")
    def list_exc(p=Depends(need("read")), s=Depends(db)):
        return {"items": [exc_dict(e) for e in s.scalars(select(PolicyException))]}

    # ---------------- events / alerts / incidents ----------------
    @app.post("/api/v1/events", status_code=202)
    def post_event(e: EventIn, p=Depends(need("events:write")), s=Depends(db)):
        return ingest(s, e, utcnow() if not platform.settings.simulation else platform.now(s), p.sub)

    @app.post("/api/v1/events/heartbeat-sweep")
    def sweep(p=Depends(need("assess")), s=Depends(db)):
        return {"generated": heartbeat_sweep(platform, s)}

    @app.get("/api/v1/events")
    def list_events(p=Depends(need("read")), s=Depends(db), limit: int = Query(100, le=1000), type: str | None = None):
        stmt = select(Event).order_by(Event.source_ts.desc())
        if type:
            stmt = stmt.where(Event.type == type)
        return {"items": [{"id": e.id, "uid": e.event_uid, "source": e.source, "category": e.category, "type": e.type,
                           "severity": e.severity, "source_ts": iso(e.source_ts), "ingest_ts": iso(e.ingest_ts),
                           "asset": e.asset_id, "identity": e.identity, "out_of_order": e.out_of_order,
                           "payload": e.payload} for e in s.scalars(stmt.limit(limit))]}

    @app.get("/api/v1/alerts")
    def alerts(p=Depends(need("read")), s=Depends(db)):
        return {"items": [{"id": a.id, "rule": a.rule, "key": a.correlation_key, "severity": a.severity,
                           "count": a.count, "status": a.status, "first_seen": iso(a.first_seen),
                           "last_seen": iso(a.last_seen), "incident_id": a.incident_id, "detail": a.detail}
                          for a in s.scalars(select(Alert).order_by(Alert.id.desc()))]}

    @app.post("/api/v1/alerts/{aid}/incident", status_code=201)
    def alert_incident(aid: int, p=Depends(need("incident:manage")), s=Depends(db)):
        a = s.get(Alert, aid)
        if a is None:
            raise HTTPException(404, "not found")
        if a.incident_id:
            raise HTTPException(409, f"alert already linked to incident {a.incident_id}")
        dept = None
        if a.detail.get("asset"):
            x = s.scalars(select(Asset).where(Asset.hostname == a.detail["asset"])).first()
            dept = x.department if x else None
        if not p.can_see_dept(dept) or (dept is None and "*" not in p.departments):
            raise HTTPException(404, "not found")
        inc = open_incident(platform, s, p.sub, title=f"{a.rule} on {a.correlation_key}",
                            itype=RULE_TO_TYPE.get(a.rule, "suspicious_network"), severity=a.severity,
                            department=dept, detail={"alert": a.id}, alert=a)
        return incident_dict(inc)

    def incident_dict(i: Incident):
        return {"id": i.id, "title": i.title, "type": i.type, "severity": i.severity, "status": i.status,
                "owner": i.owner, "runbook": i.runbook, "department": i.department, "timeline": i.timeline,
                "evidence_refs": i.evidence_refs, "verification": i.verification, "created_at": iso(i.created_at),
                "closed_at": iso(i.closed_at), "version": i.version}

    class IncReq(BaseModel):
        model_config = {"extra": "forbid"}
        title: str = Field(max_length=200)
        type: str
        severity: Literal["low", "medium", "high", "critical"]
        department: str | None = None

    @app.post("/api/v1/incidents", status_code=201)
    def mk_inc(req: IncReq, p=Depends(need("incident:manage")), s=Depends(db)):
        if not p.can_see_dept(req.department):
            raise HTTPException(404, "not found")
        try:
            return incident_dict(open_incident(platform, s, p.sub, title=req.title, itype=req.type,
                                               severity=req.severity, department=req.department))
        except IncidentError as e:
            raise HTTPException(e.status, str(e)) from None

    @app.get("/api/v1/incidents")
    def incidents(p=Depends(need("read")), s=Depends(db)):
        stmt = select(Incident).order_by(Incident.id.desc())
        return {"items": [incident_dict(i) for i in s.scalars(stmt)
                          if p.can_see_dept(i.department)]}

    class Trans(BaseModel):
        model_config = {"extra": "forbid"}
        to: Literal["triage", "contained", "recovering", "closed"]
        note: str = Field(max_length=500)
        version: int
        owner: str | None = None
        verification: dict | None = None

    @app.post("/api/v1/incidents/{iid}/transition")
    def inc_transition(iid: int, req: Trans, p=Depends(need("incident:manage")), s=Depends(db)):
        i = s.get(Incident, iid)
        if i is None or not p.can_see_dept(i.department):
            raise HTTPException(404, "not found")
        try:
            return incident_dict(transition(platform, s, iid, p.sub, req.to, req.note, req.version,
                                            req.verification, req.owner))
        except IncidentError as e:
            raise HTTPException(e.status, str(e)) from None

    # ---------------- integrations / audit / evidence / reports ----------------
    @app.get("/api/v1/integrations")
    def integrations(p=Depends(need("read")), s=Depends(db)):
        return {"items": [{"name": i.name, "capability": i.capability, "status": i.status, **i.detail,
                           "last_checked": iso(i.last_checked)} for i in s.scalars(select(Integration))]}

    @app.get("/api/v1/audit")
    def audit_log(p=Depends(need("audit:read")), s=Depends(db), limit: int = Query(200, le=2000)):
        from ..models import AuditEvent
        return {"chain": audit.verify_chain(s), "items": [
            {"id": e.id, "ts": iso(e.ts), "actor": e.actor, "action": e.action, "object": f"{e.object_type}:{e.object_id}",
             "correlation_id": e.correlation_id, "detail": e.detail, "hash": e.hash}
            for e in s.scalars(select(AuditEvent).order_by(AuditEvent.id.desc()).limit(limit))]}

    @app.get("/api/v1/evidence")
    def evidence_list(p=Depends(need("read")), s=Depends(db)):
        return {"verification": evidence.verify_all(s, platform.settings), "items": [
            {"id": e.id, "kind": e.kind, "path": e.relpath, "sha256": e.sha256, "classification": e.classification,
             "created_at": iso(e.created_at)} for e in s.scalars(select(Evidence).order_by(Evidence.id.desc()).limit(500))]}

    @app.get("/api/v1/reports/compliance")
    def compliance(p=Depends(need("evidence:export")), s=Depends(db), format: Literal["json", "csv"] = "json"):
        data = reporting.compliance(platform, s)
        if format == "csv":
            buf = io.StringIO()
            w = csv.DictWriter(buf, fieldnames=list(data["rows"][0].keys()) if data["rows"] else ["control"])
            w.writeheader()
            for r in data["rows"]:
                w.writerow({k: (";".join(v) if isinstance(v, list) else v) for k, v in r.items()})
            return PlainTextResponse(buf.getvalue(), media_type="text/csv")
        return data

    @app.get("/api/v1/reports/summary", response_class=PlainTextResponse)
    def summary(p=Depends(need("evidence:export")), s=Depends(db)):
        return reporting.summary_markdown(platform, s)

    @app.post("/api/v1/backup/run")
    def backup(p=Depends(need("backup:run")), s=Depends(db)):
        s.commit()
        if platform.settings.db_backend != "sqlite":
            raise HTTPException(501, "backup engine supports SQLite only; use pg_dump + Restic for PostgreSQL")
        rec = platform.live.backup.create(platform.settings.database_url.split("sqlite:///", 1)[1])
        evidence.write(s, platform.settings, "backup", rec["id"], rec, "LIVE_LOCAL", {})
        audit.append(s, p.sub, "backup.create", "backup", rec["id"], {"sha256": rec["archive_sha256"]})
        return rec

    # ---------------- simulation controls ----------------
    class Advance(BaseModel):
        model_config = {"extra": "forbid"}
        hours: float = Field(ge=0, le=24 * 365)

    @app.post("/api/v1/sim/advance", dependencies=[Depends(sim_only)])
    def advance(req: Advance, p=Depends(need("sim:control")), s=Depends(db)):
        row = platform.state_row(s)
        st = platform.state(s)
        simulator.advance_clock(st, hours=req.hours)
        platform.save_state(s, st, row.version)
        audit.append(s, p.sub, "sim.advance", "sim_state", 1, {"hours": req.hours, "clock": st["clock"]})
        return {"clock": st["clock"]}

    class Inject(BaseModel):
        model_config = {"extra": "forbid"}
        name: Literal["stop_agent", "add_rule", "unauthorized_egress", "add_admin_member", "connector_down",
                      "connector_up", "config_drift", "add_listener", "downgrade_package", "chmod_live",
                      "sensor_silence", "add_unowned_asset", "corrupt_evidence", "remove_mfa"]
        args: dict = Field(default_factory=dict)

    @app.post("/api/v1/sim/inject", dependencies=[Depends(sim_only)])
    def inject(req: Inject, p=Depends(need("sim:control")), s=Depends(db)):
        from ..scenarios_inject import apply_injection
        try:
            out = apply_injection(platform, s, req.name, req.args)
        except (KeyError, ValueError) as e:
            raise HTTPException(422, f"injection failed: {e}") from None
        except ConflictError as e:
            raise HTTPException(409, str(e)) from None
        audit.append(s, p.sub, "sim.inject", "sim_state", 1, {"name": req.name, "args": req.args})
        return out

    @app.post("/api/v1/sim/seed", dependencies=[Depends(sim_only)])
    def reseed(p=Depends(need("sim:control")), s=Depends(db), seed: int | None = None):
        return platform.seed(s, seed, p.sub)

    # ---------------- metrics / UI ----------------
    @app.get("/metrics", response_class=PlainTextResponse)
    def prom(p=Depends(need("read")), s=Depends(db)):
        lines = ["# HELP sf_http_requests_total HTTP requests by route and status class",
                 "# TYPE sf_http_requests_total counter"]
        for (route, cls), n in sorted(metrics.requests.items()):
            lines.append(f'sf_http_requests_total{{route="{route}",class="{cls}xx"}} {n}')
        lines += ["# TYPE sf_http_request_seconds_sum counter"]
        for route, v in sorted(metrics.latency_sum.items()):
            lines.append(f'sf_http_request_seconds_sum{{route="{route}"}} {v:.6f}')
        for st_, n in s.execute(select(Finding.status, func.count()).group_by(Finding.status)).all():
            lines.append(f'sf_findings{{status="{st_}"}} {n}')
        for st_, n in s.execute(select(Job.status, func.count()).group_by(Job.status)).all():
            lines.append(f'sf_jobs{{status="{st_}"}} {n}')
        lines.append(f"sf_process_uptime_seconds {time.time() - metrics.started:.0f}")
        lines.append(f'sf_profile_info{{profile="{platform.settings.profile}"}} 1')
        return "\n".join(lines) + "\n"

    ui_dir = ROOT / "backend" / "sentinelforge" / "ui"

    @app.get("/")
    def root():
        return Response(status_code=307, headers={"Location": "/ui/"})

    @app.get("/ui/{path:path}")
    def ui(path: str = ""):
        name = path or "index.html"
        if name not in ("index.html", "app.js", "app.css"):
            raise HTTPException(404, "not found")
        return FileResponse(ui_dir / name)

    return app
