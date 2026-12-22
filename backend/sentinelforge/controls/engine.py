"""Deterministic policy evaluation engine."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field

import yaml
from sqlalchemy import select

from .. import audit, evidence, findings
from ..config import ROOT
from ..models import (Asset, AssessmentRun, ControlEvaluation, Finding, PolicyException, SecurityControl)
from ..timeutil import iso, utcnow
from .evaluators import REGISTRY, Result

CATALOG_PATH = ROOT / "security" / "controls" / "catalog.yaml"


def load_catalog(path=CATALOG_PATH) -> dict:
    raw = path.read_bytes()
    data = yaml.safe_load(raw)
    ids = [c["id"] for c in data["controls"]]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate control ids in catalog")
    missing = [i for i in ids if i not in REGISTRY]
    if missing:
        raise ValueError(f"controls without evaluator: {missing}")
    data["policy_version"] = "cat-" + hashlib.sha256(raw).hexdigest()[:16]
    data["by_id"] = {c["id"]: c for c in data["controls"]}
    return data


def sync_controls(db, catalog) -> None:
    for c in catalog["controls"]:
        row = db.get(SecurityControl, c["id"])
        vals = dict(title=c["title"], domain=c["domain"], severity=c["severity"], target_types=c["targets"],
                    version=catalog["catalog_version"], definition={k: v for k, v in c.items()})
        if row is None:
            db.add(SecurityControl(id=c["id"], **vals))
        else:
            for k, v in vals.items():
                setattr(row, k, v)
    db.flush()


@dataclass
class Ctx:
    state: dict
    db: object
    now: object
    params: dict
    settings: object
    live: object
    inventory: dict
    cache: dict = field(default_factory=dict)


def _targets(ctx: Ctx, ttype: str):
    """Yield (target_id, object, department, classification)."""
    st = ctx.state
    if ttype == "asset":
        for h, a in st["assets"].items():
            if h in ctx.inventory:
                inv = ctx.inventory[h]
                yield f"asset:{h}", a, inv.department, a["classification"]
    elif ttype == "identity":
        for u, i in st["identities"].items():
            yield f"identity:{u}", i, i["department"], "simulated"
    elif ttype == "grant":
        for gid, g in st["grants"].items():
            yield f"grant:{gid}", g, st["identities"].get(g["username"], {}).get("department"), "simulated"
    elif ttype == "vpn":
        for pid, p in st["vpn"]["peers"].items():
            yield f"vpn:{pid}", p, st["identities"].get(p["identity"], {}).get("department"), "simulated"
    elif ttype == "sensor":
        for sid, s in st["sensors"].items():
            yield f"sensor:{sid}", s, "Operations", "simulated"
    elif ttype == "secret":
        for sid, s in st["secrets"].items():
            dept = st["identities"].get(s["owner"], {}).get("department")
            yield f"secret:{sid}", s, dept, "simulated"
    elif ttype == "cert":
        for cid, c in st["certs"].items():
            yield f"cert:{cid}", c, None, "simulated"
        yield "cert:LIVE-demo-app", {"live": True, "name": "demo-app"}, "Engineering", "live_local"
    elif ttype == "exception":
        for e in ctx.db.scalars(select(PolicyException)):
            yield f"exception:{e.id}", e, None, "simulated"
    elif ttype.startswith("env:"):
        cls = "live_local" if ttype in ("env:backup", "env:evidence", "env:dlp") else "simulated"
        yield ttype, None, None, cls


def _applies(c, obj, ttype) -> bool:
    ap = c.get("applies")
    if not ap or ttype != "asset":
        return True
    return all(obj.get(k) in v for k, v in ap.items())


def _active_exception(ctx, cid, tid):
    for e in ctx.db.scalars(select(PolicyException).where(PolicyException.control_id == cid,
                                                          PolicyException.target_id == tid,
                                                          PolicyException.status == "active")):
        if e.expires_at > ctx.now and e.approved_by:
            return e
    return None


def build_ctx(platform, db, cache=None) -> Ctx:
    inv = {a.hostname: a for a in db.scalars(select(Asset))}
    return Ctx(state=platform.state(db), db=db, now=platform.now(db), params=platform.catalog["params"],
               settings=platform.settings, live=platform.live, inventory=inv, cache=cache or {})


def evaluate_one(ctx: Ctx, c: dict, ttype: str, tid: str, obj) -> Result:
    if not _applies(c, obj, ttype):
        return Result("not_applicable", "outside control applicability")
    try:
        r = REGISTRY[c["id"]](ctx, tid, obj)
    except Exception as e:  # evaluator faults never become a pass
        r = Result("unknown", f"evaluator error: {type(e).__name__}: {str(e)[:120]}")
    if r.status == "fail":
        exc = _active_exception(ctx, c["id"], tid)
        if exc is not None:
            r = Result("exception", f"{r.reason} [covered by exception #{exc.id} until {iso(exc.expires_at)}]",
                       r.observed, r.source)
    return r


def run_assessment(platform, db, actor: str, *, controls: list[str] | None = None, targets: list[str] | None = None,
                   record_findings: bool = True) -> dict:
    ctx = build_ctx(platform, db)
    cat = platform.catalog
    run = AssessmentRun(started_at=utcnow(), profile=platform.settings.profile, policy_version=cat["policy_version"],
                        counts={}, actor=actor)
    db.add(run)
    db.flush()
    counts = {s: 0 for s in ("pass", "fail", "unknown", "not_applicable", "exception")}
    by_domain: dict = {}
    by_source: dict = {}
    results = []
    for c in cat["controls"]:
        if controls and c["id"] not in controls:
            continue
        for ttype in c["targets"]:
            for tid, obj, dept, _cls in _targets(ctx, ttype):
                if targets and tid not in targets:
                    continue
                r = evaluate_one(ctx, c, ttype, tid, obj)
                body = {"control": c["id"], "target": tid, "status": r.status, "reason": r.reason,
                        "observed": r.observed, "source": r.source}
                h = hashlib.sha256(json.dumps(evidence.redact(body), sort_keys=True, default=str).encode()).hexdigest()
                ev = ControlEvaluation(run_id=run.id, control_id=c["id"], control_version=cat["catalog_version"],
                                       target_id=tid, department=dept, status=r.status, reason=r.reason,
                                       observed=evidence.redact(r.observed), source_type=r.source,
                                       observed_at=ctx.now if r.source == "SIMULATED" else utcnow(),
                                       evaluated_at=utcnow(), evidence_hash=h)
                db.add(ev)
                db.flush()
                counts[r.status] += 1
                by_domain.setdefault(c["domain"], {s: 0 for s in counts})[r.status] += 1
                by_source.setdefault(r.source, 0)
                by_source[r.source] += 1
                results.append(ev)
                if record_findings:
                    _reconcile_finding(db, ctx, c, ev)
    run.finished_at = utcnow()
    run.counts = {"scope": "partial" if (controls or targets) else "full",
                  "status": counts, "by_domain": by_domain, "by_source": by_source,
                  "coverage": coverage(counts)}
    snap = {"run_id": run.id, "policy_version": run.policy_version, "profile": run.profile, "sim_clock": iso(ctx.now),
            "evaluations": [{"control": e.control_id, "target": e.target_id, "status": e.status,
                             "reason": e.reason, "source": e.source_type, "hash": e.evidence_hash} for e in results]}
    ev = evidence.write(db, platform.settings, "assessment", f"run-{run.id:05d}", snap, "MIXED",
                        {"run_id": run.id, "observed_at": iso(ctx.now)})
    audit.append(db, actor, "assessment.run", "assessment_run", run.id,
                 {"counts": counts, "policy_version": run.policy_version, "evidence": ev.relpath})
    return {"run_id": run.id, "counts": run.counts, "evidence": ev.relpath, "evaluations": len(results)}


def coverage(c: dict) -> dict:
    applicable = c["pass"] + c["fail"] + c["unknown"] + c["exception"]
    return {"formula": "pass / (pass + fail + unknown + exception); not_applicable excluded",
            "numerator": c["pass"], "denominator": applicable,
            "ratio": round(c["pass"] / applicable, 4) if applicable else None,
            "sample_size": applicable + c["not_applicable"]}


def _reconcile_finding(db, ctx, c, ev: ControlEvaluation):
    fp = findings.fingerprint(ev.target_id, f"control:{c['id']}")
    existing = db.scalars(select(Finding).where(Finding.fingerprint == fp)).first()
    if ev.status == "fail":
        owner = None
        if ev.target_id.startswith("asset:"):
            inv = ctx.inventory.get(ev.target_id.split(":", 1)[1])
            owner = inv.owner if inv else None
        f, _ = findings.upsert(db, ctx.now, source="sentinelforge-policy", key=f"control:{c['id']}",
                               asset_id=ev.target_id, department=ev.department, control_id=c["id"],
                               source_ref=f"{c['id']}@{ev.target_id}", title=f"{c['id']}: {c['title']}",
                               severity=c["severity"], evidence_ref=f"eval:{ev.id}", owner=owner)
        if f.status == "risk_accepted":
            f.status = "open"
            f.history = f.history + [{"at": iso(ctx.now), "status": "open", "note": "exception no longer covers failure"}]
        if f.status in ("open", "reopened") and owner and not f.owner:
            f.owner = owner
    elif ev.status == "exception" and existing and existing.status in ("open", "in_progress", "reopened"):
        existing.status = "risk_accepted"
        existing.history = existing.history + [{"at": iso(ctx.now), "status": "risk_accepted", "note": ev.reason}]
    elif ev.status in ("pass", "not_applicable") and existing and \
            existing.status in ("open", "in_progress", "reopened", "risk_accepted"):
        note = (f"independent reassessment passed in run {ev.run_id}" if ev.status == "pass" else
                f"failing condition no longer applies in run {ev.run_id}: {ev.reason}")
        findings.close_verified(db, existing, ctx.now, f"eval:{ev.id}", note)
    # 'unknown' never changes finding state: absence of evidence is not evidence of a fix
