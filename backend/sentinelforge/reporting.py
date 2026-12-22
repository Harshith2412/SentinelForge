"""Compliance evidence export and human-readable summaries. No certification claims."""
from __future__ import annotations

from collections import defaultdict

from sqlalchemy import func, select

from . import audit
from .controls.engine import coverage
from .models import AssessmentRun, ControlEvaluation, Finding, Job
from .risk import latest_risk
from .timeutil import iso, utcnow

DISCLAIMER = ("Mappings are author-assigned NIST CSF 2.0 / SP 800-53 r5 identifiers for a fictional lab. "
              "This is not an audit, attestation or certification.")


def latest_full_run(db):
    """Latest assessment covering all controls and targets (verification re-checks are partial)."""
    for r in db.scalars(select(AssessmentRun).order_by(AssessmentRun.id.desc())):
        if (r.counts or {}).get("scope") == "full":
            return r
    return None


def compliance(platform, db) -> dict:
    run = latest_full_run(db)
    rows = []
    totals = {s: 0 for s in ("pass", "fail", "unknown", "not_applicable", "exception")}
    if run:
        agg = defaultdict(lambda: {s: 0 for s in totals})
        srcs = defaultdict(set)
        for e in db.scalars(select(ControlEvaluation).where(ControlEvaluation.run_id == run.id)):
            agg[e.control_id][e.status] += 1
            srcs[e.control_id].add(e.source_type)
            totals[e.status] += 1
        for c in platform.catalog["controls"]:
            a = agg[c["id"]]
            rows.append({"control": c["id"], "title": c["title"], "csf": c.get("csf", []),
                         "sp800_53": c.get("sp800_53", []), **a, "coverage": coverage(a)["ratio"],
                         "evidence_sources": sorted(srcs[c["id"]]), "run_id": run.id,
                         "evaluated_at": iso(run.finished_at)})
    return {"generated_at": iso(utcnow()), "profile": platform.settings.profile, "disclaimer": DISCLAIMER,
            "run_id": run.id if run else None, "totals": totals, "coverage": coverage(totals), "rows": rows}


def summary_markdown(platform, db) -> str:
    c = compliance(platform, db)
    fs = db.scalars(select(Finding).where(Finding.status.in_(("open", "in_progress", "reopened")))).all()
    pr = defaultdict(int)
    for f in fs:
        r = latest_risk(db, f.id)
        pr[r.priority if r else "unscored"] += 1
    jobs = dict(db.execute(select(Job.status, func.count()).group_by(Job.status)).all())
    cov = c["coverage"]
    lines = ["# SentinelForge assessment summary", "",
             f"- Generated: {c['generated_at']}  ", f"- Profile: **{c['profile']}** (results valid only for this profile)  ",
             f"- Simulated clock: {iso(platform.now(db))}  ",
             f"- Assessment run: {c['run_id'] if c['run_id'] else 'N/A (no full assessment yet)'} (latest full run)  ",
             f"- Audit chain: {audit.verify_chain(db)}", "",
             "## Control coverage", "", f"Formula: {cov['formula']}", "",
             f"pass={c['totals']['pass']} fail={c['totals']['fail']} unknown={c['totals']['unknown']} "
             f"exception={c['totals']['exception']} not_applicable={c['totals']['not_applicable']}  ",
             f"coverage = {cov['numerator']}/{cov['denominator']} = {cov['ratio'] if cov['ratio'] is not None else 'N/A'} "
             f"(sample size {cov['sample_size']} evaluations)", "",
             "## Open findings by priority", "", *(f"- {k}: {v}" for k, v in sorted(pr.items())), "",
             "## Remediation jobs", "", *(f"- {k}: {v}" for k, v in sorted(jobs.items())), "", f"_{DISCLAIMER}_", ""]
    return "\n".join(lines)
