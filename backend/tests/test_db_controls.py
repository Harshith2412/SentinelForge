"""Positive/negative tests for controls evaluated from control-plane records (findings, jobs, evidence, backups)."""
from datetime import timedelta

import pytest

from sentinelforge import evidence, findings
from sentinelforge.controls.engine import run_assessment
from sentinelforge.models import ControlEvaluation, PolicyException


def status(platform, db, cid, tid):
    r = run_assessment(platform, db, "test", controls=[cid], targets=[tid])
    return db.query(ControlEvaluation).filter_by(run_id=r["run_id"], control_id=cid, target_id=tid).one().status


def now(platform, db):
    return platform.now(db)


def test_vul01_neg_then_pos(platform, db):
    assert status(platform, db, "VUL-01", "asset:fin-app-01") == "fail"
    evidence.write(db, platform.settings, "scan_report", "r1", {}, "CONTRACT_TESTED",
                   {"assets": ["fin-app-01"], "observed_at": now(platform, db).isoformat()})
    assert status(platform, db, "VUL-01", "asset:fin-app-01") == "pass"


def test_vul01_stale_report_fails(platform, db):
    evidence.write(db, platform.settings, "scan_report", "r0", {}, "CONTRACT_TESTED",
                   {"assets": ["fin-app-01"], "observed_at": (now(platform, db) - timedelta(days=30)).isoformat()})
    assert status(platform, db, "VUL-01", "asset:fin-app-01") == "fail"


def test_vul02_neg_pos(platform, db):
    f, _ = findings.upsert(db, now(platform, db), source="t", key="v2", asset_id="asset:fin-app-01", title="x", severity="high")
    assert status(platform, db, "VUL-02", "asset:fin-app-01") == "fail"
    f.owner = "m.ferreira"
    assert status(platform, db, "VUL-02", "asset:fin-app-01") == "pass"


def test_vul03_unknown_without_findings_then_pass(platform, db):
    assert status(platform, db, "VUL-03", "env:findings") == "unknown"
    findings.upsert(db, now(platform, db), source="t", key="v3", asset_id="asset:a", title="x", severity="low", source_ref="R")
    assert status(platform, db, "VUL-03", "env:findings") == "pass"


def test_vul03_duplicate_detected(platform, db):
    for k in ("a", "b"):
        findings.upsert(db, now(platform, db), source="t", key=k, asset_id="asset:a", title="x", severity="low", source_ref="SAME")
    assert status(platform, db, "VUL-03", "env:findings") == "fail"


def test_vul04_neg_pos(platform, db):
    f, _ = findings.upsert(db, now(platform, db), source="t", key="v4", asset_id="asset:a", title="x", severity="critical")
    assert status(platform, db, "VUL-04", "env:findings") == "pass"
    f.due_at = None
    assert status(platform, db, "VUL-04", "env:findings") == "fail"


def test_vul05_neg_pos(platform, db):
    f, _ = findings.upsert(db, now(platform, db) - timedelta(days=60), source="t", key="v5", asset_id="asset:a", title="x", severity="high")
    assert status(platform, db, "VUL-05", "env:findings") == "fail"
    f.escalated = True
    assert status(platform, db, "VUL-05", "env:findings") == "pass"


def test_vul06_neg_pos(platform, db):
    f, _ = findings.upsert(db, now(platform, db), source="t", key="v6", asset_id="asset:a", title="x", severity="low")
    findings.close_verified(db, f, now(platform, db), "eval:1", "ok")
    assert status(platform, db, "VUL-06", "env:findings") == "pass"
    f.verification_ref = None
    assert status(platform, db, "VUL-06", "env:findings") == "fail"


def test_vul07_neg_pos(platform, db):
    e = PolicyException(control_id="END-04", target_id="asset:eng-build-01", owner="e.vance", justification="maintenance window",
                        expires_at=now(platform, db) + timedelta(days=3), created_by="a", approved_by="b", status="active",
                        created_at=now(platform, db))
    db.add(e)
    db.flush()
    assert status(platform, db, "VUL-07", f"exception:{e.id}") == "pass"
    e.expires_at = now(platform, db) - timedelta(days=1)
    assert status(platform, db, "VUL-07", f"exception:{e.id}") == "fail"


def test_vul08_neg_pos(platform, db):
    f, _ = findings.upsert(db, now(platform, db), source="t", key="v8", asset_id="asset:a", title="x", severity="low",
                           epss=0.1, provenance={"epss": "fixture"})
    assert status(platform, db, "VUL-08", "env:findings") == "pass"
    f.kev = True
    assert status(platform, db, "VUL-08", "env:findings") == "fail"


def test_exception_converts_fail_and_expiry_reverts(platform, db):
    e = PolicyException(control_id="END-04", target_id="asset:eng-build-01", owner="e.vance", justification="maintenance window",
                        expires_at=now(platform, db) + timedelta(days=1), created_by="a", approved_by="b", status="active",
                        created_at=now(platform, db))
    db.add(e)
    db.flush()
    assert status(platform, db, "END-04", "asset:eng-build-01") == "exception"
    e.approved_by = None
    assert status(platform, db, "END-04", "asset:eng-build-01") == "fail"


@pytest.mark.live_local
def test_ops01_ops02_neg_pos(platform, db):
    assert status(platform, db, "OPS-01", "env:backup") == "fail"
    db.commit()
    rec = platform.live.backup.create(platform.settings.database_url.split("sqlite:///")[1])
    assert status(platform, db, "OPS-01", "env:backup") == "pass"
    assert status(platform, db, "OPS-02", "env:backup") == "fail"
    res = platform.live.backup.restore(rec["id"], platform.settings.var_dir / "rt")
    idx = platform.live.backup.list()
    idx[-1]["restore_test"] = res
    platform.live.backup._save(idx)
    assert status(platform, db, "OPS-02", "env:backup") == "pass"


@pytest.mark.live_local
def test_ops03_neg_pos(platform, db):
    assert status(platform, db, "OPS-03", "env:evidence") == "unknown"  # nothing recorded yet
    assert status(platform, db, "OPS-03", "env:evidence") == "pass"  # the prior run wrote hashed evidence
    ev = evidence.write(db, platform.settings, "unit", "t", {"a": 1}, "SIMULATED")
    (platform.settings.evidence_store / ev.relpath).write_text("tampered")
    assert status(platform, db, "OPS-03", "env:evidence") == "fail"


@pytest.mark.live_local
def test_sec04_neg_pos(platform, db):
    assert status(platform, db, "SEC-04", "env:evidence") == "pass"
    p = platform.settings.evidence_store / "unit" / "leak.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text('{"x": "-----BEGIN ' + 'PRIVATE KEY-----"}')
    assert status(platform, db, "SEC-04", "env:evidence") == "fail"


@pytest.mark.live_local
def test_sec08_detection_and_missed_canary(platform, db, monkeypatch):
    assert status(platform, db, "SEC-08", "env:dlp") == "pass"
    monkeypatch.setattr(platform.live.labfs, "scan_canaries", lambda: [])
    assert status(platform, db, "SEC-08", "env:dlp") == "fail"


@pytest.mark.live_local
def test_end08_live_file_modes(platform, db):
    assert status(platform, db, "END-08", "asset:sf-labfs-live") == "fail"
    platform.live.labfs.chmod("secrets.conf", "0600")
    assert status(platform, db, "END-08", "asset:sf-labfs-live") == "pass"


@pytest.mark.live_local
def test_live_demo_app_controls_pass_via_probe(platform, db):
    from sentinelforge.providers.demoprobe import attach
    attach(platform)
    r = run_assessment(platform, db, "t", controls=["APP-01", "APP-02", "APP-03", "APP-04", "APP-05"], targets=["asset:demo-app-live"])
    evs = db.query(ControlEvaluation).filter_by(run_id=r["run_id"]).all()
    assert {e.status for e in evs} == {"pass"} and {e.source_type for e in evs} == {"LIVE_LOCAL"}


def _job(platform, db, wf="WF-11", target="asset:eng-build-01", params=None):
    from sentinelforge.auth.tokens import Principal
    from sentinelforge.workflows import engine as W
    op = Principal("olu.operator", frozenset(["operator"]), frozenset(["*"]))
    ap = Principal("amara.approver", frozenset(["approver"]), frozenset(["*"]))
    p = W.create_plan(platform, db, op.sub, wf, target, params or {"port": 6379})
    W.approve(platform, db, p.id, ap, "approved", p.plan_hash)
    j, _ = W.submit(platform, db, p.id, op, "k")
    db.commit()
    return p, W.process_job(platform, db, j.id)


def test_ops06_neg_pos(platform, db):
    from sentinelforge.models import Approval
    assert status(platform, db, "OPS-06", "env:changes") == "not_applicable"
    p, _ = _job(platform, db)
    assert status(platform, db, "OPS-06", "env:changes") == "pass"
    db.query(Approval).filter_by(plan_id=p.id).delete()  # simulate a change executed without matching approval
    assert status(platform, db, "OPS-06", "env:changes") == "fail"


def test_ops07_neg_pos(platform, db):
    from sentinelforge.models import JobStep
    _, j = _job(platform, db)
    assert status(platform, db, "OPS-07", "env:changes") == "pass"
    db.query(JobStep).filter_by(job_id=j.id, name="verify").delete()
    assert status(platform, db, "OPS-07", "env:changes") == "fail"


def test_ops08_neg_pos(platform, db):
    from sentinelforge.models import RollbackRecord
    _, j = _job(platform, db, params={"port": 6379, "_inject": "postcondition_failure"})
    assert j.status == "rolled_back"
    assert status(platform, db, "OPS-08", "env:changes") == "pass"
    db.query(RollbackRecord).filter_by(job_id=j.id).delete()
    assert status(platform, db, "OPS-08", "env:changes") == "fail"
