"""Workflow engine: planning, approval binding, locking, idempotency, rollback and escalation."""
import pytest

from sentinelforge.auth.tokens import Principal
from sentinelforge.core import ConflictError
from sentinelforge.models import AssetLock, Incident, Job, RollbackRecord
from sentinelforge.providers.simulator import advance_clock
from sentinelforge.workflows import engine as W
from sentinelforge.workflows.defs import WORKFLOWS

OP = Principal("olu.operator", frozenset(["operator"]), frozenset(["*"]))
AP = Principal("amara.approver", frozenset(["approver"]), frozenset(["*"]))

VALID = {
    "WF-01": ("asset:ops-ws-01", {"owner": "t.nakamura"}), "WF-02": ("identity:tmp_contractor", {}),
    "WF-03": ("identity:eng_mallory", {"group": "domain-admins"}), "WF-04": ("grant:GR-004", {"incident_id": 1}),
    "WF-05": ("vpn:VPN-003", {}), "WF-06": ("env:network", {}), "WF-07": ("asset:eng-ws-01", {}),
    "WF-09": ("asset:eng-ws-02", {}), "WF-10": ("asset:fin-app-01", {"package": "openssl"}),
    "WF-11": ("asset:eng-build-01", {"port": 6379}), "WF-12": ("asset:sf-labfs-live", {}),
    "WF-13": ("secret:SEC-DBCRED", {}), "WF-14": ("cert:CERT-API", {}), "WF-15": ("asset:hr-app-01", {}),
    "WF-18": ("env:findings", {}),
}


def run(platform, db, wf, target, params=None):
    p = W.create_plan(platform, db, OP.sub, wf, target, params or {})
    if p.status == "pending_approval":
        W.approve(platform, db, p.id, AP, "approved", p.plan_hash)
    j, _ = W.submit(platform, db, p.id, OP, "k")
    db.commit()
    return p, W.process_job(platform, db, j.id)


@pytest.mark.parametrize("wf", sorted(VALID))
def test_workflow_executes_and_verifies(platform, db, wf):
    target, params = VALID[wf]
    _, job = run(platform, db, wf, target, params)
    assert job.status == "succeeded", job.result


def test_all_18_workflows_defined_with_safety_metadata():
    assert len(WORKFLOWS) == 18
    for w in WORKFLOWS.values():
        assert w.scope and w.impact and w.rollback and w.risk in ("low", "medium", "high")


def test_wf08_release_requires_healthy_agent(platform, db):
    run(platform, db, "WF-07", "asset:eng-ws-02")
    with pytest.raises(W.WorkflowError, match="heartbeat"):
        W.create_plan(platform, db, OP.sub, "WF-08", "asset:eng-ws-02")
    run(platform, db, "WF-09", "asset:eng-ws-02")
    _, j = run(platform, db, "WF-08", "asset:eng-ws-02")
    assert j.status == "succeeded"


def test_wf16_closes_only_after_proof_of_fix(platform, db):
    from sentinelforge import findings
    f, _ = findings.upsert(db, platform.now(db), source="nuclei", key="cve:X", asset_id="asset:fin-app-01", title="ossl",
                           severity="high", fix_check={"package": "openssl", "min_version": "3.0.13"})
    _, j1 = run(platform, db, "WF-16", f"finding:{f.id}", {"owner": "m.ferreira"})
    db.refresh(f)
    assert j1.status == "succeeded" and f.status == "in_progress" and f.ticket["state"] == "open"
    run(platform, db, "WF-10", "asset:fin-app-01", {"package": "openssl"})
    res = W.proof_of_fix(platform, db, f.id, "test")
    assert res["closed"] and f.status == "closed" and f.verification_ref.startswith("fixcheck:")


def test_wf17_requires_snapshot(platform, db):
    with pytest.raises(W.WorkflowError, match="no backup"):
        W.create_plan(platform, db, OP.sub, "WF-17", "env:backup")


def test_target_prefix_enforced(platform, db):
    with pytest.raises(W.WorkflowError):
        W.create_plan(platform, db, OP.sub, "WF-02", "asset:eng-ws-01")


def test_invalid_params_rejected(platform, db):
    with pytest.raises(W.WorkflowError, match="owner must be"):
        W.create_plan(platform, db, OP.sub, "WF-01", "asset:ops-ws-01", {"owner": "nobody"})


def test_disabling_admin_requires_explicit_flag(platform, db):
    with pytest.raises(W.WorkflowError, match="allow_admin"):
        W.create_plan(platform, db, OP.sub, "WF-02", "identity:it_root2")


def test_plan_hash_changes_on_revision(platform, db):
    p = W.create_plan(platform, db, OP.sub, "WF-11", "asset:eng-build-01", {"port": 6379})
    h1 = p.plan_hash
    W.revise_plan(platform, db, p.id, OP.sub, {"port": 6379, "note": "x"}, 1)
    assert p.plan_hash != h1 and p.version == 2
    with pytest.raises(W.WorkflowError):
        W.revise_plan(platform, db, p.id, OP.sub, {"port": 6379}, 1)  # stale version


def test_requester_cannot_approve(platform, db):
    p = W.create_plan(platform, db, AP.sub, "WF-11", "asset:eng-build-01", {"port": 6379})
    with pytest.raises(W.WorkflowError, match="separation"):
        W.approve(platform, db, p.id, AP, "approved", p.plan_hash)


def test_scoped_approver_cannot_approve_env_plan(platform, db):
    ben = Principal("ben.approver", frozenset(["approver"]), frozenset(["Engineering"]))
    p = W.create_plan(platform, db, OP.sub, "WF-06", "env:network")
    with pytest.raises(W.WorkflowError, match="globally scoped"):
        W.approve(platform, db, p.id, ben, "approved", p.plan_hash)


def test_approval_expires(platform, db):
    p = W.create_plan(platform, db, OP.sub, "WF-11", "asset:eng-build-01", {"port": 6379})
    W.approve(platform, db, p.id, AP, "approved", p.plan_hash)
    row = platform.state_row(db)
    st = platform.state(db)
    advance_clock(st, hours=25)
    platform.save_state(db, st, row.version)
    with pytest.raises(W.WorkflowError, match="no valid approval"):
        W.submit(platform, db, p.id, OP, "k")


def test_plan_expires_before_approval(platform, db):
    p = W.create_plan(platform, db, OP.sub, "WF-11", "asset:eng-build-01", {"port": 6379})
    row = platform.state_row(db)
    st = platform.state(db)
    advance_clock(st, hours=49)
    platform.save_state(db, st, row.version)
    with pytest.raises(W.WorkflowError, match="expired"):
        W.approve(platform, db, p.id, AP, "approved", p.plan_hash)


def test_rejected_plan_cannot_execute(platform, db):
    p = W.create_plan(platform, db, OP.sub, "WF-11", "asset:eng-build-01", {"port": 6379})
    W.approve(platform, db, p.id, AP, "rejected", p.plan_hash)
    with pytest.raises(W.WorkflowError):
        W.submit(platform, db, p.id, OP, "k")


def test_lock_conflict_defers_job(platform, db):
    p = W.create_plan(platform, db, OP.sub, "WF-11", "asset:eng-build-01", {"port": 6379})
    W.approve(platform, db, p.id, AP, "approved", p.plan_hash)
    j, _ = W.submit(platform, db, p.id, OP, "k")
    other = Job(plan_id=p.id, idempotency_key="other", status="running", requested_by="x", created_at=platform.now(db))
    db.add(other)
    db.flush()
    db.add(AssetLock(lock_key="asset:eng-build-01", job_id=other.id, acquired_at=platform.now(db)))
    db.commit()
    with pytest.raises(W.WorkflowError, match="locked"):
        W.process_job(platform, db, j.id)
    assert db.get(Job, j.id).status == "queued"
    db.delete(db.get(AssetLock, "asset:eng-build-01"))
    db.commit()
    assert W.process_job(platform, db, j.id).status == "succeeded"


def test_idempotent_submission(platform, db):
    p = W.create_plan(platform, db, OP.sub, "WF-11", "asset:eng-build-01", {"port": 6379})
    W.approve(platform, db, p.id, AP, "approved", p.plan_hash)
    a, c1 = W.submit(platform, db, p.id, OP, "same")
    b, c2 = W.submit(platform, db, p.id, OP, "same")
    assert a.id == b.id and c1 and not c2
    with pytest.raises(W.WorkflowError, match="duplicate"):
        W.submit(platform, db, p.id, OP, "other")


def test_optimistic_state_concurrency(platform, db):
    row = platform.state_row(db)
    v = row.version
    platform.save_state(db, platform.state(db), v)
    with pytest.raises(ConflictError):
        platform.save_state(db, platform.state(db), v)


def test_postcondition_failure_rolls_back_and_restores(platform, db):
    _, j = run(platform, db, "WF-11", "asset:eng-build-01", {"port": 6379, "_inject": "postcondition_failure"})
    rb = db.query(RollbackRecord).filter_by(job_id=j.id).one()
    assert j.status == "rolled_back" and rb.detail["before_state_restored"]
    assert 6379 in platform.state(db)["assets"]["eng-build-01"]["listeners"]


def test_irreversible_failure_escalates(platform, db):
    _, j = run(platform, db, "WF-13", "secret:SEC-DBCRED", {"_inject": "postcondition_failure"})
    assert j.status == "needs_attention"
    assert db.query(RollbackRecord).filter_by(job_id=j.id).one().status == "not_possible"
    assert db.query(Incident).filter_by(type="failed_change").count() == 1


def test_live_rollback_restores_real_file_mode(platform, db):
    _, j = run(platform, db, "WF-12", "asset:sf-labfs-live", {"_inject": "postcondition_failure"})
    assert j.status == "rolled_back" and platform.live.labfs.mode("secrets.conf") == "0644"


def test_manual_rollback_of_succeeded_job(platform, db):
    _, j = run(platform, db, "WF-15", "asset:hr-app-01")
    assert platform.state(db)["assets"]["hr-app-01"]["config_version"] == "v6"
    W.manual_rollback(platform, db, j.id, OP)
    assert platform.state(db)["assets"]["hr-app-01"]["config_version"] == "v7"


def test_fault_injection_refused_outside_simulation(platform, db, monkeypatch):
    monkeypatch.setattr(platform.settings, "profile", "local-core")
    with pytest.raises(W.WorkflowError, match="simulation"):
        W.create_plan(platform, db, OP.sub, "WF-11", "asset:eng-build-01", {"port": 6379, "_inject": "postcondition_failure"})


def test_dry_run_shows_before_and_after(platform, db):
    p = W.create_plan(platform, db, OP.sub, "WF-11", "asset:eng-build-01", {"port": 6379})
    d = W.describe(platform, p)
    assert d["dry_run"][0]["before"] == [22, 8080, 6379] and d["dry_run"][0]["after"] == [22, 8080]
    assert platform.state(db)["assets"]["eng-build-01"]["listeners"] == [22, 8080, 6379]  # nothing applied
