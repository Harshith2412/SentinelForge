"""End-to-end: seeded environment -> failing assessment -> finding -> score -> plan -> approval -> execution
-> independent verification -> evidence -> report; plus forced failure with real rollback."""
import pytest

from sentinelforge.scenarios import SCENARIOS, H


def test_full_lifecycle(api):
    a = api.req("POST", "/api/v1/assess", json={}).json()
    f = next(x for x in api.req("GET", "/api/v1/findings?status=active").json()["items"] if x["control"] == "END-04")
    assert f["risk"]["priority"] in ("P1", "P2", "P3", "P4") and f["status"] == "open"
    p = api.req("POST", "/api/v1/plans", "olu.operator", json={"workflow": "WF-11", "target": f["asset"], "params": {"port": 6379},
                                                               "finding_id": f["id"]}).json()
    assert p["dry_run"][0]["after"] == [22, 8080]
    api.req("POST", f"/api/v1/plans/{p['id']}/approve", "amara.approver", json={"decision": "approved", "plan_hash": p["plan_hash"]})
    j = api.execute(p["id"]).json()
    assert j["status"] == "succeeded"
    g = api.req("GET", f"/api/v1/findings/{f['id']}").json()
    assert g["status"] == "closed" and g["verification_ref"].startswith("eval:")
    b = api.req("POST", "/api/v1/assess", json={}).json()
    assert b["counts"]["status"]["fail"] < a["counts"]["status"]["fail"]
    rep = api.req("GET", "/api/v1/reports/summary").text
    assert "Remediation jobs" in rep and "succeeded: 1" in rep
    assert api.req("GET", "/api/v1/audit").json()["chain"]["ok"]


def test_forced_failure_rolls_back_in_environment(api):
    before = api.req("GET", "/api/v1/assets/hr-app-01").json()["observations"]["config_version"]
    p = api.plan_approved("WF-15", "asset:hr-app-01", {"_inject": "postcondition_failure"})
    j = api.execute(p["id"]).json()
    after = api.req("GET", "/api/v1/assets/hr-app-01").json()["observations"]["config_version"]
    assert j["status"] == "rolled_back" and before == after == "v7"
    assert j["rollback"][0]["detail"]["before_state_restored"] is True


@pytest.mark.scenario
@pytest.mark.parametrize("sid,title,cls,fn", SCENARIOS, ids=[s[0] for s in SCENARIOS])
def test_scenario(tmp_path, sid, title, cls, fn):
    h = H(tmp_path)
    try:
        expected, observed = fn(h)
        failed = [c for c in observed["checks"] if not c["ok"]]
        assert observed["checks"] and not failed, failed
    finally:
        h.close()
