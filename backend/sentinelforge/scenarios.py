"""Reproducible benign lab scenarios. Each runs in a fresh, isolated environment via the API.

Every scenario records: setup, expected outcome, the API calls made, observed outcome, pass/fail,
cleanup and the evidence classification of what it exercised.
"""
from __future__ import annotations

import shutil
import tempfile
import time
import traceback
import uuid
from pathlib import Path

from fastapi.testclient import TestClient

from .config import Settings


class H:
    def __init__(self, base: Path | None = None):
        self.dir = Path(tempfile.mkdtemp(prefix="sf-scn-", dir=base))
        from .api.app import create_app
        from .core import Platform
        self.platform = Platform(Settings(profile="simulation", var_dir=self.dir))
        self.app = create_app(self.platform)
        with self.platform.Session() as s:
            self.platform.seed(s)
            s.commit()
        self.c = TestClient(self.app)
        self._tok = {}
        self.calls: list[str] = []

    def h(self, user):
        if user not in self._tok:
            r = self.c.post("/sim-idp/token", json={"username": user})
            assert r.status_code == 200, r.text
            self._tok[user] = r.json()["access_token"]
        return {"Authorization": f"Bearer {self._tok[user]}"}

    def call(self, method, path, user="sf.admin", headers=None, **kw):
        self.calls.append(f"{method} {path} as {user}")
        hdr = {**(self.h(user) if user else {}), **(headers or {})}
        return self.c.request(method, path, headers=hdr, **kw)

    def ok(self, method, path, user="sf.admin", **kw):
        r = self.call(method, path, user, **kw)
        assert r.status_code < 300, f"{method} {path} -> {r.status_code} {r.text[:300]}"
        return r.json() if "json" in r.headers.get("content-type", "") else r.text

    def assess(self, controls=None, targets=None):
        body = {}
        if controls:
            body["controls"] = controls
        if targets:
            body["targets"] = targets
        return self.ok("POST", "/api/v1/assess", json=body)

    def status(self, control, target, fresh=True):
        """Status of control@target; by default re-evaluates it independently first."""
        if fresh:
            self.assess([control], [target])
        r = self.ok("GET", f"/api/v1/evaluations?control={control}&target={target}")
        return r["items"][0]["status"] if r["items"] else "missing"

    def remediate(self, wf, target, params=None, approver="amara.approver", operator="olu.operator", finding_id=None):
        plan = self.ok("POST", "/api/v1/plans", operator, json={"workflow": wf, "target": target, "params": params or {},
                                                                 "finding_id": finding_id})
        if plan["status"] == "pending_approval":
            self.ok("POST", f"/api/v1/plans/{plan['id']}/approve", approver,
                    json={"decision": "approved", "plan_hash": plan["plan_hash"], "comment": "scenario"})
        job = self.ok("POST", f"/api/v1/plans/{plan['id']}/execute?wait=true", operator,
                      headers={"Idempotency-Key": uuid.uuid4().hex})
        return plan, job

    def finding(self, asset, control):
        for f in self.ok("GET", f"/api/v1/findings?asset={asset}&limit=1000")["items"]:
            if f["control"] == control:
                return f
        return None

    def close(self):
        self.c.close()
        self.platform.engine.dispose()


SCENARIOS = []


def scenario(sid, title, classification="SIMULATED"):
    def deco(fn):
        SCENARIOS.append((sid, title, classification, fn))
        return fn
    return deco


def check(obs: dict, cond: bool, label: str):
    obs.setdefault("checks", []).append({"check": label, "ok": bool(cond)})


# --------------------------------------------------------------------------------------------
@scenario("S01", "Duplicate inventory ingestion reconciles the same asset")
def s01(h):
    a0 = h.ok("GET", "/api/v1/assets?limit=500")["total"]
    r1 = h.ok("POST", "/api/v1/inventory/import", json={"source": "sim-discovery"})
    r2 = h.ok("POST", "/api/v1/inventory/import", json={"source": "netbox", "fixture": "netbox-devices.json"})
    a1 = h.ok("GET", "/api/v1/assets?limit=500")
    fin = next(a for a in a1["items"] if a["hostname"] == "fin-db-01")
    h.assess(["INV-02"])
    o = {"before": a0, "after": a1["total"], "rediscovery": r1, "netbox": r2, "fin-db-01.sources": fin["sources"]}
    check(o, a0 == a1["total"] == 24, "asset count unchanged after two re-imports")
    check(o, r1["created"] == 0 and r2["created"] == 0, "no records created")
    check(o, "netbox" in fin["sources"], "matched by external_id and merged sources")
    check(o, h.status("INV-02", "env:inventory") == "pass", "INV-02 pass (no duplicates)")
    return "Re-ingestion updates existing records; no duplicates", o


@scenario("S02", "Unowned asset detected and reconciled")
def s02(h):
    h.ok("POST", "/api/v1/sim/inject", json={"name": "add_unowned_asset", "args": {"hostname": "shadow-ws-99", "ip": "10.66.10.99"}})
    h.assess(["INV-01"])
    o = {"ops-ws-01": h.status("INV-01", "asset:ops-ws-01"), "shadow-ws-99": h.status("INV-01", "asset:shadow-ws-99")}
    _, job = h.remediate("WF-01", "asset:ops-ws-01", {"owner": "t.nakamura"})
    o["job"] = job["status"]
    o["after"] = h.status("INV-01", "asset:ops-ws-01")
    check(o, o["ops-ws-01"] == "fail" and o["shadow-ws-99"] == "fail", "both unowned assets detected")
    check(o, job["status"] == "succeeded" and o["after"] == "pass", "owner reconciled and independently verified")
    return "INV-01 fails for unowned assets; WF-01 restores ownership", o


@scenario("S03", "Unauthorized user detected and disabled")
def s03(h):
    h.assess(["IAM-01"])
    before = h.status("IAM-01", "identity:tmp_contractor")
    f = h.finding("identity:tmp_contractor", "IAM-01")
    _, job = h.remediate("WF-02", "identity:tmp_contractor", finding_id=f["id"])
    f2 = h.ok("GET", f"/api/v1/findings/{f['id']}")
    o = {"before": before, "job": job["status"], "finding_after": f2["status"], "verification_ref": f2["verification_ref"]}
    check(o, before == "fail", "IAM-01 detects unapproved identity")
    check(o, job["status"] == "succeeded", "disable workflow succeeded")
    check(o, f2["status"] == "closed" and f2["verification_ref"], "finding closed only via independent reassessment")
    return "Unapproved enabled identity is detected, disabled after approval, finding closed with verification", o


@scenario("S04", "Privilege drift detected and corrected")
def s04(h):
    h.assess(["IAM-08", "IAM-04"])
    b = h.status("IAM-08", "env:idp")
    _, job = h.remediate("WF-03", "identity:eng_mallory", {"group": "domain-admins"})
    o = {"before": b, "job": job["status"], "after": h.status("IAM-08", "env:idp"),
         "iam04_after": h.status("IAM-04", "identity:eng_mallory")}
    check(o, b == "fail" and o["after"] == "pass" and o["iam04_after"] == "pass", "drift detected and corrected")
    return "Unauthorized domain-admins membership removed and verified", o


@scenario("S05", "Expired privileged access grant rejected and revoked")
def s05(h):
    h.assess(["IAM-05"])
    b = h.status("IAM-05", "grant:GR-004")
    r = h.call("POST", "/api/v1/plans", "olu.operator", json={"workflow": "WF-04", "target": "grant:GR-004", "params": {}})
    inc = h.ok("POST", "/api/v1/incidents", "fin.analyst", json={"title": "expired grant in use", "type": "excessive_privilege", "severity": "medium", "department": "Finance"})
    _, job = h.remediate("WF-04", "grant:GR-004", {"incident_id": inc["id"]})
    o = {"before": b, "plan_without_incident": r.status_code, "job": job["status"],
         "verification": job["steps"][-1]["detail"] if job["steps"] else None}
    check(o, b == "fail", "expired grant fails IAM-05")
    check(o, r.status_code == 422, "revocation refused without incident reference")
    check(o, job["status"] == "succeeded", "grant revoked; absence verified from fresh state")
    return "Expired privileged grant flagged; revocation requires incident and is verified", o


@scenario("S06", "Dormant identity reported")
def s06(h):
    h.assess(["IAM-06"])
    e = h.ok("GET", "/api/v1/evaluations?control=IAM-06&target=identity:old_jdoe")["items"][0]
    o = {"old_jdoe": e["status"], "reason": e["reason"], "e.vance": h.status("IAM-06", "identity:e.vance")}
    check(o, e["status"] == "fail" and "140" in e["reason"], "140-day dormancy reported")
    check(o, o["e.vance"] == "pass", "active user not flagged")
    return "Dormant account (>90 days) reported; active accounts pass", o


@scenario("S07", "Invalid, expired or wrongly scoped token denied")
def s07(h):
    idp = h.platform.idp
    good = idp.issue("sf.admin")
    import jwt
    cases = {
        "missing": None, "tampered": good[:-6] + "AAAAAA", "expired": idp.issue("sf.admin", ttl=60, now=int(time.time()) - 3600),
        "wrong_audience": idp.issue("sf.admin", audience="other-app"), "wrong_issuer": idp.issue("sf.admin", issuer="urn:evil"),
        "alg_none": jwt.encode({"sub": "sf.admin", "roles": ["admin"], "departments": ["*"]}, None, algorithm="none"),
        "hs256_confusion": jwt.encode({"sub": "sf.admin", "iss": h.platform.settings.sim_issuer, "aud": "sentinelforge",
                                       "exp": int(time.time()) + 60, "iat": int(time.time()), "roles": ["admin"],
                                       "departments": ["*"]}, "not-the-key-but-long-enough-for-hmac-32b", algorithm="HS256"),
    }
    o = {}
    for k, t in cases.items():
        hdr = {"Authorization": f"Bearer {t}"} if t else {}
        o[k] = h.c.get("/api/v1/status", headers=hdr).status_code
    o["disabled_user_token"] = h.c.post("/sim-idp/token", json={"username": "disabled.user"}).status_code
    o["service_reading_assets"] = h.call("GET", "/api/v1/assets", "svc.collector").status_code
    check(o, all(o[k] == 401 for k in cases), "all invalid tokens rejected with 401")
    check(o, o["disabled_user_token"] == 403, "disabled identity cannot obtain a session")
    check(o, o["service_reading_assets"] == 403, "service identity limited to its scope")
    return "Every malformed/expired/misdirected token is refused; disabled user gets no token", o


@scenario("S08", "Cross-department API access denied", "SIMULATED+LIVE_LOCAL")
def s08(h):
    o = {"fin_get_eng_asset": h.call("GET", "/api/v1/assets/eng-build-01", "fin.analyst").status_code,
         "fin_get_fin_asset": h.call("GET", "/api/v1/assets/fin-db-01", "fin.analyst").status_code,
         "fin_asset_count": h.ok("GET", "/api/v1/assets", "fin.analyst")["total"]}
    h.assess(["APP-02"], ["asset:demo-app-live"])
    e = h.ok("GET", "/api/v1/evaluations?control=APP-02&target=asset:demo-app-live")["items"][0]
    o["demo_app_probe"] = e
    check(o, o["fin_get_eng_asset"] == 404 and o["fin_get_fin_asset"] == 200, "object scope enforced (404, no enumeration)")
    check(o, o["fin_asset_count"] == 3, "list filtered to Finance department")
    check(o, e["status"] == "pass" and e["source"] == "LIVE_LOCAL", "live demo app denies cross-department read (403)")
    return "Control plane and demo app both enforce department scope", o


@scenario("S09", "Non-approver cannot approve a change")
def s09(h):
    p = h.ok("POST", "/api/v1/plans", "olu.operator", json={"workflow": "WF-10", "target": "asset:fin-app-01", "params": {"package": "openssl"}})
    body = {"decision": "approved", "plan_hash": p["plan_hash"]}
    o = {who: h.call("POST", f"/api/v1/plans/{p['id']}/approve", who, json=body).status_code
         for who in ("olu.operator", "fin.analyst", "audrey.auditor", "sf.admin", "ben.approver")}
    o["amara.approver"] = h.call("POST", f"/api/v1/plans/{p['id']}/approve", "amara.approver", json=body).status_code
    check(o, all(o[k] == 403 for k in ("olu.operator", "fin.analyst", "audrey.auditor", "sf.admin")), "non-approver roles refused")
    check(o, o["ben.approver"] == 403, "approver outside department scope refused")
    check(o, o["amara.approver"] == 200, "authorized approver accepted")
    return "Only an in-scope approver who is not the requester can approve", o


@scenario("S10", "Operator cannot bypass approval through direct API")
def s10(h):
    p = h.ok("POST", "/api/v1/plans", "olu.operator", json={"workflow": "WF-11", "target": "asset:eng-build-01", "params": {"port": 6379}})
    o = {"execute_unapproved": h.call("POST", f"/api/v1/plans/{p['id']}/execute", "olu.operator", headers={"Idempotency-Key": "x1"}).status_code,
         "self_approve": h.call("POST", f"/api/v1/plans/{p['id']}/approve", "olu.operator", json={"decision": "approved", "plan_hash": p["plan_hash"]}).status_code,
         "worker_run": h.ok("POST", "/api/v1/worker/run-once", "olu.operator"),
         "listener_still_present": 6379 in h.ok("GET", "/api/v1/assets/eng-build-01")["observations"]["listeners"]}
    check(o, o["execute_unapproved"] == 403 and o["self_approve"] == 403, "direct execution and self-approval refused")
    check(o, o["listener_still_present"], "no change applied")
    return "Execution requires a valid approval; nothing is queued or changed", o


@scenario("S11", "Approval invalidated by changed plan or changed environment")
def s11(h):
    p = h.ok("POST", "/api/v1/plans", "olu.operator", json={"workflow": "WF-03", "target": "asset:it-ws-01", "params": {"member": "eng_mallory"}})
    h.ok("POST", f"/api/v1/plans/{p['id']}/approve", "amara.approver", json={"decision": "approved", "plan_hash": p["plan_hash"]})
    p2 = h.ok("PATCH", f"/api/v1/plans/{p['id']}", "olu.operator", json={"params": {"member": "eng_mallory", "note": "x"}, "version": 1})
    o = {"hash_changed": p2["plan_hash"] != p["plan_hash"], "status_after_revise": p2["status"],
         "execute_after_revise": h.call("POST", f"/api/v1/plans/{p['id']}/execute", "olu.operator", headers={"Idempotency-Key": "a"}).status_code,
         "approve_with_stale_hash": h.call("POST", f"/api/v1/plans/{p['id']}/approve", "amara.approver", json={"decision": "approved", "plan_hash": p["plan_hash"]}).status_code}
    q = h.ok("POST", "/api/v1/plans", "olu.operator", json={"workflow": "WF-11", "target": "asset:eng-build-01", "params": {"port": 6379}})
    h.ok("POST", f"/api/v1/plans/{q['id']}/approve", "amara.approver", json={"decision": "approved", "plan_hash": q["plan_hash"]})
    h.ok("POST", "/api/v1/sim/inject", json={"name": "add_listener", "args": {"asset": "eng-build-01", "port": 9999}})
    j = h.ok("POST", f"/api/v1/plans/{q['id']}/execute?wait=true", "olu.operator", headers={"Idempotency-Key": "b"})
    o["stale_environment_job"] = j["status"]
    o["stale_reason"] = j["result"].get("error")
    o["plan_status"] = h.ok("GET", f"/api/v1/plans/{q['id']}")["status"]
    check(o, o["hash_changed"] and o["status_after_revise"] == "pending_approval", "revision creates new hash and requires approval")
    check(o, o["execute_after_revise"] == 403 and o["approve_with_stale_hash"] == 409, "old approval and stale hash refused")
    check(o, j["status"] == "failed" and o["plan_status"] == "superseded", "environment drift supersedes approved plan")
    return "Approvals bind to exact plan hash/version and environment before-state", o


@scenario("S12", "Network policy blocks unauthorized test connectivity", "SIMULATED+CONTRACT_TESTED")
def s12(h):
    ids = h.ok("POST", "/api/v1/findings/import", "fin.analyst", json={"format": "suricata", "fixture": "suricata-eve.jsonl"})
    h.assess(["NET-01", "NET-02"])
    b = h.status("NET-01", "env:network")
    h.ok("POST", "/api/v1/sim/inject", json={"name": "add_rule", "args": {"src": "user", "dst": "mgmt", "port": 22, "id": "R-902"}})
    h.assess(["NET-02"])
    b2 = h.status("NET-02", "env:network")
    _, job = h.remediate("WF-06", "env:network")
    o = {"ids_events": len(ids["events"]), "ids_rejected": len(ids["rejected"]),
         "ids_alerts": [a["rule"] for a in h.ok("GET", "/api/v1/alerts")["items"]],
         "net01_before": b, "net02_after_injection": b2, "job": job["status"],
         "net01_after": h.status("NET-01", "env:network"), "net02_after": h.status("NET-02", "env:network")}
    check(o, "ids_high_severity" in o["ids_alerts"], "IDS fixture alert for user->db flow raised")
    check(o, b == "fail" and b2 == "fail", "unauthorized paths detected")
    check(o, job["status"] == "succeeded" and o["net01_after"] == "pass" and o["net02_after"] == "pass", "default-deny policy restored")
    return "Unapproved user->db and user->mgmt paths detected (policy + IDS fixture) and removed", o


@scenario("S13", "Network configuration drift restored")
def s13(h):
    h.assess(["NET-08"])
    e = h.ok("GET", "/api/v1/evaluations?control=NET-08&target=env:network")["items"][0]
    _, job = h.remediate("WF-06", "env:network")
    o = {"before": e["status"], "diff": e["observed"], "job": job["status"], "after": h.status("NET-08", "env:network")}
    check(o, e["status"] == "fail" and o["after"] == "pass", "drift identified and restored to approved version")
    return "Running ruleset converges to approved ruleset", o


@scenario("S14", "Revoked or out-of-scope VPN peer loses access")
def s14(h):
    h.assess(["NET-06", "NET-07"])
    o = {"VPN-003_before": h.status("NET-07", "vpn:VPN-003"), "VPN-002_before": h.status("NET-06", "vpn:VPN-002")}
    _, j1 = h.remediate("WF-05", "vpn:VPN-003")
    _, j2 = h.remediate("WF-05", "vpn:VPN-002")
    o.update({"jobs": [j1["status"], j2["status"]], "VPN-003_after": h.status("NET-07", "vpn:VPN-003"),
              "VPN-002_after": h.status("NET-06", "vpn:VPN-002")})
    check(o, o["VPN-003_before"] == "fail" and o["VPN-003_after"] == "pass", "expired peer deactivated")
    check(o, o["VPN-002_before"] == "fail" and o["VPN-002_after"] == "pass", "peer scope narrowed")
    return "Expired peer removed; over-scoped peer narrowed (simulated WireGuard state)", o


@scenario("S15", "Missing endpoint heartbeat produces alert")
def s15(h):
    r1 = h.ok("POST", "/api/v1/events/heartbeat-sweep")
    r2 = h.ok("POST", "/api/v1/events/heartbeat-sweep")
    alerts = [a for a in h.ok("GET", "/api/v1/alerts")["items"] if a["rule"] == "endpoint_visibility_loss"]
    o = {"first_sweep": r1, "second_sweep_duplicates": [x["duplicate"] for x in r2["generated"]],
         "alerts": [(a["key"], a["count"], a["detail"].get("observed_to_alert_seconds")) for a in alerts]}
    check(o, len(alerts) == 1 and "eng-ws-02" in alerts[0]["key"], "one alert for eng-ws-02")
    check(o, all(o["second_sweep_duplicates"]), "repeat sweep deduplicated")
    return "Stale heartbeat yields a single deduplicated alert", o


@scenario("S16", "Test endpoint quarantine and release verified")
def s16(h):
    _, q = h.remediate("WF-07", "asset:eng-ws-01")
    h.assess(["END-10"], ["asset:eng-ws-01"])
    during = h.status("END-10", "asset:eng-ws-01")
    _, r = h.remediate("WF-08", "asset:eng-ws-01")
    _, q2 = h.remediate("WF-07", "asset:eng-ws-02")
    rel = h.call("POST", "/api/v1/plans", "olu.operator", json={"workflow": "WF-08", "target": "asset:eng-ws-02"})
    o = {"quarantine": q["status"], "END-10_during": during, "release": r["status"],
         "END-10_after": h.status("END-10", "asset:eng-ws-01"), "release_with_stale_agent": rel.status_code,
         "release_error": rel.json().get("error")}
    check(o, q["status"] == r["status"] == "succeeded" and during == "pass", "quarantine with mgmt path verified, then released")
    check(o, rel.status_code == 422, "release refused while agent heartbeat is stale")
    return "Quarantine preserves management path; release requires healthy agent", o


@scenario("S17", "Approved vulnerability report ingested and deduplicated", "CONTRACT_TESTED")
def s17(h):
    r1 = h.ok("POST", "/api/v1/findings/import", "ana.eng", json={"format": "nuclei", "fixture": "nuclei-scan-1.jsonl"})
    r2 = h.ok("POST", "/api/v1/findings/import", "ana.eng", json={"format": "nuclei", "fixture": "nuclei-scan-2.jsonl"})
    r3 = h.ok("POST", "/api/v1/findings/import", "ana.eng", json={"format": "openvas", "fixture": "openvas-report.xml"})
    fs = [f for f in h.ok("GET", "/api/v1/findings?limit=1000")["items"] if f["source"] in ("nuclei", "openvas")]
    ossl = [f for f in fs if "CVE" in str(f["attribute_provenance"]) or "OpenSSL" in f["title"]]
    h.assess(["VUL-03"])
    o = {"scan1": r1, "scan2": r2, "openvas": r3, "scanner_findings": len(fs),
         "openssl_occurrences": [f["occurrences"] for f in ossl], "VUL-03": h.status("VUL-03", "env:findings")}
    check(o, r1["created"] == 3 and r2["created"] == 0 and r2["updated"] == 2, "repeat report updates existing findings")
    check(o, len(ossl) == 1 and ossl[0]["occurrences"] == 3, "Nuclei and OpenVAS results for the same CVE merged")
    check(o, len(r1["rejected"]) == 2, "out-of-scope and malformed records rejected")
    check(o, o["VUL-03"] == "pass", "VUL-03 pass")
    return "Scanner fixtures normalized; duplicates merged across reports and tools", o


@scenario("S18", "Missing exploitability data retained as unknown", "CONTRACT_TESTED")
def s18(h):
    h.ok("POST", "/api/v1/findings/import", "ana.eng", json={"format": "nuclei", "fixture": "nuclei-scan-1.jsonl"})
    f = next(x for x in h.ok("GET", "/api/v1/findings?source=nuclei&limit=100")["items"] if "OpenSSL" in x["title"])
    before = {"epss": f["epss"], "kev": f["kev"], "unknown": f["risk"]["components"]["unknown"], "score": f["risk"]["score"]}
    h.ok("POST", "/api/v1/findings/import", "ana.eng", json={"format": "nuclei", "fixture": "nuclei-scan-1.jsonl",
                                                             "exploit_fixture": "exploit-attributes-SYNTHETIC.json"})
    g = h.ok("GET", f"/api/v1/findings/{f['id']}")
    h.assess(["VUL-08"])
    o = {"before": before, "after": {"epss": g["epss"], "kev": g["kev"], "provenance": g["attribute_provenance"],
                                     "score": g["risk"]["score"]}, "VUL-08": h.status("VUL-08", "env:findings")}
    check(o, before["epss"] is None and before["kev"] is None and {"epss", "kev"} <= set(before["unknown"]), "missing values stay unknown")
    check(o, "SYNTHETIC" in g["attribute_provenance"].get("epss", ""), "enriched values carry provenance labelled synthetic")
    check(o, o["VUL-08"] == "pass", "VUL-08 pass")
    return "No imputation; synthetic enrichment is labelled and traceable", o


@scenario("S19", "Risk priority changes with documented asset criticality", "CONTRACT_TESTED")
def s19(h):
    h.ok("POST", "/api/v1/findings/import", "ana.eng", json={"format": "nuclei", "fixture": "nuclei-scan-1.jsonl"})
    f = next(x for x in h.ok("GET", "/api/v1/findings?source=nuclei")["items"] if x["asset"] == "asset:api-gw-01")
    nb = {"results": [{"name": "api-gw-01", "tenant": {"name": "Engineering"}, "role": {"slug": "app"},
                       "custom_fields": {"criticality": "low", "zone": "app", "owner": "e.vance"}}]}
    h.ok("POST", "/api/v1/inventory/import", json={"source": "netbox", "payload": nb})
    h.ok("POST", "/api/v1/findings/import", "ana.eng", json={"format": "nuclei", "fixture": "nuclei-scan-1.jsonl"})
    g = h.ok("GET", f"/api/v1/findings/{f['id']}")
    o = {"history": [(x["score"], x["priority"], x["components"]["criticality_weight"]) for x in g["risk_history"]]}
    check(o, o["history"][0][2] == 1.4 and o["history"][-1][2] == 0.8, "criticality weight follows authoritative inventory")
    check(o, o["history"][-1][0] < o["history"][0][0], "score decreases with lower criticality")
    return "Score recalculated with versioned components when NetBox criticality changes", o


@scenario("S20", "Overdue remediation appears in SLA queue and escalates")
def s20(h):
    h.assess()
    h.ok("POST", "/api/v1/sim/advance", json={"hours": 24 * 31})
    q = h.ok("GET", "/api/v1/risk/sla-queue")
    h.assess(["VUL-05"])
    b = h.status("VUL-05", "env:findings")
    _, job = h.remediate("WF-18", "env:findings")
    o = {"overdue": len(q["overdue"]), "VUL-05_before": b, "job": job["status"], "VUL-05_after": h.status("VUL-05", "env:findings"),
         "preapproved": True}
    check(o, o["overdue"] > 0 and b == "fail", "overdue findings surfaced and unescalated state detected")
    check(o, job["status"] == "succeeded" and o["VUL-05_after"] == "pass", "pre-approved low-risk escalation workflow")
    return "Clock advance exposes SLA breaches; WF-18 escalates them", o


@scenario("S21", "Finding reopens when failed verification recurs")
def s21(h):
    h.assess(["END-04"])
    _, job = h.remediate("WF-11", "asset:eng-build-01", {"port": 6379})
    f = h.finding("asset:eng-build-01", "END-04")
    closed = f["status"]
    h.ok("POST", "/api/v1/sim/inject", json={"name": "add_listener", "args": {"asset": "eng-build-01", "port": 6379}})
    h.assess(["END-04"])
    g = h.ok("GET", f"/api/v1/findings/{f['id']}")
    o = {"job": job["status"], "after_fix": closed, "after_recurrence": g["status"], "history": [x["status"] for x in g["history"]]}
    check(o, closed == "closed" and g["status"] == "reopened", "same fingerprint reopened")
    return "Recurrence reopens the original finding rather than creating a new one", o


@scenario("S22", "Certificate expiry detected and renewal validated", "LIVE_LOCAL")
def s22(h):
    h.assess(["SEC-05", "SEC-06"], ["cert:LIVE-demo-app"])
    b = h.ok("GET", "/api/v1/evaluations?control=SEC-05&target=cert:LIVE-demo-app")["items"][0]
    _, job = h.remediate("WF-14", "cert:LIVE-demo-app")
    a = h.ok("GET", "/api/v1/evaluations?control=SEC-05&target=cert:LIVE-demo-app")["items"][0]
    o = {"before": [b["status"], b["reason"], b["source"]], "job": job["status"], "after": [a["status"], a["reason"], a["source"]],
         "chain": h.status("SEC-06", "cert:LIVE-demo-app")}
    check(o, b["status"] == "fail" and b["source"] == "LIVE_LOCAL", "real OpenSSL certificate expiry detected")
    check(o, a["status"] == "pass" and o["chain"] == "pass", "renewed certificate valid and chains to lab root (openssl verify)")
    return "Live OpenSSL lab certificate renewed and verified", o


@scenario("S23", "Secret rotation completes without leaking secret values", "SIMULATED+LIVE_LOCAL")
def s23(h):
    h.assess(["SEC-03"])
    b = h.status("SEC-03", "secret:SEC-DBCRED")
    _, job = h.remediate("WF-13", "secret:SEC-DBCRED")
    value = (h.platform.settings.var_dir / "vault-sim" / "SEC-DBCRED.secret").read_text().strip()
    leaked = [p.name for p in h.platform.settings.evidence_store.rglob("*.json") if value in p.read_text()]
    h.assess(["SEC-04"])
    st = h.ok("GET", "/api/v1/assets/fin-app-01")
    o = {"before": b, "job": job["status"], "after": h.status("SEC-03", "secret:SEC-DBCRED"), "leaks": leaked,
         "SEC-04": h.status("SEC-04", "env:evidence"), "value_length": len(value), "asset_view_has_value": value in str(st)}
    check(o, b == "fail" and o["after"] == "pass" and job["status"] == "succeeded", "rotation verified")
    check(o, not leaked and o["SEC-04"] == "pass" and not o["asset_view_has_value"], "value absent from evidence and API")
    return "Rotation updates consumers; only a fingerprint is recorded", o


@scenario("S24", "Synthetic sensitive-data canary produces evidence", "LIVE_LOCAL")
def s24(h):
    h.assess(["SEC-08"])
    e = h.ok("GET", "/api/v1/evaluations?control=SEC-08&target=env:dlp")["items"][0]
    o = {"status": e["status"], "observed": e["observed"], "source": e["source"]}
    check(o, e["status"] == "pass" and "shares/finance-public/q3.txt" in e["observed"]["unauthorized_exposures"], "canary detected in unauthorized share")
    check(o, e["source"] == "LIVE_LOCAL", "scan executed on real lab filesystem")
    return "Canary in unauthorized location detected by local classifier", o


@scenario("S25", "Configuration hardening drift detected and remediated", "LIVE_LOCAL")
def s25(h):
    h.assess(["END-08"], ["asset:sf-labfs-live"])
    b = h.ok("GET", "/api/v1/evaluations?control=END-08&target=asset:sf-labfs-live")["items"][0]
    _, job = h.remediate("WF-12", "asset:sf-labfs-live")
    mode = h.platform.live.labfs.mode("secrets.conf")
    o = {"before": [b["status"], b["observed"]], "job": job["status"], "real_mode_after": mode,
         "after": h.status("END-08", "asset:sf-labfs-live")}
    check(o, b["status"] == "fail" and mode == "0600" and o["after"] == "pass", "real chmod applied and re-verified")
    return "Real file-mode drift corrected under approval", o


@scenario("S26", "Backup restored and contents verified", "LIVE_LOCAL")
def s26(h):
    h.assess(["OPS-01", "OPS-02"])
    b = [h.status("OPS-01", "env:backup"), h.status("OPS-02", "env:backup")]
    snap = h.ok("POST", "/api/v1/backup/run", "olu.operator")
    _, job = h.remediate("WF-17", "env:backup")
    res = next(s for s in job["steps"] if s["name"] == "apply:1")["detail"]["result"]
    o = {"before": b, "snapshot": snap["id"], "tables": len(snap["counts"]), "job": job["status"], "restore": res,
         "after": [h.status("OPS-01", "env:backup"), h.status("OPS-02", "env:backup")]}
    check(o, b == ["fail", "fail"] and o["after"] == ["pass", "pass"], "backup + isolated restore validated")
    check(o, res["counts_match"] and res["db_sha256_match"] and res["integrity"] == "ok", "row counts, checksum and integrity verified")
    return "SQLite snapshot restored to isolated path; integrity, counts and hash match", o


@scenario("S27", "Connector timeout handled with bounded retry")
def s27(h):
    _, j1 = h.remediate("WF-10", "asset:fin-app-01", {"package": "openssl", "_inject": "connector_timeout", "_timeouts": 2})
    _, j2 = h.remediate("WF-11", "asset:eng-build-01", {"port": 6379, "_inject": "connector_timeout", "_timeouts": 5})
    o = {"transient": [j1["status"], j1["attempts"]], "persistent": [j2["status"], [s["status"] for s in j2["steps"]]],
         "rollback": j2["rollback"]}
    check(o, j1["status"] == "succeeded" and j1["attempts"] == 3, "two timeouts then success within 3 attempts")
    check(o, j2["status"] == "rolled_back", "persistent timeout stops after bounded attempts and compensates")
    return "Retries bounded at 3; exhaustion triggers rollback", o


@scenario("S28", "Duplicate job submission does not repeat change")
def s28(h):
    p = h.ok("POST", "/api/v1/plans", "olu.operator", json={"workflow": "WF-10", "target": "asset:fin-app-01", "params": {"package": "openssl"}})
    h.ok("POST", f"/api/v1/plans/{p['id']}/approve", "amara.approver", json={"decision": "approved", "plan_hash": p["plan_hash"]})
    a = h.ok("POST", f"/api/v1/plans/{p['id']}/execute?wait=true", "olu.operator", headers={"Idempotency-Key": "same"})
    b = h.ok("POST", f"/api/v1/plans/{p['id']}/execute?wait=true", "olu.operator", headers={"Idempotency-Key": "same"})
    c = h.call("POST", f"/api/v1/plans/{p['id']}/execute", "olu.operator", headers={"Idempotency-Key": "different"})
    jobs = [j for j in h.ok("GET", "/api/v1/jobs")["items"] if j["plan_id"] == p["id"]]
    o = {"first": a["id"], "second": b["id"], "second_flag": b["duplicate_submission"], "different_key": c.status_code, "jobs_for_plan": len(jobs)}
    check(o, a["id"] == b["id"] and b["duplicate_submission"] and c.status_code == 409 and len(jobs) == 1, "single job, single change")
    return "Idempotent submission; second key refused", o


@scenario("S29", "Injected post-condition failure triggers rollback and re-check")
def s29(h):
    _, j1 = h.remediate("WF-11", "asset:eng-build-01", {"port": 6379, "_inject": "postcondition_failure"})
    _, j2 = h.remediate("WF-15", "asset:hr-app-01", {"_inject": "postcondition_and_rollback_failure"})
    incs = h.ok("GET", "/api/v1/incidents")["items"]
    h.assess(["OPS-08", "OPS-06", "OPS-07"])
    o = {"rollback_case": [j1["status"], j1["rollback"]], "escalation_case": [j2["status"], j2["rollback"]],
         "incidents": [(i["type"], i["runbook"]) for i in incs],
         "OPS-08": h.status("OPS-08", "env:changes"), "OPS-06": h.status("OPS-06", "env:changes"),
         "OPS-07": h.status("OPS-07", "env:changes")}
    check(o, j1["status"] == "rolled_back" and j1["rollback"][0]["detail"]["before_state_restored"], "rollback restored and re-checked before-state")
    check(o, j2["status"] == "needs_attention" and any(t == "failed_change" for t, _ in o["incidents"]), "failed rollback escalated to incident")
    check(o, o["OPS-08"] == "pass" and o["OPS-06"] == "pass" and o["OPS-07"] == "pass", "change-governance controls pass")
    return "Verification failure -> rollback; rollback failure -> needs_attention + incident", o


@scenario("S30", "Out-of-scope assessment target rejected")
def s30(h):
    from sqlalchemy import select

    from .models import Asset
    from .scope import ScopeError, check_redirect, validate_target, validate_url
    with h.platform.Session() as s:
        inv = {a.hostname: a for a in s.scalars(select(Asset))}
    results = {}
    for t in ("fin-app-01", "8.8.8.8", "evil.example.com", "10.66.20.31/../x", "localhost"):
        try:
            validate_target(t, inv)
            results[t] = "allowed"
        except ScopeError as e:
            results[t] = f"rejected: {e}"
    for u in ("http://169.254.169.254/latest/meta-data", "http://127.0.0.1:22/", "ftp://10.66.20.31/"):
        try:
            validate_url(u, allow_loopback_ports={8081})
            results[u] = "allowed"
        except ScopeError as e:
            results[u] = f"rejected: {e}"
    try:
        check_redirect("http://203.0.113.5/", allow_loopback_ports=set())
        results["redirect"] = "allowed"
    except ScopeError as e:
        results["redirect"] = f"rejected: {e}"
    imp = h.ok("POST", "/api/v1/findings/import", "ana.eng", json={"format": "nuclei", "fixture": "nuclei-scan-1.jsonl"})
    o = {"validation": results, "import_rejected": imp["rejected"]}
    check(o, results["fin-app-01"] == "allowed" and all(v.startswith("rejected") for k, v in results.items() if k != "fin-app-01"),
          "only exact inventory target allowed")
    check(o, any("203.0.113.10" in r["reason"] for r in imp["rejected"]), "scanner record for public IP discarded")
    return "Allowlist, resolved-IP, metadata-endpoint, loopback-port and redirect checks enforced", o


@scenario("S31", "Evidence hash mismatch detected", "LIVE_LOCAL")
def s31(h):
    r = h.assess(["OPS-03"])
    h.assess(["OPS-03"])
    first = h.status("OPS-03", "env:evidence")
    h.ok("POST", "/api/v1/sim/inject", json={"name": "corrupt_evidence", "args": {"path": r["evidence"]}})
    h.assess(["OPS-03"])
    e = h.ok("GET", "/api/v1/evaluations?control=OPS-03&target=env:evidence")["items"][0]
    o = {"before": first, "after": e["status"], "mismatched": e["observed"].get("mismatched")}
    check(o, first == "pass" and e["status"] == "fail" and r["evidence"] in (e["observed"].get("mismatched") or []), "tampered file detected")
    return "Modified evidence file fails hash verification", o


@scenario("S32", "Unknown or unavailable control source never reported as pass")
def s32(h):
    h.platform.live.demo_probe = None  # live source unavailable
    r = h.assess(["APP-01", "APP-02", "APP-03", "APP-04", "APP-05"], ["asset:demo-app-live"])
    st = [h.status(c, "asset:demo-app-live") for c in ("APP-01", "APP-02", "APP-03", "APP-04", "APP-05")]
    o = {"statuses": st, "coverage": r["counts"]["coverage"]}
    check(o, all(s == "unknown" for s in st), "all unavailable-source controls are unknown")
    check(o, r["counts"]["coverage"]["numerator"] == 0 and r["counts"]["coverage"]["denominator"] == 5, "unknown in denominator, not numerator")
    return "Missing observations reduce coverage instead of inflating it", o


@scenario("S33", "Incident exercise RB-01: compromised user", "SIMULATED")
def s33(h):
    for n in range(5):
        h.ok("POST", "/api/v1/events", "svc.collector", json={"event_id": f"idp-{n}", "source": "idp-sim", "category": "identity",
             "type": "auth.failed", "severity": "low", "source_ts": f"2026-12-01T11:5{n}:00Z", "identity": "k.osei", "asset": "eng-ws-01"})
    al = next(a for a in h.ok("GET", "/api/v1/alerts")["items"] if a["rule"] == "repeated_auth_failure")
    inc = h.ok("POST", f"/api/v1/alerts/{al['id']}/incident", "ana.eng")
    inc = h.ok("POST", f"/api/v1/incidents/{inc['id']}/transition", "ana.eng", json={"to": "triage", "note": "5 failures/10m", "version": inc["version"], "owner": "ana.eng"})
    _, job = h.remediate("WF-04", "identity:k.osei", {"incident_id": inc["id"]})
    inc = h.ok("POST", f"/api/v1/incidents/{inc['id']}/transition", "ana.eng", json={"to": "contained", "note": f"job {job['id']}", "version": inc["version"]})
    inc = h.ok("POST", f"/api/v1/incidents/{inc['id']}/transition", "ana.eng", json={"to": "recovering", "note": "replacement credential requested", "version": inc["version"]})
    bad = h.call("POST", f"/api/v1/incidents/{inc['id']}/transition", "ana.eng", json={"to": "closed", "note": "no verification", "version": inc["version"]})
    inc = h.ok("POST", f"/api/v1/incidents/{inc['id']}/transition", "ana.eng", json={"to": "closed", "note": "verified", "version": inc["version"], "verification": {"job_id": job["id"]}})
    o = {"alert": al["rule"], "runbook": inc["runbook"], "job": job["status"], "close_without_verification": bad.status_code,
         "timeline": [t["event"] for t in inc["timeline"]]}
    check(o, al["count"] == 1 and inc["status"] == "closed" and bad.status_code == 422, "full lifecycle with verified closure")
    return "Auth-failure burst -> alert -> incident -> revoke -> verified closure", o


@scenario("S34", "Incident exercise RB-05: endpoint loss of visibility")
def s34(h):
    h.ok("POST", "/api/v1/events/heartbeat-sweep")
    al = next(a for a in h.ok("GET", "/api/v1/alerts")["items"] if a["rule"] == "endpoint_visibility_loss")
    inc = h.ok("POST", f"/api/v1/alerts/{al['id']}/incident", "ana.eng")
    inc = h.ok("POST", f"/api/v1/incidents/{inc['id']}/transition", "ana.eng", json={"to": "triage", "note": "agent stopped", "version": inc["version"]})
    _, job = h.remediate("WF-09", "asset:eng-ws-02")
    inc = h.ok("POST", f"/api/v1/incidents/{inc['id']}/transition", "ana.eng", json={"to": "closed", "note": "heartbeat current", "version": inc["version"],
                                                                                     "verification": {"control": "END-02", "target": "asset:eng-ws-02"}})
    o = {"runbook": inc["runbook"], "job": job["status"], "verification": inc["verification"]}
    check(o, job["status"] == "succeeded" and inc["status"] == "closed" and inc["verification"]["ok"], "agent restored and closure verified by END-02")
    return "Heartbeat alert -> pre-approved agent restart -> control-verified closure", o


@scenario("S35", "Incident exercise RB-07: misconfiguration drift")
def s35(h):
    h.assess(["OPS-05"])
    inc = h.ok("POST", "/api/v1/incidents", "sf.admin", json={"title": "hr-app-01 config drift", "type": "misconfiguration_drift", "severity": "high", "department": "HR"})
    inc = h.ok("POST", f"/api/v1/incidents/{inc['id']}/transition", "sf.admin", json={"to": "triage", "note": "v7 vs v6", "version": inc["version"]})
    _, job = h.remediate("WF-15", "asset:hr-app-01")
    inc = h.ok("POST", f"/api/v1/incidents/{inc['id']}/transition", "sf.admin", json={"to": "closed", "note": "restored", "version": inc["version"],
                                                                                      "verification": {"control": "OPS-05", "target": "asset:hr-app-01"}})
    o = {"runbook": inc["runbook"], "job": job["status"], "closed": inc["status"]}
    check(o, job["status"] == "succeeded" and inc["status"] == "closed", "drift incident resolved with verification")
    return "Drift -> incident -> config restore -> verified closure", o


def run_all(out_dir: Path | None = None, only: list[str] | None = None) -> list[dict]:
    base = Path(tempfile.mkdtemp(prefix="sf-scenarios-"))
    results = []
    for sid, title, cls, fn in SCENARIOS:
        if only and sid not in only:
            continue
        h = None
        t0 = time.perf_counter()
        try:
            h = H(base)
            expected, observed = fn(h)
            passed = all(c["ok"] for c in observed.get("checks", [])) and bool(observed.get("checks"))
            err = None
        except Exception as e:  # noqa: BLE001
            expected, observed, passed, err = "(scenario raised)", {}, False, f"{type(e).__name__}: {e}\n{traceback.format_exc()[-1500:]}"
        results.append({"id": sid, "title": title, "classification": cls, "expected": expected, "observed": observed,
                        "result": "PASS" if passed else "FAIL", "error": err, "duration_s": round(time.perf_counter() - t0, 3),
                        "api_calls": h.calls if h else [], "setup": "fresh seeded simulation environment (seed 1337)",
                        "cleanup": "isolated temporary environment deleted after run"})
        if h:
            h.close()
    shutil.rmtree(base, ignore_errors=True)
    return results
