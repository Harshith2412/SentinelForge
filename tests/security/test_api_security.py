"""Security-negative tests against the HTTP API."""
import time

import jwt
import pytest

PROTECTED = [("GET", "/api/v1/status"), ("GET", "/api/v1/assets"), ("GET", "/api/v1/findings"), ("POST", "/api/v1/assess"),
             ("POST", "/api/v1/plans"), ("GET", "/api/v1/audit"), ("GET", "/api/v1/evidence"), ("GET", "/metrics"),
             ("POST", "/api/v1/events"), ("POST", "/api/v1/sim/inject"), ("GET", "/api/v1/reports/compliance")]


def test_every_protected_route_requires_auth(api):
    for m, path in PROTECTED:
        assert api.c.request(m, path, json={}).status_code == 401, path


def test_security_headers(api):
    r = api.c.get("/health")
    for h in ("content-security-policy", "x-content-type-options", "x-frame-options", "referrer-policy", "x-correlation-id"):
        assert h in r.headers
    assert "unsafe-inline" not in r.headers["content-security-policy"]


def test_cors_rejects_foreign_origin(api):
    r = api.c.options("/api/v1/status", headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "GET"})
    assert r.headers.get("access-control-allow-origin") is None


def test_oversized_body_rejected(api):
    r = api.req("POST", "/api/v1/assess", content=b"x" * 2_100_000, headers={"Content-Type": "application/json"})
    assert r.status_code == 413


def test_token_endpoint_rate_limited(api):
    codes = [api.c.post("/sim-idp/token", json={"username": "ana.eng"}).status_code for _ in range(32)]
    assert codes[:30] == [200] * 30 and 429 in codes[30:]


def test_cross_department_object_access_is_404(api):
    assert api.req("GET", "/api/v1/assets/fin-db-01", "ana.eng").status_code == 404
    api.req("POST", "/api/v1/assess", json={"controls": ["OPS-05"]})
    f = [x for x in api.req("GET", "/api/v1/findings").json()["items"] if x["department"] == "HR"][0]
    assert api.req("GET", f"/api/v1/findings/{f['id']}", "ana.eng").status_code == 404
    assert all(x["department"] == "Engineering" for x in api.req("GET", "/api/v1/findings", "ana.eng").json()["items"])


def test_scoped_operator_cannot_plan_other_department(api):
    r = api.req("POST", "/api/v1/plans", "eng.operator", json={"workflow": "WF-15", "target": "asset:hr-app-01"})
    assert r.status_code == 404


def test_privilege_escalation_attempts_refused(api):
    assert api.req("POST", "/api/v1/sim/seed", "olu.operator").status_code == 403
    assert api.req("POST", "/api/v1/sim/inject", "amara.approver", json={"name": "remove_mfa", "args": {"user": "e.vance"}}).status_code == 403
    assert api.req("GET", "/api/v1/audit", "ana.eng").status_code == 403
    assert api.req("POST", "/api/v1/events", "ana.eng", json={}).status_code == 403
    forged = api.platform.idp.issue("ana.eng", override={"roles": ["admin"], "departments": ["*"]})
    # a token we signed is trusted (that is the IdP's job); a self-made one is not:
    selfmade = jwt.encode({"sub": "ana.eng", "roles": ["admin"], "departments": ["*"], "iss": api.platform.settings.sim_issuer,
                           "aud": "sentinelforge", "exp": int(time.time()) + 60, "iat": int(time.time())},
                          __import__("cryptography.hazmat.primitives.asymmetric.rsa", fromlist=["x"]).generate_private_key(65537, 2048),
                          algorithm="RS256")
    assert api.c.get("/api/v1/audit", headers={"Authorization": f"Bearer {selfmade}"}).status_code == 401
    assert forged  # documents that role claims are only as trustworthy as the issuer


def test_injection_strings_are_inert(api):
    for q in ("' OR 1=1 --", "%' UNION SELECT", "<script>"):
        r = api.req("GET", "/api/v1/assets", params={"q": q})
        assert r.status_code == 200 and r.json()["total"] == 0
    assert api.req("GET", "/api/v1/assets/..%2f..%2fetc%2fpasswd").status_code == 404


def test_fixture_path_traversal_refused(api):
    r = api.req("POST", "/api/v1/findings/import", json={"format": "nuclei", "fixture": "../../backend/sentinelforge/config.py"})
    assert r.status_code == 422


def test_unknown_fields_rejected(api):
    r = api.req("POST", "/api/v1/plans", "olu.operator", json={"workflow": "WF-11", "target": "asset:eng-build-01", "params": {"port": 6379}, "status": "approved"})
    assert r.status_code == 422


def test_injection_endpoint_cannot_write_arbitrary_paths(api):
    r = api.req("POST", "/api/v1/sim/inject", json={"name": "corrupt_evidence", "args": {"path": "../../sentinelforge.db"}})
    assert r.status_code == 422


def test_service_identity_can_only_write_events(api):
    ok = api.req("POST", "/api/v1/events", "svc.collector", json={"event_id": "x1", "source": "t", "category": "network",
                 "type": "ids.alert", "source_ts": "2026-12-01T11:00:00Z"})
    assert ok.status_code == 202
    assert api.req("GET", "/api/v1/status", "svc.collector").status_code == 403


def test_errors_do_not_leak_internals(api, monkeypatch):
    import sentinelforge.reporting as rep
    monkeypatch.setattr(rep, "summary_markdown", lambda *a: 1 / 0)
    r = api.req("GET", "/api/v1/reports/summary")
    assert r.status_code == 500 and "ZeroDivision" not in r.text and "Traceback" not in r.text


def test_fail_closed_without_oidc_outside_simulation(tmp_path):
    from sentinelforge.config import Settings
    from sentinelforge.core import Platform
    with pytest.raises(RuntimeError, match="fail closed"):
        Platform(Settings(profile="local-core", var_dir=tmp_path))


def test_sim_idp_absent_outside_simulation(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from sentinelforge.api.app import create_app
    from sentinelforge.config import Settings
    from sentinelforge.core import Platform
    monkeypatch.setattr("sentinelforge.core.oidc_key_resolver", lambda url, t: (lambda tok: None))
    p = Platform(Settings(profile="local-core", var_dir=tmp_path, oidc_issuer="https://kc.lab/realms/sf",
                          oidc_jwks_url="https://kc.lab/realms/sf/protocol/openid-connect/certs"))
    c = TestClient(create_app(p))
    assert c.post("/sim-idp/token", json={"username": "sf.admin"}).status_code == 404
    assert c.get("/api/v1/status", headers={"Authorization": "Bearer x.y.z"}).status_code == 401


@pytest.mark.parametrize("dept", [None, "Finance"])
def test_scoped_user_cannot_create_unassigned_or_other_department_incident(api, dept):
    payload = {"title": "Audit test", "type": "compromised_user", "severity": "high", "department": dept}
    assert api.req("POST", "/api/v1/incidents", "ana.eng", json=payload).status_code == 404


def test_global_incident_hidden_and_immutable_to_scoped_user(api):
    payload = {"title": "Global audit test", "type": "compromised_user", "severity": "high"}
    response = api.req("POST", "/api/v1/incidents", json=payload)
    assert response.status_code == 201
    inc = response.json()
    assert all(x["id"] != inc["id"] for x in api.req("GET", "/api/v1/incidents", "ana.eng").json()["items"])
    assert api.req("POST", f"/api/v1/incidents/{inc['id']}/transition", "ana.eng",
                   json={"to": "triage", "note": "scope", "version": inc["version"]}).status_code == 404
