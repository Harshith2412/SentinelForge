import os
import time
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from sentinelforge import audit, evidence, findings, risk
from sentinelforge.auth.rbac import allowed
from sentinelforge.auth.tokens import AuthError, Principal, SimIdP, TokenVerifier, oidc_key_resolver
from sentinelforge.models import AuditEvent
from sentinelforge.providers.backup import BackupEngine
from sentinelforge.providers.labfs import LabFS, PathError
from sentinelforge.providers.pki import LocalPKI, PKIError
from sentinelforge.scope import ScopeError, validate_ip, validate_target, validate_url

T0 = datetime(2026, 12, 1, 12, tzinfo=timezone.utc)


# ---------------- risk ----------------
def _f(**kw):
    base = dict(id=1, severity="high", cvss=None, epss=None, kev=None, first_seen=T0)
    base.update(kw)
    return SimpleNamespace(**base)


def test_risk_example_documented_calculation():
    a = SimpleNamespace(criticality="high", zone="app")
    r = risk.compute(_f(cvss=7.5, epss=0.42, kev=True), a)
    # 7*7.5*1.2*1.1 = 69.3 ; +15 KEV ; +20*0.42 = 8.4 -> 92.7
    assert r["score"] == 92.7 and r["priority"] == "P1"
    assert r["components"]["unknown"] == []


def test_risk_unknown_inputs_are_reported_not_imputed():
    r = risk.compute(_f(), None)
    assert set(r["components"]["unknown"]) == {"cvss", "kev", "epss", "asset_criticality", "exposure"}
    assert r["components"]["kev_bonus"] == 0 and r["components"]["base_source"] == "severity_default"


def test_risk_kev_false_is_known_not_unknown():
    r = risk.compute(_f(kev=False, epss=0.0, cvss=5.0), SimpleNamespace(criticality="medium", zone="db"))
    assert "kev" not in r["components"]["unknown"] and r["score"] == 35.0


@pytest.mark.parametrize("score,prio", [(90, "P1"), (89.9, "P2"), (60, "P2"), (30, "P3"), (29.9, "P4")])
def test_priority_band_boundaries(score, prio):
    assert risk.priority(score) == prio


def test_risk_clamped_to_100():
    assert risk.compute(_f(cvss=10, kev=True, epss=1.0), SimpleNamespace(criticality="critical", zone="user"))["score"] == 100.0


def test_risk_tie_break_order():
    a = (SimpleNamespace(id=2, first_seen=T0), SimpleNamespace(score=50.0, components={"criticality_weight": 1.0}))
    b = (SimpleNamespace(id=1, first_seen=T0), SimpleNamespace(score=50.0, components={"criticality_weight": 1.4}))
    c = (SimpleNamespace(id=3, first_seen=T0 - timedelta(days=1)), SimpleNamespace(score=50.0, components={"criticality_weight": 1.0}))
    ordered = sorted([a, b, c], key=lambda x: risk.sort_key(*x))
    assert [x[0].id for x in ordered] == [1, 3, 2]


# ---------------- findings normalizer ----------------
def test_fingerprint_stable_and_scoped():
    assert findings.fingerprint("asset:a", "k") == findings.fingerprint("asset:a", "k")
    assert findings.fingerprint("asset:a", "k") != findings.fingerprint("asset:b", "k")


def test_nuclei_ingest_rejects_out_of_scope_and_malformed(platform, db):
    raw = (platform.settings.var_dir.parent / "x.jsonl")
    from sentinelforge.core import load_fixture
    res = findings.ingest_nuclei(db, T0, load_fixture("nuclei-scan-1.jsonl"), report_ref="t")
    assert res["created"] == 3 and len(res["rejected"]) == 2
    assert any("not in lab inventory" in r["reason"] for r in res["rejected"])
    assert not raw.exists()


def test_openvas_dtd_forbidden(platform, db):
    from sentinelforge.core import load_fixture
    with pytest.raises(findings.ReportError, match="unsafe XML"):
        findings.ingest_openvas(db, T0, load_fixture("openvas-billion-laughs.xml"), report_ref="t")


def test_report_size_limit(platform, db):
    with pytest.raises(findings.ReportError, match="too large"):
        findings.ingest_nuclei(db, T0, b"x" * (findings.MAX_REPORT_BYTES + 1), report_ref="t")


def test_closed_finding_reopens_on_recurrence(platform, db):
    f, created = findings.upsert(db, T0, source="t", key="k", asset_id="asset:eng-ws-01", title="t", severity="low")
    findings.close_verified(db, f, T0, "eval:1", "fixed")
    g, created2 = findings.upsert(db, T0 + timedelta(days=1), source="t", key="k", asset_id="asset:eng-ws-01", title="t", severity="low")
    assert g.id == f.id and not created2 and g.status == "reopened" and g.verification_ref is None


def test_closure_requires_verification_ref(platform, db):
    f, _ = findings.upsert(db, T0, source="t", key="k2", asset_id="asset:eng-ws-01", title="t", severity="low")
    with pytest.raises(ValueError):
        findings.close_verified(db, f, T0, "", "no proof")


def test_sla_due_dates_by_severity(platform, db):
    f, _ = findings.upsert(db, T0, source="t", key="k3", asset_id="asset:eng-ws-01", title="t", severity="critical")
    assert f.due_at == T0 + timedelta(days=7)


# ---------------- audit ----------------
def test_audit_chain_verifies_and_detects_tamper(platform, db):
    for i in range(3):
        audit.append(db, "tester", "x", "obj", i, {"i": i})
    db.commit()
    assert audit.verify_chain(db)["ok"]
    e = db.query(AuditEvent).order_by(AuditEvent.id).all()[1]
    e.detail = {"i": 999}
    db.commit()
    v = audit.verify_chain(db)
    assert not v["ok"] and v["broken_at"] == e.id


def test_audit_chain_detects_deletion(platform, db):
    for i in range(3):
        audit.append(db, "tester", "x", "obj", i, {})
    db.commit()
    db.delete(db.query(AuditEvent).order_by(AuditEvent.id).all()[1])
    db.commit()
    assert not audit.verify_chain(db)["ok"]


def test_audit_redacts_secrets(platform, db):
    e = audit.append(db, "t", "x", "o", 1, {"password": "hunter2", "client_secret": "abc", "note": "ok"})
    assert e.detail["password"] == "[REDACTED]" and e.detail["client_secret"] == "[REDACTED]" and e.detail["note"] == "ok"


# ---------------- evidence ----------------
def test_redact_patterns():
    tok = jwt.encode({"a": 1, "padding": "x" * 20}, "k" * 32, algorithm="HS256")
    out = evidence.redact({"msg": f"Bearer {tok}", "pem": "-----BEGIN " + "PRIVATE KEY-----abc", "nested": [{"api_key": "z"}]})
    assert "[REDACTED]" in out["msg"] and tok not in out["msg"]
    assert out["pem"].startswith("[REDACTED]") and out["nested"][0]["api_key"] == "[REDACTED]"


def test_evidence_write_and_verify_mismatch(platform, db):
    ev = evidence.write(db, platform.settings, "unit", "e1", {"a": 1}, "SIMULATED")
    assert evidence.verify_all(db, platform.settings)["mismatched"] == []
    (platform.settings.evidence_store / ev.relpath).write_text("{}")
    assert ev.relpath in evidence.verify_all(db, platform.settings)["mismatched"]


def test_evidence_rejects_unsafe_names(platform, db):
    with pytest.raises(ValueError):
        evidence.write(db, platform.settings, "../etc", "x", {}, "SIMULATED")


def test_secret_scan_finds_vault_value(platform, db):
    vault = platform.settings.var_dir / "vault-sim"
    vault.mkdir()
    (vault / "S.secret").write_text("very-specific-secret-value-123")
    evidence.write(db, platform.settings, "unit", "leak", {"note": "very-specific-secret-value-123"}, "SIMULATED")
    assert "unit/leak.json" in evidence.scan_for_secrets(platform.settings)


# ---------------- scope ----------------
def test_scope_validate_ip():
    assert str(validate_ip("10.66.20.31")) == "10.66.20.31"
    for bad in ("8.8.8.8", "127.0.0.1", "10.67.0.1", "nonsense"):
        with pytest.raises(ScopeError):
            validate_ip(bad)


def test_scope_target_requires_exact_inventory_and_matching_resolution():
    inv = {"app": SimpleNamespace(hostname="app", ip="10.66.20.1", classification="simulated")}
    assert validate_target("app", inv)["ip"] == "10.66.20.1"
    with pytest.raises(ScopeError):
        validate_target("app", inv, resolver=lambda h: "10.66.20.2")
    with pytest.raises(ScopeError):
        validate_target("app/../x", inv)


def test_scope_url_blocks_metadata_and_unlisted_loopback():
    for u in ("http://169.254.169.254/", "http://127.0.0.1:5432/", "file:///etc/passwd", "http://u:p@10.66.20.1/"):
        with pytest.raises(ScopeError):
            validate_url(u, allow_loopback_ports={8081})
    assert validate_url("http://127.0.0.1:8081/health", allow_loopback_ports={8081})


# ---------------- tokens / RBAC ----------------
@pytest.fixture
def idp(tmp_path):
    return SimIdP(tmp_path / "k", "urn:iss", "aud")


def _ver(idp):
    return TokenVerifier("urn:iss", "aud", lambda _t: idp.public_key)


def test_token_roundtrip(idp):
    p = _ver(idp).verify(idp.issue("fin.analyst"))
    assert p.sub == "fin.analyst" and p.roles == {"analyst"} and p.departments == {"Finance"}


@pytest.mark.parametrize("kind", ["expired", "aud", "iss", "tamper", "none", "oversize"])
def test_token_rejections(idp, kind):
    v = _ver(idp)
    tok = {"expired": lambda: idp.issue("sf.admin", ttl=10, now=int(time.time()) - 600),
           "aud": lambda: idp.issue("sf.admin", audience="x"), "iss": lambda: idp.issue("sf.admin", issuer="y"),
           "tamper": lambda: idp.issue("sf.admin")[:-3] + "abc",
           "none": lambda: jwt.encode({"sub": "a"}, None, algorithm="none"), "oversize": lambda: "a" * 9000}[kind]()
    with pytest.raises(AuthError):
        v.verify(tok)


def test_token_without_platform_role_forbidden(idp):
    with pytest.raises(AuthError) as e:
        _ver(idp).verify(idp.issue("sf.admin", override={"roles": ["superuser"]}))
    assert e.value.status == 403


@pytest.mark.contract
def test_oidc_keycloak_style_realm_roles_contract():
    """Contract test: Keycloak puts roles in realm_access.roles; verifier maps them. No live Keycloak."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = int(time.time())
    tok = jwt.encode({"iss": "https://kc.lab/realms/sf", "aud": "sentinelforge", "sub": "u1", "iat": now, "exp": now + 60,
                      "realm_access": {"roles": ["auditor", "offline_access"]}, "departments": ["*"]}, key, algorithm="RS256")
    p = TokenVerifier("https://kc.lab/realms/sf", "sentinelforge", lambda _t: key.public_key()).verify(tok)
    assert p.roles == {"auditor"}


def test_oidc_jwks_url_must_be_https():
    with pytest.raises(ValueError):
        oidc_key_resolver("http://kc.example/certs", 1.0)


def test_disabled_user_cannot_get_token(idp):
    with pytest.raises(AuthError) as e:
        idp.issue("disabled.user")
    assert e.value.status == 403


def test_signing_key_file_permissions(idp, tmp_path):
    assert oct(os.stat(tmp_path / "k" / "sim-idp-signing.pem").st_mode & 0o777) == "0o600"


def test_rbac_matrix():
    P = lambda r, sc=(): Principal("x", frozenset([r]), frozenset(["*"]), frozenset(sc))  # noqa: E731
    assert allowed(P("approver"), "plan:approve") and not allowed(P("operator"), "plan:approve")
    assert allowed(P("operator"), "job:execute") and not allowed(P("admin"), "job:execute")
    assert not allowed(P("service"), "events:write") and allowed(P("service", ["events:write"]), "events:write")
    assert not allowed(P("auditor"), "assess") and allowed(P("auditor"), "audit:read")
    assert not allowed(P("admin"), "nonexistent:perm")


# ---------------- live providers ----------------
@pytest.mark.live_local
def test_labfs_traversal_and_mode_validation(tmp_path):
    fs = LabFS(tmp_path / "lab")
    fs.seed()
    for bad in ("../x", "/etc/passwd", "shares/../../x", ""):
        with pytest.raises(PathError):
            fs.safe(bad)
    with pytest.raises(PathError):
        fs.chmod("app.conf", "777")
    assert fs.mode("secrets.conf") == "0644"


@pytest.mark.live_local
def test_labfs_canary_scan_ignores_symlinks(tmp_path):
    fs = LabFS(tmp_path / "lab")
    fs.seed()
    outside = tmp_path / "outside.txt"
    outside.write_text("SFCANARY-7f3e-SYNTHETIC")
    (fs.base / "shares" / "link.txt").symlink_to(outside)
    paths = [h["path"] for h in fs.scan_canaries()]
    assert "shares/link.txt" not in paths and "shares/finance-public/q3.txt" in paths


@pytest.mark.live_local
def test_pki_issue_verify_renew_rollback(tmp_path):
    pki = LocalPKI(tmp_path / "pki")
    a = pki.issue("svc", "svc.lab.internal", 5)
    b = pki.issue("svc", "svc.lab.internal", 90)
    assert a["chain_valid"] and b["chain_valid"] and b["not_after"] > a["not_after"]
    assert pki.rollback("svc") and pki.inspect("svc")["serial"] == a["serial"]
    assert oct(os.stat(tmp_path / "pki" / "svc.key").st_mode & 0o777) == "0o600"


@pytest.mark.live_local
def test_pki_chain_fails_against_foreign_root(tmp_path):
    a, b = LocalPKI(tmp_path / "a"), LocalPKI(tmp_path / "b")
    a.issue("svc", "svc.lab.internal", 5)
    b.ensure_ca()
    (tmp_path / "b" / "svc.crt").write_bytes((tmp_path / "a" / "svc.crt").read_bytes())
    assert b.inspect("svc")["chain_valid"] is False


def test_pki_rejects_invalid_requests(tmp_path):
    pki = LocalPKI(tmp_path / "pki")
    with pytest.raises(PKIError):
        pki.issue("../x", "x", 5)
    with pytest.raises(PKIError):
        pki.issue("ok", "x", 1000)


@pytest.mark.live_local
def test_backup_restore_roundtrip_and_isolation(platform, tmp_path):
    eng = BackupEngine(tmp_path / "bk")
    rec = eng.create(platform.settings.database_url.split("sqlite:///")[1])
    res = eng.restore(rec["id"], tmp_path / "restore")
    assert res["ok"] and res["counts_match"] and res["integrity"] == "ok"
    with pytest.raises(ValueError):
        eng.restore(rec["id"], tmp_path / "restore")


@pytest.mark.live_local
def test_backup_detects_corrupted_archive(platform, tmp_path):
    eng = BackupEngine(tmp_path / "bk")
    rec = eng.create(platform.settings.database_url.split("sqlite:///")[1])
    p = tmp_path / "bk" / rec["archive"]
    p.write_bytes(p.read_bytes()[:-10] + b"0123456789")
    res = eng.restore(rec["id"], tmp_path / "r2")
    assert not res["ok"] and "checksum" in res["reason"]
