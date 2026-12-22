"""Positive/negative test per simulator-observed control.

Each case evaluates a control against two environment states: one where the control must PASS
and one where it must FAIL (or EXCEPTION semantics elsewhere). States are derived from the
seeded simulator by explicit mutations, never by assigning a result.
"""
import pytest

from sentinelforge.controls.engine import _targets, evaluate_one
from sentinelforge.timeutil import iso, parse

pytestmark = pytest.mark.simulated


def _eval(platform, ctx, cid, tid):
    c = platform.catalog["by_id"][cid]
    for ttype in c["targets"]:
        for t, obj, _, _ in _targets(ctx, ttype):
            if t == tid:
                return evaluate_one(ctx, c, ttype, t, obj)
    raise AssertionError(f"target {tid} not found for {cid}")


def rm_rule(rid):
    return lambda s: s["network"].__setitem__("running_rules", [r for r in s["network"]["running_rules"] if r["id"] != rid])


def add_rule(src, dst, port):
    return lambda s: s["network"]["running_rules"].append({"id": "T-1", "src": src, "dst": dst, "port": port, "action": "allow"})


def setp(path, value):
    def f(s):
        cur = s
        for p in path[:-1]:
            cur = cur[p]
        cur[path[-1]] = value(s) if callable(value) else value
    return f


def chain(*fs):
    def f(s):
        for x in fs:
            x(s)
    return f


NOOP = None
CLOCK = lambda s: s["clock"]  # noqa: E731

CASES = [
    # (control, target, mutation->PASS, mutation->FAIL)
    ("IAM-01", "identity:tmp_contractor", chain(setp(["identities", "tmp_contractor", "approved"], True), setp(["identities", "tmp_contractor", "owner"], "e.vance")), NOOP),
    ("IAM-02", "identity:hr_leaver", setp(["identities", "hr_leaver", "sessions"], 0), NOOP),
    ("IAM-03", "identity:it_root2", setp(["identities", "it_root2", "mfa"], True), NOOP),
    ("IAM-04", "identity:eng_mallory", setp(["identities", "eng_mallory", "groups"], ["eng-users"]), NOOP),
    ("IAM-05", "grant:GR-004", chain(setp(["grants", "GR-004", "approval_ref"], "APR-100"), setp(["grants", "GR-004", "expires"], "2027-06-01T00:00:00Z")), NOOP),
    ("IAM-06", "identity:old_jdoe", setp(["identities", "old_jdoe", "last_login"], CLOCK), NOOP),
    ("IAM-07", "identity:svc_report", chain(setp(["identities", "svc_report", "owner"], "m.ferreira"), setp(["identities", "svc_report", "scopes"], ["reports:read"])), NOOP),
    ("IAM-08", "env:idp", setp(["identities", "eng_mallory", "groups"], ["eng-users"]), NOOP),
    ("IAM-09", "identity:hr_leaver", chain(setp(["identities", "hr_leaver", "sessions"], 0), lambda s: s["grants"].pop("GR-005")), NOOP),
    ("IAM-10", "env:idp", NOOP, setp(["idp", "admin_change_audit"], False)),
    ("NET-01", "env:network", rm_rule("R-900"), NOOP),
    ("NET-02", "env:network", NOOP, add_rule("user", "app", 22)),
    ("NET-03", "env:network", rm_rule("R-900"), NOOP),
    ("NET-04", "env:network", NOOP, lambda s: s["network"]["egress_observed"].append({"src": "fin-db-01", "dst": "internet", "port": 443})),
    ("NET-05", "asset:api-gw-01", NOOP, lambda s: s["network"]["observed_api_clients"]["api-gw-01"].append("hr-ws-01")),
    ("NET-06", "vpn:VPN-002", setp(["vpn", "peers", "VPN-002", "allowed_ips"], ["10.66.20.0/24"]), NOOP),
    ("NET-07", "vpn:VPN-003", setp(["vpn", "peers", "VPN-003", "active"], False), NOOP),
    ("NET-08", "env:network", rm_rule("R-900"), NOOP),
    ("NET-09", "env:network", NOOP, add_rule("assessment", "mgmt", 22)),
    ("NET-10", "sensor:ops-sensor-01", NOOP, setp(["sensors", "ops-sensor-01", "last_seen"], "2026-12-01T10:00:00Z")),
    ("END-01", "asset:eng-ws-01", NOOP, setp(["assets", "eng-ws-01", "os_version"], "18.04")),
    ("END-02", "asset:eng-ws-02", setp(["assets", "eng-ws-02", "agent", "last_heartbeat"], CLOCK), NOOP),
    ("END-03", "asset:fin-app-01", setp(["assets", "fin-app-01", "packages", "openssl"], "3.0.13"), NOOP),
    ("END-04", "asset:eng-build-01", setp(["assets", "eng-build-01", "listeners"], [22, 8080]), NOOP),
    ("END-05", "asset:eng-ws-01", NOOP, setp(["assets", "eng-ws-01", "remote_admin", "ssh_password_auth"], True)),
    ("END-06", "asset:it-ws-01", setp(["assets", "it-ws-01", "local_admins"], ["it_admin", "helpdesk_sam"]), NOOP),
    ("END-07", "asset:eng-ws-01", NOOP, setp(["assets", "eng-ws-01", "audit_enabled"], False)),
    ("END-08", "asset:eng-ws-01", NOOP, setp(["assets", "eng-ws-01", "files", "/etc/sentinel/app.conf"], "0666")),
    ("END-09", "asset:fin-app-01", setp(["assets", "fin-app-01", "packages", "openssl"], "3.0.13"), NOOP),
    ("END-10", "asset:eng-ws-01", setp(["assets", "eng-ws-01", "quarantined"], True),
     chain(setp(["assets", "eng-ws-01", "quarantined"], True), setp(["assets", "eng-ws-01", "mgmt_access"], False))),
    ("SEC-01", "secret:SEC-HRSMTP", NOOP, setp(["secrets", "SEC-HRSMTP", "owner"], "")),
    ("SEC-02", "secret:SEC-APIKEY", setp(["secrets", "SEC-APIKEY", "accessors"], ["api-gw-01"]), NOOP),
    ("SEC-03", "secret:SEC-DBCRED", setp(["secrets", "SEC-DBCRED", "rotation_due"], "2027-03-01T00:00:00Z"), NOOP),
    ("SEC-05", "cert:CERT-API", setp(["certs", "CERT-API", "not_after"], "2027-06-01T00:00:00Z"), NOOP),
    ("SEC-06", "cert:CERT-IDP", NOOP, setp(["certs", "CERT-IDP", "chain_valid"], False)),
    ("SEC-07", "env:certs", NOOP, setp(["certs", "CERT-OLD", "in_registry_flagged"], False)),
    ("APP-01", "asset:api-gw-01", NOOP, setp(["app_profiles", "api-gw-01", "auth_required"], False)),
    ("APP-02", "asset:api-gw-01", NOOP, setp(["app_profiles", "api-gw-01", "dept_isolation"], False)),
    ("APP-03", "asset:api-gw-01", NOOP, setp(["app_profiles", "api-gw-01", "admin_requires_role"], False)),
    ("APP-04", "asset:api-gw-01", NOOP, setp(["app_profiles", "api-gw-01", "input_validation"], False)),
    ("APP-05", "asset:api-gw-01", NOOP, setp(["app_profiles", "api-gw-01", "event_forwarding"], False)),
    ("APP-06", "asset:api-gw-01", NOOP, setp(["app_profiles", "api-gw-01", "dependency_findings_tracked"], False)),
    ("OPS-04", "asset:hr-app-01", NOOP, setp(["assets", "hr-app-01", "config_versioned"], False)),
    ("OPS-05", "asset:hr-app-01", setp(["assets", "hr-app-01", "config_version"], "v6"), NOOP),
]


@pytest.mark.parametrize("cid,tid,to_pass,to_fail", CASES, ids=[c[0] for c in CASES])
def test_control_positive(shared_platform, ctx_factory, cid, tid, to_pass, to_fail):
    r = _eval(shared_platform, ctx_factory(to_pass), cid, tid)
    assert r.status == "pass", r.reason


@pytest.mark.parametrize("cid,tid,to_pass,to_fail", CASES, ids=[c[0] for c in CASES])
def test_control_negative(shared_platform, ctx_factory, cid, tid, to_pass, to_fail):
    r = _eval(shared_platform, ctx_factory(to_fail), cid, tid)
    assert r.status == "fail", r.reason
    assert r.reason


def test_inv01_pos_neg(shared_platform, ctx_factory):
    assert _eval(shared_platform, ctx_factory(), "INV-01", "asset:ops-ws-01").status == "fail"
    ok = ctx_factory(inventory_mut=lambda inv: setattr(inv["ops-ws-01"], "owner", "t.nakamura"))
    assert _eval(shared_platform, ok, "INV-01", "asset:ops-ws-01").status == "pass"


def test_inv02_pos_neg(shared_platform, ctx_factory):
    assert _eval(shared_platform, ctx_factory(), "INV-02", "env:inventory").status == "pass"
    dup = ctx_factory(inventory_mut=lambda inv: setattr(inv["eng-ws-02"], "ip", inv["eng-ws-01"].ip))
    r = _eval(shared_platform, dup, "INV-02", "env:inventory")
    assert r.status == "fail" and "10.66.10.11" in r.observed["duplicates"]


def test_heartbeat_missing_observation_is_unknown(shared_platform, ctx_factory):
    ctx = ctx_factory(setp(["assets", "eng-ws-01", "agent", "last_heartbeat"], None))
    assert _eval(shared_platform, ctx, "END-02", "asset:eng-ws-01").status == "unknown"


def test_sensor_never_reported_is_unknown(shared_platform, ctx_factory):
    ctx = ctx_factory(setp(["sensors", "ops-sensor-01", "last_seen"], None))
    assert _eval(shared_platform, ctx, "NET-10", "sensor:ops-sensor-01").status == "unknown"


def test_evaluator_exception_becomes_unknown_not_pass(shared_platform, ctx_factory):
    ctx = ctx_factory(lambda s: s["assets"]["eng-ws-01"].pop("agent"))
    r = _eval(shared_platform, ctx, "END-02", "asset:eng-ws-01")
    assert r.status == "unknown" and "evaluator error" in r.reason


def test_applicability_database_has_no_remote_admin(shared_platform, ctx_factory):
    r = _eval(shared_platform, ctx_factory(), "END-05", "asset:fin-db-01")
    assert r.status == "not_applicable"


def test_live_asset_excluded_from_simulated_endpoint_controls(shared_platform, ctx_factory):
    assert _eval(shared_platform, ctx_factory(), "END-02", "asset:sf-labfs-live").status == "not_applicable"


def test_dormant_clock_advance_changes_result(shared_platform, ctx_factory):
    ctx = ctx_factory(lambda s: s.__setitem__("clock", iso(parse(s["clock"]).replace(year=2027))))
    assert _eval(shared_platform, ctx, "IAM-06", "identity:e.vance").status == "fail"


def test_catalog_has_every_evaluator_and_unique_ids(shared_platform):
    from sentinelforge.controls.evaluators import REGISTRY
    ids = [c["id"] for c in shared_platform.catalog["controls"]]
    assert len(ids) == len(set(ids)) == 62
    assert set(ids) <= set(REGISTRY)
