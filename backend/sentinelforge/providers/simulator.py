"""Deterministic enterprise simulator.

The simulator is the 'environment' for the simulation profile. It holds technical ground truth
(identities, hosts, network rules, VPN peers, secrets, certificates ...). Controls never read a
pre-assigned pass/fail answer: they compute status from this state, exactly as they would from
live observations. Seeded defects are listed in SEEDED_DEFECTS so they can be documented.
"""
from __future__ import annotations

import copy
import hashlib
import json
import random
from datetime import timedelta
from typing import Any

from ..timeutil import iso, parse

SIM_EPOCH = "2026-12-01T12:00:00Z"
DEPARTMENTS = ("Engineering", "IT-Security", "Finance", "HR", "Operations")
ZONES = {
    "user": "10.66.10.0/24", "app": "10.66.20.0/24", "db": "10.66.30.0/24",
    "mgmt": "10.66.40.0/24", "assessment": "10.66.50.0/24", "vpn": "10.66.60.0/24",
}

SEEDED_DEFECTS = {
    "ops-ws-01": "asset has no owner (INV-01)",
    "tmp_contractor": "identity enabled without approval (IAM-01)",
    "old_jdoe": "dormant 140 days (IAM-06)",
    "eng_mallory": "unauthorized domain-admins membership (IAM-04, IAM-08)",
    "it_root2": "privileged account without MFA (IAM-03)",
    "GR-004": "privileged grant expired / unapproved (IAM-05)",
    "svc_report": "service account without owner and with wildcard scope (IAM-07)",
    "hr_leaver": "offboarded but still has sessions and grant (IAM-02, IAM-09)",
    "network": "running rule R-900 allows user->db:5432 (NET-01, NET-03, NET-08)",
    "VPN-003": "expired peer still active (NET-07)",
    "VPN-002": "peer scope wider than approved (NET-06)",
    "eng-ws-02": "agent heartbeat stale (END-02)",
    "fin-app-01": "openssl 3.0.2 below baseline (END-03, END-09)",
    "eng-build-01": "unapproved listener 6379 (END-04)",
    "hr-app-01": "configuration drift v7 vs approved v6 (OPS-05)",
    "SEC-DBCRED": "rotation overdue (SEC-03)",
    "SEC-APIKEY": "readable by unapproved principal eng-build-01 (SEC-02)",
    "CERT-API": "certificate expires in 6 days (SEC-05)",
    "CAN-01": "canary placed in unauthorized share (SEC-08 coverage)",
    "it-ws-01": "local administrators group drift (END-06)",
}


def _h(seed: int, *parts: str) -> random.Random:
    # deterministic simulation data only; never used for security purposes
    digest = int(hashlib.sha256(f"{seed}|{'|'.join(parts)}".encode()).hexdigest()[:12], 16)
    return random.Random(digest)  # noqa: S311  # nosec B311


def _asset(hostname, ip, dept, owner, crit, zone, typ, os_, osv, *, classification="simulated",
           listeners=(22,), packages=None, admins=("it_admin",), files=None, remote_admin=True,
           heartbeat_age_min=5, config="v1", agent=True):
    pk = {"openssl": "3.0.13", "auditd": "3.1.2", "wazuh-agent": "4.9.2"}
    if typ == "network_device":
        pk = {"firmware": "24.7"}
    pk.update(packages or {})
    return {
        "external_id": f"EXT-{hashlib.sha1(hostname.encode(), usedforsecurity=False).hexdigest()[:8].upper()}",
        "hostname": hostname, "ip": ip, "department": dept, "owner": owner, "criticality": crit,
        "zone": zone, "asset_type": typ, "os": os_, "os_version": osv, "environment": "lab",
        "lifecycle": "in_service", "classification": classification,
        "agent": {"installed": agent, "running": agent, "heartbeat_age_min": heartbeat_age_min if agent else None},
        "packages": pk, "listeners": list(listeners), "approved_listeners": list(listeners),
        "local_admins": list(admins), "approved_local_admins": list(admins),
        "audit_enabled": typ != "network_device",
        "files": dict(files or {"/etc/sentinel/app.conf": "0640"}),
        "approved_files": dict(files or {"/etc/sentinel/app.conf": "0640"}),
        "remote_admin": ({"ssh_password_auth": False, "ssh_root_login": False, "source_zone": "mgmt"}
                         if remote_admin else None),
        "quarantined": False, "mgmt_access": True,
        "config_version": config, "approved_config_version": config, "config_versioned": True,
        "last_assessment_age_h": 6,
    }


def build_seed_state(seed: int = 1337) -> dict[str, Any]:
    """Return a fully deterministic environment for `seed`."""
    rng = _h(seed, "global")
    A = _asset
    assets = [
        A("eng-ws-01", "10.66.10.11", "Engineering", "e.vance", "medium", "user", "workstation", "Ubuntu", "24.04"),
        A("eng-ws-02", "10.66.10.12", "Engineering", "k.osei", "medium", "user", "workstation", "Ubuntu", "24.04",
          heartbeat_age_min=410),
        A("eng-build-01", "10.66.20.21", "Engineering", "e.vance", "high", "app", "server", "Debian", "12",
          listeners=(22, 8080)),
        A("eng-git-01", "10.66.20.22", "Engineering", "k.osei", "high", "app", "server", "Debian", "12", listeners=(22, 443)),
        A("it-ws-01", "10.66.10.21", "IT-Security", "r.ndlovu", "medium", "user", "workstation", "Windows", "11-23H2",
          listeners=(3389,), admins=("it_admin", "helpdesk_sam"), remote_admin=True),
        A("sec-siem-01", "10.66.40.31", "IT-Security", "r.ndlovu", "critical", "mgmt", "server", "Rocky", "9.4",
          listeners=(22, 1514, 55000)),
        A("sec-scan-01", "10.66.50.31", "IT-Security", "a.haddad", "medium", "assessment", "server", "Debian", "12"),
        A("mgmt-jump-01", "10.66.40.32", "IT-Security", "a.haddad", "critical", "mgmt", "server", "Rocky", "9.4"),
        A("fw-core-01", "10.66.40.1", "IT-Security", "r.ndlovu", "critical", "mgmt", "network_device", "OPNsense-sim",
          "24.7", listeners=(443,), remote_admin=True, agent=False),
        A("vpn-gw-01", "10.66.60.1", "IT-Security", "a.haddad", "high", "mgmt", "network_device", "Linux-WireGuard-sim",
          "1.0", listeners=(51820,), agent=False),
        A("fin-ws-01", "10.66.10.31", "Finance", "m.ferreira", "medium", "user", "workstation", "Windows", "11-23H2",
          listeners=()),
        A("fin-app-01", "10.66.20.31", "Finance", "m.ferreira", "high", "app", "server", "Debian", "12",
          listeners=(22, 8443), packages={"openssl": "3.0.2"}),
        A("fin-db-01", "10.66.30.31", "Finance", "m.ferreira", "critical", "db", "database", "PostgreSQL-sim", "16",
          listeners=(5432,), remote_admin=False),
        A("hr-ws-01", "10.66.10.41", "HR", "l.mbeki", "medium", "user", "workstation", "Windows", "11-23H2", listeners=()),
        A("hr-app-01", "10.66.20.41", "HR", "l.mbeki", "high", "app", "server", "Debian", "12", listeners=(22, 8443),
          config="v7"),
        A("hr-db-01", "10.66.30.41", "HR", "l.mbeki", "critical", "db", "database", "PostgreSQL-sim", "16",
          listeners=(5432,), remote_admin=False),
        A("ops-ws-01", "10.66.10.51", "Operations", None, "low", "user", "workstation", "Ubuntu", "22.04"),
        A("ops-mon-01", "10.66.40.51", "Operations", "t.nakamura", "high", "mgmt", "server", "Debian", "12",
          listeners=(22, 9090, 3000)),
        A("ops-backup-01", "10.66.40.52", "Operations", "t.nakamura", "high", "mgmt", "server", "Debian", "12"),
        A("ops-sensor-01", "10.66.40.53", "Operations", "t.nakamura", "medium", "mgmt", "server", "Debian", "12"),
        A("api-gw-01", "10.66.20.51", "Engineering", "e.vance", "critical", "app", "app", "Debian", "12",
          listeners=(22, 443)),
        A("idp-01", "10.66.40.61", "IT-Security", "a.haddad", "critical", "mgmt", "server", "Debian", "12",
          listeners=(22, 8443)),
        A("demo-app-live", "127.0.0.1", "Engineering", "e.vance", "high", "app", "app", "host-process", "py3.12",
          classification="live_local", listeners=(), agent=False, remote_admin=False),
        A("sf-labfs-live", "127.0.0.1", "IT-Security", "a.haddad", "medium", "app", "server", "host-filesystem",
          "n/a", classification="live_local", listeners=(), agent=False, remote_admin=False,
          files={"secrets.conf": "0600", "app.conf": "0640"}),
    ]
    a = {x["hostname"]: x for x in assets}
    a["eng-build-01"]["listeners"].append(6379)  # unapproved redis
    a["it-ws-01"]["local_admins"].append("eng_mallory")
    a["it-ws-01"]["approved_local_admins"] = ["it_admin", "helpdesk_sam"]
    a["hr-app-01"]["approved_config_version"] = "v6"
    for host in ("fin-ws-01", "hr-ws-01", "it-ws-01"):
        a[host]["remote_admin"]["source_zone"] = "mgmt"

    clock = parse(SIM_EPOCH)

    def ago(days: float) -> str:
        return iso(clock - timedelta(days=days))

    def ahead(days: float) -> str:
        return iso(clock + timedelta(days=days))

    groups = {"Engineering": ["eng-users"], "IT-Security": ["it-users"], "Finance": ["fin-users"],
              "HR": ["hr-users"], "Operations": ["ops-users"]}

    def ident(u, dept, kind="human", *, enabled=True, approved=True, owner=None, mfa=True, last=None,
              extra=(), sessions=1, offboarded=False, scopes=()):
        g = list(groups[dept]) + list(extra)
        return {"department": dept, "kind": kind, "enabled": enabled, "approved": approved,
                "owner": owner if owner is not None else (u if kind != "service" else None),
                "mfa": mfa, "last_login": last or ago(rng.randint(0, 10)), "groups": g,
                "sessions": sessions, "offboarded": offboarded, "scopes": list(scopes)}

    identities = {
        "e.vance": ident("e.vance", "Engineering"), "k.osei": ident("k.osei", "Engineering"),
        "eng_mallory": ident("eng_mallory", "Engineering", extra=["domain-admins"]),
        "r.ndlovu": ident("r.ndlovu", "IT-Security"),
        "it_admin": ident("it_admin", "IT-Security", "admin", extra=["domain-admins"]),
        "sec_admin": ident("sec_admin", "IT-Security", "admin", extra=["domain-admins"]),
        "it_root2": ident("it_root2", "IT-Security", "admin", mfa=False, extra=["domain-admins"]),
        "helpdesk_sam": ident("helpdesk_sam", "IT-Security"),
        "a.haddad": ident("a.haddad", "IT-Security"),
        "m.ferreira": ident("m.ferreira", "Finance"), "fin_dev": ident("fin_dev", "Finance"),
        "l.mbeki": ident("l.mbeki", "HR"),
        "hr_leaver": ident("hr_leaver", "HR", enabled=False, sessions=2, offboarded=True, last=ago(3)),
        "t.nakamura": ident("t.nakamura", "Operations"),
        "old_jdoe": ident("old_jdoe", "Operations", last=ago(140), sessions=0),
        "tmp_contractor": ident("tmp_contractor", "Engineering", approved=False, owner=""),
        "svc_backup": ident("svc_backup", "Operations", "service", owner="t.nakamura", mfa=False, sessions=0,
                            scopes=["backup:write"]),
        "svc_collector": ident("svc_collector", "IT-Security", "service", owner="r.ndlovu", mfa=False,
                               sessions=0, scopes=["events:write"]),
        "svc_report": ident("svc_report", "Finance", "service", owner="", mfa=False, sessions=0, scopes=["*"]),
    }
    grants = {
        "GR-001": {"username": "it_admin", "resource": "fw-core-01", "privileged": True, "approval_ref": "APR-100",
                   "expires": ahead(60)},
        "GR-002": {"username": "sec_admin", "resource": "sec-siem-01", "privileged": True, "approval_ref": "APR-101",
                   "expires": ahead(30)},
        "GR-003": {"username": "e.vance", "resource": "eng-git-01", "privileged": False, "approval_ref": None,
                   "expires": None},
        "GR-004": {"username": "fin_dev", "resource": "fin-db-01", "privileged": True, "approval_ref": None,
                   "expires": ago(5)},
        "GR-005": {"username": "hr_leaver", "resource": "hr-app-01", "privileged": False, "approval_ref": None,
                   "expires": None},
    }
    net_approved = [
        {"id": "R-010", "src": "user", "dst": "app", "port": 443, "action": "allow"},
        {"id": "R-011", "src": "user", "dst": "app", "port": 8443, "action": "allow"},
        {"id": "R-020", "src": "app", "dst": "db", "port": 5432, "action": "allow"},
        {"id": "R-030", "src": "mgmt", "dst": "*", "port": 22, "action": "allow"},
        {"id": "R-031", "src": "mgmt", "dst": "*", "port": 3389, "action": "allow"},
        {"id": "R-032", "src": "mgmt", "dst": "mgmt", "port": 443, "action": "allow"},
        {"id": "R-040", "src": "vpn", "dst": "app", "port": 443, "action": "allow"},
        {"id": "R-050", "src": "assessment", "dst": "app", "port": "*", "action": "allow"},
        {"id": "R-051", "src": "assessment", "dst": "db", "port": 5432, "action": "allow"},
        {"id": "R-060", "src": "app", "dst": "internet", "port": 443, "action": "allow"},
    ]
    net_running = copy.deepcopy(net_approved) + [
        {"id": "R-900", "src": "user", "dst": "db", "port": 5432, "action": "allow", "comment": "temp debug"}]
    state = {
        "schema": "sentinelforge.sim/1.0", "seed": seed, "clock": SIM_EPOCH,
        "assets": a,
        "identities": identities,
        "baselines": {"dept_groups": groups, "privileged_groups": ["domain-admins"],
                      "admin_members": ["it_admin", "sec_admin", "it_root2"], "dormant_days": 90},
        "grants": grants,
        "access_approvals": ["APR-100", "APR-101"],
        "network": {"zones": ZONES, "default": "deny", "approved_rules": net_approved,
                    "running_rules": net_running, "approved_rules_version": 4,
                    "api_clients": {"api-gw-01": ["fin-app-01", "hr-app-01", "eng-build-01"]},
                    "observed_api_clients": {"api-gw-01": ["fin-app-01", "hr-app-01", "eng-build-01"]},
                    "egress_observed": [{"src": "eng-build-01", "dst": "internet", "port": 443}]},
        "vpn": {"peers": {
            "VPN-001": {"identity": "e.vance", "allowed_ips": ["10.66.20.0/24"], "approved_scope": ["10.66.20.0/24"],
                        "expires": ahead(20), "revoked": False, "active": True},
            "VPN-002": {"identity": "k.osei", "allowed_ips": ["10.66.20.0/24", "10.66.30.0/24"],
                        "approved_scope": ["10.66.20.0/24"], "expires": ahead(20), "revoked": False, "active": True},
            "VPN-003": {"identity": "tmp_contractor", "allowed_ips": ["10.66.20.0/24"],
                        "approved_scope": ["10.66.20.0/24"], "expires": ago(2), "revoked": False, "active": True},
        }},
        "sensors": {"ops-sensor-01": {"type": "suricata-sim", "age_min": 3}, "ops-sensor-01/zeek": {"type": "zeek-sim", "age_min": 4}},
        "secrets": {
            "SEC-DBCRED": {"owner": "m.ferreira", "path": "kv/fin/db", "accessors": ["fin-app-01"],
                           "approved_accessors": ["fin-app-01"], "rotation_due": ago(9), "version": 3,
                           "consumers": ["fin-app-01"], "consumer_versions": {"fin-app-01": 3}},
            "SEC-APIKEY": {"owner": "e.vance", "path": "kv/eng/api", "accessors": ["api-gw-01", "eng-build-01"],
                           "approved_accessors": ["api-gw-01"], "rotation_due": ahead(40), "version": 1,
                           "consumers": ["api-gw-01"], "consumer_versions": {"api-gw-01": 1}},
            "SEC-HRSMTP": {"owner": "l.mbeki", "path": "kv/hr/smtp", "accessors": ["hr-app-01"],
                           "approved_accessors": ["hr-app-01"], "rotation_due": ahead(70), "version": 2,
                           "consumers": ["hr-app-01"], "consumer_versions": {"hr-app-01": 2}},
        },
        "certs": {
            "CERT-API": {"cn": "api-gw-01.lab.internal", "asset": "api-gw-01", "not_after": ahead(6),
                         "revoked": False, "obsolete": False, "chain_valid": True, "serial": "1001"},
            "CERT-IDP": {"cn": "idp-01.lab.internal", "asset": "idp-01", "not_after": ahead(200),
                         "revoked": False, "obsolete": False, "chain_valid": True, "serial": "1002"},
            "CERT-OLD": {"cn": "legacy.lab.internal", "asset": "hr-app-01", "not_after": ahead(90),
                         "revoked": True, "obsolete": True, "chain_valid": False, "serial": "0999",
                         "in_registry_flagged": True},
        },
        "dlp": {"canaries": [
            {"id": "CAN-01", "location": "share://finance/public/q3.xlsx", "authorized": False},
            {"id": "CAN-02", "location": "share://hr/restricted/roster.csv", "authorized": True}],
            "detections": []},
        "app_profiles": {
            "api-gw-01": {"auth_required": True, "dept_isolation": True, "admin_requires_role": True,
                          "input_validation": True, "event_forwarding": True,
                          "dependencies": {"requests": "2.32.3"}, "dependency_findings_tracked": True},
        },
        "idp": {"disabled_blocks_new_sessions": True, "admin_change_audit": True},
        "backup_retention_hours": 24,
        "evidence_freshness_hours": 24,
        "connectors": {"edr-sim": {"available": True, "fail_next": 0},
                       "scanner-sim": {"available": True, "fail_next": 0},
                       "idp-sim": {"available": True, "fail_next": 0}},
        "events_log": [],
    }
    # convert relative ages into absolute timestamps so that advancing the clock ages them
    for asset in a.values():
        age = asset["agent"].pop("heartbeat_age_min")
        asset["agent"]["last_heartbeat"] = iso(clock - timedelta(minutes=age)) if age is not None else None
        asset.pop("last_assessment_age_h", None)
    for sensor in state["sensors"].values():
        sensor["last_seen"] = iso(clock - timedelta(minutes=sensor.pop("age_min")))
    return state


def state_digest(state: dict) -> str:
    return hashlib.sha256(json.dumps(state, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def get_path(state: dict, path: list) -> Any:
    cur: Any = state
    for p in path:
        cur = cur[p]
    return copy.deepcopy(cur)


def set_path(state: dict, path: list, value: Any) -> None:
    cur: Any = state
    for p in path[:-1]:
        cur = cur[p]
    cur[path[-1]] = copy.deepcopy(value)


def advance_clock(state: dict, *, hours: float = 0, days: float = 0) -> str:
    state["clock"] = iso(parse(state["clock"]) + timedelta(hours=hours, days=days))
    return state["clock"]
