"""The 18 remediation workflow definitions.

Each workflow declares scope, impact, prerequisites, steps (planned against the current
environment), the controls used for independent verification, and its rollback strategy.
Steps are data; the engine applies and (where reversible) inverts them.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import timedelta
from collections.abc import Callable

from ..timeutil import iso


class PlanError(ValueError):
    pass


def S(path, value, desc, connector=None):
    return {"op": "set", "path": list(path), "value": value, "desc": desc, "connector": connector}


def L(action, args, desc):
    return {"op": "live", "action": action, "args": args, "desc": desc}


def D(action, args, desc):
    return {"op": "db", "action": action, "args": args, "desc": desc}


@dataclass
class WF:
    id: str
    title: str
    target_prefix: tuple
    risk: str
    reversible: bool
    scope: str
    impact: str
    rollback: str
    build: Callable
    verify: Callable  # (target) -> list[(control_id, target_id)]
    timeout_s: int = 60
    preapproved: bool = False
    params_schema: dict = field(default_factory=dict)
    postcheck: Callable | None = None  # (fresh_state, target) -> list[str] failures


def pc_secret_consumers(state, target):
    s = state["secrets"][target.split(":", 1)[1]]
    bad = {c: v for c, v in s["consumer_versions"].items() if v != s["version"]}
    return [f"consumers not on active version {s['version']}: {bad}"] if bad else []


def _key(target):
    return target.split(":", 1)[1]


def _asset(ctx, target):
    h = _key(target)
    a = ctx.state["assets"].get(h)
    if a is None:
        raise PlanError(f"unknown asset {h}")
    return h, a


def _ident(ctx, target):
    u = _key(target)
    i = ctx.state["identities"].get(u)
    if i is None:
        raise PlanError(f"unknown identity {u}")
    return u, i


# 1
def b_owner(ctx, target, p):
    h, a = _asset(ctx, target)
    owner = p.get("owner")
    if not owner or owner not in ctx.state["identities"] or not ctx.state["identities"][owner]["enabled"]:
        raise PlanError("owner must be an enabled identity")
    return [S(["assets", h, "owner"], owner, f"set environment owner of {h} to {owner}"),
            D("asset_owner", {"hostname": h, "owner": owner}, f"set inventory owner of {h} to {owner}")]


# 2
def b_disable(ctx, target, p):
    u, i = _ident(ctx, target)
    if not i["enabled"]:
        raise PlanError("identity already disabled")
    if i["kind"] == "admin" and p.get("allow_admin") is not True:
        raise PlanError("disabling an administrator requires allow_admin=true")
    return [S(["identities", u, "enabled"], False, f"disable {u}", "idp-sim"),
            S(["identities", u, "sessions"], 0, f"terminate {i['sessions']} session(s) of {u}", "idp-sim")]


# 3
def b_priv(ctx, target, p):
    if target.startswith("asset:"):
        h, a = _asset(ctx, target)
        member = p.get("member")
        if member not in a["local_admins"] or member in a["approved_local_admins"]:
            raise PlanError("member is not an unapproved local administrator")
        return [S(["assets", h, "local_admins"], [m for m in a["local_admins"] if m != member],
                  f"remove {member} from local administrators on {h}", "edr-sim")]
    u, i = _ident(ctx, target)
    group = p.get("group")
    if group not in i["groups"]:
        raise PlanError(f"{u} is not a member of {group}")
    if group in ctx.state["baselines"]["dept_groups"][i["department"]]:
        raise PlanError("group is part of the department baseline")
    return [S(["identities", u, "groups"], [g for g in i["groups"] if g != group], f"remove {u} from {group}", "idp-sim")]


# 4
def b_revoke(ctx, target, p):
    if not p.get("incident_id"):
        raise PlanError("revocation requires an approved incident reference (incident_id)")
    if target.startswith("grant:"):
        gid = _key(target)
        if gid not in ctx.state["grants"]:
            raise PlanError("unknown grant")
        grants = {k: v for k, v in ctx.state["grants"].items() if k != gid}
        return [S(["grants"], grants, f"revoke grant {gid}", "idp-sim")]
    u, i = _ident(ctx, target)
    grants = {k: v for k, v in ctx.state["grants"].items() if v["username"] != u}
    return [S(["identities", u, "sessions"], 0, f"revoke all sessions for {u}", "idp-sim"),
            S(["identities", u, "enabled"], False, f"disable {u} pending credential replacement", "idp-sim"),
            S(["grants"], grants, f"revoke {len(ctx.state['grants']) - len(grants)} grant(s) held by {u}", "idp-sim")]


# 5
def b_vpn(ctx, target, p):
    pid = _key(target)
    peer = ctx.state["vpn"]["peers"].get(pid)
    if peer is None:
        raise PlanError("unknown peer")
    from ..timeutil import parse
    expired = parse(peer["expires"]) <= ctx.now
    steps = []
    if expired or p.get("revoke"):
        steps += [S(["vpn", "peers", pid, "active"], False, f"remove peer {pid} from gateway"),
                  S(["vpn", "peers", pid, "revoked"], True, f"mark {pid} revoked")]
    elif peer["allowed_ips"] != peer["approved_scope"]:
        steps.append(S(["vpn", "peers", pid, "allowed_ips"], peer["approved_scope"], f"narrow {pid} AllowedIPs to approved scope"))
    if not steps:
        raise PlanError("peer already compliant")
    return steps


# 6
def b_fw(ctx, target, p):
    if target != "env:network":
        raise PlanError("target must be env:network")
    if ctx.state["network"]["running_rules"] == ctx.state["network"]["approved_rules"]:
        raise PlanError("no drift to restore")
    return [S(["network", "running_rules"], ctx.state["network"]["approved_rules"],
              f"restore approved ruleset v{ctx.state['network']['approved_rules_version']}")]


# 7 / 8
def b_quarantine(ctx, target, p):
    h, a = _asset(ctx, target)
    if a["asset_type"] not in ("workstation", "server"):
        raise PlanError("quarantine supported for workstations and servers")
    if a["quarantined"]:
        raise PlanError("already quarantined")
    return [S(["assets", h, "quarantined"], True, f"isolate {h} (deny all except mgmt)", "edr-sim"),
            S(["assets", h, "mgmt_access"], True, "preserve mgmt-zone SSH/RDP path", "edr-sim")]


def b_release(ctx, target, p):
    h, a = _asset(ctx, target)
    if not a["quarantined"]:
        raise PlanError("asset not quarantined")
    from ..timeutil import parse
    hb = parse(a["agent"].get("last_heartbeat"))
    if not a["agent"]["running"] or hb is None or (ctx.now - hb) > timedelta(minutes=60):
        raise PlanError("release prerequisite failed: agent heartbeat must be current")
    return [S(["assets", h, "quarantined"], False, f"release {h} from quarantine", "edr-sim")]


# 9
def b_agent(ctx, target, p):
    h, a = _asset(ctx, target)
    if not a["agent"]["installed"]:
        raise PlanError("agent not installed; requires provisioning workflow")
    return [S(["assets", h, "agent", "running"], True, f"restart monitoring agent on {h}", "edr-sim"),
            S(["assets", h, "agent", "last_heartbeat"], iso(ctx.now), "record fresh heartbeat", "edr-sim")]


# 10
def b_pkg(ctx, target, p):
    h, a = _asset(ctx, target)
    pkg = p.get("package")
    base = ctx.params["package_baseline"].get(pkg)
    if base is None or pkg not in a["packages"]:
        raise PlanError("package not in baseline or not installed")
    if a["environment"] != "lab":
        raise PlanError("package changes limited to lab assets")
    return [S(["assets", h, "packages", pkg], base, f"upgrade {pkg} {a['packages'][pkg]} -> {base} on {h}", "edr-sim")]


# 11
def b_listener(ctx, target, p):
    h, a = _asset(ctx, target)
    port = p.get("port")
    if port not in a["listeners"] or port in a["approved_listeners"]:
        raise PlanError("port is not an unapproved listener")
    return [S(["assets", h, "listeners"], [x for x in a["listeners"] if x != port], f"stop service on port {port} of {h}", "edr-sim")]


# 12
def b_perms(ctx, target, p):
    h, a = _asset(ctx, target)
    if a["classification"] == "live_local":
        steps = [L("chmod", {"file": f, "mode": m}, f"chmod {m} lab-fs/{f}") for f, m in a["approved_files"].items()
                 if ctx.live.labfs.mode(f) != m]
    else:
        steps = [S(["assets", h, "files", f], m, f"chmod {m} {f}", "edr-sim") for f, m in a["approved_files"].items()
                 if a["files"].get(f) != m]
    if not steps:
        raise PlanError("permissions already match policy")
    return steps


# 13
def b_secret(ctx, target, p):
    sid = _key(target)
    s = ctx.state["secrets"].get(sid)
    if s is None:
        raise PlanError("unknown secret")
    nv = s["version"] + 1
    steps = [L("secret_rotate", {"secret": sid, "version": nv}, f"generate version {nv} in vault simulator"),
             S(["secrets", sid, "version"], nv, f"activate version {nv}"),
             S(["secrets", sid, "consumer_versions"], {c: nv for c in s["consumers"]}, "update dependent consumers"),
             S(["secrets", sid, "rotation_due"], iso(ctx.now + timedelta(days=90)), "set next rotation due date")]
    if p.get("restrict_access", True) and set(s["accessors"]) != set(s["approved_accessors"]):
        steps.append(S(["secrets", sid, "accessors"], s["approved_accessors"], "restrict policy to approved accessors"))
    return steps


# 14
def b_cert(ctx, target, p):
    cid = _key(target)
    if cid == "LIVE-demo-app":
        return [L("cert_renew", {"name": "demo-app", "cn": "demo-app.lab.internal", "days": 90},
                  "issue 90-day certificate from lab root via OpenSSL")]
    c = ctx.state["certs"].get(cid)
    if c is None or c.get("revoked"):
        raise PlanError("unknown or revoked certificate")
    return [S(["certs", cid, "not_after"], iso(ctx.now + timedelta(days=90)), f"renew {c['cn']} for 90 days"),
            S(["certs", cid, "serial"], str(int(c["serial"]) + 1000), "record new serial")]


# 15
def b_config(ctx, target, p):
    h, a = _asset(ctx, target)
    if a["config_version"] == a["approved_config_version"]:
        raise PlanError("no configuration drift")
    return [S(["assets", h, "config_version"], a["approved_config_version"],
              f"restore {h} configuration {a['config_version']} -> {a['approved_config_version']}", "edr-sim")]


# 16
def b_ticket(ctx, target, p):
    fid = int(_key(target))
    if not p.get("owner"):
        raise PlanError("remediation owner required")
    return [D("finding_ticket", {"finding_id": fid, "owner": p["owner"]}, f"open remediation ticket for finding {fid}"),
            D("finding_proof_of_fix", {"finding_id": fid}, "close only if independent proof-of-fix passes")]


# 17
def b_restore(ctx, target, p):
    snaps = ctx.live.backup.list()
    if not snaps:
        raise PlanError("no backup snapshot available")
    sid = p.get("snapshot") or snaps[-1]["id"]
    return [L("backup_restore", {"snapshot": sid}, f"restore {sid} into isolated destination and verify")]


# 18
def b_exceptions(ctx, target, p):
    return [D("exceptions_reevaluate", {}, "expire lapsed exceptions; escalate overdue findings")]


def _same(cids):
    return lambda t: [(c, t) for c in cids]


WORKFLOWS: dict[str, WF] = {w.id: w for w in [
    WF("WF-01", "Reconcile unowned asset with approved owner", ("asset:",), "low", True,
       "single inventory record", "ownership metadata only", "restore previous owner value", b_owner, _same(["INV-01"])),
    WF("WF-02", "Disable unauthorized or dormant identity", ("identity:",), "medium", True,
       "one lab identity", "user loses access; sessions terminated", "re-enable identity (sessions are not restored)",
       b_disable, lambda t: [("IAM-01", t), ("IAM-06", t), ("IAM-02", t)]),
    WF("WF-03", "Remove unauthorized privileged membership", ("identity:", "asset:"), "medium", True,
       "one membership", "member loses privileged rights", "re-add membership", b_priv,
       lambda t: [("IAM-04", t), ("IAM-08", "env:idp")] if t.startswith("identity:") else [("END-06", t)]),
    WF("WF-04", "Revoke sessions and grants for compromised identity", ("identity:", "grant:"), "high", False,
       "one identity or grant", "immediate loss of access; requires replacement credentials",
       "irreversible: escalate; issue replacement credentials via approved request", b_revoke,
       lambda t: [("IAM-05", t)] if t.startswith("grant:") else [("IAM-09", t), ("IAM-02", t)]),
    WF("WF-05", "Remove expired or out-of-scope VPN peer", ("vpn:",), "medium", True,
       "one peer", "peer loses tunnel access", "restore previous peer configuration", b_vpn,
       lambda t: [("NET-07", t), ("NET-06", t)]),
    WF("WF-06", "Restore approved firewall policy", ("env:network",), "high", True,
       "lab zone ruleset only (never host firewall)", "removes unapproved paths", "re-apply previous running ruleset",
       b_fw, lambda t: [("NET-01", t), ("NET-03", t), ("NET-08", t)]),
    WF("WF-07", "Quarantine endpoint preserving management access", ("asset:",), "high", True,
       "one endpoint", "endpoint isolated except mgmt", "release quarantine", b_quarantine, _same(["END-10"])),
    WF("WF-08", "Release endpoint from quarantine after validation", ("asset:",), "medium", True,
       "one endpoint", "network access restored", "re-quarantine", b_release, _same(["END-10", "END-02"])),
    WF("WF-09", "Restore stopped monitoring agent", ("asset:",), "low", True,
       "one agent", "none (monitoring restored)", "stop agent (restore prior state)", b_agent, _same(["END-02"]),
       preapproved=True),
    WF("WF-10", "Remediate outdated package", ("asset:",), "medium", True,
       "one package on a lab asset", "service restart", "downgrade to previous version", b_pkg, _same(["END-03"])),
    WF("WF-11", "Close unapproved network listener", ("asset:",), "medium", True,
       "one port", "service on port stops", "restart previous listener", b_listener, _same(["END-04"])),
    WF("WF-12", "Restore approved file permissions", ("asset:",), "low", True,
       "designated lab files", "none expected", "restore previous modes", b_perms, _same(["END-08"])),
    WF("WF-13", "Rotate lab service secret with consumer verification", ("secret:",), "high", False,
       "one secret and its consumers", "consumers reload credentials",
       "irreversible: previous value is retired; failures escalate", b_secret, _same(["SEC-03", "SEC-02"]),
       postcheck=pc_secret_consumers),
    WF("WF-14", "Renew expiring certificate and verify trust", ("cert:",), "medium", True,
       "one certificate", "service reload", "re-install previous certificate", b_cert, _same(["SEC-05", "SEC-06"])),
    WF("WF-15", "Restore versioned application configuration", ("asset:",), "medium", True,
       "one service configuration", "service reload", "re-apply previous configuration version", b_config,
       _same(["OPS-05"])),
    WF("WF-16", "Remediation ticket with proof-of-fix closure", ("finding:",), "low", True,
       "one finding", "tracking only", "reopen ticket state", b_ticket, lambda t: [], preapproved=False),
    WF("WF-17", "Restore dataset from verified backup to isolated location", ("env:backup",), "medium", True,
       "isolated restore directory only", "none on production data", "delete isolated restore directory", b_restore,
       _same(["OPS-02"])),
    WF("WF-18", "Re-evaluate expired exceptions and escalate", ("env:findings",), "low", True,
       "exception register and finding escalation flags", "notifications only", "restore previous flags",
       b_exceptions, lambda t: [("VUL-05", "env:findings")], preapproved=True),
]}
