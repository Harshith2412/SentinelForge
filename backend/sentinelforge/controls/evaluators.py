"""Control evaluators. Each returns a Result computed from observations; missing data -> UNKNOWN."""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any
from collections.abc import Callable

from sqlalchemy import func, select

from ..models import (Approval, Evidence, Finding, Job, JobStep, PolicyException, RemediationPlan,
                      RollbackRecord)
from ..timeutil import parse, utcnow

SIM, LIVE = "SIMULATED", "LIVE_LOCAL"


@dataclass
class Result:
    status: str
    reason: str
    observed: dict = field(default_factory=dict)
    source: str = SIM
    observed_at: Any = None


def P(reason, **obs):
    return Result("pass", reason, obs)


def F(reason, **obs):
    return Result("fail", reason, obs)


def U(reason, **obs):
    return Result("unknown", reason, obs)


def NA(reason="not applicable to this target"):
    return Result("not_applicable", reason)


def _ver(v: str) -> tuple:
    out = []
    for part in str(v).replace("-", ".").split("."):
        out.append(int(part) if part.isdigit() else 0)
    return tuple(out)


REGISTRY: dict[str, Callable] = {}


def control(cid):
    def deco(fn):
        REGISTRY[cid] = fn
        return fn
    return deco


def _privileged(ctx, ident) -> bool:
    return ident["kind"] == "admin" or bool(set(ident["groups"]) & set(ctx.state["baselines"]["privileged_groups"]))


# ---------------- inventory ----------------
@control("INV-01")
def inv01(ctx, tid, a):
    inv = ctx.inventory.get(a["hostname"])
    owner = inv.owner if inv is not None else a.get("owner")
    if not owner:
        return F("asset has no accountable owner", owner=owner)
    known = owner in ctx.state["identities"] and ctx.state["identities"][owner]["enabled"]
    return P("owner is an enabled identity", owner=owner) if known else F("owner is not an enabled identity", owner=owner)


@control("INV-02")
def inv02(ctx, tid, _):
    by_host, by_ext, stale = {}, {}, []
    for h, inv in ctx.inventory.items():
        by_ext.setdefault(inv.external_id, []).append(h)
        if inv.ip and inv.ip != "127.0.0.1":
            by_host.setdefault(inv.ip, []).append(h)
        if ctx.now - inv.last_seen > timedelta(days=7) and inv.classification == "simulated":
            stale.append(h)
    dup = {k: v for k, v in {**by_host, **by_ext}.items() if len(v) > 1}
    if not ctx.inventory:
        return U("inventory empty")
    if dup or stale:
        return F("duplicate or stale inventory records", duplicates=dup, stale=stale)
    return P("no duplicates or stale records", records=len(ctx.inventory))


# ---------------- identity ----------------
@control("IAM-01")
def iam01(ctx, tid, i):
    if i["kind"] == "service":
        return NA("service identities evaluated by IAM-07")
    if not i["enabled"]:
        return NA("identity disabled")
    if i.get("approved") and i.get("owner"):
        return P("identity approved with owner", owner=i["owner"])
    return F("enabled identity lacks approval or owner", approved=i.get("approved"), owner=i.get("owner"))


@control("IAM-02")
def iam02(ctx, tid, i):
    if i["enabled"]:
        return NA("identity enabled")
    policy = ctx.state["idp"].get("disabled_blocks_new_sessions")
    if policy is None:
        return U("IdP session policy not observable")
    if i["sessions"] > 0 or not policy:
        return F("disabled identity still holds sessions or policy permits new sessions",
                 sessions=i["sessions"], policy=policy)
    return P("disabled identity has no sessions and policy blocks new ones", sessions=0)


@control("IAM-03")
def iam03(ctx, tid, i):
    if not _privileged(ctx, i):
        return NA("not privileged")
    if i.get("mfa") is None:
        return U("MFA state unknown")
    return P("MFA enforced", mfa=True) if i["mfa"] else F("privileged account without MFA", mfa=False)


@control("IAM-04")
def iam04(ctx, tid, i):
    if i["kind"] == "service":
        return NA()
    base = set(ctx.state["baselines"]["dept_groups"][i["department"]])
    priv = set(ctx.state["baselines"]["privileged_groups"])
    admins = set(ctx.state["baselines"]["admin_members"])
    groups = set(i["groups"])
    extra = groups - base - (priv if tid.split(":", 1)[1] in admins else set())
    missing = base - groups
    if extra or missing:
        return F("group membership deviates from department baseline", extra=sorted(extra), missing=sorted(missing))
    return P("membership matches baseline", groups=sorted(groups))


@control("IAM-05")
def iam05(ctx, tid, g):
    if not g["privileged"]:
        return NA("non-privileged grant")
    approved = g.get("approval_ref") in ctx.state["access_approvals"]
    exp = parse(g.get("expires"))
    if exp is None:
        return F("privileged grant without expiry", approval_ref=g.get("approval_ref"))
    if approved and exp > ctx.now:
        return P("approved and unexpired", approval_ref=g["approval_ref"], expires=g["expires"])
    return F("privileged grant unapproved or expired", approval_ref=g.get("approval_ref"), expires=g["expires"])


@control("IAM-06")
def iam06(ctx, tid, i):
    if not i["enabled"] or i["kind"] == "service":
        return NA()
    last = parse(i.get("last_login"))
    if last is None:
        return U("no last-login observation")
    days = (ctx.now - last).days
    limit = ctx.params["dormant_days"]
    return F(f"dormant for {days} days (> {limit})", days=days) if days > limit else P("recent activity", days=days)


@control("IAM-07")
def iam07(ctx, tid, i):
    if i["kind"] != "service":
        return NA()
    issues = []
    if not i.get("owner"):
        issues.append("no owner")
    if "*" in i.get("scopes", []) or not i.get("scopes"):
        issues.append("unscoped access")
    return F("service identity hygiene issues: " + ", ".join(issues), scopes=i.get("scopes")) if issues \
        else P("owned and scoped", owner=i["owner"], scopes=i["scopes"])


@control("IAM-08")
def iam08(ctx, tid, _):
    priv = set(ctx.state["baselines"]["privileged_groups"])
    allowed = set(ctx.state["baselines"]["admin_members"])
    members = sorted(u for u, i in ctx.state["identities"].items() if set(i["groups"]) & priv)
    bad = [m for m in members if m not in allowed]
    return F("unauthorized administrator membership", unauthorized=bad, members=members) if bad \
        else P("administrator membership matches approved list", members=members)


@control("IAM-09")
def iam09(ctx, tid, i):
    if not i.get("offboarded"):
        return NA("not offboarded")
    user = tid.split(":", 1)[1]
    grants = [gid for gid, g in ctx.state["grants"].items() if g["username"] == user]
    if i["enabled"] or i["sessions"] or grants:
        return F("offboarding incomplete", enabled=i["enabled"], sessions=i["sessions"], grants=grants)
    return P("no sessions or grants remain")


@control("IAM-10")
def iam10(ctx, tid, _):
    from ..audit import verify_chain
    cfg = ctx.state["idp"].get("admin_change_audit")
    chain = verify_chain(ctx.db)
    if cfg is None:
        return U("IdP audit configuration not observable")
    if cfg and chain["ok"]:
        return P("IdP admin audit enabled; platform audit chain verifies", chain_entries=chain["entries"])
    return F("admin auditing disabled or audit chain broken", idp_audit=cfg, chain=chain)


# ---------------- network ----------------
def _rules(ctx):
    return ctx.state["network"]["running_rules"]


def _canon(rules):
    return sorted((r["src"], r["dst"], str(r["port"]), r["action"]) for r in rules)


@control("NET-01")
def net01(ctx, tid, _):
    bad = [r["id"] for r in _rules(ctx) if r["action"] == "allow" and r["src"] == "user" and r["dst"] in ("db", "*")]
    return F("allow rule between user and database zones", rules=bad) if bad else P("user->db denied by default")


@control("NET-02")
def net02(ctx, tid, _):
    ports = set(ctx.params["admin_ports"])
    bad = [r["id"] for r in _rules(ctx) if r["action"] == "allow" and r["port"] in ports and r["src"] != "mgmt"]
    bad += [r["id"] for r in _rules(ctx) if r["action"] == "allow" and r["dst"] == "mgmt" and r["src"] != "mgmt"]
    return F("management access permitted outside admin zone", rules=sorted(set(bad))) if bad \
        else P("management ports reachable only from mgmt")


@control("NET-03")
def net03(ctx, tid, _):
    approved = {(r["src"], r["dst"], str(r["port"]), r["action"]) for r in ctx.state["network"]["approved_rules"]}
    extra = [r["id"] for r in _rules(ctx) if r["action"] == "allow" and
             (r["src"], r["dst"], str(r["port"]), r["action"]) not in approved]
    if ctx.state["network"].get("default") != "deny":
        return F("default policy is not deny", default=ctx.state["network"].get("default"))
    return F("unapproved allow paths present", rules=extra) if extra else P("only approved inbound paths allowed")


@control("NET-04")
def net04(ctx, tid, _):
    zone_of = {h: a["zone"] for h, a in ctx.state["assets"].items()}
    allowed = {(r["src"], r["dst"], str(r["port"])) for r in _rules(ctx) if r["action"] == "allow"}
    bad = [f for f in ctx.state["network"].get("egress_observed", [])
           if (zone_of.get(f["src"], "?"), f["dst"], str(f["port"])) not in allowed]
    return F("unauthorized outbound flow observed", flows=bad) if bad else \
        P("all observed egress matches policy", flows=len(ctx.state["network"].get("egress_observed", [])))


@control("NET-05")
def net05(ctx, tid, a):
    h = a["hostname"]
    approved = ctx.state["network"]["api_clients"].get(h)
    if approved is None:
        return NA("asset exposes no registered internal API")
    observed = ctx.state["network"]["observed_api_clients"].get(h)
    if observed is None:
        return U("no client observations")
    bad = sorted(set(observed) - set(approved))
    return F("unapproved API clients observed", clients=bad) if bad else P("only approved clients", clients=observed)


def _within(nets, scope):
    try:
        sc = [ipaddress.ip_network(s) for s in scope]
        return all(any(ipaddress.ip_network(n).subnet_of(s) for s in sc) for n in nets)
    except ValueError:
        return False


@control("NET-06")
def net06(ctx, tid, p):
    if p["revoked"]:
        return NA("peer revoked")
    return P("peer scope within approved scope", allowed_ips=p["allowed_ips"]) if _within(p["allowed_ips"], p["approved_scope"]) \
        else F("peer allowed_ips exceed approved scope", allowed_ips=p["allowed_ips"], approved=p["approved_scope"])


@control("NET-07")
def net07(ctx, tid, p):
    expired = parse(p["expires"]) <= ctx.now
    if not (expired or p["revoked"]):
        return NA("peer valid")
    return F("expired/revoked peer still active", expires=p["expires"], revoked=p["revoked"]) if p["active"] \
        else P("expired/revoked peer has no access", expires=p["expires"], revoked=p["revoked"])


@control("NET-08")
def net08(ctx, tid, _):
    a, r = _canon(ctx.state["network"]["approved_rules"]), _canon(_rules(ctx))
    if a == r:
        return P("running ruleset equals approved version", version=ctx.state["network"]["approved_rules_version"])
    return F("ruleset drift", added=[x for x in r if x not in a], removed=[x for x in a if x not in r])


@control("NET-09")
def net09(ctx, tid, _):
    bad = [r["id"] for r in _rules(ctx) if r["action"] == "allow" and
           ((r["src"] == "assessment" and r["dst"] in ("mgmt", "*")) or (r["src"] in ("*",) and r["dst"] == "mgmt"))]
    return F("assessment zone can reach management", rules=bad) if bad else P("assessment zone isolated from mgmt")


@control("NET-10")
def net10(ctx, tid, s):
    last = parse(s.get("last_seen"))
    if last is None:
        return U("sensor never reported")
    age = (ctx.now - last).total_seconds() / 60
    lim = ctx.params["sensor_max_minutes"]
    return P(f"sensor reported {age:.0f} min ago", age_min=round(age)) if age <= lim \
        else F(f"sensor silent for {age:.0f} min (> {lim})", age_min=round(age))


# ---------------- endpoint ----------------
@control("END-01")
def end01(ctx, tid, a):
    if not a.get("os") or not a.get("os_version"):
        return U("OS not inventoried")
    ok = a["os_version"] in ctx.params["supported_os"].get(a["os"], [])
    return P("supported OS", os=a["os"], version=a["os_version"]) if ok \
        else F("unsupported or unknown OS version", os=a["os"], version=a["os_version"])


@control("END-02")
def end02(ctx, tid, a):
    if not a["agent"]["installed"]:
        return F("monitoring agent not installed")
    hb = parse(a["agent"].get("last_heartbeat"))
    if hb is None:
        return U("no heartbeat observation")
    age = (ctx.now - hb).total_seconds() / 60
    lim = ctx.params["heartbeat_max_minutes"]
    return P(f"heartbeat {age:.0f} min old", age_min=round(age)) if age <= lim and a["agent"]["running"] \
        else F(f"heartbeat stale ({age:.0f} min) or agent stopped", age_min=round(age), running=a["agent"]["running"])


@control("END-03")
def end03(ctx, tid, a):
    if a["classification"] == "live_local":
        return NA("package inventory not collected for live host-process assets")
    base = ctx.params["package_baseline"]
    pk = a.get("packages", {})
    issues = {p: pk.get(p) for p, v in base.items() if p not in pk or _ver(pk[p]) < _ver(v)}
    return F("required package missing or below baseline", packages=issues, baseline=base) if issues \
        else P("required packages at baseline", packages={p: pk[p] for p in base})


@control("END-04")
def end04(ctx, tid, a):
    extra = sorted(set(a["listeners"]) - set(a["approved_listeners"]))
    return F("unapproved listening ports", ports=extra) if extra else P("listeners match baseline", ports=a["listeners"])


@control("END-05")
def end05(ctx, tid, a):
    ra = a.get("remote_admin")
    if not ra:
        return NA("no remote administration service")
    bad = [k for k in ("ssh_password_auth", "ssh_root_login") if ra.get(k)]
    if ra.get("source_zone") != "mgmt":
        bad.append("source_zone")
    return F("remote admin policy violations", violations=bad) if bad else P("remote admin restricted to mgmt with key auth")


@control("END-06")
def end06(ctx, tid, a):
    extra = sorted(set(a["local_admins"]) - set(a["approved_local_admins"]))
    return F("unapproved local administrators", extra=extra) if extra else P("local admins match baseline")


@control("END-07")
def end07(ctx, tid, a):
    v = a.get("audit_enabled")
    if v is None:
        return U("audit state unknown")
    return P("host auditing enabled") if v else F("host auditing disabled")


@control("END-08")
def end08(ctx, tid, a):
    if a["classification"] == "live_local":
        if a["hostname"] != "sf-labfs-live":
            return NA()
        observed = {f: ctx.live.labfs.mode(f) for f in a["approved_files"]}
        res_src = LIVE
    else:
        observed, res_src = a["files"], SIM
    if any(v is None for v in observed.values()):
        r = U("file not present", modes=observed)
    else:
        bad = {f: m for f, m in observed.items() if m != a["approved_files"].get(f)}
        r = F("file permissions deviate from policy", deviations=bad, expected=a["approved_files"]) if bad \
            else P("file permissions match policy", modes=observed)
    r.source = res_src
    return r


@control("END-09")
def end09(ctx, tid, a):
    if a["classification"] == "live_local":
        return NA()
    base = ctx.params["package_baseline"]
    behind = [p for p, v in base.items() if p in a["packages"] and _ver(a["packages"][p]) < _ver(v)]
    if not behind:
        return P("no critical updates outstanding")
    tracked = ctx.db.scalars(select(Finding).where(Finding.asset_id == f"asset:{a['hostname']}",
                                                   Finding.status != "closed", Finding.owner.is_not(None))).all()
    tracked_pk = {f.fix_check.get("package") for f in tracked if f.fix_check}
    untracked = [p for p in behind if p not in tracked_pk]
    return F("outdated packages without owned tracking finding", packages=untracked) if untracked \
        else P("outdated packages tracked by owned findings", packages=behind)


@control("END-10")
def end10(ctx, tid, a):
    if not a.get("quarantined"):
        return NA("not quarantined")
    return P("quarantined with management path preserved") if a.get("mgmt_access") \
        else F("quarantined asset lost approved management path")


# ---------------- vulnerability ----------------
@control("VUL-01")
def vul01(ctx, tid, a):
    fresh = ctx.now - timedelta(days=ctx.params["scan_freshness_days"])
    reports = ctx.db.scalars(select(Evidence).where(Evidence.kind == "scan_report")).all()
    covering = [e for e in reports if a["hostname"] in e.meta.get("assets", [])
                and parse(e.meta.get("observed_at")) and parse(e.meta["observed_at"]) >= fresh]
    return P("current assessment report present", reports=[e.relpath for e in covering]) if covering \
        else F("no assessment report within freshness window", window_days=ctx.params["scan_freshness_days"])


def _open(ctx):
    return ctx.db.scalars(select(Finding).where(Finding.status.in_(("open", "in_progress", "reopened")))).all()


@control("VUL-02")
def vul02(ctx, tid, a):
    from ..risk import latest_risk
    fs = [f for f in _open(ctx) if f.asset_id == tid]
    high = [f for f in fs if f.severity in ("high", "critical") or
            ((lr := latest_risk(ctx.db, f.id)) is not None and lr.priority in ("P1", "P2"))]
    if not high:
        return NA("no open high-risk findings")
    unowned = [f.id for f in high if not f.owner]
    return F("high-risk findings without owner", findings=unowned) if unowned else P("all high-risk findings owned")


@control("VUL-03")
def vul03(ctx, tid, _):
    rows = ctx.db.execute(select(Finding.asset_id, Finding.source_ref, func.count()).where(
        Finding.source_ref.is_not(None), Finding.status != "closed").group_by(
        Finding.asset_id, Finding.source_ref).having(func.count() > 1)).all()
    total = ctx.db.scalar(select(func.count()).select_from(Finding))
    if not total:
        return U("no findings ingested")
    return F("duplicate findings for same asset/source reference", groups=[list(r) for r in rows]) if rows \
        else P("no duplicate open findings", findings=total)


@control("VUL-04")
def vul04(ctx, tid, _):
    crit = [f for f in _open(ctx) if f.severity == "critical"]
    if not crit:
        return NA("no open critical findings")
    bad = [f.id for f in crit if f.due_at is None]
    return F("critical findings without SLA", findings=bad) if bad else P("critical findings have SLA", count=len(crit))


@control("VUL-05")
def vul05(ctx, tid, _):
    over = [f for f in _open(ctx) if f.due_at and f.due_at < ctx.now]
    if not over:
        return P("no overdue findings")
    bad = [f.id for f in over if not f.escalated]
    return F("overdue findings not escalated", findings=bad) if bad else P("overdue findings escalated", count=len(over))


@control("VUL-06")
def vul06(ctx, tid, _):
    closed = ctx.db.scalars(select(Finding).where(Finding.status == "closed")).all()
    if not closed:
        return NA("no closed findings")
    bad = [f.id for f in closed if not f.verification_ref]
    return F("findings closed without reassessment", findings=bad) if bad else P("closures independently verified", count=len(closed))


@control("VUL-07")
def vul07(ctx, tid, e: PolicyException):
    if e.status != "active":
        return NA("exception not active")
    issues = []
    if e.target_id in ("*", "") or e.target_id.endswith("*"):
        issues.append("unscoped target")
    if e.expires_at <= ctx.now:
        issues.append("expired")
    return F("exception invalid: " + ", ".join(issues), expires=str(e.expires_at)) if issues \
        else P("exception scoped and unexpired", expires=str(e.expires_at))


@control("VUL-08")
def vul08(ctx, tid, _):
    fs = [f for f in _open(ctx) if f.kev is not None or f.epss is not None or f.cvss is not None]
    if not fs:
        return NA("no findings with exploitation attributes")
    bad = [f.id for f in fs if any(getattr(f, k) is not None and k not in (f.attr_provenance or {})
                                   for k in ("kev", "epss", "cvss"))]
    return F("exploitation attributes lack provenance", findings=bad) if bad else P("attribute provenance recorded", count=len(fs))


# ---------------- secrets / certificates / data ----------------
@control("SEC-01")
def sec01(ctx, tid, s):
    return P("secret has owner", owner=s["owner"]) if s.get("owner") else F("secret has no owner")


@control("SEC-02")
def sec02(ctx, tid, s):
    extra = sorted(set(s["accessors"]) - set(s["approved_accessors"]))
    return F("secret readable by unapproved principals", extra=extra) if extra else P("accessors match approved list")


@control("SEC-03")
def sec03(ctx, tid, s):
    due = parse(s.get("rotation_due"))
    if due is None:
        return F("no rotation due date tracked")
    days = (due - ctx.now).days
    return P(f"rotation due in {days} days", due=s["rotation_due"]) if due > ctx.now \
        else F(f"rotation overdue by {-days} days", due=s["rotation_due"])


@control("SEC-04")
def sec04(ctx, tid, _):
    from ..evidence import scan_for_secrets
    hits = scan_for_secrets(ctx.settings)
    r = F("possible secret material in evidence", files=hits) if hits else P("no secret patterns in evidence store")
    r.source = LIVE
    return r


@control("SEC-05")
def sec05(ctx, tid, c):
    if c.get("live"):
        info = ctx.live.pki.inspect(c["name"]) if ctx.live.pki.available else {"present": False}
        if not info.get("present"):
            return Result("unknown", "live certificate not present", {}, LIVE)
        days = (parse(info["not_after"]) - utcnow()).days
        ok = days >= ctx.params["cert_min_days"]
        return Result("pass" if ok else "fail", f"{days} days remaining (policy >= {ctx.params['cert_min_days']})",
                      {"not_after": info["not_after"], "serial": info["serial"]}, LIVE)
    if c.get("revoked"):
        return NA("certificate revoked (see SEC-07)")
    days = (parse(c["not_after"]) - ctx.now).days
    return P(f"{days} days remaining", days=days) if days >= ctx.params["cert_min_days"] else \
        F(f"only {days} days remaining", days=days, not_after=c["not_after"])


@control("SEC-06")
def sec06(ctx, tid, c):
    if c.get("live"):
        info = ctx.live.pki.inspect(c["name"]) if ctx.live.pki.available else {"present": False}
        if not info.get("present"):
            return Result("unknown", "live certificate not present", {}, LIVE)
        return Result("pass" if info["chain_valid"] else "fail",
                      "openssl verify against lab root " + ("succeeded" if info["chain_valid"] else "failed"),
                      {"subject": info["subject"]}, LIVE)
    if c.get("revoked"):
        return NA("certificate revoked (see SEC-07)")
    return P("chain valid") if c["chain_valid"] else F("chain invalid")


@control("SEC-07")
def sec07(ctx, tid, _):
    bad = [cid for cid, c in ctx.state["certs"].items()
           if (c.get("revoked") or c.get("obsolete")) and not c.get("in_registry_flagged")]
    return F("revoked/obsolete certificates not flagged", certs=bad) if bad else P("registry flags all revoked/obsolete certificates")


@control("SEC-08")
def sec08(ctx, tid, _):
    from ..providers.labfs import SEED_SHARES
    planted = [p for p, c in SEED_SHARES.items() if "SFCANARY" in c]
    try:
        hits = ctx.live.labfs.scan_canaries()
    except OSError as e:
        return Result("unknown", f"canary scan failed: {e}", {}, LIVE)
    present = [p for p in planted if ctx.live.labfs.safe(p).exists()]
    if not present:
        return Result("unknown", "no canaries planted; detection capability untested", {}, LIVE)
    detected = {h["path"] for h in hits}
    missed = [p for p in present if p not in detected]
    unauthorized = [h["path"] for h in hits if not h["authorized"]]
    if missed:
        return Result("fail", "planted canary not detected", {"missed": missed}, LIVE)
    return Result("pass", "all planted canaries detected", {"unauthorized_exposures": unauthorized,
                                                           "detections": len(hits)}, LIVE)


# ---------------- application ----------------
def _app(ctx, a, key):
    if a["classification"] == "live_local":
        probe = ctx.live.demo_probe(ctx) if ctx.live.demo_probe else None
        if probe is None:
            return Result("unknown", "live demo app not reachable", {}, LIVE)
        ok = probe.get(key)
        if ok is None:
            return Result("unknown", f"probe did not measure {key}", {}, LIVE)
        return Result("pass" if ok else "fail", f"probe {key}={'ok' if ok else 'violated'}",
                      {"probe": probe.get("evidence", {}).get(key), "transport": probe.get("transport")}, LIVE)
    prof = ctx.state.get("app_profiles", {}).get(a["hostname"])
    if prof is None:
        return U("no application profile observed")
    v = prof.get(key)
    if v is None:
        return U(f"{key} not observed")
    return P(f"{key} enforced") if v else F(f"{key} not enforced")


for _cid, _key in (("APP-01", "auth_required"), ("APP-02", "dept_isolation"), ("APP-03", "admin_requires_role"),
                   ("APP-04", "input_validation"), ("APP-05", "event_forwarding")):
    REGISTRY[_cid] = (lambda k: lambda ctx, tid, a: _app(ctx, a, k))(_key)


@control("APP-06")
def app06(ctx, tid, a):
    if a["classification"] == "live_local":
        return Result("not_applicable", "dependency tracking for the demo app is handled by CI dependency audit", {}, LIVE)
    prof = ctx.state.get("app_profiles", {}).get(a["hostname"])
    if not prof:
        return U("no application profile observed")
    return P("dependency findings tracked") if prof.get("dependency_findings_tracked") else F("dependency findings untracked")


# ---------------- operations ----------------
@control("OPS-01")
def ops01(ctx, tid, _):
    snaps = ctx.live.backup.list()
    if not snaps:
        return Result("fail", "no backup exists", {}, LIVE)
    newest = parse(snaps[-1]["created_at"])
    age_h = (utcnow() - newest).total_seconds() / 3600
    lim = ctx.state["backup_retention_hours"]
    return Result("pass" if age_h <= lim else "fail", f"newest backup {age_h:.1f} h old (limit {lim} h)",
                  {"snapshot": snaps[-1]["id"]}, LIVE)


@control("OPS-02")
def ops02(ctx, tid, _):
    snaps = ctx.live.backup.list()
    tested = [s for s in snaps if s.get("restore_test", {}).get("ok")]
    if not snaps:
        return Result("fail", "no backup to validate", {}, LIVE)
    return Result("pass", "restore validated in isolated destination", {"snapshot": tested[-1]["id"],
                  "restore_seconds": tested[-1]["restore_test"]["restore_seconds"]}, LIVE) if tested \
        else Result("fail", "no successful isolated restore test recorded", {}, LIVE)


@control("OPS-03")
def ops03(ctx, tid, _):
    from ..evidence import verify_all
    v = verify_all(ctx.db, ctx.settings)
    if v["total"] == 0:
        return Result("unknown", "no evidence recorded yet", {}, LIVE)
    if v["mismatched"] or v["missing"]:
        return Result("fail", "evidence hash mismatch or missing file", v, LIVE)
    return Result("pass", "all evidence hashes verify", {"total": v["total"]}, LIVE)


@control("OPS-04")
def ops04(ctx, tid, a):
    if a["classification"] == "live_local":
        return NA("live asset configuration is the repository itself")
    return P("baseline versioned", version=a["approved_config_version"]) if a.get("config_versioned") \
        else F("configuration baseline not under version control")


@control("OPS-05")
def ops05(ctx, tid, a):
    if a["classification"] == "live_local":
        return NA()
    if a["config_version"] == a["approved_config_version"]:
        return P("running configuration matches approved", version=a["config_version"])
    return F("configuration drift", running=a["config_version"], approved=a["approved_config_version"])


def _jobs(ctx):
    return ctx.db.scalars(select(Job).where(Job.status != "queued")).all()


@control("OPS-06")
def ops06(ctx, tid, _):
    jobs = _jobs(ctx)
    if not jobs:
        return NA("no executed changes")
    bad = []
    for j in jobs:
        plan = ctx.db.get(RemediationPlan, j.plan_id)
        appr = ctx.db.scalars(select(Approval).where(Approval.plan_id == plan.id, Approval.decision == "approved",
                                                     Approval.plan_hash == plan.plan_hash)).first()
        if appr is None and not plan.params.get("_preapproved_low_risk"):
            bad.append(j.id)
    return F("change executed without matching approval", jobs=bad) if bad else P("all changes carried valid approval", jobs=len(jobs))


@control("OPS-07")
def ops07(ctx, tid, _):
    done = [j for j in _jobs(ctx) if j.status in ("succeeded", "rolled_back")]
    if not done:
        return NA("no completed changes")
    bad = [j.id for j in done if not ctx.db.scalars(select(JobStep).where(
        JobStep.job_id == j.id, JobStep.name == "verify")).first()]
    return F("completed change without verification step", jobs=bad) if bad else P("verification recorded", jobs=len(done))


@control("OPS-08")
def ops08(ctx, tid, _):
    failed = [j for j in _jobs(ctx) if j.status in ("failed", "rolled_back", "needs_attention")]
    if not failed:
        return NA("no failed changes")
    bad = []
    for j in failed:
        rb = ctx.db.scalars(select(RollbackRecord).where(RollbackRecord.job_id == j.id)).first()
        if rb is None and j.status != "needs_attention":
            bad.append(j.id)
    return F("failed change without rollback or escalation", jobs=bad) if bad else P("rollback/escalation recorded", jobs=len(failed))


def exceptions_for(ctx):
    return ctx.db.scalars(select(PolicyException)).all()
