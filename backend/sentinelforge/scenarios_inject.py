"""Named, bounded simulator mutations used by scenarios (simulation profile only).

Each injection represents a realistic environmental change (drift, outage, misconfiguration).
There is no generic 'set any path' capability.
"""
from __future__ import annotations

from datetime import timedelta

from .core import import_inventory
from .timeutil import iso, utcnow


def apply_injection(platform, db, name: str, args: dict) -> dict:
    row = platform.state_row(db)
    st = platform.state(db)
    now_iso = st["clock"]
    out: dict = {"injection": name}
    if name == "stop_agent":
        a = st["assets"][args["asset"]]
        a["agent"]["running"] = False
        from .timeutil import parse
        a["agent"]["last_heartbeat"] = iso(parse(now_iso) - timedelta(minutes=int(args.get("minutes", 120))))
    elif name == "add_rule":
        r = {"id": args.get("id", "R-901"), "src": args["src"], "dst": args["dst"], "port": args["port"], "action": "allow"}
        st["network"]["running_rules"].append(r)
    elif name == "unauthorized_egress":
        st["network"]["egress_observed"].append({"src": args["asset"], "dst": "internet", "port": int(args["port"])})
    elif name == "add_admin_member":
        st["identities"][args["user"]]["groups"].append("domain-admins")
    elif name == "remove_mfa":
        st["identities"][args["user"]]["mfa"] = False
    elif name in ("connector_down", "connector_up"):
        c = st["connectors"][args["connector"]]
        c["available"] = name == "connector_up"
        c["fail_next"] = int(args.get("fail_next", 0))
    elif name == "config_drift":
        st["assets"][args["asset"]]["config_version"] = args.get("version", "v99")
    elif name == "add_listener":
        st["assets"][args["asset"]]["listeners"].append(int(args["port"]))
    elif name == "downgrade_package":
        st["assets"][args["asset"]]["packages"][args["package"]] = args["version"]
    elif name == "chmod_live":
        platform.live.labfs.chmod(args["file"], args["mode"])
    elif name == "sensor_silence":
        from .timeutil import parse
        st["sensors"][args["sensor"]]["last_seen"] = iso(parse(now_iso) - timedelta(minutes=int(args.get("minutes", 60))))
    elif name == "add_unowned_asset":
        rec = {"external_id": args.get("external_id", "EXT-SHADOW01"), "hostname": args["hostname"],
               "ip": args["ip"], "department": args.get("department", "Operations"), "owner": None,
               "criticality": "medium", "zone": "user", "asset_type": "workstation", "os": "Ubuntu",
               "os_version": "24.04", "environment": "lab", "lifecycle": "in_service", "classification": "simulated"}
        from .providers.simulator import _asset
        a = _asset(rec["hostname"], rec["ip"], rec["department"], None, "medium", "user", "workstation", "Ubuntu", "24.04")
        a["agent"]["last_heartbeat"] = now_iso
        a.pop("last_assessment_age_h", None)
        a["agent"].pop("heartbeat_age_min", None)
        a["external_id"] = rec["external_id"]
        st["assets"][rec["hostname"]] = a
        out["inventory"] = import_inventory(db, [rec], "sim-discovery", platform.now(db))
    elif name == "corrupt_evidence":
        p = (platform.settings.evidence_store / args["path"]).resolve()
        if platform.settings.evidence_store.resolve() not in p.parents:
            raise ValueError("path escapes evidence store")
        p.write_bytes(p.read_bytes() + b"\n tampered")
        out["path"] = args["path"]
        return out
    else:
        raise ValueError(f"unknown injection {name}")
    platform.save_state(db, st, row.version)
    if name in ("add_admin_member", "remove_mfa"):
        from .core import sync_identities
        sync_identities(db, st, platform.now(db))
    out["at"] = iso(utcnow())
    return out
