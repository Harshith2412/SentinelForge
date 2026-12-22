"""Normalized event envelope, ingestion, deduplication and detection rules."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta
from typing import Literal

from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select

from . import audit
from .evidence import redact
from .models import Alert, Event
from .timeutil import iso, parse

MAX_PAYLOAD = 16_384


class EventIn(BaseModel):
    model_config = {"extra": "forbid"}
    event_id: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._:-]+$")
    source: str = Field(min_length=1, max_length=48, pattern=r"^[a-z0-9._-]+$")
    category: Literal["identity", "endpoint", "network", "configuration", "application"]
    type: str = Field(min_length=1, max_length=64, pattern=r"^[a-z0-9._-]+$")
    severity: Literal["info", "low", "medium", "high", "critical"] = "info"
    source_ts: datetime
    asset: str | None = Field(default=None, max_length=96)
    identity: str | None = Field(default=None, max_length=64)
    payload: dict = Field(default_factory=dict)

    @field_validator("payload")
    @classmethod
    def _bounded(cls, v):
        if len(json.dumps(v, default=str)) > MAX_PAYLOAD:
            raise ValueError("payload too large")
        return v


RULES = {
    "auth.failed": ("repeated_auth_failure", "medium", 5),
    "ids.alert": ("ids_high_severity", "high", 1),
    "heartbeat.missing": ("endpoint_visibility_loss", "high", 1),
    "app.authz_denied": ("app_authz_denied", "low", 1),
    "app.input_rejected": ("app_input_rejected", "low", 1),
    "canary.detected": ("dlp_canary_exposure", "medium", 1),
    "vpn.unauthorized_peer": ("unauthorized_vpn_peer", "high", 1),
    "config.drift": ("configuration_drift", "medium", 1),
}
WINDOW = timedelta(minutes=10)


def ingest(db, e: EventIn, ingest_ts, actor: str = "service") -> dict:
    uid = hashlib.sha256(f"{e.source}|{e.event_id}".encode()).hexdigest()[:32]
    existing = db.scalars(select(Event).where(Event.event_uid == uid)).first()
    if existing:
        return {"event": existing.id, "duplicate": True, "alerts": []}
    src_ts = parse(e.source_ts)
    latest = db.scalar(select(func.max(Event.source_ts)).where(Event.source == e.source))
    corr = f"{e.category}:{e.asset or '-'}:{e.identity or '-'}:{e.type}"
    ev = Event(event_uid=uid, source=e.source, category=e.category, type=e.type, severity=e.severity,
               source_ts=src_ts, ingest_ts=ingest_ts, asset_id=e.asset, identity=e.identity,
               correlation_key=corr, out_of_order=bool(latest and src_ts < parse(latest)), payload=redact(e.payload))
    db.add(ev)
    db.flush()
    alerts = []
    rule = RULES.get(e.type)
    if rule:
        name, sev, threshold = rule
        if e.type == "ids.alert" and e.severity not in ("high", "critical"):
            rule = None
        else:
            n = db.scalar(select(func.count()).select_from(Event).where(
                Event.correlation_key == corr, Event.source_ts >= src_ts - WINDOW, Event.source_ts <= src_ts + WINDOW))
            if n >= threshold:
                al = db.scalars(select(Alert).where(Alert.rule == name, Alert.correlation_key == corr,
                                                    Alert.status == "open")).first()
                if al:
                    al.count += 1
                    al.last_seen = max(al.last_seen, src_ts)
                    al.first_seen = min(al.first_seen, src_ts)
                else:
                    al = Alert(rule=name, correlation_key=corr, severity=sev, first_seen=src_ts, last_seen=src_ts,
                               count=1, status="open",
                               detail={"asset": e.asset, "identity": e.identity, "first_event": ev.id,
                                       "observed_to_alert_seconds": (ingest_ts - src_ts).total_seconds()})
                    db.add(al)
                    db.flush()
                    audit.append(db, actor, "alert.open", "alert", al.id, {"rule": name, "key": corr})
                alerts.append(al.id)
    return {"event": ev.id, "duplicate": False, "out_of_order": ev.out_of_order, "alerts": alerts}


def parse_suricata_eve(raw: bytes, asset_by_ip: dict) -> tuple[list[EventIn], list[dict]]:
    """Map Suricata EVE JSON alert lines to envelopes. Non-alert or malformed lines are rejected."""
    out, rejected = [], []
    sev_map = {1: "high", 2: "medium", 3: "low"}
    for n, line in enumerate(raw.decode("utf-8").splitlines()):
        if not line.strip():
            continue
        try:
            r = json.loads(line)
            if r.get("event_type") != "alert":
                rejected.append({"line": n + 1, "reason": "not an alert record"})
                continue
            a = r["alert"]
            out.append(EventIn(event_id=f"eve-{r.get('flow_id', n)}-{a['signature_id']}", source="suricata",
                               category="network", type="ids.alert", severity=sev_map.get(a.get("severity"), "low"),
                               source_ts=r["timestamp"], asset=asset_by_ip.get(r.get("dest_ip")),
                               payload={"signature": a.get("signature"), "sid": a["signature_id"],
                                        "src_ip": r.get("src_ip"), "dest_ip": r.get("dest_ip"),
                                        "dest_port": r.get("dest_port"), "proto": r.get("proto")}))
        except (KeyError, ValueError, TypeError) as ex:
            rejected.append({"line": n + 1, "reason": f"malformed: {type(ex).__name__}"})
    return out, rejected


def heartbeat_sweep(platform, db) -> list[dict]:
    """Generate endpoint visibility events from simulator observations (source: edr-sim)."""
    st = platform.state(db)
    now = parse(st["clock"])
    lim = platform.catalog["params"]["heartbeat_max_minutes"]
    out = []
    for h, a in st["assets"].items():
        hb = parse(a["agent"].get("last_heartbeat")) if a["agent"]["installed"] else None
        if a["agent"]["installed"] and (hb is None or (now - hb) > timedelta(minutes=lim) or not a["agent"]["running"]):
            obs = hb + timedelta(minutes=lim) if hb else now
            e = EventIn(event_id=f"hb-{h}-{iso(hb)}", source="edr-sim", category="endpoint", type="heartbeat.missing",
                        severity="high", source_ts=obs, asset=h, payload={"last_heartbeat": iso(hb)})
            out.append({"asset": h, **ingest(db, e, now, "edr-sim")})
    return out
