import pytest
from pydantic import ValidationError

from sentinelforge.core import load_fixture
from sentinelforge.events import EventIn, heartbeat_sweep, ingest, parse_suricata_eve
from sentinelforge.incidents import IncidentError, open_incident, transition
from sentinelforge.models import Alert


def ev(i, ts="2026-12-01T11:00:00Z", **kw):
    base = dict(event_id=f"e{i}", source="idp-sim", category="identity", type="auth.failed", source_ts=ts, identity="k.osei")
    base.update(kw)
    return EventIn(**base)


def test_event_dedup(platform, db):
    now = platform.now(db)
    a = ingest(db, ev(1), now)
    b = ingest(db, ev(1), now)
    assert not a["duplicate"] and b["duplicate"] and b["event"] == a["event"]


def test_out_of_order_flag(platform, db):
    now = platform.now(db)
    ingest(db, ev(1, "2026-12-01T11:05:00Z"), now)
    assert ingest(db, ev(2, "2026-12-01T11:00:00Z"), now)["out_of_order"]


def test_threshold_alert_and_alert_dedup(platform, db):
    now = platform.now(db)
    res = [ingest(db, ev(i, f"2026-12-01T11:0{i}:00Z"), now) for i in range(7)]
    assert res[3]["alerts"] == [] and res[4]["alerts"]
    assert db.query(Alert).count() == 1 and db.query(Alert).one().count == 3


@pytest.mark.parametrize("bad", [{"category": "x"}, {"event_id": "a b"}, {"payload": {"x": "y" * 20000}}, {"extra": 1}])
def test_invalid_event_rejected(bad):
    with pytest.raises(ValidationError):
        ev(1, **bad)


def test_secret_in_payload_redacted(platform, db):
    r = ingest(db, ev(9, payload={"password": "p@ss", "user": "x"}), platform.now(db))
    from sentinelforge.models import Event
    assert db.get(Event, r["event"]).payload["password"] == "[REDACTED]"


@pytest.mark.contract
def test_suricata_eve_contract():
    envs, rejected = parse_suricata_eve(load_fixture("suricata-eve.jsonl"), {"10.66.30.31": "fin-db-01"})
    assert len(envs) == 3 and len(rejected) == 2 and envs[0].asset == "fin-db-01" and envs[0].severity == "high"


def test_heartbeat_sweep_only_stale_agents(platform, db):
    out = heartbeat_sweep(platform, db)
    assert [o["asset"] for o in out] == ["eng-ws-02"]


def test_incident_lifecycle_rules(platform, db):
    i = open_incident(platform, db, "a", title="t", itype="compromised_user", severity="high")
    with pytest.raises(IncidentError, match="illegal"):
        transition(platform, db, i.id, "a", "closed", "x", 1)
    with pytest.raises(IncidentError, match="conflict"):
        transition(platform, db, i.id, "a", "triage", "x", 99)
    transition(platform, db, i.id, "a", "triage", "x", 1)
    with pytest.raises(IncidentError, match="verification"):
        transition(platform, db, i.id, "a", "closed", "x", 2)
    with pytest.raises(IncidentError, match="unknown incident type"):
        open_incident(platform, db, "a", title="t", itype="nope", severity="low")


def test_incident_closure_with_failing_control_refused(platform, db):
    from sentinelforge.controls.engine import run_assessment
    run_assessment(platform, db, "t", controls=["END-04"])
    i = open_incident(platform, db, "a", title="t", itype="misconfiguration_drift", severity="high")
    transition(platform, db, i.id, "a", "triage", "x", 1)
    with pytest.raises(IncidentError, match="latest evaluation fail"):
        transition(platform, db, i.id, "a", "closed", "x", 2, {"control": "END-04", "target": "asset:eng-build-01"})
