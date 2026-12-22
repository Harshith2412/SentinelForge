"""Incident management with runbook selection and verified closure."""
from __future__ import annotations

from sqlalchemy import select

from . import audit
from .models import ControlEvaluation, Incident, Job
from .timeutil import iso

RUNBOOKS = {
    "compromised_user": "RB-01-compromised-user", "excessive_privilege": "RB-02-excessive-privilege",
    "unauthorized_vpn_peer": "RB-03-unauthorized-vpn-peer", "suspicious_network": "RB-04-suspicious-network-event",
    "endpoint_visibility": "RB-05-endpoint-loss-of-visibility", "high_risk_vulnerability": "RB-06-high-risk-vulnerability",
    "misconfiguration_drift": "RB-07-misconfiguration-drift", "certificate_expiry": "RB-08-certificate-expiry",
    "secret_exposure": "RB-09-suspected-secret-exposure", "backup_failure": "RB-10-failed-backup-restore",
    "failed_change": "RB-11-failed-change-escalation", "dlp_canary": "RB-09-suspected-secret-exposure",
}
RULE_TO_TYPE = {"repeated_auth_failure": "compromised_user", "ids_high_severity": "suspicious_network",
                "endpoint_visibility_loss": "endpoint_visibility", "unauthorized_vpn_peer": "unauthorized_vpn_peer",
                "configuration_drift": "misconfiguration_drift", "dlp_canary_exposure": "dlp_canary",
                "app_authz_denied": "suspicious_network", "app_input_rejected": "suspicious_network"}
TRANSITIONS = {"new": {"triage"}, "triage": {"contained", "closed"}, "contained": {"recovering"},
               "recovering": {"closed", "contained"}, "closed": set()}


class IncidentError(Exception):
    def __init__(self, msg, status=409):
        super().__init__(msg)
        self.status = status


def open_incident(platform, db, actor, *, title, itype, severity, department=None, detail=None, alert=None):
    if itype not in RUNBOOKS:
        raise IncidentError("unknown incident type", 422)
    now = platform.now(db)
    inc = Incident(title=title[:200], type=itype, severity=severity, status="new", owner=None,
                   runbook=RUNBOOKS[itype], department=department,
                   timeline=[{"at": iso(now), "actor": actor, "event": "opened", "detail": detail or {}}],
                   evidence_refs=[], created_at=now, version=1)
    db.add(inc)
    db.flush()
    if alert is not None:
        alert.incident_id, alert.status = inc.id, "linked"
    audit.append(db, actor, "incident.open", "incident", inc.id, {"type": itype, "severity": severity})
    return inc


def transition(platform, db, inc_id, actor, to, note, expected_version, verification=None, owner=None):
    inc = db.get(Incident, inc_id)
    if inc is None:
        raise IncidentError("incident not found", 404)
    if inc.version != expected_version:
        raise IncidentError("incident version conflict", 409)
    if to not in TRANSITIONS[inc.status]:
        raise IncidentError(f"illegal transition {inc.status} -> {to}", 422)
    if to == "closed":
        inc.verification = _verify(db, verification)
        if not inc.verification["ok"]:
            raise IncidentError(f"closure verification failed: {inc.verification['reason']}", 422)
    now = platform.now(db)
    if owner:
        inc.owner = owner
    inc.status = to
    inc.version += 1
    if to == "closed":
        inc.closed_at = now
    inc.timeline = inc.timeline + [{"at": iso(now), "actor": actor, "event": to, "note": note[:500]}]
    audit.append(db, actor, f"incident.{to}", "incident", inc.id, {"note": note[:200]})
    db.flush()
    return inc


def _verify(db, v):
    if not v:
        return {"ok": False, "reason": "closure requires verification reference (control evaluation or job)"}
    if v.get("job_id"):
        j = db.get(Job, int(v["job_id"]))
        ok = j is not None and j.status in ("succeeded", "rolled_back")
        return {"ok": ok, "reason": f"job status {j.status if j else 'missing'}", "job_id": v["job_id"]}
    if v.get("control") and v.get("target"):
        e = db.scalars(select(ControlEvaluation).where(ControlEvaluation.control_id == v["control"],
                                                       ControlEvaluation.target_id == v["target"])
                       .order_by(ControlEvaluation.id.desc()).limit(1)).first()
        ok = e is not None and e.status in ("pass", "not_applicable")
        return {"ok": ok, "reason": f"latest evaluation {e.status if e else 'missing'}", "evaluation_id": e.id if e else None}
    return {"ok": False, "reason": "unrecognised verification reference"}
