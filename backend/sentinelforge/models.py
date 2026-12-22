"""Core persistent entities. Lifecycle states are enforced in service code (see workflows/engine.py)."""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import (JSON, Boolean, CheckConstraint, DateTime, Float, ForeignKey, Integer, String,
                        Text, TypeDecorator, UniqueConstraint)
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base


class UTC(TypeDecorator):
    """Stores timezone-aware UTC datetimes; SQLite drops tzinfo so we re-attach it on load."""
    impl = DateTime
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc).replace(tzinfo=None)

    def process_result_value(self, value, dialect):
        return None if value is None else value.replace(tzinfo=timezone.utc)


SEVERITIES = ("info", "low", "medium", "high", "critical")
EVAL_STATUSES = ("pass", "fail", "unknown", "not_applicable", "exception")
FINDING_STATUSES = ("open", "in_progress", "risk_accepted", "closed", "reopened")
PLAN_STATUSES = ("pending_approval", "approved", "queued", "executing", "completed", "failed",
                 "rolled_back", "needs_attention", "expired", "superseded", "rejected")
JOB_STATUSES = ("queued", "running", "succeeded", "failed", "rolled_back", "needs_attention")
INCIDENT_STATUSES = ("new", "triage", "contained", "recovering", "closed")


class SimState(Base):
    __tablename__ = "sim_state"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    version: Mapped[int] = mapped_column(Integer, default=1)
    seed: Mapped[int] = mapped_column(Integer)
    data: Mapped[dict] = mapped_column(JSON)
    updated_at: Mapped[datetime] = mapped_column(UTC)


class Asset(Base):
    __tablename__ = "asset"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    external_id: Mapped[str] = mapped_column(String(64), unique=True)
    hostname: Mapped[str] = mapped_column(String(128), unique=True)
    ip: Mapped[str | None] = mapped_column(String(64))
    department: Mapped[str] = mapped_column(String(32))
    owner: Mapped[str | None] = mapped_column(String(64))
    criticality: Mapped[str] = mapped_column(String(16))
    zone: Mapped[str] = mapped_column(String(32))
    asset_type: Mapped[str] = mapped_column(String(32))
    os: Mapped[str | None] = mapped_column(String(64))
    os_version: Mapped[str | None] = mapped_column(String(32))
    environment: Mapped[str] = mapped_column(String(16))
    lifecycle: Mapped[str] = mapped_column(String(16))
    classification: Mapped[str] = mapped_column(String(16))  # simulated | live_local
    sources: Mapped[list] = mapped_column(JSON, default=list)
    first_seen: Mapped[datetime] = mapped_column(UTC)
    last_seen: Mapped[datetime] = mapped_column(UTC)
    version: Mapped[int] = mapped_column(Integer, default=1)
    __table_args__ = (
        CheckConstraint("criticality in ('low','medium','high','critical')", name="ck_asset_crit"),
        CheckConstraint("classification in ('simulated','live_local')", name="ck_asset_class"),
    )


class Identity(Base):
    __tablename__ = "identity"
    username: Mapped[str] = mapped_column(String(64), primary_key=True)
    department: Mapped[str] = mapped_column(String(32))
    kind: Mapped[str] = mapped_column(String(16))  # human | admin | service
    enabled: Mapped[bool] = mapped_column(Boolean)
    owner: Mapped[str | None] = mapped_column(String(64))
    groups: Mapped[list] = mapped_column(JSON, default=list)
    last_login: Mapped[datetime | None] = mapped_column(UTC)
    synced_at: Mapped[datetime] = mapped_column(UTC)


class AccessGrant(Base):
    __tablename__ = "access_grant"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    username: Mapped[str] = mapped_column(String(64))
    resource: Mapped[str] = mapped_column(String(64))
    privileged: Mapped[bool] = mapped_column(Boolean)
    approval_ref: Mapped[str | None] = mapped_column(String(64))
    expires_at: Mapped[datetime | None] = mapped_column(UTC)
    synced_at: Mapped[datetime] = mapped_column(UTC)


class SecurityControl(Base):
    __tablename__ = "security_control"
    id: Mapped[str] = mapped_column(String(16), primary_key=True)
    title: Mapped[str] = mapped_column(String(200))
    domain: Mapped[str] = mapped_column(String(8))
    severity: Mapped[str] = mapped_column(String(16))
    target_types: Mapped[list] = mapped_column(JSON)
    version: Mapped[int] = mapped_column(Integer)
    definition: Mapped[dict] = mapped_column(JSON)


class AssessmentRun(Base):
    __tablename__ = "assessment_run"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    started_at: Mapped[datetime] = mapped_column(UTC)
    finished_at: Mapped[datetime | None] = mapped_column(UTC)
    profile: Mapped[str] = mapped_column(String(32))
    policy_version: Mapped[str] = mapped_column(String(64))
    counts: Mapped[dict] = mapped_column(JSON, default=dict)
    actor: Mapped[str] = mapped_column(String(64))


class ControlEvaluation(Base):
    __tablename__ = "control_evaluation"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("assessment_run.id"))
    control_id: Mapped[str] = mapped_column(ForeignKey("security_control.id"))
    control_version: Mapped[int] = mapped_column(Integer)
    target_id: Mapped[str] = mapped_column(String(96))
    department: Mapped[str | None] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(16))
    reason: Mapped[str] = mapped_column(Text)
    observed: Mapped[dict] = mapped_column(JSON, default=dict)
    source_type: Mapped[str] = mapped_column(String(24))  # SIMULATED | LIVE_LOCAL | CONTRACT_TESTED
    observed_at: Mapped[datetime | None] = mapped_column(UTC)
    evaluated_at: Mapped[datetime] = mapped_column(UTC)
    evidence_hash: Mapped[str] = mapped_column(String(64))
    __table_args__ = (CheckConstraint(
        "status in ('pass','fail','unknown','not_applicable','exception')", name="ck_eval_status"),)


class Evidence(Base):
    __tablename__ = "evidence"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    kind: Mapped[str] = mapped_column(String(48))
    relpath: Mapped[str] = mapped_column(String(256), unique=True)
    sha256: Mapped[str] = mapped_column(String(64))
    classification: Mapped[str] = mapped_column(String(24))
    created_at: Mapped[datetime] = mapped_column(UTC)
    meta: Mapped[dict] = mapped_column(JSON, default=dict)


class Finding(Base):
    __tablename__ = "finding"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    fingerprint: Mapped[str] = mapped_column(String(64), unique=True)
    schema_version: Mapped[str] = mapped_column(String(8), default="1.0")
    source: Mapped[str] = mapped_column(String(48))
    source_ref: Mapped[str | None] = mapped_column(String(128))
    asset_id: Mapped[str | None] = mapped_column(String(96))
    department: Mapped[str | None] = mapped_column(String(32))
    control_id: Mapped[str | None] = mapped_column(String(16))
    title: Mapped[str] = mapped_column(String(300))
    severity: Mapped[str] = mapped_column(String(16))
    cvss: Mapped[float | None] = mapped_column(Float)
    epss: Mapped[float | None] = mapped_column(Float)
    kev: Mapped[bool | None] = mapped_column(Boolean)
    attr_provenance: Mapped[dict] = mapped_column(JSON, default=dict)
    fix_check: Mapped[dict | None] = mapped_column(JSON)
    status: Mapped[str] = mapped_column(String(16), default="open")
    owner: Mapped[str | None] = mapped_column(String(64))
    due_at: Mapped[datetime | None] = mapped_column(UTC)
    escalated: Mapped[bool] = mapped_column(Boolean, default=False)
    ticket: Mapped[dict | None] = mapped_column(JSON)
    first_seen: Mapped[datetime] = mapped_column(UTC)
    last_seen: Mapped[datetime] = mapped_column(UTC)
    occurrences: Mapped[int] = mapped_column(Integer, default=1)
    closed_at: Mapped[datetime | None] = mapped_column(UTC)
    verification_ref: Mapped[str | None] = mapped_column(String(128))
    evidence: Mapped[list] = mapped_column(JSON, default=list)
    history: Mapped[list] = mapped_column(JSON, default=list)
    __table_args__ = (CheckConstraint(
        "status in ('open','in_progress','risk_accepted','closed','reopened')", name="ck_finding_status"),)


class RiskAssessment(Base):
    __tablename__ = "risk_assessment"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("finding.id"))
    score: Mapped[float] = mapped_column(Float)
    priority: Mapped[str] = mapped_column(String(4))
    components: Mapped[dict] = mapped_column(JSON)
    policy_version: Mapped[str] = mapped_column(String(32))
    created_at: Mapped[datetime] = mapped_column(UTC)


class PolicyException(Base):
    __tablename__ = "policy_exception"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    control_id: Mapped[str] = mapped_column(ForeignKey("security_control.id"))
    target_id: Mapped[str] = mapped_column(String(96))
    owner: Mapped[str] = mapped_column(String(64))
    justification: Mapped[str] = mapped_column(Text)
    expires_at: Mapped[datetime] = mapped_column(UTC)
    created_by: Mapped[str] = mapped_column(String(64))
    approved_by: Mapped[str | None] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(16), default="active")  # active|expired|revoked
    created_at: Mapped[datetime] = mapped_column(UTC)
    __table_args__ = (CheckConstraint("length(justification) >= 10", name="ck_exc_justification"),)


class Event(Base):
    __tablename__ = "event"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_uid: Mapped[str] = mapped_column(String(64), unique=True)
    source: Mapped[str] = mapped_column(String(48))
    category: Mapped[str] = mapped_column(String(24))
    type: Mapped[str] = mapped_column(String(64))
    severity: Mapped[str] = mapped_column(String(16))
    source_ts: Mapped[datetime] = mapped_column(UTC)
    ingest_ts: Mapped[datetime] = mapped_column(UTC)
    asset_id: Mapped[str | None] = mapped_column(String(96))
    identity: Mapped[str | None] = mapped_column(String(64))
    correlation_key: Mapped[str] = mapped_column(String(160))
    out_of_order: Mapped[bool] = mapped_column(Boolean, default=False)
    payload: Mapped[dict] = mapped_column(JSON, default=dict)


class Alert(Base):
    __tablename__ = "alert"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    rule: Mapped[str] = mapped_column(String(64))
    correlation_key: Mapped[str] = mapped_column(String(160))
    severity: Mapped[str] = mapped_column(String(16))
    first_seen: Mapped[datetime] = mapped_column(UTC)
    last_seen: Mapped[datetime] = mapped_column(UTC)
    count: Mapped[int] = mapped_column(Integer, default=1)
    status: Mapped[str] = mapped_column(String(16), default="open")
    incident_id: Mapped[int | None] = mapped_column(ForeignKey("incident.id"))
    detail: Mapped[dict] = mapped_column(JSON, default=dict)


class Incident(Base):
    __tablename__ = "incident"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    title: Mapped[str] = mapped_column(String(200))
    type: Mapped[str] = mapped_column(String(48))
    severity: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(16), default="new")
    owner: Mapped[str | None] = mapped_column(String(64))
    runbook: Mapped[str] = mapped_column(String(64))
    department: Mapped[str | None] = mapped_column(String(32))
    timeline: Mapped[list] = mapped_column(JSON, default=list)
    evidence_refs: Mapped[list] = mapped_column(JSON, default=list)
    verification: Mapped[dict | None] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(UTC)
    closed_at: Mapped[datetime | None] = mapped_column(UTC)
    version: Mapped[int] = mapped_column(Integer, default=1)


class RemediationPlan(Base):
    __tablename__ = "remediation_plan"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    workflow_id: Mapped[str] = mapped_column(String(16))
    target_id: Mapped[str] = mapped_column(String(96))
    lock_key: Mapped[str] = mapped_column(String(96))
    department: Mapped[str | None] = mapped_column(String(32))
    params: Mapped[dict] = mapped_column(JSON, default=dict)
    steps: Mapped[list] = mapped_column(JSON)
    before_state: Mapped[dict] = mapped_column(JSON)
    impact: Mapped[str] = mapped_column(Text)
    plan_hash: Mapped[str] = mapped_column(String(64))
    version: Mapped[int] = mapped_column(Integer, default=1)
    risk: Mapped[str] = mapped_column(String(8))
    reversible: Mapped[bool] = mapped_column(Boolean)
    status: Mapped[str] = mapped_column(String(20))
    requested_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UTC)
    expires_at: Mapped[datetime] = mapped_column(UTC)
    finding_id: Mapped[int | None] = mapped_column(ForeignKey("finding.id"))


class Approval(Base):
    __tablename__ = "approval"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    plan_id: Mapped[int] = mapped_column(ForeignKey("remediation_plan.id"))
    plan_hash: Mapped[str] = mapped_column(String(64))
    plan_version: Mapped[int] = mapped_column(Integer)
    approver: Mapped[str] = mapped_column(String(64))
    decision: Mapped[str] = mapped_column(String(16))
    comment: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(UTC)
    expires_at: Mapped[datetime] = mapped_column(UTC)


class Job(Base):
    __tablename__ = "job"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    plan_id: Mapped[int] = mapped_column(ForeignKey("remediation_plan.id"))
    idempotency_key: Mapped[str] = mapped_column(String(128), unique=True)
    status: Mapped[str] = mapped_column(String(20), default="queued")
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    requested_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UTC)
    started_at: Mapped[datetime | None] = mapped_column(UTC)
    finished_at: Mapped[datetime | None] = mapped_column(UTC)
    result: Mapped[dict] = mapped_column(JSON, default=dict)


class JobStep(Base):
    __tablename__ = "job_step"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    job_id: Mapped[int] = mapped_column(ForeignKey("job.id"))
    seq: Mapped[int] = mapped_column(Integer)
    name: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(16))
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    at: Mapped[datetime] = mapped_column(UTC)


class RollbackRecord(Base):
    __tablename__ = "rollback_record"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    job_id: Mapped[int] = mapped_column(ForeignKey("job.id"))
    status: Mapped[str] = mapped_column(String(20))
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(UTC)


class AssetLock(Base):
    __tablename__ = "asset_lock"
    lock_key: Mapped[str] = mapped_column(String(96), primary_key=True)
    job_id: Mapped[int] = mapped_column(ForeignKey("job.id"))
    acquired_at: Mapped[datetime] = mapped_column(UTC)


class Integration(Base):
    __tablename__ = "integration"
    name: Mapped[str] = mapped_column(String(48), primary_key=True)
    capability: Mapped[str] = mapped_column(String(48))
    status: Mapped[str] = mapped_column(String(24))
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    last_checked: Mapped[datetime | None] = mapped_column(UTC)


class AuditEvent(Base):
    __tablename__ = "audit_event"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(UTC)
    actor: Mapped[str] = mapped_column(String(64))
    action: Mapped[str] = mapped_column(String(64))
    object_type: Mapped[str] = mapped_column(String(32))
    object_id: Mapped[str] = mapped_column(String(96))
    correlation_id: Mapped[str] = mapped_column(String(64))
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    prev_hash: Mapped[str] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64), unique=True)


class IdempotencyRecord(Base):
    __tablename__ = "idempotency_record"
    key: Mapped[str] = mapped_column(String(128), primary_key=True)
    scope: Mapped[str] = mapped_column(String(64))
    response: Mapped[dict] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(UTC)
    __table_args__ = (UniqueConstraint("key", "scope"),)
