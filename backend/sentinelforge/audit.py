"""Append-only, hash-chained audit log. Tampering with any stored row breaks verification.

Limitation: a database administrator could rewrite the whole chain consistently; anchor the
head hash externally (exported in each evidence run) to detect that. The table is not immutable.
"""
from __future__ import annotations

import hashlib
import json
import uuid

from sqlalchemy import select

from .evidence import redact
from .models import AuditEvent
from .timeutil import iso, utcnow

GENESIS = "0" * 64


def _digest(prev: str, body: dict) -> str:
    return hashlib.sha256((prev + json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)).encode()).hexdigest()


def _body(e: AuditEvent) -> dict:
    return {"ts": iso(e.ts), "actor": e.actor, "action": e.action, "object_type": e.object_type,
            "object_id": e.object_id, "correlation_id": e.correlation_id, "detail": e.detail}


def append(db, actor: str, action: str, object_type: str, object_id, detail: dict | None = None,
           correlation_id: str | None = None) -> AuditEvent:
    last = db.scalars(select(AuditEvent).order_by(AuditEvent.id.desc()).limit(1)).first()
    prev = last.hash if last else GENESIS
    e = AuditEvent(ts=utcnow(), actor=actor, action=action, object_type=object_type, object_id=str(object_id),
                   correlation_id=correlation_id or uuid.uuid4().hex, detail=redact(detail or {}), prev_hash=prev,
                   hash="")
    e.hash = _digest(prev, _body(e))
    db.add(e)
    db.flush()
    return e


def verify_chain(db) -> dict:
    prev = GENESIS
    n = 0
    for e in db.scalars(select(AuditEvent).order_by(AuditEvent.id)):
        n += 1
        if e.prev_hash != prev or _digest(prev, _body(e)) != e.hash:
            return {"ok": False, "entries": n, "broken_at": e.id}
        prev = e.hash
    return {"ok": True, "entries": n, "head": prev}
