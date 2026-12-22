"""Evidence store: redacted JSON artifacts with SHA-256 recorded in the database."""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from sqlalchemy import select

from .timeutil import utcnow

SENSITIVE_KEYS = re.compile(r"(passw|secret_value|token|private_key|api_key|credential|authorization|client_secret)", re.I)
SECRET_PATTERNS = [re.compile(p) for p in (
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
    r"(?i)password\s*[=:]\s*[^\s\"\[]{4,}",
)]
SAFE_NAME = re.compile(r"^[A-Za-z0-9._-]{1,120}$")


def redact(obj):
    if isinstance(obj, dict):
        return {k: ("[REDACTED]" if SENSITIVE_KEYS.search(str(k)) and v not in (None, "", [], {}) else redact(v))
                for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact(v) for v in obj]
    if isinstance(obj, str):
        for p in SECRET_PATTERNS:
            obj = p.sub("[REDACTED]", obj)
        return obj
    return obj


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def write(db, settings, kind: str, name: str, payload, classification: str, meta: dict | None = None):
    from .models import Evidence
    if not SAFE_NAME.match(kind) or not SAFE_NAME.match(name):
        raise ValueError("unsafe evidence name")
    rel = f"{kind}/{name}.json"
    path = settings.evidence_store / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    data = json.dumps(redact(payload), indent=2, sort_keys=True, default=str).encode()
    path.write_bytes(data)
    digest = sha256_bytes(data)
    existing = db.scalars(select(Evidence).where(Evidence.relpath == rel)).first()
    if existing:
        existing.sha256, existing.meta, existing.created_at = digest, meta or {}, utcnow()
        ev = existing
    else:
        ev = Evidence(kind=kind, relpath=rel, sha256=digest, classification=classification,
                      created_at=utcnow(), meta=meta or {})
        db.add(ev)
    db.flush()
    return ev


def verify_all(db, settings) -> dict:
    from .models import Evidence
    total, mismatched, missing = 0, [], []
    for ev in db.scalars(select(Evidence)):
        total += 1
        p = settings.evidence_store / ev.relpath
        if not p.exists():
            missing.append(ev.relpath)
        elif sha256_bytes(p.read_bytes()) != ev.sha256:
            mismatched.append(ev.relpath)
    return {"total": total, "mismatched": mismatched, "missing": missing}


def known_secret_values(settings) -> list[str]:
    vault = settings.var_dir / "vault-sim"
    if not vault.exists():
        return []
    return [p.read_text().strip() for p in vault.glob("*.secret") if p.read_text().strip()]


def scan_for_secrets(settings) -> list[str]:
    values = known_secret_values(settings)
    hits = []
    store: Path = settings.evidence_store
    for p in sorted(store.rglob("*.json")):
        text = p.read_text(errors="replace")
        if any(pat.search(text) for pat in SECRET_PATTERNS) or any(v and v in text for v in values):
            hits.append(str(p.relative_to(store)))
    return hits
