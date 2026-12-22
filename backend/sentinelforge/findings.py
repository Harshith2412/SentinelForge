"""Findings normalizer (schema 1.0): policy evaluations, Nuclei JSONL and Greenbone/OpenVAS XML.

Deduplication key: sha256(asset_id | source-independent key). Repeat reports update the same row.
"""
from __future__ import annotations

import hashlib
import json
from datetime import timedelta

import defusedxml.ElementTree as DET
from sqlalchemy import select

from . import risk
from .models import Asset, Finding
from .timeutil import iso

SCHEMA_VERSION = "1.0"
SLA_DAYS = {"critical": 7, "high": 30, "medium": 90, "low": 180, "info": 365}
MAX_REPORT_BYTES = 5_000_000
MAX_RECORDS = 5000


class ReportError(ValueError):
    pass


def fingerprint(asset_id: str, key: str) -> str:
    return hashlib.sha256(f"{asset_id}|{key}".encode()).hexdigest()


def _hist(f: Finding, now, status, note):
    f.history = (f.history or []) + [{"at": iso(now), "status": status, "note": note}]


def upsert(db, now, *, source, key, asset_id, title, severity, department=None, control_id=None, source_ref=None,
           cvss=None, epss=None, kev=None, provenance=None, fix_check=None, evidence_ref=None, owner=None):
    fp = fingerprint(asset_id, key)
    f = db.scalars(select(Finding).where(Finding.fingerprint == fp)).first()
    created = f is None
    if created:
        f = Finding(fingerprint=fp, schema_version=SCHEMA_VERSION, source=source, source_ref=source_ref,
                    asset_id=asset_id, department=department, control_id=control_id, title=title[:300],
                    severity=severity, cvss=cvss, epss=epss, kev=kev, attr_provenance=provenance or {},
                    fix_check=fix_check, status="open", owner=owner, first_seen=now, last_seen=now,
                    due_at=now + timedelta(days=SLA_DAYS[severity]), occurrences=1,
                    evidence=[evidence_ref] if evidence_ref else [], history=[])
        _hist(f, now, "open", f"created from {source}")
        db.add(f)
    else:
        f.last_seen, f.occurrences = now, f.occurrences + 1
        if evidence_ref and evidence_ref not in f.evidence:
            f.evidence = f.evidence + [evidence_ref]
        for k, v in (("cvss", cvss), ("epss", epss), ("kev", kev)):
            if v is not None:
                setattr(f, k, v)
        if fix_check and not f.fix_check:
            f.fix_check = fix_check
        if provenance:
            f.attr_provenance = {**(f.attr_provenance or {}), **provenance}
        if f.status == "closed":
            f.status, f.closed_at, f.verification_ref = "reopened", None, None
            f.due_at = now + timedelta(days=SLA_DAYS[f.severity])
            _hist(f, now, "reopened", f"recurred in {source}")
    db.flush()
    risk.assess(db, f)
    return f, created


def close_verified(db, f: Finding, now, verification_ref: str, note: str):
    if not verification_ref:
        raise ValueError("closure requires independent verification reference")
    f.status, f.closed_at, f.verification_ref = "closed", now, verification_ref
    _hist(f, now, "closed", note)
    db.flush()


def _inventory(db):
    by = {}
    for a in db.scalars(select(Asset)):
        by[a.hostname] = a
        if a.ip and a.ip != "127.0.0.1":
            by[a.ip] = a
    return by


def _sev(s: str) -> str:
    s = (s or "").strip().lower()
    return {"log": "info", "debug": "info", "alarm": "high", "unknown": "info"}.get(s, s if s in SLA_DAYS else "info")


def _enrich(cves, exploit_fixture):
    epss = kev = None
    prov = {}
    for cve in cves:
        rec = (exploit_fixture or {}).get("records", {}).get(cve)
        if rec:
            src = exploit_fixture.get("source", "unspecified")
            if rec.get("epss") is not None:
                epss, prov["epss"] = float(rec["epss"]), f"{src}#{cve}"
            if rec.get("kev") is not None:
                kev, prov["kev"] = bool(rec["kev"]), f"{src}#{cve}"
    return epss, kev, prov


def ingest_nuclei(db, now, raw: bytes, *, report_ref: str, fixcheck_map=None, exploit_fixture=None) -> dict:
    if len(raw) > MAX_REPORT_BYTES:
        raise ReportError("report too large")
    inv = _inventory(db)
    out = {"created": 0, "updated": 0, "rejected": [], "assets": set()}
    for n, line in enumerate(raw.decode("utf-8", errors="strict").splitlines()):
        if not line.strip():
            continue
        if n >= MAX_RECORDS:
            raise ReportError("too many records")
        try:
            rec = json.loads(line)
            tid, info = rec["template-id"], rec["info"]
            host = rec.get("ip") or rec["host"].split("://")[-1].split(":")[0].split("/")[0]
        except (KeyError, ValueError, TypeError, AttributeError) as e:
            out["rejected"].append({"line": n + 1, "reason": f"malformed: {type(e).__name__}"})
            continue
        asset = inv.get(host)
        if asset is None:
            out["rejected"].append({"line": n + 1, "reason": f"host {host!r} not in lab inventory"})
            continue
        cls = info.get("classification") or {}
        cves = [c.upper() for c in (cls.get("cve-id") or [])]
        cvss = cls.get("cvss-score")
        epss, kev, prov = _enrich(cves, exploit_fixture)
        if cvss is not None:
            prov["cvss"] = f"nuclei:{report_ref}#{tid}"
        key = f"cve:{sorted(cves)[0]}" if cves else f"nuclei:{tid}"  # cross-scanner dedup by CVE
        f, created = upsert(db, now, source="nuclei", key=key, asset_id=f"asset:{asset.hostname}",
                            department=asset.department, source_ref=tid, title=info.get("name", tid),
                            severity=_sev(info.get("severity")), cvss=float(cvss) if cvss is not None else None,
                            epss=epss, kev=kev, provenance=prov, fix_check=(fixcheck_map or {}).get(tid),
                            evidence_ref=report_ref)
        out["created" if created else "updated"] += 1
        out["assets"].add(asset.hostname)
    out["assets"] = sorted(out["assets"])
    return out


def ingest_openvas(db, now, raw: bytes, *, report_ref: str, fixcheck_map=None, exploit_fixture=None) -> dict:
    if len(raw) > MAX_REPORT_BYTES:
        raise ReportError("report too large")
    try:
        root = DET.fromstring(raw, forbid_dtd=True)
    except Exception as e:  # defusedxml raises several types for hostile input
        raise ReportError(f"invalid or unsafe XML: {type(e).__name__}") from None
    inv = _inventory(db)
    out = {"created": 0, "updated": 0, "rejected": [], "assets": set()}
    results = root.findall(".//results/result")
    if len(results) > MAX_RECORDS:
        raise ReportError("too many records")
    for n, r in enumerate(results):
        host = (r.findtext("host") or "").strip()
        nvt = r.find("nvt")
        if nvt is None or not host:
            out["rejected"].append({"result": n, "reason": "malformed result"})
            continue
        asset = inv.get(host)
        if asset is None:
            out["rejected"].append({"result": n, "reason": f"host {host!r} not in lab inventory"})
            continue
        oid = nvt.get("oid", "")
        cves = [ref.get("id", "").upper() for ref in nvt.findall("./refs/ref") if ref.get("type") == "cve"]
        sev_txt = r.findtext("severity")
        cvss = float(sev_txt) if sev_txt not in (None, "") else None
        epss, kev, prov = _enrich(cves, exploit_fixture)
        if cvss is not None:
            prov["cvss"] = f"openvas:{report_ref}#{oid}"
        key = f"cve:{sorted(cves)[0]}" if cves else f"openvas:{oid}:{r.findtext('port') or ''}"
        f, created = upsert(db, now, source="openvas", key=key,
                            asset_id=f"asset:{asset.hostname}", department=asset.department, source_ref=oid,
                            title=nvt.findtext("name") or r.findtext("name") or oid,
                            severity=_sev(r.findtext("threat")), cvss=cvss, epss=epss, kev=kev, provenance=prov,
                            fix_check=(fixcheck_map or {}).get(oid), evidence_ref=report_ref)
        out["created" if created else "updated"] += 1
        out["assets"].add(asset.hostname)
    out["assets"] = sorted(out["assets"])
    return out
