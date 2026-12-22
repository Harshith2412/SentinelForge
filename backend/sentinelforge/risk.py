"""Risk prioritisation model `risk-v1` (documented in docs/security/risk-model.md).

score = clamp(0,100, 7 * base * crit_w * exposure_w + kev_bonus + epss_bonus)
  base       = CVSS base score if known, else severity default (critical 9, high 7, medium 5, low 3, info 1)
  crit_w     = asset criticality weight (low .8, medium 1.0, high 1.2, critical 1.4); unknown asset -> 1.0
  exposure_w = zone weight (vpn/user 1.2, app 1.1, db/mgmt 1.0, assessment .8); unknown -> 1.0
  kev_bonus  = +15 if KEV listed (True); 0 if False; unknown -> 0 and reported as unknown
  epss_bonus = 20 * EPSS probability if known; unknown -> 0 and reported as unknown
Priority: P1 >= 90, P2 >= 60, P3 >= 30, else P4.
Tie-break order: score desc, criticality weight desc, first_seen asc, finding id asc.
Unknown inputs are never imputed as authoritative values; they are listed in components['unknown'].
"""
from __future__ import annotations

from sqlalchemy import select

from .models import Asset, Finding, RiskAssessment
from .timeutil import utcnow

POLICY_VERSION = "risk-v1"
SEV_BASE = {"critical": 9.0, "high": 7.0, "medium": 5.0, "low": 3.0, "info": 1.0}
CRIT_W = {"low": 0.8, "medium": 1.0, "high": 1.2, "critical": 1.4}
ZONE_W = {"vpn": 1.2, "user": 1.2, "app": 1.1, "db": 1.0, "mgmt": 1.0, "assessment": 0.8}


def priority(score: float) -> str:
    return "P1" if score >= 90 else "P2" if score >= 60 else "P3" if score >= 30 else "P4"


def compute(f: Finding, asset: Asset | None) -> dict:
    unknown = []
    if f.cvss is not None:
        base, base_src = float(f.cvss), "cvss"
    else:
        base, base_src = SEV_BASE[f.severity], "severity_default"
        unknown.append("cvss")
    crit = CRIT_W.get(asset.criticality, 1.0) if asset else 1.0
    zone = ZONE_W.get(asset.zone, 1.0) if asset else 1.0
    if asset is None:
        unknown += ["asset_criticality", "exposure"]
    kev = 15.0 if f.kev else 0.0
    if f.kev is None:
        unknown.append("kev")
    epss = 20.0 * f.epss if f.epss is not None else 0.0
    if f.epss is None:
        unknown.append("epss")
    raw = 7 * base * crit * zone + kev + epss
    score = round(max(0.0, min(100.0, raw)), 1)
    return {"score": score, "priority": priority(score), "policy_version": POLICY_VERSION,
            "components": {"base": base, "base_source": base_src, "criticality_weight": crit,
                           "exposure_weight": zone, "kev_bonus": kev, "epss_bonus": round(epss, 2),
                           "raw": round(raw, 2), "unknown": unknown,
                           "formula": "7*base*crit_w*exposure_w + kev_bonus + epss_bonus, clamped 0..100"}}


def assess(db, f: Finding) -> RiskAssessment:
    asset = None
    if f.asset_id and f.asset_id.startswith("asset:"):
        asset = db.scalars(select(Asset).where(Asset.hostname == f.asset_id.split(":", 1)[1])).first()
    r = compute(f, asset)
    ra = RiskAssessment(finding_id=f.id, score=r["score"], priority=r["priority"], components=r["components"],
                        policy_version=r["policy_version"], created_at=utcnow())
    db.add(ra)
    db.flush()
    return ra


def latest_risk(db, finding_id: int) -> RiskAssessment | None:
    return db.scalars(select(RiskAssessment).where(RiskAssessment.finding_id == finding_id)
                      .order_by(RiskAssessment.id.desc()).limit(1)).first()


def sort_key(f: Finding, ra: RiskAssessment | None):
    return (-(ra.score if ra else 0.0), -(ra.components.get("criticality_weight", 1.0) if ra else 1.0),
            f.first_seen, f.id)
