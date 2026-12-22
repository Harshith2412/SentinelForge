# Risk model risk-v1

```
Risk prioritisation model `risk-v1` (documented in docs/security/risk-model.md).

score = clamp(0,100, 7 * base * crit_w * exposure_w + kev_bonus + epss_bonus)
  base       = CVSS base score if known, else severity default (critical 9, high 7, medium 5, low 3, info 1)
  crit_w     = asset criticality weight (low .8, medium 1.0, high 1.2, critical 1.4); unknown asset -> 1.0
  exposure_w = zone weight (vpn/user 1.2, app 1.1, db/mgmt 1.0, assessment .8); unknown -> 1.0
  kev_bonus  = +15 if KEV listed (True); 0 if False; unknown -> 0 and reported as unknown
  epss_bonus = 20 * EPSS probability if known; unknown -> 0 and reported as unknown
Priority: P1 >= 90, P2 >= 60, P3 >= 30, else P4.
Tie-break order: score desc, criticality weight desc, first_seen asc, finding id asc.
Unknown inputs are never imputed as authoritative values; they are listed in components['unknown'].
```

## Worked examples (computed by the code)

High CVSS 7.5, KEV true, EPSS 0.42 (synthetic fixture) on a high-criticality app-zone asset:
```
{
 "score": 92.7,
 "priority": "P1",
 "policy_version": "risk-v1",
 "components": {
  "base": 7.5,
  "base_source": "cvss",
  "criticality_weight": 1.2,
  "exposure_weight": 1.1,
  "kev_bonus": 15.0,
  "epss_bonus": 8.4,
  "raw": 92.7,
  "unknown": [],
  "formula": "7*base*crit_w*exposure_w + kev_bonus + epss_bonus, clamped 0..100"
 }
}
```

Medium severity, no CVSS/EPSS/KEV, asset unknown:
```
{
 "score": 35.0,
 "priority": "P3",
 "policy_version": "risk-v1",
 "components": {
  "base": 5.0,
  "base_source": "severity_default",
  "criticality_weight": 1.0,
  "exposure_weight": 1.0,
  "kev_bonus": 0.0,
  "epss_bonus": 0.0,
  "raw": 35.0,
  "unknown": [
   "cvss",
   "asset_criticality",
   "exposure",
   "kev",
   "epss"
  ],
  "formula": "7*base*crit_w*exposure_w + kev_bonus + epss_bonus, clamped 0..100"
 }
}
```

Thresholds: P1 at 90 or above, P2 at 60 or above, P3 at 30 or above, otherwise P4. Limitations: the weights are lab assumptions and are not calibrated. EPSS/KEV in this repository come only from a labelled synthetic fixture. A score change is recorded as a new RiskAssessment row.
