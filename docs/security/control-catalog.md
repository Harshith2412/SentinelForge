# Control catalog

Catalog version 1. Source: `security/controls/catalog.yaml`. Evaluators: `backend/sentinelforge/controls/evaluators.py`. Mappings are author-assigned framework IDs, not a certified mapping.

Statuses: pass, fail, unknown (missing or failed observation — never counted as pass), not_applicable, exception (failing but covered by an approved, scoped, unexpired exception).

Parameters: `{"dormant_days": 90, "heartbeat_max_minutes": 60, "sensor_max_minutes": 15, "cert_min_days": 30, "scan_freshness_days": 7, "evidence_freshness_hours": 24, "supported_os": {"Ubuntu": ["22.04", "24.04"], "Debian": ["12"], "Rocky": ["9.4"], "Windows": ["11-23H2"], "PostgreSQL-sim": ["16"]}, "package_baseline": {"openssl": "3.0.13", "auditd": "3.1.2"}, "admin_ports": [22, 3389]}`

| ID | Title | Severity | Targets | Evidence | Remediation | CSF 2.0 | SP 800-53 | Tests |
|---|---|---|---|---|---|---|---|---|
| INV-01 | Asset has an accountable owner | medium | asset | inventory record | WF-01 | ID.AM-01 | CM-8 | test_inv01_pos_neg |
| INV-02 | No duplicate or stale inventory records | low | env:inventory | inventory export | WF-01 | ID.AM-01 | CM-8 | test_inv02_pos_neg |
| IAM-01 | Active user has an approved identity and owner | high | identity | IdP account record | WF-02 | PR.AA-01 | AC-2 | test_control_positive[IAM-01]<br>test_control_negative[IAM-01] |
| IAM-02 | Disabled users cannot obtain new sessions | high | identity | IdP session list | WF-04 | PR.AA-01 | AC-2 | test_control_positive[IAM-02]<br>test_control_negative[IAM-02] |
| IAM-03 | Privileged accounts have required MFA policy | critical | identity | IdP credential policy | WF-03 | PR.AA-03 | IA-2(1) | test_control_positive[IAM-03]<br>test_control_negative[IAM-03] |
| IAM-04 | Group membership matches department baseline | medium | identity | group membership | WF-03 | PR.AA-05 | AC-2 AC-6 | test_control_positive[IAM-04]<br>test_control_negative[IAM-04] |
| IAM-05 | Privileged access grant has valid approval and expiry | high | grant | grant + approval registry | WF-04 | PR.AA-05 | AC-2 AC-6 | test_control_positive[IAM-05]<br>test_control_negative[IAM-05] |
| IAM-06 | Dormant accounts are identified | medium | identity | last login | WF-02 | PR.AA-01 | AC-2(3) | test_control_positive[IAM-06]<br>test_control_negative[IAM-06] |
| IAM-07 | Service account has owner and scoped access | high | identity | service identity record | WF-02 | PR.AA-05 | AC-6 IA-5 | test_control_positive[IAM-07]<br>test_control_negative[IAM-07] |
| IAM-08 | No unauthorized administrator membership | critical | env:idp | privileged group membership | WF-03 | PR.AA-05 | AC-6 | test_control_positive[IAM-08]<br>test_control_negative[IAM-08] |
| IAM-09 | Offboarding revokes applicable sessions and grants | high | identity | sessions and grants | WF-04 | PR.AA-01 | PS-4 AC-2 | test_control_positive[IAM-09]<br>test_control_negative[IAM-09] |
| IAM-10 | Administrative changes are audited | high | env:idp | audit configuration + audit chain | manual | PR.PS-04 | AU-2 AU-12 | test_control_positive[IAM-10]<br>test_control_negative[IAM-10] |
| NET-01 | User and database zones are separated | critical | env:network | running ruleset | WF-06 | PR.IR-01 | SC-7 | test_control_positive[NET-01]<br>test_control_negative[NET-01] |
| NET-02 | Management interfaces restricted to admin zone | high | env:network | running ruleset | WF-06 | PR.IR-01 | SC-7 AC-17 | test_control_positive[NET-02]<br>test_control_negative[NET-02] |
| NET-03 | Unapproved inbound paths denied | high | env:network | running vs approved rules | WF-06 | PR.IR-01 | SC-7 | test_control_positive[NET-03]<br>test_control_negative[NET-03] |
| NET-04 | Unauthorized outbound path detected or denied | medium | env:network | observed egress | WF-06 | DE.CM-01 | SC-7(5) | test_control_positive[NET-04]<br>test_control_negative[NET-04] |
| NET-05 | Internal API access restricted to approved clients | high | asset {"asset_type": ["app"]} | observed API clients | WF-15 | PR.AA-05 | AC-3 | test_control_positive[NET-05]<br>test_control_negative[NET-05] |
| NET-06 | VPN peer scope matches policy | high | vpn | peer config | WF-05 | PR.AA-05 | AC-17 | test_control_positive[NET-06]<br>test_control_negative[NET-06] |
| NET-07 | Expired or revoked VPN peer loses access | high | vpn | peer state | WF-05 | PR.AA-05 | AC-17 AC-2 | test_control_positive[NET-07]<br>test_control_negative[NET-07] |
| NET-08 | Firewall configuration drift identified | high | env:network | ruleset diff | WF-06 | PR.PS-01 | CM-3 CM-6 | test_control_positive[NET-08]<br>test_control_negative[NET-08] |
| NET-09 | Assessment zone isolated from management network | high | env:network | running ruleset | WF-06 | PR.IR-01 | SC-7 | test_control_positive[NET-09]<br>test_control_negative[NET-09] |
| NET-10 | Network sensor reporting within freshness threshold | medium | sensor | sensor heartbeat | manual | DE.CM-01 | SI-4 | test_control_positive[NET-10]<br>test_control_negative[NET-10] |
| END-01 | Supported OS and version inventoried | medium | asset {"classification": ["simulated"], "asset_type": ["workstation", "server", "database"]} | OS inventory | WF-10 | ID.AM-02 | CM-8 | test_control_positive[END-01]<br>test_control_negative[END-01] |
| END-02 | Endpoint monitoring agent heartbeat is current | high | asset {"classification": ["simulated"], "asset_type": ["workstation", "server", "database"]} | agent heartbeat | WF-09 | DE.CM-09 | SI-4 | test_control_positive[END-02]<br>test_control_negative[END-02] |
| END-03 | Required security package and version present | medium | asset {"asset_type": ["workstation", "server", "database", "app"]} | package inventory | WF-10 | PR.PS-02 | SI-2 | test_control_positive[END-03]<br>test_control_negative[END-03] |
| END-04 | Unapproved listening service identified | high | asset {"classification": ["simulated"]} | listener inventory | WF-11 | PR.PS-01 | CM-7 | test_control_positive[END-04]<br>test_control_negative[END-04] |
| END-05 | Remote administrative access meets policy | high | asset | remote admin config | WF-15 | PR.AA-05 | AC-17 | test_control_positive[END-05]<br>test_control_negative[END-05] |
| END-06 | Privileged local group matches baseline | high | asset {"classification": ["simulated"], "asset_type": ["workstation", "server", "database"]} | local admin group | WF-03 | PR.AA-05 | AC-6 | test_control_positive[END-06]<br>test_control_negative[END-06] |
| END-07 | Required host auditing enabled | medium | asset {"classification": ["simulated"], "asset_type": ["workstation", "server", "database"]} | audit config | WF-15 | PR.PS-04 | AU-2 | test_control_positive[END-07]<br>test_control_negative[END-07] |
| END-08 | Sensitive configuration file permissions match policy | medium | asset | file modes | WF-12 | PR.PS-01 | AC-3 CM-6 | test_control_positive[END-08]<br>test_control_negative[END-08]<br>test_end08_live_file_modes |
| END-09 | Critical package updates are tracked | medium | asset {"asset_type": ["workstation", "server", "database", "app"]} | package inventory + findings | WF-16 | ID.RA-01 | SI-2 | test_control_positive[END-09]<br>test_control_negative[END-09] |
| END-10 | Quarantine state and allowed management path verified | high | asset | quarantine state | WF-08 | RS.MI-01 | IR-4 | test_control_positive[END-10]<br>test_control_negative[END-10] |
| VUL-01 | Asset has current assessment report | medium | asset {"classification": ["simulated"], "asset_type": ["workstation", "server", "database", "app"]} | scan report | manual | ID.RA-01 | RA-5 | test_vul01_neg_then_pos<br>test_vul01_stale_report_fails |
| VUL-02 | High-risk finding has remediation owner | high | asset | findings | WF-16 | ID.RA-06 | RA-5 SI-2 | test_vul02_neg_pos |
| VUL-03 | Finding deduplicated across repeat reports | low | env:findings | findings | manual | ID.RA-01 | RA-5 | test_vul03_unknown_without_findings_then_pass<br>test_vul03_duplicate_detected |
| VUL-04 | Critical finding has documented SLA | medium | env:findings | findings | WF-16 | ID.RA-06 | SI-2 | test_vul04_neg_pos |
| VUL-05 | Overdue open finding escalated | medium | env:findings | findings | WF-18 | ID.RA-06 | SI-2 | test_vul05_neg_pos |
| VUL-06 | Finding closure requires independent reassessment | medium | env:findings | closure records | manual | ID.RA-01 | CA-7 | test_vul06_neg_pos |
| VUL-07 | Risk exception is scoped and unexpired | medium | exception | exception register | WF-18 | ID.RA-07 | CA-5 | test_vul07_neg_pos |
| VUL-08 | Exploitation and exposure attributes trace to evidence | low | env:findings | attribute provenance | manual | ID.RA-02 | RA-3 | test_vul08_neg_pos |
| SEC-01 | Secret reference has owner | medium | secret | secret metadata | manual | PR.AA-01 | IA-5 | test_control_positive[SEC-01]<br>test_control_negative[SEC-01] |
| SEC-02 | Secret access follows least privilege | high | secret | secret access list | WF-13 | PR.AA-05 | AC-6 | test_control_positive[SEC-02]<br>test_control_negative[SEC-02] |
| SEC-03 | Rotation due dates are tracked | medium | secret | rotation metadata | WF-13 | PR.AA-01 | IA-5 | test_control_positive[SEC-03]<br>test_control_negative[SEC-03] |
| SEC-04 | No raw secret leaked in generated evidence | critical | env:evidence | evidence store scan | manual | PR.DS-01 | SC-28 | test_sec04_neg_pos |
| SEC-05 | Certificates have adequate remaining validity | high | cert | certificate notAfter | WF-14 | PR.DS-02 | SC-17 | test_control_positive[SEC-05]<br>test_control_negative[SEC-05] |
| SEC-06 | TLS trust chain validated | high | cert | chain verification | WF-14 | PR.DS-02 | SC-8 SC-17 | test_control_positive[SEC-06]<br>test_control_negative[SEC-06] |
| SEC-07 | Certificate registry identifies revoked or obsolete credentials | medium | env:certs | certificate registry | manual | PR.AA-01 | SC-17 | test_control_positive[SEC-07]<br>test_control_negative[SEC-07] |
| SEC-08 | Synthetic sensitive-data canary detected in unauthorized location | medium | env:dlp | canary scan | manual | DE.CM-09 | SI-4 | test_sec08_detection_and_missed_canary |
| APP-01 | Internal API requires valid authentication | critical | asset {"asset_type": ["app"]} | API probe | WF-15 | PR.AA-03 | IA-2 | test_control_positive[APP-01]<br>test_control_negative[APP-01] |
| APP-02 | Cross-department resource access denied | high | asset {"asset_type": ["app"]} | API probe | WF-15 | PR.AA-05 | AC-3 | test_control_positive[APP-02]<br>test_control_negative[APP-02] |
| APP-03 | Administrative API route requires privileged role | high | asset {"asset_type": ["app"]} | API probe | WF-15 | PR.AA-05 | AC-6 | test_control_positive[APP-03]<br>test_control_negative[APP-03] |
| APP-04 | Untrusted input rejected safely | high | asset {"asset_type": ["app"]} | API probe | WF-15 | PR.PS-06 | SI-10 | test_control_positive[APP-04]<br>test_control_negative[APP-04] |
| APP-05 | App security event forwarded to controller | medium | asset {"asset_type": ["app"]} | event ingestion | WF-15 | DE.CM-09 | AU-6 | test_control_positive[APP-05]<br>test_control_negative[APP-05] |
| APP-06 | Application dependency finding tracked | medium | asset {"asset_type": ["app"]} | dependency inventory | WF-16 | ID.RA-01 | SA-22 RA-5 | test_control_positive[APP-06]<br>test_control_negative[APP-06] |
| OPS-01 | Required backup exists within retention interval | high | env:backup | backup index | WF-17 | PR.DS-11 | CP-9 | test_ops01_ops02_neg_pos |
| OPS-02 | Backup restore validated in isolated destination | high | env:backup | restore test record | WF-17 | PR.DS-11 | CP-9 CP-10 | test_ops01_ops02_neg_pos |
| OPS-03 | Control evidence is recent and hash-verified | medium | env:evidence | evidence manifest | manual | ID.IM-01 | CA-7 | test_ops03_neg_pos |
| OPS-04 | Required configuration baseline is versioned | medium | asset {"asset_type": ["server", "app", "database"]} | config repository | WF-15 | PR.PS-01 | CM-2 | test_control_positive[OPS-04]<br>test_control_negative[OPS-04] |
| OPS-05 | Unauthorized configuration drift detected | high | asset {"asset_type": ["server", "app", "database"]} | config version | WF-15 | PR.PS-01 | CM-3 CM-6 | test_control_positive[OPS-05]<br>test_control_negative[OPS-05] |
| OPS-06 | Change execution requires valid approval per policy | high | env:changes | job + approval records | manual | PR.PS-01 | CM-3 | test_ops06_neg_pos |
| OPS-07 | Post-remediation verification recorded | medium | env:changes | job steps | manual | RS.MI-01 | CM-3 | test_ops07_neg_pos |
| OPS-08 | Failed change has rollback outcome or escalation | high | env:changes | rollback records | manual | RC.RP-01 | CM-3 CP-10 | test_ops08_neg_pos |
