# Status matrix

Generated from the code and from evidence run `20261222T144932Z`. The full per-item list is in `docs/traceability.csv` (162 rows).

| Acceptance status | Items |
|---|---|
| met | 118 |
| met (contract for Keycloak) | 1 |
| met (live) | 4 |
| met (tamper-evident, not immutable) | 1 |
| not met | 26 |
| not met (PostgreSQL unavailable) | 1 |
| not met (no browser) | 1 |
| partial (contract only) | 7 |
| partial (simulated) | 2 |
| partial (written; tofu validate not run) | 1 |

## Items not met or partial

| Requirement | Status | Notes |
|---|---|---|
| REQ-INT-keycloak | partial (contract only) | fixture-tested |
| REQ-INT-freeipa | not met | deferred |
| REQ-INT-samba-ad | not met | deferred |
| REQ-INT-jumpserver | not met | deferred |
| REQ-INT-opnsense | not met | alternative |
| REQ-INT-nftables | not met | deployable-not-run |
| REQ-INT-wireguard | partial (simulated) | simulated |
| REQ-INT-headscale | not met | deferred |
| REQ-INT-wazuh | partial (simulated) | simulated |
| REQ-INT-osquery | not met | deferred |
| REQ-INT-suricata | partial (contract only) | fixture-tested |
| REQ-INT-zeek | not met | deferred |
| REQ-INT-wireshark-tshark | not met | deferred |
| REQ-INT-netbox | partial (contract only) | fixture-tested |
| REQ-INT-glpi | not met | alternative |
| REQ-INT-greenbone-openvas | partial (contract only) | fixture-tested |
| REQ-INT-nuclei | partial (contract only) | fixture-tested |
| REQ-INT-openscap | not met | deferred |
| REQ-INT-lynis | not met | deferred |
| REQ-INT-ansible | not met | deployable-not-run |
| REQ-INT-openbao | not met | alternative |
| REQ-INT-step-ca | not met | alternative |
| REQ-INT-opendlp | not met | alternative |
| REQ-INT-yara | not met | alternative |
| REQ-INT-metasploit-framework | not met | deferred |
| REQ-INT-sqlmap | not met | deferred |
| REQ-INT-ciso-assistant-community | partial (contract only) | fixture-tested |
| REQ-INT-defectdojo | not met | alternative |
| REQ-INT-restic | not met | alternative |
| REQ-INT-borgbackup | not met | deferred |
| REQ-INT-prometheus | partial (contract only) | fixture-tested |
| REQ-INT-grafana | not met | deployable-not-run |
| REQ-INT-postgresql | not met | deployable-not-run |
| REQ-INT-go | not met | deferred |
| REQ-INT-powershell | not met | deferred |
| REQ-DB-PG | not met (PostgreSQL unavailable) |  |
| REQ-UI-SCREENSHOT | not met (no browser) |  |
| REQ-CLOUD | partial (written; tofu validate not run) |  |

## Scenarios

| ID | Result | Class |
|---|---|---|
| S01 Duplicate inventory ingestion reconciles the same asset | PASS | SIMULATED |
| S02 Unowned asset detected and reconciled | PASS | SIMULATED |
| S03 Unauthorized user detected and disabled | PASS | SIMULATED |
| S04 Privilege drift detected and corrected | PASS | SIMULATED |
| S05 Expired privileged access grant rejected and revoked | PASS | SIMULATED |
| S06 Dormant identity reported | PASS | SIMULATED |
| S07 Invalid, expired or wrongly scoped token denied | PASS | SIMULATED |
| S08 Cross-department API access denied | PASS | SIMULATED+LIVE_LOCAL |
| S09 Non-approver cannot approve a change | PASS | SIMULATED |
| S10 Operator cannot bypass approval through direct API | PASS | SIMULATED |
| S11 Approval invalidated by changed plan or changed environment | PASS | SIMULATED |
| S12 Network policy blocks unauthorized test connectivity | PASS | SIMULATED+CONTRACT_TESTED |
| S13 Network configuration drift restored | PASS | SIMULATED |
| S14 Revoked or out-of-scope VPN peer loses access | PASS | SIMULATED |
| S15 Missing endpoint heartbeat produces alert | PASS | SIMULATED |
| S16 Test endpoint quarantine and release verified | PASS | SIMULATED |
| S17 Approved vulnerability report ingested and deduplicated | PASS | CONTRACT_TESTED |
| S18 Missing exploitability data retained as unknown | PASS | CONTRACT_TESTED |
| S19 Risk priority changes with documented asset criticality | PASS | CONTRACT_TESTED |
| S20 Overdue remediation appears in SLA queue and escalates | PASS | SIMULATED |
| S21 Finding reopens when failed verification recurs | PASS | SIMULATED |
| S22 Certificate expiry detected and renewal validated | PASS | LIVE_LOCAL |
| S23 Secret rotation completes without leaking secret values | PASS | SIMULATED+LIVE_LOCAL |
| S24 Synthetic sensitive-data canary produces evidence | PASS | LIVE_LOCAL |
| S25 Configuration hardening drift detected and remediated | PASS | LIVE_LOCAL |
| S26 Backup restored and contents verified | PASS | LIVE_LOCAL |
| S27 Connector timeout handled with bounded retry | PASS | SIMULATED |
| S28 Duplicate job submission does not repeat change | PASS | SIMULATED |
| S29 Injected post-condition failure triggers rollback and re-check | PASS | SIMULATED |
| S30 Out-of-scope assessment target rejected | PASS | SIMULATED |
| S31 Evidence hash mismatch detected | PASS | LIVE_LOCAL |
| S32 Unknown or unavailable control source never reported as pass | PASS | SIMULATED |
| S33 Incident exercise RB-01: compromised user | PASS | SIMULATED |
| S34 Incident exercise RB-05: endpoint loss of visibility | PASS | SIMULATED |
| S35 Incident exercise RB-07: misconfiguration drift | PASS | SIMULATED |
