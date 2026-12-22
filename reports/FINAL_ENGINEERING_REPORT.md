# SentinelForge — Final Engineering Report

Generated from evidence run `20261222T144932Z` (profile **simulation**, seed 1337, working tree sha256 `8f963adbfda8ddfd…`, git commit N/A (no commits in build workspace)). Host: x86_64, 1 vCPU, Python 3.12.3.

Every number below is read from files in that run directory. Results are valid only for the simulation profile on this host. Seeded defects and injected faults are lab constructs, not observed real-world incidents. No cloud resources were created; no LIVE_CLOUD results exist.

## 1. Architecture summary

A FastAPI control plane (SQLAlchemy, SQLite in this run; PostgreSQL path written but not executed) evaluates a declarative 62-control catalog against observations from (a) a deterministic enterprise simulator and (b) real local providers: OpenSSL PKI, the lab filesystem, a SQLite backup engine and a loopback demo API. Findings are normalized from policy failures and scanner fixtures, scored by `risk-v1`, and remediated through 18 approval-gated workflows with independent verification and rollback. See `docs/architecture/architecture.md`.

## 2. Achieved counts vs targets

| Requirement | Target | Achieved | Verification class | Evidence |
|---|---|---|---|---|
| Modeled assets | 20+ | 24 (22 simulated, 2 live local processes) | SIMULATED / LIVE_LOCAL | inventory/assets.json |
| Executable controls | 50+ | 62 | SIMULATED + LIVE_LOCAL | security/controls/catalog.yaml, assessment/*.json |
| Remediation workflows | 15+ | 18 | SIMULATED (+ LIVE_LOCAL for WF-12/14/17) | remediation/*.json |
| Assessment scenarios | 25+ | 35 (35 pass, 0 fail, 0 skip) | mixed, per scenario | scenarios/results.json |
| Automated tests | 100+ | 288 run: 288 passed, 0 failed, 0 errors, 0 skipped | runner output | tests/junit.xml |
| Incident runbooks | 10+ | 11 written; 3 executed as exercises (RB-01, RB-05, RB-07) + RB-11 via forced failure | documented / SIMULATED | security/runbooks/, scenarios S29, S33–S35 |

## 3. Control assessment before and after remediation

| Run | pass | fail | unknown | exception | not_applicable | coverage |
|---|---|---|---|---|---|---|
| pre | 316 | 48 | 1 | 0 | 349 | 316/365 = 0.8658 |
| post | 341 | 25 | 0 | 0 | 348 | 341/366 = 0.9317 |

Coverage formula: pass / (pass + fail + unknown + exception); not_applicable excluded. Sample size = all evaluations in the run (714 pre).

![](figures/fail_by_domain.svg)

Remaining failures after remediation are expected and documented: most are VUL-01 (no scanner report covers that asset within 7 days — only fixture reports for a few hosts were imported), the deliberately unresolved forced-failure targets, and controls whose remediation requires a decision rather than a workflow (e.g. IAM-07 service owner).

## 4. Findings and risk

Open findings: 52 before → 29 after. Final status counts: {'closed': 27, 'in_progress': 0, 'open': 29, 'reopened': 0, 'risk_accepted': 0}.

![](figures/findings_by_priority.svg)

EPSS/KEV values used anywhere in this run come from `lab/fixtures/exploit-attributes-SYNTHETIC.json` and are labelled synthetic in each finding's provenance. Findings without such data keep them as unknown (listed in `risk.components.unknown`).

## 5. Remediation jobs (this run)

| Workflow | Target | Status | Note |
|---|---|---|---|
| WF-01 | asset:ops-ws-01 | succeeded |  |
| WF-02 | identity:tmp_contractor | succeeded |  |
| WF-02 | identity:old_jdoe | succeeded |  |
| WF-03 | identity:eng_mallory | succeeded |  |
| WF-03 | asset:it-ws-01 | succeeded |  |
| WF-05 | vpn:VPN-003 | succeeded |  |
| WF-05 | vpn:VPN-002 | succeeded |  |
| WF-06 | env:network | succeeded |  |
| WF-09 | asset:eng-ws-02 | succeeded |  |
| WF-10 | asset:fin-app-01 | succeeded |  |
| WF-11 | asset:eng-build-01 | succeeded |  |
| WF-12 | asset:sf-labfs-live | succeeded |  |
| WF-13 | secret:SEC-DBCRED | succeeded |  |
| WF-13 | secret:SEC-APIKEY | succeeded |  |
| WF-14 | cert:CERT-API | succeeded |  |
| WF-14 | cert:LIVE-demo-app | succeeded |  |
| WF-15 | asset:hr-app-01 | succeeded |  |
| WF-11 | asset:ops-mon-01 | rolled_back | postcondition_failure |
| WF-15 | asset:fin-app-01 | needs_attention | postcondition_and_rollback_failure |
| WF-17 | env:backup | succeeded | restore ok |
| WF-18 | env:findings | succeeded |  |

## 6. Measured results (raw values in metrics/measurements.json)

- Assessment throughput: 714 evaluations per full run, median 0.4991 s over 5 runs (1430.6 evaluations/s).
- API latency `/api/v1/assets?limit=50`: p50 4.964 ms, p95 5.381 ms (n=50, in-process ASGI, no network).
- API latency `/api/v1/findings?status=active&limit=50`: p50 18.475 ms, p95 20.148 ms (n=50, in-process ASGI, no network).
- API latency `/api/v1/status`: p50 15.175 ms, p95 16.577 ms (n=50, in-process ASGI, no network).
- Observation → alert processing: p50 8.001 ms, p95 13.406 ms (n=20).
- Approved change → verified result: median 21.85 ms, p95 74.76 ms (n=21 jobs).
- Backup isolated restore (LIVE_LOCAL): median 0.0211 s (n=5); checksum, integrity_check and row counts verified each time.
- Rollback outcomes: {'failed': 0, 'needs_attention': 1, 'rolled_back': 1, 'succeeded': 19}.
- Limitations: single small lab dataset, 1 vCPU sandbox, SQLite; not representative of production scale.

## 7. Tests and coverage

Runner: pytest, 288 test cases at 2026-12-22T14:46:58.381949+00:00 (111.398 s). By category: {'control matrix (pos/neg)': 97, 'DB-backed controls': 20, 'events/incidents': 12, 'units': 47, 'workflows': 37, 'e2e + scenarios': 37, 'integration': 22, 'security-negative': 16}.
The control-matrix category consists of paired positive/negative tests (one pair per simulator-observed control); scenario tests re-run the 35 lab scenarios.
Line coverage of `sentinelforge` package: 92.7% (4129 statements, 300 missed). Branch coverage was not measured.
Core modules: audit.py 100.0%, auth/__init__.py 100.0%, auth/rbac.py 100.0%, auth/tokens.py 95.3%, controls/__init__.py 100.0%, controls/engine.py 94.4%, controls/evaluators.py 94.4%, evidence.py 98.5%, findings.py 95.0%, risk.py 100.0%, scope.py 92.5%, workflows/__init__.py 100.0%, workflows/defs.py 86.8%, workflows/engine.py 86.9%.

## 8. Scenarios

| ID | Title | Class | Result |
|---|---|---|---|
| S01 | Duplicate inventory ingestion reconciles the same asset | SIMULATED | PASS |
| S02 | Unowned asset detected and reconciled | SIMULATED | PASS |
| S03 | Unauthorized user detected and disabled | SIMULATED | PASS |
| S04 | Privilege drift detected and corrected | SIMULATED | PASS |
| S05 | Expired privileged access grant rejected and revoked | SIMULATED | PASS |
| S06 | Dormant identity reported | SIMULATED | PASS |
| S07 | Invalid, expired or wrongly scoped token denied | SIMULATED | PASS |
| S08 | Cross-department API access denied | SIMULATED+LIVE_LOCAL | PASS |
| S09 | Non-approver cannot approve a change | SIMULATED | PASS |
| S10 | Operator cannot bypass approval through direct API | SIMULATED | PASS |
| S11 | Approval invalidated by changed plan or changed environment | SIMULATED | PASS |
| S12 | Network policy blocks unauthorized test connectivity | SIMULATED+CONTRACT_TESTED | PASS |
| S13 | Network configuration drift restored | SIMULATED | PASS |
| S14 | Revoked or out-of-scope VPN peer loses access | SIMULATED | PASS |
| S15 | Missing endpoint heartbeat produces alert | SIMULATED | PASS |
| S16 | Test endpoint quarantine and release verified | SIMULATED | PASS |
| S17 | Approved vulnerability report ingested and deduplicated | CONTRACT_TESTED | PASS |
| S18 | Missing exploitability data retained as unknown | CONTRACT_TESTED | PASS |
| S19 | Risk priority changes with documented asset criticality | CONTRACT_TESTED | PASS |
| S20 | Overdue remediation appears in SLA queue and escalates | SIMULATED | PASS |
| S21 | Finding reopens when failed verification recurs | SIMULATED | PASS |
| S22 | Certificate expiry detected and renewal validated | LIVE_LOCAL | PASS |
| S23 | Secret rotation completes without leaking secret values | SIMULATED+LIVE_LOCAL | PASS |
| S24 | Synthetic sensitive-data canary produces evidence | LIVE_LOCAL | PASS |
| S25 | Configuration hardening drift detected and remediated | LIVE_LOCAL | PASS |
| S26 | Backup restored and contents verified | LIVE_LOCAL | PASS |
| S27 | Connector timeout handled with bounded retry | SIMULATED | PASS |
| S28 | Duplicate job submission does not repeat change | SIMULATED | PASS |
| S29 | Injected post-condition failure triggers rollback and re-check | SIMULATED | PASS |
| S30 | Out-of-scope assessment target rejected | SIMULATED | PASS |
| S31 | Evidence hash mismatch detected | LIVE_LOCAL | PASS |
| S32 | Unknown or unavailable control source never reported as pass | SIMULATED | PASS |
| S33 | Incident exercise RB-01: compromised user | SIMULATED | PASS |
| S34 | Incident exercise RB-05: endpoint loss of visibility | SIMULATED | PASS |
| S35 | Incident exercise RB-07: misconfiguration drift | SIMULATED | PASS |

## 9. Integration status

Status counts: {'fixture-tested': 7, 'deferred': 14, 'alternative': 8, 'deployable-not-run': 4, 'simulated': 2, 'live-verified': 4}. Only tools with status `live-verified` were actually executed.

| Tool | Status | Class | Version observed |
|---|---|---|---|
| keycloak | fixture-tested | CONTRACT_TESTED | not run |
| freeipa | deferred | NOT_RUN | not run |
| samba-ad | deferred | NOT_RUN | not run |
| jumpserver | deferred | NOT_RUN | not run |
| opnsense | alternative | SIMULATED | not run |
| nftables | deployable-not-run | NOT_RUN | not run |
| wireguard | simulated | SIMULATED | not run |
| headscale | deferred | NOT_RUN | not run |
| wazuh | simulated | SIMULATED | not run |
| osquery | deferred | NOT_RUN | not run |
| suricata | fixture-tested | CONTRACT_TESTED | not run |
| zeek | deferred | NOT_RUN | not run |
| wireshark-tshark | deferred | NOT_RUN | not run |
| netbox | fixture-tested | CONTRACT_TESTED | not run |
| glpi | alternative | NOT_RUN | not run |
| greenbone-openvas | fixture-tested | CONTRACT_TESTED | not run |
| nuclei | fixture-tested | CONTRACT_TESTED | not run |
| openscap | deferred | NOT_RUN | not run |
| lynis | deferred | NOT_RUN | not run |
| ansible | deployable-not-run | NOT_RUN | not run |
| openbao | alternative | SIMULATED | not run |
| step-ca | alternative | NOT_RUN | not run |
| openssl | live-verified | LIVE_LOCAL | 3.0.13 |
| opendlp | alternative | NOT_RUN | not run |
| yara | alternative | LIVE_LOCAL | not run |
| metasploit-framework | deferred | NOT_RUN | not run |
| sqlmap | deferred | NOT_RUN | not run |
| ciso-assistant-community | fixture-tested | CONTRACT_TESTED | not run |
| defectdojo | alternative | NOT_RUN | not run |
| restic | alternative | NOT_RUN | not run |
| borgbackup | deferred | NOT_RUN | not run |
| sqlite-backup-engine | live-verified | LIVE_LOCAL | not run |
| prometheus | fixture-tested | CONTRACT_TESTED | not run |
| grafana | deployable-not-run | NOT_RUN | not run |
| postgresql | deployable-not-run | NOT_RUN | not run |
| python | live-verified | LIVE_LOCAL | 3.12.3 |
| bash | live-verified | LIVE_LOCAL | 5.2.21(1)-release |
| go | deferred | NOT_RUN | not run |
| powershell | deferred | NOT_RUN | not run |

## 10. Threats, limitations and remaining work

- PostgreSQL, Keycloak, Wazuh, Suricata, Greenbone, NetBox, Prometheus and Grafana were not run (no container runtime in the build environment). Their adapters are fixture-tested or configuration-only.
- Backup snapshots are not encrypted (Restic unavailable). Do not store real data with this engine.
- The audit log is hash-chained (tamper-evident) but not immutable; the chain head is exported per run as an external anchor.
- The simulation-only IdP is a development convenience and is disabled (404, fail-closed startup) outside the simulation profile.
- Rate limiting and metrics are per-process in-memory; multi-replica deployment needs a shared store.
- Risk weights are lab assumptions, not calibrated against real incident data.
- No screenshots are included: no browser was available for genuine UI capture.
- Framework mappings are identifiers chosen by the author; they are not certified mappings and this is not an audit.

## 11. Reproduction

```
make bootstrap      # install pinned Python dependencies
make test           # 1) tests -> var/test-results
make evidence       # 2) new evidence/runs/<UTC> directory
make report         # 3) regenerate this report from the latest run
make demo           # seeded demo through the CLI;  make serve -> http://127.0.0.1:8080/ui/
```
