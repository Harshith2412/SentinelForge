# SentinelForge

SentinelForge is a security control and assurance platform for a **fictional** enterprise. It covers the whole cycle: discover, assess, prioritize, approve, remediate, verify independently, roll back when needed, record evidence and watch for recurrence. The goal is to show security-engineering work that actually runs, so every reported number comes from an executed run.

> **Profile actually exercised: `simulation` only.** It runs a deterministic simulated enterprise plus real local components: an OpenSSL PKI, real file-permission remediation, a canary scan of a real filesystem, SQLite backup with isolated restore, and a FastAPI demo app. PostgreSQL, Keycloak, Wazuh, Suricata, Greenbone and the cloud templates were **not** run (no container runtime in the build environment). See the integration status below.

## Independent portfolio review

The review reproduced the original 288 passing tests and corrected incident department
authorization. The updated suite has **291 passing tests** (including all 35 lab scenarios);
see [audit report and evidence](docs/PORTFOLIO_AUDIT.md). The historical run below remains the
original baseline and the simulation profile remains the only fully exercised deployment.

## Architecture

```mermaid
flowchart LR
  U[UI / CLI] -->|RS256 bearer| API[FastAPI control plane\nRBAC + department scope]
  API --> P[62-control policy engine] & R[risk-v1] & W[approval-bound remediation] & E[events / incidents]
  P -->|observations| S[(simulator)] & L[(live local: OpenSSL, lab-fs, backup, demo app)]
  W -->|approved changes| S & L
  API --> A[(hash-chained audit)] & V[(evidence + SHA-256)]
```

Details, trust boundaries and sequence diagrams are in `docs/architecture/architecture.md`, and the threat model is in `security/threat-model/threat-model.md`.

## Verified status (evidence run `20261222T144932Z`)

| Item | Target | Achieved |
|---|---|---|
| Modeled assets | 20+ | 24 (22 simulated, 2 live local) |
| Executable controls | 50+ | 62 |
| Remediation workflows | 15+ | 18 |
| Lab scenarios | 25+ | 35 run, 35 passed |
| Automated tests | 100+ | 288 run: 288 passed, 0 failed, 0 skipped; line coverage 92.7% |
| Incident runbooks | 10+ | 11 (4 exercised) |

The full report is `reports/FINAL_ENGINEERING_REPORT.md` (with an HTML version). The requirement-by-requirement status is in `docs/STATUS_MATRIX.md` and `docs/traceability.csv`.

## Quickstart (simulation profile)

Prerequisites: Python 3.11 or later and OpenSSL. Run `make doctor` to check them.

```bash
python3 -m venv .venv && source .venv/bin/activate
make bootstrap      # pinned dependencies (backend/requirements.lock)
make sim-up         # schema + seeded environment in var/
make demo           # scripted CLI demo: assess -> plan -> refused -> approve -> execute -> verify -> forced rollback -> report
make serve          # http://127.0.0.1:8080/ui/  (sign in with a simulation user, e.g. sf.admin, olu.operator, amara.approver)
make test           # 291 tests + coverage after review -> var/test-results
make evidence       # new evidence/runs/<UTC> directory
make report         # regenerate reports from the latest run
make package        # ../SentinelForge_Complete.zip + checksum
make teardown       # remove SentinelForge runtime state under var/ only
```

Expected `make demo` output: the unapproved execution is refused, job 1 is `succeeded` with `END-04 pass`, job 2 is `rolled_back`, then a summary report prints.

## Simulation vs live

Every control evaluation, export and report line carries a classification:

- **SIMULATED**: produced by the deterministic simulator.
- **LIVE_LOCAL**: a real local process or tool was exercised.
- **CONTRACT_TESTED**: an adapter run against fixtures.
- **NOT_RUN**: configuration exists but was never executed.

The UI shows a profile badge. No result is labelled LIVE_CLOUD.

## Integration status

- **Live-verified:** OpenSSL, the SQLite backup engine, the canary classifier (a YARA-equivalent rule; the YARA binary was not installed), Python and Bash.
- **Fixture or contract-tested:** Keycloak OIDC token verification, NetBox, Nuclei, Greenbone/OpenVAS, Suricata EVE, Prometheus exposition, and the CISO Assistant export.
- **Simulated:** Wazuh agent health, WireGuard peers, OPNsense ruleset, OpenBao rotation.
- **Not run, alternative or deferred:** everything else.

The full list is in `integrations/manifest.yaml` and `docs/integration-guide.md`.

## Safety

- Assessments target only exact lab-inventory entries in 10.66.0.0/16; there are no public-Internet or host-LAN targets.
- There is no exploitation tooling.
- Fault injection, clock control and the simulated IdP exist only in the simulation profile. Other profiles refuse to start without OIDC configuration.
- Ports bind to loopback by default. See `SECURITY.md`.

## Known limitations

- PostgreSQL behaviour is not validated; all runs used SQLite.
- Backup snapshots are not encrypted.
- The audit log is tamper-evident, not immutable.
- Rate limiting and metrics are per process.
- Risk weights are uncalibrated lab assumptions.
- There are no UI screenshots (no browser was available).
- Starlette deprecates the httpx-based test client used here.

## Troubleshooting and documentation

- Troubleshooting: `docs/troubleshooting/troubleshooting.md`
- Operations: `docs/operations/`
- Testing: `docs/testing/`
- API: `docs/api/` (OpenAPI is exported to `docs/api/openapi.json`)
- Cloud path: `docs/deployment/cloud-migration.md`
- Developer guide: `docs/developer-guide.md`
- Portfolio guide: `docs/portfolio-guide.md`
