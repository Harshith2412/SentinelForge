# BUILD_STATE

Last updated 2026-12-22. Latest evidence run: `evidence/runs/20261222T144932Z`.

## Build environment (observed)

- Hardware: x86_64, 1 vCPU, 3.9 GB RAM, root inside a sandbox VM.
- Software: Python 3.12.3, OpenSSL 3.0.13, Node 22, make, zip.
- Not available: container runtime, PostgreSQL, Go, PowerShell, Ansible, nftables tools, Restic, tshark, YARA, OpenTofu, browser.
- Network: egress limited to package registries and GitHub.

## Implemented and verified (simulation profile)

All milestones are complete for the simulation profile: foundation, lab, integrations (fixture and contract level), control plane, remediation, UI, validation, evidence, documentation and packaging.

Final command results:

| Command | Result |
|---|---|
| `make test` | exit 0: 288 passed, 0 failed, 0 skipped; 92.7% line coverage |
| `make lint` (ruff) | exit 0 |
| `make security-check` | exit 0: bandit 0 medium / 0 high (2 documented nosec); secret scan clean; pip-audit no known vulnerabilities |
| `make evidence` | exit 0: 35/35 scenarios, 117 API calls with expected status, 0 secret leaks |
| `make report` | exit 0 |
| `python3 scripts/generate_docs.py` | exit 0 |
| `make demo` | exit 0: unapproved execution refused, job 1 succeeded (END-04 pass), job 2 rolled back, summary uses full run (316/365) |

## Blockers (environmental)

| Item | Status |
|---|---|
| local-core (PostgreSQL, Keycloak, demo app as a container) | not run |
| local-extended (Prometheus, Grafana, Wazuh, Greenbone, Suricata) | not run |
| cloud-ready (`tofu validate` / plan) | not run |
| CI workflow | not executed on a runner |
| UI screenshots | not captured |
| Packet captures | none generated |
| PowerShell / Go | not included |

## Remaining work (ordered)

1. Bring up `make local-up` on a host with Docker. Validate Alembic on PostgreSQL. Run the OIDC flow against Keycloak and raise the Keycloak status to live-verified only after an executed run.
2. Restic adapter with encryption; rerun S26.
3. Wazuh or Suricata live feeds in lab VMs (`infrastructure/optional-tools/README.md`).
4. Migrate the test client from httpx to httpx2 (Starlette deprecation warning).
5. Branch coverage; property-based tests for the risk model and normalizer.
6. Browser-captured UI screenshots.
7. Shared-store rate limiting for multi-replica deployments.

## How to continue

Run `make doctor`, then `make test`, then `make evidence`, then `make report`, then `make package`. All state lives in `var/`, and `make teardown` clears it.

## Package smoke test (clean extraction to a temporary directory)

| Step | Result |
|---|---|
| `unzip -t` | no errors |
| Root directory | single `SentinelForge/` |
| Archive contents | no .git, caches, runtime database, keys or secret files |
| `PACKAGE_MANIFEST.sha256` | all 235 digests verified |
| `make doctor` | exit 0 |
| `make sim-up` | exit 0 |
| `make demo` | exit 0 (refused, then succeeded, then rolled back) |
| Integration, security and lifecycle tests | 40 passed |
| `python3 cli/sf.py scenarios` | 35/35 passed |

This test was run on the build immediately before this file was updated. The rebuilt archive differs only in this file, and its manifest and demo are re-checked after rebuilding.
