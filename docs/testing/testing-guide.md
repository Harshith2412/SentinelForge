# Testing guide

| Command | Scope | Runtime (1 vCPU sandbox) | Requirements |
|---|---|---|---|
| `make test` | all tests + coverage + JUnit → var/test-results | about 2 min | Python deps, OpenSSL |
| `make test-integration` | tests/integration and tests/security | about 30 s | same |
| `make test-e2e` | lifecycle + 35 scenarios | about 40 s | same |
| `python cli/sf.py scenarios` | scenarios with a PASS/FAIL table | about 20 s | same |
| `make lint` / `make security-check` | ruff; bandit + secret scan + pip-audit | about 20 s | pip-audit for the audit step |
| `make evidence` | full evaluation pipeline + measurements | about 30 s | same |

## Test categories

- Unit (`backend/tests/test_units.py`): risk formula and boundaries, normalizer, audit chain, redaction, scope, tokens, RBAC, PKI, labfs and backup.
- Control matrix (`test_controls_matrix.py`): a positive and a negative case for each simulator-observed control. Each case mutates the environment so the evaluator must reach the result; no result is assigned.
- DB-backed controls (`test_db_controls.py`): the VUL-*, OPS-*, SEC-04, SEC-08 and END-08 live paths, plus exceptions.
- Workflows (`test_workflows.py`): every workflow executes and verifies, plus approval binding, expiry, locks, idempotency, rollback, irreversible escalation and fault-injection gating.
- Integration (`tests/integration`): Alembic upgrade, check and downgrade; API operations; static checks of the infra artifacts.
- Security-negative (`tests/security`): authentication on every protected route, headers, CORS, body limits, rate limits, scope isolation, privilege escalation, path traversal, error leakage, fail-closed startup.
- End-to-end (`tests/e2e`): the full lifecycle, a forced failure with real rollback, and all 35 scenarios.

Markers: `contract` means adapter tests against fixtures only, which do not prove a live integration. `live_local` means a real local tool or process was exercised. `simulated` means the deterministic simulator. `scenario` means a full lab scenario.

Skipped or unavailable tests are never counted as passes. The JUnit XML records skipped counts, and the report shows them.

Coverage is line coverage of the `sentinelforge` package. Branch coverage is not measured. Excluded: none.
