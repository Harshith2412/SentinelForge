# Developer guide

## Repository layout

| Path | Contents |
|---|---|
| `backend/sentinelforge/` | Control-plane package (api, auth, controls, workflows, providers, findings, risk, events, incidents, evidence, audit, scenarios) |
| `backend/migrations/` | Alembic migrations |
| `backend/tests/` | Unit and component tests |
| `tests/` | Integration, security and e2e tests |
| `cli/sf.py` | CLI; always goes through the API |
| `lab/fixtures/` | Synthetic reports and payloads |
| `security/` | Control catalog, runbooks, detections, threat model |
| `scripts/` | Pipeline, reports, docs, packaging |
| `infrastructure/` | Compose, Ansible, OpenTofu, cloud-init (not run) |

## Adding a control

1. Add an entry to `security/controls/catalog.yaml` (id, targets, applicability, severity, evidence, remediation, mappings).
2. Add an evaluator to `controls/evaluators.py` with `@control("ID")`. Return `Result` objects, and return `U(...)` whenever an observation is missing.
3. Add a positive and a negative case to `backend/tests/test_controls_matrix.py`. Catalog loading fails if an evaluator is missing.

## Adding a workflow

1. Add a builder in `workflows/defs.py` that returns step data (`S` sets simulator state, `L` performs a live action, `D` changes a database record).
2. Declare `verify` (control, target) pairs, plus `postcheck` if a control cannot express the postcondition.
3. For a new live action, implement both `_apply` and `_invert`. Mark the workflow `reversible=False` if inversion is unsafe.
4. Add the workflow to `VALID` in `test_workflows.py`.

## Adding an adapter

Implement a parser or client that produces normalized `findings.upsert` calls or `EventIn` envelopes. Then:

- validate scope against inventory;
- cap sizes;
- add a contract fixture and a test marked `@pytest.mark.contract`;
- update `integrations/manifest.yaml`. Never claim `live-verified` without an executed run.

## Conventions

- `make lint` must pass.
- No secrets in code.
- Use fixed-argument subprocess calls only.
- Read times from the provider clock (`platform.now`) for simulated observations, and use `utcnow()` for wall-clock records.

## Release

`make all` runs test, evidence, report and package. Update the CHANGELOG and tag the release.
