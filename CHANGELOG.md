# Changelog

## 0.1.0 — 2026-12-22

First release. Simulation profile verified; local-core and cloud templates are not run.

### Added

- Control plane with 62 controls, 18 workflows, the risk-v1 model, events, incidents, evidence, audit, the API, UI and CLI.
- 35 scenarios, 288 automated tests, the evidence pipeline, report and docs generators, and packaging.

### Fixed during build (found by tests or tooling)

- Opening an incident from an alert now enforces department scope.
- Policy findings close when a fresh evaluation is not applicable (for example, an identity that has been disabled). Unknown results never close a finding.
- Verification accepts a target that the workflow removed, after checking fresh state (revoked grant).
- Fault injection no longer tries to invert irreversible steps, which previously crashed the job.
- WF-13 secret rotation gained a consumer-version postcondition. Before this, an injected fault could leave the secret and its consumers on different versions while SEC-02 and SEC-03 still passed.
- Reports and the overview use the latest full assessment, not the partial verification re-check that follows a remediation.
- Upgraded PyJWT (to 2.15.1), Starlette (to 1.11.2, via FastAPI 0.168.4) and pytest (to 9.2.0) after pip-audit reported published advisories against the earlier pins.
- The backup engine validates SQLite identifiers (bandit B608).
- Job timing uses a high-resolution clock; the earlier 1-second resolution produced unusable zero measurements.
- The migration test imports the models explicitly; it previously depended on import order.
