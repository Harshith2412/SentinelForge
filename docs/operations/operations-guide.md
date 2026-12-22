# Operations guide

Commands marked (verified) were executed in the build environment. Commands marked (not run) need tooling that was not available there.

## Provisioning and startup (simulation)

```bash
make doctor                # (verified) prerequisite report per profile
make bootstrap             # (verified via pip) installs backend/requirements.lock
make sim-up                # (verified) schema + seeded environment in var/ (mode 0700)
make serve                 # (verified) uvicorn on 127.0.0.1:8080; UI at /ui/
```

Health checks:

- `GET /health` reports liveness, version and profile.
- `GET /ready` returns 503 until the environment is seeded.
- `GET /metrics` returns the Prometheus text format and needs a bearer token.

## Local-core (not run)

1. Create secret files: `var/secrets/pg_password`, `var/secrets/kc_admin_password` and `var/secrets/sf_database_url`, each 0600, generated with `openssl rand -base64 32`.
2. Run `make local-up`.
3. In Keycloak, create users carrying the `departments` attribute and realm roles.
4. Set `SF_OIDC_ISSUER`/`SF_OIDC_JWKS_URL`. The control plane refuses to start without them.

PostgreSQL migrations: `cd backend && SF_DATABASE_URL=... alembic upgrade head`. These migrations were validated on SQLite only.

## Monitoring

Prometheus scrape config: `infrastructure/compose/prometheus.yml`. Grafana dashboard: `infrastructure/compose/grafana-dashboard.json`. Both use only metrics the app actually exposes:

- `sf_http_requests_total`
- `sf_http_request_seconds_sum`
- `sf_findings`
- `sf_jobs`
- `sf_process_uptime_seconds`
- `sf_profile_info`

## Backup and restore (verified)

- `POST /api/v1/backup/run` (or `sf backup`) takes a consistent SQLite snapshot (online backup API) as tar.gz with SHA-256.
- WF-17 restores into `var/restore-tests/<snapshot>-job<id>` and checks the archive checksum, `integrity_check`, row counts per table and the DB SHA-256.
- Never restore over the live database. To recover, stop the service, then copy the verified restored DB into place.
- Snapshots are **not encrypted**. Use Restic for anything beyond the lab.

## Upgrades

1. Run `make backup` (or call the API).
2. Install the new lock file.
3. Run `alembic upgrade head`.
4. Run `make test`.
5. Run `make evidence` and compare `comparison.json` with the previous run.

## Configuration changes

The control catalog is versioned by content hash (`policy_version`), and every evaluation records the version it used. Change thresholds in `catalog.yaml` → `params`, then re-run the assessment.

## Account lifecycle

Platform users come from the IdP (Keycloak in non-simulation profiles). Lab identities (the simulated directory) are reviewed through IAM-01 to IAM-10 and changed only through WF-02, WF-03 and WF-04, each with approval.

## Secrets and certificates

- The simulated IdP signing key is at `var/secrets/sim-idp-signing.pem` (0600). It is regenerated if deleted, which invalidates outstanding tokens.
- The lab CA is at `var/pki/ca.key` (0600). Renew leaf certificates with WF-14. Rotating the CA means deleting `var/pki` and re-seeding.
- Lab service secrets are in `var/vault-sim/*.secret` (0600). Rotate them with WF-13. Values never appear in evidence: SEC-04 checks for this, and the evidence pipeline scans its own run directory.

## Decommissioning

`make teardown` removes only SentinelForge runtime state under `var/`. `make local-down` stops only containers in the `sentinelforge` compose project. Neither touches other files, containers or networks.
