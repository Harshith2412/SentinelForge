# Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `/ready` returns 503 | Environment not seeded | `make sim-up` |
| `RuntimeError ... fail closed` at startup | Non-simulation profile without OIDC settings | Set `SF_OIDC_ISSUER` and `SF_OIDC_JWKS_URL`, or use `SF_PROFILE=simulation` |
| 403 "no valid approval for this exact plan version" | Plan revised, approval expired (24 h simulated clock), or not yet approved | Re-approve the current `plan_hash` |
| Job `failed`, "environment changed since plan was approved" | Before-state drift | Create a new plan |
| 409 "target locked" | Another job holds the target lock | Wait, then `POST /api/v1/worker/run-once` |
| APP-* controls `unknown` | Demo app not reachable (`SF_DEMO_APP_URL` set but service down) | Start it with `python -m sentinelforge.demoapp`, or unset the URL to use the in-process probe |
| SEC-05/06 live `unknown` | OpenSSL missing, or `var/pki` deleted | Install OpenSSL; re-seed |
| `database is locked` | Concurrent writers on SQLite | Use one server process; PostgreSQL for concurrency |
| 429 from `/sim-idp/token` | Rate limit of 30 per minute | Reuse tokens (15 min TTL) |
