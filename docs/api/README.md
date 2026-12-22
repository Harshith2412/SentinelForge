# API reference

The machine-readable spec is `docs/api/openapi.json`, exported from the running app by `scripts/generate_docs.py`.

## Authentication
`Authorization: Bearer <RS256 JWT>`. The verifier checks iss, aud, signature, exp, iat and sub. In the simulation profile, tokens come from `POST /sim-idp/token {"username": ...}` (rate limited to 30 per minute per client). In other profiles they come from the configured OIDC provider.

## Errors
Errors return `{"error": <message>}`, or `{"error": "validation failed", "details": [...]}` with status 422. Unhandled errors return 500 with `{"error": "internal error", "correlation_id"}` and no stack traces. Every response carries `X-Correlation-ID` and `X-SentinelForge-Profile`.

## Pagination
List endpoints accept `limit` (bounded) and `offset` and return `total`.

## Idempotency and workflow semantics
`POST /api/v1/plans/{id}/execute` requires an `Idempotency-Key` header. Repeating the same key returns the same job with `duplicate_submission: true`. A different key for a plan that already has a job returns 409. Approval requires the exact `plan_hash`. Revising a plan (`PATCH`, with an optimistic `version`) creates a new hash and voids earlier approvals. `?wait=true` executes inline; otherwise `POST /api/v1/worker/run-once` processes the queue.

## Permissions (server-side)
| Permission | Roles |
|---|---|
| read | admin, analyst, approver, auditor, operator |
| assess | admin, analyst, operator |
| inventory:import | admin, analyst |
| findings:import | admin, analyst |
| findings:triage | admin, analyst |
| plan:create | admin, operator |
| plan:approve | approver |
| job:execute | operator |
| job:rollback | operator |
| exception:create | admin, analyst |
| exception:approve | approver |
| incident:manage | admin, analyst, operator |
| events:write | admin, service |
| audit:read | admin, auditor |
| evidence:export | admin, analyst, auditor |
| sim:control | admin |
| backup:run | admin, operator |

Service identities additionally need the `events:write` scope claim. Department scope filters list results and returns 404 for out-of-scope objects.

## Endpoints
| Method | Path | Summary |
|---|---|---|
| GET | `/` | Root |
| GET | `/api/v1/alerts` | Alerts |
| POST | `/api/v1/alerts/{aid}/incident` | Alert Incident |
| POST | `/api/v1/assess` | Assess |
| GET | `/api/v1/assets` | Assets |
| GET | `/api/v1/assets/{hostname}` | Asset |
| GET | `/api/v1/audit` | Audit Log |
| POST | `/api/v1/backup/run` | Backup |
| GET | `/api/v1/controls` | Controls |
| GET | `/api/v1/evaluations` | Evaluations |
| POST | `/api/v1/events` | Post Event |
| GET | `/api/v1/events` | List Events |
| POST | `/api/v1/events/heartbeat-sweep` | Sweep |
| GET | `/api/v1/evidence` | Evidence List |
| GET | `/api/v1/exceptions` | List Exc |
| POST | `/api/v1/exceptions` | Mk Exc |
| POST | `/api/v1/exceptions/{eid}/approve` | Approve Exc |
| GET | `/api/v1/findings` | List Findings |
| POST | `/api/v1/findings/import` | Import Findings |
| GET | `/api/v1/findings/{fid}` | One Finding |
| PATCH | `/api/v1/findings/{fid}` | Triage |
| POST | `/api/v1/findings/{fid}/verify-fix` | Verify Fix |
| GET | `/api/v1/identities` | Identities |
| GET | `/api/v1/incidents` | Incidents |
| POST | `/api/v1/incidents` | Mk Inc |
| POST | `/api/v1/incidents/{iid}/transition` | Inc Transition |
| GET | `/api/v1/integrations` | Integrations |
| POST | `/api/v1/inventory/import` | Inv Import |
| GET | `/api/v1/jobs` | Jobs |
| GET | `/api/v1/jobs/{jid}` | Job |
| POST | `/api/v1/jobs/{jid}/rollback` | Rollback |
| GET | `/api/v1/me` | Me |
| POST | `/api/v1/plans` | Mk Plan |
| GET | `/api/v1/plans` | Plans |
| GET | `/api/v1/plans/{pid}` | Plan |
| PATCH | `/api/v1/plans/{pid}` | Revise |
| POST | `/api/v1/plans/{pid}/approve` | Approve |
| POST | `/api/v1/plans/{pid}/execute` | Execute |
| GET | `/api/v1/reports/compliance` | Compliance |
| GET | `/api/v1/reports/summary` | Summary |
| GET | `/api/v1/risk/sla-queue` | Sla Queue |
| GET | `/api/v1/runs` | Runs |
| POST | `/api/v1/sim/advance` | Advance |
| POST | `/api/v1/sim/inject` | Inject |
| POST | `/api/v1/sim/seed` | Reseed |
| GET | `/api/v1/status` | Status |
| POST | `/api/v1/worker/run-once` | Worker |
| GET | `/api/v1/workflows` | Workflows |
| GET | `/health` | Health |
| GET | `/metrics` | Prom |
| GET | `/ready` | Ready |
| POST | `/sim-idp/token` | Sim Token |
| GET | `/sim-idp/users` | Sim Users |
| GET | `/ui/{path}` | Ui |

## Examples
```bash
TOKEN=$(curl -s -X POST localhost:8080/sim-idp/token -H 'content-type: application/json' -d '{"username":"olu.operator"}' | jq -r .access_token)
curl -s -X POST localhost:8080/api/v1/plans -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
     -d '{"workflow":"WF-11","target":"asset:eng-build-01","params":{"port":6379}}'
curl -s -X POST 'localhost:8080/api/v1/plans/1/execute?wait=true' -H "authorization: Bearer $TOKEN" -H 'Idempotency-Key: 7c1e'
```
