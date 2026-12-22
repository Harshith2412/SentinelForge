# SentinelForge architecture

## Components and trust boundaries

```mermaid
flowchart TB
  subgraph Users["Employees / administrators / developers (untrusted until authenticated)"]
    UI[Browser console /ui]
    CLI[sf CLI]
  end
  subgraph IdP["Identity boundary"]
    KC[Keycloak realm (local-core, NOT RUN here)]
    SIM[Simulation-only IdP (simulation profile)]
  end
  subgraph CP["SentinelForge control plane (trust boundary: token verification + RBAC + dept scope)"]
    API[FastAPI API]
    POL[Policy engine: 62 controls]
    RISK[risk-v1]
    WF[Remediation orchestrator: plan / approve / queue / verify / rollback]
    EVT[Event ingestion + alert rules]
    INC[Incidents]
    AUD[(Hash-chained audit)]
    EV[(Evidence store + SHA-256)]
    DB[(SQLite here / PostgreSQL path)]
  end
  subgraph Prov["Observation and change providers"]
    SIMENV[Deterministic enterprise simulator]
    PKI[OpenSSL PKI - LIVE]
    FS[Lab filesystem - LIVE]
    BK[SQLite backup engine - LIVE]
    DEMO[Loopback demo API - LIVE]
    FIX[Scanner/IDS/NetBox fixtures - CONTRACT]
  end
  UI & CLI -->|Bearer RS256 token| API
  KC -. JWKS .-> API
  SIM -->|signs tokens| API
  API --> POL & WF & EVT & INC
  POL -->|reads observations| Prov
  WF -->|approved changes only| SIMENV & PKI & FS & BK
  DEMO -->|security events via spool| EVT
  FIX -->|report import| API
  API --> AUD & EV & DB
```

Data enters the control plane at four points: authenticated API calls, report imports (Nuclei, OpenVAS, Suricata, NetBox), the event spool or `POST /api/v1/events` (service identity with the `events:write` scope), and provider observations read during an assessment.

Changes leave the control plane only through `workflows/engine.py::_apply`. That path runs only after approval re-validation, a before-state staleness check and acquisition of the target lock.

## Network zones (lab policy, default deny)

```mermaid
flowchart LR
  user[user 10.66.10.0/24] -->|443, 8443| app[app 10.66.20.0/24]
  app -->|5432| db[db 10.66.30.0/24]
  mgmt[mgmt 10.66.40.0/24] -->|22, 3389| user & app & db
  vpn[vpn 10.66.60.0/24] -->|443| app
  assess[assessment 10.66.50.0/24] -->|any| app
  assess -->|5432| db
  app -->|443| internet((internet))
```

The approved ruleset lives in the simulator (`network.approved_rules`) and is rendered for a lab VM by `scripts/render_nftables.py`. It is never applied to the build host. Management interfaces accept connections only from mgmt (NET-02). The assessment zone cannot reach mgmt (NET-09). A VPN does not establish zero trust: every request is still authenticated, authorized and department-scoped.

## Remediation sequence

```mermaid
sequenceDiagram
  participant O as Operator
  participant A as Approver
  participant API
  participant W as Worker
  participant E as Environment/provider
  O->>API: POST /plans (dry run: steps, before-state, plan_hash v1)
  A->>API: POST /plans/{id}/approve (plan_hash)
  API-->>A: approval bound to hash+version, expires 24h
  O->>API: POST /plans/{id}/execute (Idempotency-Key)
  API->>W: job queued
  W->>W: re-check approval + expiry, recompute before-state (else superseded)
  W->>W: acquire target lock
  W->>E: apply steps (bounded retry on connector timeout)
  W->>API: independent re-assessment of verification controls (+ postconditions)
  alt verification fails and reversible
    W->>E: inverse steps, confirm before-state restored, re-check
  else irreversible or rollback fails
    W->>API: needs_attention + failed_change incident
  end
  W->>API: job evidence (SHA-256), audit event, lock released
```

## Data model

The core entities are Asset, Identity, AccessGrant, SecurityControl, AssessmentRun, ControlEvaluation, Evidence, Finding, RiskAssessment, PolicyException, Event, Alert, Incident, RemediationPlan, Approval, Job, JobStep, RollbackRecord, AssetLock, Integration, AuditEvent, IdempotencyRecord and SimState. The definitions are in `backend/sentinelforge/models.py` and the migration in `backend/migrations/versions/0001_initial_schema.py`. CHECK constraints guard status vocabularies and exception justification length. Uniqueness guards finding fingerprints, job idempotency keys, lock keys and audit hashes.

Lifecycle states:

- Finding: open → in_progress → closed (only with a verification_ref) → reopened.
- Plan: pending_approval → approved → queued → executing → completed, rolled_back, needs_attention, superseded or expired.
- Incident: new → triage → contained → recovering → closed (closure requires a verification).

Retention: evidence and audit are kept for the life of the lab database. `make teardown` deletes runtime state. Evidence runs are kept until deleted by the operator.

## Resource sizing (observed or estimated)

| Profile | Requirements | Status |
|---|---|---|
| simulation | Python 3.11+, OpenSSL; about 150 MB RAM; full test suite about 2 minutes on 1 vCPU | run in build environment |
| local-core | plus Docker/Podman, PostgreSQL, Keycloak: about 2–3 GB RAM estimated | not run |
| local-extended | plus Prometheus and Grafana (about 1 GB); Wazuh, Greenbone and Suricata need separate VMs (4–8 GB each, estimated) | not run |
| cloud-ready | one small Linux instance, no public ingress | templates only |

Apple Silicon: the simulation profile runs natively. Windows/AD lab and Greenbone need x86 VMs or a remote host. ARM containers do not provide a functional AD.

## Failure modes

- Database lock or contention: SQLite serializes writers. Concurrent jobs on the same target are refused by the lock row; on different targets they serialize.
- Provider unavailable: evaluations return `unknown`, never `pass`, and coverage decreases.
- Connector timeout: up to 3 attempts, then rollback.
- Evaluator exception: recorded as `unknown` with the reason.
- Evidence tamper: OPS-03 fails.
- Audit tamper: chain verification reports `broken_at`.
