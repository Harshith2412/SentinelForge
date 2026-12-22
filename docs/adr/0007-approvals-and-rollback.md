# ADR 0007: Approvals and rollback

Status: Accepted

## Decision
Approval binds to plan_hash and version. Execution recomputes the before-state, and any change supersedes the plan. Steps are data, and reversible steps have inverses. Irreversible workflows (credential rotation, revocation) never 'undo': failures escalate to needs_attention plus an incident.

## Consequences
Some failures need a human. That is deliberate.
