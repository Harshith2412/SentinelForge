# ADR 0005: Declarative policy engine

Status: Accepted

## Decision
Control metadata and parameters live in YAML, and evaluators in Python keyed by control ID. The policy version is the SHA-256 of the catalog. Evaluator errors become unknown. Exceptions require owner, justification, approval, a single target and an expiry.

## Consequences
Adding a control needs code plus a catalog entry. The catalog load fails if an evaluator is missing.
