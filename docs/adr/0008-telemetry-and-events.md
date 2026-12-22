# ADR 0008: Telemetry and events

Status: Accepted

## Decision
A normalized envelope with source and ingest timestamps, a stable UID, out-of-order flagging, payload size limits and redaction. Threshold rules deduplicate on (rule, correlation key) while an alert is open.

## Consequences
Rules live in code, not a DSL. Sigma-style rules are future work.
