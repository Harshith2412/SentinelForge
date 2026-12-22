# ADR 0002: Simulator and live provider contract

Status: Accepted

## Decision
Controls read observations through one context (state + inventory + live providers). The simulator holds ground truth as data, and controls compute status from it. Live providers (OpenSSL, filesystem, backup, demo app) sit behind the same evaluator interface, and each Result carries its source_type.

## Consequences
Simulated and live results can never be confused in exports. A live provider adds a new evaluator branch, not a separate pipeline.
