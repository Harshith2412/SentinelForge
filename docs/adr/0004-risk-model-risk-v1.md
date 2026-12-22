# ADR 0004: Risk model risk-v1

Status: Accepted

## Decision
A transparent multiplicative score with additive KEV/EPSS bonuses. Unknown inputs are listed and never imputed, and every score stores its components and policy version.

## Consequences
Weights are lab assumptions. Scores are comparable only within the same policy version.
