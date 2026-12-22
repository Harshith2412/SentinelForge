# Portfolio guide

These are honest framing aids. Use only figures from your latest `reports/FINAL_ENGINEERING_REPORT.md`, and do not describe this as an enterprise deployment.

## Verified features you can demonstrate

- 62-control declarative policy engine with pass / fail / unknown / not-applicable / exception semantics.
- 18 approval-gated remediation workflows with independent verification and rollback.
- 35 reproducible scenarios.
- Hash-chained audit log, evidence hashing, and RS256 token verification with server-side department scoping.
- Real OpenSSL certificate renewal, real file-permission remediation, and SQLite backup with verified isolated restore.

## Resume bullet candidates

Fill in the bracketed values from the report. Don't round them up.

- Built a Python/FastAPI security control plane that evaluates [62] versioned controls across [24] simulated and local assets and produces [N] evaluations per run, with unknown results never counted as passing.
- Designed approval-bound remediation (plan hash + version, staleness check, per-target locks, idempotency) across [18] workflows. Injected-failure tests demonstrate automatic rollback and escalation.
- Wrote [N] automated tests ([X]% line coverage) and [35] end-to-end lab scenarios. Test-driven review found and fixed authorization and verification gaps, including a missing consumer-version postcondition in secret rotation.

## 5–10 minute demo script

1. Run `make serve` and sign in as `sf.admin`. Point out the profile badge.
2. Overview: run an assessment and point out that unknown results appear in the denominator.
3. Findings: open the top finding and walk through its score components and unknown inputs.
4. As `olu.operator`, create a WF-11 plan, show the dry run and hash, and try to execute it (refused with 403).
5. Sign in as `amara.approver` and approve. As the operator, execute it and show the verification checks and the finding closed with `eval:` provenance.
6. Run `make demo` step 8 (the forced failure) to show a rollback record with the before-state restored.
7. Evidence & Audit: show the chain verifying. Run S31 to show tamper detection.
8. Integrations: show which tools are live-verified and which are fixture-only.

## Interview questions and tradeoffs

- Why bind approvals to a hash, not a plan ID? An ID survives edits; a hash does not.
- Why must unknown never count as pass? Missing telemetry would inflate compliance.
- Why does the audit chain detect tampering without preventing it? Discuss external anchoring, WORM storage and the limits of an in-DB chain.
- What simulation versus live tradeoffs did you make, and how do you keep results from being mislabelled? Each Result carries a source_type.
- SQLite and PostgreSQL: what would change under concurrency?
