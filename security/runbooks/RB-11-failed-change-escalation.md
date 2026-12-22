# RB-11: Failed change (rollback failed or irreversible)

**Trigger:** Job status needs_attention. An incident of type failed_change is opened automatically.

## Triage checks
- Read the job steps and RollbackRecord.
- Determine the current state against the plan before-state.

**Severity:** high

## Containment options
- Halt dependent changes: the target lock is released only after recording, so do not resubmit blindly.
- Use a manual compensation procedure.

**Approval:** Two-person review recommended.

**Evidence retention:** Job evidence including the rollback error.

**Recovery validation:** The affected controls are re-evaluated. The incident closes with control or job verification.

**Escalation:** Escalate to the change advisory owner.

**Executable lab exercise:** S29. Results are in `evidence/runs/<run>/scenarios/results.json`.

## Lessons learned (template)
- What detected it, and how fast (alert first_seen vs observation)?
- Which control or workflow gap allowed it?
- Changes to the catalog, workflows or baselines (with version).
