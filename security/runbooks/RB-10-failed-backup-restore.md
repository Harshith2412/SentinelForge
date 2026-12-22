# RB-10: Failed backup or restore

**Trigger:** OPS-01 or OPS-02 fails, or a restore reports a checksum, integrity or row-count mismatch.

## Triage checks
- Check the snapshot index and the archive checksum.
- Confirm the restore destination is isolated and empty.

**Severity:** high

## Containment options
- Create a new snapshot (POST /api/v1/backup/run).
- WF-17: isolated restore test.

**Approval:** Approver within scope.

**Evidence retention:** Backup record, restore test result.

**Recovery validation:** OPS-01 and OPS-02 pass, and counts plus SHA-256 match.

**Escalation:** Repeated failure: escalate to the platform owner. Do not delete older snapshots.

**Executable lab exercise:** S26. Results are in `evidence/runs/<run>/scenarios/results.json`.

## Lessons learned (template)
- What detected it, and how fast (alert first_seen vs observation)?
- Which control or workflow gap allowed it?
- Changes to the catalog, workflows or baselines (with version).
