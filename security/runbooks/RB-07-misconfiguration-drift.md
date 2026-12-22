# RB-07: Misconfiguration drift

**Trigger:** OPS-05, NET-08 or END-08 fails, or alert `configuration_drift`.

## Triage checks
- Identify the drifted version against the approved one.
- Check for an authorized change (OPS-06).

**Severity:** high

## Containment options
- WF-15: restore the configuration version.
- WF-06: restore the ruleset.
- WF-12: restore file permissions (real chmod on lab-fs).

**Approval:** Approver within scope.

**Evidence retention:** Diffs in the dry run, job evidence.

**Recovery validation:** The affected control passes. The incident closes with control verification.

**Escalation:** Unexplained drift: escalate as a possible intrusion (RB-04).

**Executable lab exercise:** S13, S25, S35. Results are in `evidence/runs/<run>/scenarios/results.json`.

## Lessons learned (template)
- What detected it, and how fast (alert first_seen vs observation)?
- Which control or workflow gap allowed it?
- Changes to the catalog, workflows or baselines (with version).
