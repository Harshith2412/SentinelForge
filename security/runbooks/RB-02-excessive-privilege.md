# RB-02: Excessive or unauthorized privilege

**Trigger:** IAM-04, IAM-08 or END-06 fails. IAM-05 fails for a privileged grant.

## Triage checks
- Compare memberships with the department baseline (the observed field in the evaluation).
- Check whether an approved access request (APR-*) exists.

**Severity:** high

## Containment options
- WF-03: remove the membership, or the local admin entry on an asset.
- WF-04: revoke an expired or unapproved grant (incident required).

**Approval:** Approver within the department scope.

**Evidence retention:** Evaluations before and after, job evidence.

**Recovery validation:** IAM-08 and IAM-04 pass on independent re-evaluation.

**Escalation:** Repeat offences go to the department owner.

**Executable lab exercise:** S04, S05. Results are in `evidence/runs/<run>/scenarios/results.json`.

## Lessons learned (template)
- What detected it, and how fast (alert first_seen vs observation)?
- Which control or workflow gap allowed it?
- Changes to the catalog, workflows or baselines (with version).
