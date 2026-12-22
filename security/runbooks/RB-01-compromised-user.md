# RB-01: Compromised user account

**Trigger:** Alert `repeated_auth_failure` (5 or more `auth.failed` events for one identity within 10 minutes), or an analyst report.

## Triage checks
- Confirm the identity exists and is enabled: GET /api/v1/identities.
- Check the source assets and the time spread of the failures: GET /api/v1/events?type=auth.failed.
- Check for privileged groups or active grants (IAM-04, IAM-05, IAM-08).

**Severity:** high (critical if the identity is privileged)

## Containment options
- WF-04: revoke sessions and grants and disable the identity. Needs an incident_id. Irreversible: replacement credentials go through an approved request.
- WF-07: quarantine an endpoint if it is implicated.

**Approval:** Global or same-department approver. The requester cannot approve.

**Evidence retention:** Job evidence `jobs/job-*.json`, alert and events, incident timeline. Retain for 1 year (lab policy).

**Recovery validation:** IAM-02 and IAM-09 pass or are not applicable for the identity. The job status is `succeeded` and its verification checks pass. Close with `verification: {job_id}`.

**Escalation:** If revocation needs_attention, escalate to the IAM lead and follow RB-11.

**Executable lab exercise:** S33 (executed in every evidence run). Results are in `evidence/runs/<run>/scenarios/results.json`.

## Lessons learned (template)
- What detected it, and how fast (alert first_seen vs observation)?
- Which control or workflow gap allowed it?
- Changes to the catalog, workflows or baselines (with version).
