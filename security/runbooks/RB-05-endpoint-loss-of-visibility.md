# RB-05: Endpoint loss of visibility

**Trigger:** Alert `endpoint_visibility_loss` from the heartbeat sweep (END-02 fails).

## Triage checks
- Confirm the last heartbeat time.
- Check for a concurrent change job on the asset (lock table).

**Severity:** high for critical assets, otherwise medium

## Containment options
- WF-09: restart the agent (pre-approved low risk).
- If the agent cannot be restored, apply WF-07 quarantine (RB-01 path).

**Approval:** Pre-approved by lab policy for WF-09.

**Evidence retention:** Sweep event, alert, job evidence.

**Recovery validation:** END-02 passes. Close with `verification: {control: END-02, target}`.

**Escalation:** No heartbeat after restart: escalate to the endpoint team and consider quarantine.

**Executable lab exercise:** S15, S34. Results are in `evidence/runs/<run>/scenarios/results.json`.

## Lessons learned (template)
- What detected it, and how fast (alert first_seen vs observation)?
- Which control or workflow gap allowed it?
- Changes to the catalog, workflows or baselines (with version).
