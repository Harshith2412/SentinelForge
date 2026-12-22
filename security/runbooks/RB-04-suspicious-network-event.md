# RB-04: Suspicious network event

**Trigger:** Alert `ids_high_severity` (Suricata EVE severity 1) or an application authz-denied burst.

## Triage checks
- Map the source and destination IPs to inventory (out-of-inventory addresses are out of scope).
- Check whether a matching allow rule exists (NET-01, NET-03).

**Severity:** medium to high

## Containment options
- WF-06: restore the approved ruleset.
- WF-07: quarantine the source endpoint.

**Approval:** Global approver (environment-wide change).

**Evidence retention:** Imported EVE records (ids_report evidence), alert, ruleset diff.

**Recovery validation:** NET-01, NET-03 and NET-08 pass.

**Escalation:** Escalate to the network owner if the flow is business-critical.

**Executable lab exercise:** S12. Results are in `evidence/runs/<run>/scenarios/results.json`.

## Lessons learned (template)
- What detected it, and how fast (alert first_seen vs observation)?
- Which control or workflow gap allowed it?
- Changes to the catalog, workflows or baselines (with version).
