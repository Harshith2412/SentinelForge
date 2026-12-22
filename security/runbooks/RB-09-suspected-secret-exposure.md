# RB-09: Suspected secret exposure or canary hit

**Trigger:** SEC-04 fails, SEC-08 reports an unauthorized canary exposure, or alert `dlp_canary_exposure`.

## Triage checks
- Locate the exposure (the evidence file or share path).
- Identify the secret owner and its consumers.

**Severity:** critical for real secrets; medium for canary exposure

## Containment options
- WF-13: rotate the secret with consumer verification (irreversible).
- Remove the exposed file through the owner's process.

**Approval:** Global approver.

**Evidence retention:** Only the fingerprint of the new secret is recorded.

**Recovery validation:** SEC-03 passes. All consumers are on the active version (postcondition). SEC-04 passes.

**Escalation:** Rotation needs_attention: follow RB-11 and notify the service owner.

**Executable lab exercise:** S23, S24. Results are in `evidence/runs/<run>/scenarios/results.json`.

## Lessons learned (template)
- What detected it, and how fast (alert first_seen vs observation)?
- Which control or workflow gap allowed it?
- Changes to the catalog, workflows or baselines (with version).
