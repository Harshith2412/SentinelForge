# RB-08: Certificate expiry

**Trigger:** SEC-05 fails (under 30 days remaining) or SEC-06 fails (chain).

## Triage checks
- Inspect notAfter and the serial number (LIVE_LOCAL for the demo-app certificate).
- Identify the dependent services.

**Severity:** medium (high if 7 days or fewer remain)

## Containment options
- WF-14: renew from the lab root (OpenSSL), with rollback to the previous certificate.

**Approval:** Approver within scope.

**Evidence retention:** Certificate metadata only. Private keys never enter evidence.

**Recovery validation:** SEC-05 and SEC-06 pass (openssl verify).

**Escalation:** Renewal failure: escalate to the PKI owner.

**Executable lab exercise:** S22. Results are in `evidence/runs/<run>/scenarios/results.json`.

## Lessons learned (template)
- What detected it, and how fast (alert first_seen vs observation)?
- Which control or workflow gap allowed it?
- Changes to the catalog, workflows or baselines (with version).
