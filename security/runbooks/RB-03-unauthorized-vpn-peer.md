# RB-03: Unauthorized, expired or over-scoped VPN peer

**Trigger:** NET-06 or NET-07 fails, or alert `unauthorized_vpn_peer`.

## Triage checks
- Identify the peer owner and expiry.
- Compare AllowedIPs with the approved scope.

**Severity:** high

## Containment options
- WF-05: remove or revoke the peer, or narrow its AllowedIPs to the approved scope.

**Approval:** Network approver.

**Evidence retention:** Peer configuration before and after, from the job dry run.

**Recovery validation:** NET-06 and NET-07 pass. The peer is inactive or within scope.

**Escalation:** Repeated violations: review the Headscale/WireGuard issuance process.

**Executable lab exercise:** S14 (simulated WireGuard state). Results are in `evidence/runs/<run>/scenarios/results.json`.

## Lessons learned (template)
- What detected it, and how fast (alert first_seen vs observation)?
- Which control or workflow gap allowed it?
- Changes to the catalog, workflows or baselines (with version).
