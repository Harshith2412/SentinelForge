# Security policy

SentinelForge is a lab and portfolio platform for a fictional enterprise. Do not point it at systems you do not own or are not authorized to assess.

## Safety guarantees enforced in code

- **Target scope.** Assessment targets must be exact lab-inventory entries inside 10.66.0.0/16. The resolved address must match the inventory record. Loopback is allowed only for explicitly allowlisted ports, and redirects are re-validated (`backend/sentinelforge/scope.py`).
- **No offensive actions.** There is no exploitation, credential harvesting, malware or scanning engine. Scanner integrations only import reports.
- **Simulation-only features.** Fault injection, clock control and the simulated IdP exist only in the simulation profile. Other profiles refuse to start without OIDC configuration (fail closed).
- **Changes.** Every change needs an approval bound to the exact plan hash. Low-risk changes can be pre-approved by lab policy (WF-09, WF-18).

## Reporting a vulnerability

Open a private security advisory on the repository, or email the maintainer listed in the repository profile. Include reproduction steps against the simulation profile.

## Known limitations

See the "Threats, limitations and remaining work" section of `reports/FINAL_ENGINEERING_REPORT.md` and `security/threat-model/threat-model.md`.
