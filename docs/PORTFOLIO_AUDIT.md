# Independent portfolio engineering review

The initial main commit f8761d3758cc90e61174ae302016570fa99dfb55 passed all 288 automated
tests in the independent local review environment. Source review identified an authorization
gap: incident creation did not enforce the caller's department, and unassigned incidents were
visible and modifiable by department-scoped roles.

The revision requires explicit department access for incident creation, listing and modification.
Unassigned incidents are visible only to globally scoped users. The shared principal scope
predicate now fails closed on unassigned resources for scoped users. Two existing lab scenarios
had relied on the prior behavior; corrected their acting identities or scope to match the
approved department. Added three regression cases covering foreign/global creation and
global incident listing/transition.

After correction: **291 passed, zero failed, zero skipped**; 93% rounded line coverage.
Changed files pass Ruff. Evidence: [JUnit](../evidence/portfolio-audit/junit.xml),
[pytest output](../evidence/portfolio-audit/pytest.log),
[coverage totals](../evidence/portfolio-audit/coverage-summary.json).

This was an independent run using the available review dependencies, not verification of
every original pinned dependency. All 35 original assessment scenarios are included in the
passing automated suite. External infrastructure and cloud platforms were not independently
deployed or validated. The original report describes the actual simulation and local-tool scope.
No claim of a comprehensive production-grade security audit is made.

Resume: built an enterprise security assurance lab with 62 executable controls across
24 modeled assets and 18 approval-gated remediation workflows; independently verified
35 lab scenarios and 291 automated tests including department-level incident authorization.
