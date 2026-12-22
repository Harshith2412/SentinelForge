# Incident reports (lab exercises)

Evidence run: `20261222T144932Z`. These are injected or seeded lab exercises, not real incidents. Timestamps are on the simulated clock.

## Incident #1: Failed change on asset:fin-app-01 (WF-15)
Type failed_change, severity high, status new, runbook `RB-11-failed-change-escalation`.

| Time | Actor | Event | Detail |
|---|---|---|---|
| 2026-12-01T12:00:00Z | worker | opened | {"job": 19, "plan": 19, "reason": "rollback failed: injected rollback failure"} |

## Scenario-based incident exercises (each in an isolated environment)

### S29: Injected post-condition failure triggers rollback and re-check — PASS
Expected: Verification failure -> rollback; rollback failure -> needs_attention + incident

Observed: `{"OPS-06": "pass", "OPS-07": "pass", "OPS-08": "pass", "escalation_case": ["needs_attention", [{"detail": {"reason": "post-condition verification failed", "rollback_error": "injected rollback failure"}, "status": "failed"}]], "incidents": [["failed_change", "RB-11-failed-change-escalation"]], "rollback_case": ["rolled_back", [{"detail": {"before_state_restored": true, "post_rollback_checks": [{"control": "END-04", "evaluation_id": 2, "reason": "unapproved listening ports", "status": "fail", "target": "asset:eng-build-01"}], "reason": "post-condition verification failed"}, "status": "rolled_bac`

Checks: rollback restored and re-checked before-state = ok; failed rollback escalated to incident = ok; change-governance controls pass = ok

### S33: Incident exercise RB-01: compromised user — PASS
Expected: Auth-failure burst -> alert -> incident -> revoke -> verified closure

Observed: `{"alert": "repeated_auth_failure", "close_without_verification": 422, "job": "succeeded", "runbook": "RB-01-compromised-user", "timeline": ["opened", "triage", "contained", "recovering", "closed"]}`

Checks: full lifecycle with verified closure = ok

### S34: Incident exercise RB-05: endpoint loss of visibility — PASS
Expected: Heartbeat alert -> pre-approved agent restart -> control-verified closure

Observed: `{"job": "succeeded", "runbook": "RB-05-endpoint-loss-of-visibility", "verification": {"evaluation_id": 1, "ok": true, "reason": "latest evaluation pass"}}`

Checks: agent restored and closure verified by END-02 = ok

### S35: Incident exercise RB-07: misconfiguration drift — PASS
Expected: Drift -> incident -> config restore -> verified closure

Observed: `{"closed": "closed", "job": "succeeded", "runbook": "RB-07-misconfiguration-drift"}`

Checks: drift incident resolved with verification = ok

## Lessons learned
- Verification by an independent control (not by the step that made the change) caught the injected post-condition failure in S29.
- WF-13 originally lacked a consumer-version postcondition. A test found that an injected fault could leave the secret and its consumers on different versions while SEC-02/SEC-03 still passed. A postcondition was added (see CHANGELOG).
