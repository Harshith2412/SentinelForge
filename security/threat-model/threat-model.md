# Threat model (STRIDE) for the SentinelForge control plane

Assets to protect:

- integrity of control results, findings and approvals;
- the change capability (remediation workflows);
- the evidence and audit trail;
- secrets (simulated vault values, the IdP signing key, CA keys).

Trust assumptions:

- The host OS and the `var/` directory (mode 0700) are trusted.
- The IdP is trusted to issue role claims.
- Report files and events are untrusted input.

| # | STRIDE | Threat | Mitigation (code) | Test |
|---|---|---|---|---|
| T1 | Spoofing | Forged, expired or misdirected token | RS256-only verifier; iss/aud/exp/sub required; alg none and HS256 rejected (`auth/tokens.py`) | test_token_rejections, S07, test_privilege_escalation_attempts_refused |
| T2 | Spoofing | Sim IdP used in a real deployment | sim-idp routes 404 outside simulation; startup fails without OIDC | test_sim_idp_absent_outside_simulation, test_fail_closed_without_oidc_outside_simulation |
| T3 | Tampering | Approved plan changed before execution | plan_hash + version binding; before-state recomputation | S11, test_plan_hash_changes_on_revision |
| T4 | Tampering | Evidence or audit edited after the fact | SHA-256 per evidence file (OPS-03); hash-chained audit; head anchored per run | S31, test_audit_chain_verifies_and_detects_tamper, test_audit_chain_detects_deletion |
| T5 | Repudiation | Who approved what | Approval rows carry approver, hash, version, expiry; audit events with correlation IDs | test_full_lifecycle |
| T6 | Information disclosure | Cross-department data access | Server-side department scope on lists and objects; out-of-scope objects return 404 | S08, test_cross_department_object_access_is_404 |
| T7 | Information disclosure | Secrets in logs or evidence | Key- and pattern-based redaction; SEC-04 scans evidence for real vault values; the pipeline scans the run directory | S23, test_secret_scan_finds_vault_value, test_audit_redacts_secrets |
| T8 | Information disclosure / SSRF | Probing outside the lab | Exact inventory allowlist, lab CIDR, resolved-IP match, loopback port allowlist, redirect re-validation | S30, test_scope_* |
| T9 | Denial of service | Oversized or hostile reports and requests | 2 MB request limit, 5 MB report limit, record caps, DTD forbidden (defusedxml), token rate limit | test_openvas_dtd_forbidden, test_oversized_body_rejected, test_token_endpoint_rate_limited |
| T10 | Elevation of privilege | Operator self-approval, or execution without approval | Separation of duties; execute needs a valid approval; RBAC is server-side; the CLI uses the API | S09, S10, test_requester_cannot_approve |
| T11 | Elevation of privilege | Path traversal through fixture names, lab files or injection | Regex-validated names; resolved-path containment checks | test_fixture_path_traversal_refused, test_labfs_traversal_and_mode_validation, test_injection_endpoint_cannot_write_arbitrary_paths |
| T12 | Tampering | Duplicate or concurrent conflicting changes | Idempotency keys; unique lock row per target; optimistic state version | S28, test_lock_conflict_defers_job, test_optimistic_state_concurrency |

Residual risks:

- An administrator with database write access can rewrite the entire audit chain consistently. Compare against the exported head hash.
- Rate limiting is per process.
- Signing and CA keys are file-based (no HSM).
- Backups are unencrypted.
- Keycloak role mapping is contract-tested only.
