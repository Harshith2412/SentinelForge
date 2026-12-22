# ADR 0003: Identity design

Status: Accepted

## Decision
RS256 bearer tokens with one verifier for all profiles (issuer, audience, signature, exp/iat/sub required). The simulation IdP exists only in the simulation profile. Other profiles require OIDC configuration at startup (fail closed). Roles and departments come from claims and are enforced server-side.

## Consequences
No cookie sessions, so no CSRF surface. Keycloak mapping is contract-tested but not live-validated.
