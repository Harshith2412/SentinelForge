# ADR 0009: Deployment profiles

Status: Accepted

## Decision
Simulation is the default and needs nothing beyond Python and OpenSSL. Compose profiles split core and extended. Cloud templates never apply automatically, and network exposure defaults to loopback.

## Consequences
local-core, local-extended and cloud-ready are deployable-not-run in this build.
