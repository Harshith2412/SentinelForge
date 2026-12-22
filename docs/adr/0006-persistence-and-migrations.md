# ADR 0006: Persistence and migrations

Status: Accepted

## Decision
SQLAlchemy 2 with Alembic. SQLite is used for the simulation profile and tests; PostgreSQL is the target for local-core. The environment state uses an optimistic version column.

## Consequences
PostgreSQL behaviour (row locks, JSON operators) is not validated in this build.
