# ADR 0001: Core technology: Python/FastAPI/SQLAlchemy

Status: Accepted

## Decision
One typed Python service with clear module boundaries (inventory, controls, findings, risk, workflows, events, incidents) instead of microservices. A single developer can test it end to end, and every module stays independently unit-testable.

## Consequences
No Go component: nothing justified a second compiled language. PowerShell is excluded because there is no Windows lab to execute against.
