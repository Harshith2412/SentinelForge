"""Server-side permission matrix. The CLI and UI hold no authority of their own."""
from __future__ import annotations

PERMISSIONS = {
    "read": {"admin", "analyst", "operator", "approver", "auditor"},
    "assess": {"admin", "analyst", "operator"},
    "inventory:import": {"admin", "analyst"},
    "findings:import": {"admin", "analyst"},
    "findings:triage": {"admin", "analyst"},
    "plan:create": {"admin", "operator"},
    "plan:approve": {"approver"},
    "job:execute": {"operator"},
    "job:rollback": {"operator"},
    "exception:create": {"admin", "analyst"},
    "exception:approve": {"approver"},
    "incident:manage": {"admin", "analyst", "operator"},
    "events:write": {"service", "admin"},
    "audit:read": {"admin", "auditor"},
    "evidence:export": {"admin", "auditor", "analyst"},
    "sim:control": {"admin"},
    "backup:run": {"admin", "operator"},
}


def allowed(principal, perm: str) -> bool:
    roles = PERMISSIONS.get(perm)
    if roles is None:
        return False
    if perm == "events:write" and "service" in principal.roles:
        return "events:write" in principal.scopes
    return bool(principal.roles & roles)
