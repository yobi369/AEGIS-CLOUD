"""Fail-closed role and permission policy for AEGIS CLOUD operators.

This module defines authorization policy only. It does not authenticate a caller
or establish an operator's identity; callers must obtain the role from a trusted
identity and tenant-membership layer before invoking this policy.
"""

from enum import StrEnum


class Role(StrEnum):
    OWNER = "owner"
    ADMIN = "admin"
    SECURITY_OPERATOR = "security_operator"
    AUDITOR = "auditor"


class Permission(StrEnum):
    DASHBOARD_READ = "dashboard.read"
    ORGANIZATION_MANAGE = "organization.manage"
    OPERATOR_MANAGE = "operator.manage"
    AGENT_READ = "agent.read"
    AGENT_ISSUE = "agent.issue"
    AGENT_REVOKE = "agent.revoke"
    AGENT_ROTATE = "agent.rotate"
    TELEMETRY_READ = "telemetry.read"
    AUDIT_READ = "audit.read"
    ALERT_READ = "alert.read"
    ALERT_MANAGE = "alert.manage"
    INCIDENT_READ = "incident.read"
    INCIDENT_MANAGE = "incident.manage"
    POLICY_MANAGE = "policy.manage"
    REMEDIATION_APPROVE = "remediation.approve"


class AuthorizationDenied(Exception):
    """Raised whenever a role cannot be proven to hold a permission."""


_ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.OWNER: frozenset(Permission),
    Role.ADMIN: frozenset(
        {
            Permission.DASHBOARD_READ,
            Permission.ORGANIZATION_MANAGE,
            Permission.OPERATOR_MANAGE,
            Permission.AGENT_READ,
            Permission.AGENT_ISSUE,
            Permission.AGENT_REVOKE,
            Permission.AGENT_ROTATE,
            Permission.TELEMETRY_READ,
            Permission.AUDIT_READ,
            Permission.ALERT_READ,
            Permission.ALERT_MANAGE,
            Permission.INCIDENT_READ,
            Permission.INCIDENT_MANAGE,
            Permission.POLICY_MANAGE,
            Permission.REMEDIATION_APPROVE,
        }
    ),
    Role.SECURITY_OPERATOR: frozenset(
        {
            Permission.DASHBOARD_READ,
            Permission.AGENT_READ,
            Permission.TELEMETRY_READ,
            Permission.AUDIT_READ,
            Permission.ALERT_READ,
            Permission.ALERT_MANAGE,
            Permission.INCIDENT_READ,
            Permission.INCIDENT_MANAGE,
        }
    ),
    Role.AUDITOR: frozenset({Permission.AUDIT_READ}),
}


def has_permission(role: Role | str, permission: Permission | str) -> bool:
    """Return false for unknown roles/permissions; never grant by default."""
    try:
        normalized_role = Role(role)
        normalized_permission = Permission(permission)
    except (TypeError, ValueError):
        return False
    return normalized_permission in _ROLE_PERMISSIONS.get(normalized_role, frozenset())


def require_permission(role: Role | str, permission: Permission | str) -> None:
    """Raise AuthorizationDenied unless the role explicitly grants the permission."""
    if not has_permission(role, permission):
        raise AuthorizationDenied("Operator is not authorized for this action.")
