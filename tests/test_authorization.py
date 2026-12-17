import pytest

from aegis_cloud.authorization import (
    AuthorizationDenied,
    Permission,
    Role,
    has_permission,
    require_permission,
)


@pytest.mark.parametrize(
    ("role", "permission", "allowed"),
    [
        (Role.OWNER, Permission.DASHBOARD_READ, True),
        (Role.OWNER, Permission.OPERATOR_MANAGE, True),
        (Role.ADMIN, Permission.DASHBOARD_READ, True),
        (Role.ADMIN, Permission.AGENT_ROTATE, True),
        (Role.SECURITY_OPERATOR, Permission.DASHBOARD_READ, True),
        (Role.SECURITY_OPERATOR, Permission.AGENT_READ, True),
        (Role.SECURITY_OPERATOR, Permission.TELEMETRY_READ, True),
        (Role.SECURITY_OPERATOR, Permission.ALERT_READ, True),
        (Role.SECURITY_OPERATOR, Permission.ALERT_MANAGE, True),
        (Role.SECURITY_OPERATOR, Permission.INCIDENT_READ, True),
        (Role.SECURITY_OPERATOR, Permission.INCIDENT_MANAGE, True),
        (Role.ADMIN, Permission.INCIDENT_MANAGE, True),
        (Role.AUDITOR, Permission.INCIDENT_MANAGE, False),
        (Role.ADMIN, Permission.INCIDENT_READ, True),
        (Role.AUDITOR, Permission.INCIDENT_READ, False),
        (Role.ADMIN, Permission.ALERT_MANAGE, True),
        (Role.AUDITOR, Permission.ALERT_MANAGE, False),
        (Role.ADMIN, Permission.ALERT_READ, True),
        (Role.AUDITOR, Permission.ALERT_READ, False),
        (Role.SECURITY_OPERATOR, Permission.AGENT_REVOKE, False),
        (Role.ADMIN, Permission.AGENT_READ, True),
        (Role.AUDITOR, Permission.DASHBOARD_READ, False),
        (Role.AUDITOR, Permission.AGENT_READ, False),
        (Role.AUDITOR, Permission.AUDIT_READ, True),
        (Role.AUDITOR, Permission.TELEMETRY_READ, False),
        (Role.ADMIN, Permission.OPERATOR_MANAGE, True),
    ],
)
def test_role_permission_matrix(role, permission, allowed):
    assert has_permission(role, permission) is allowed


@pytest.mark.parametrize(
    ("role", "permission"),
    [
        ("unknown", Permission.AUDIT_READ),
        (Role.AUDITOR, "unknown.permission"),
        (None, Permission.AUDIT_READ),
    ],
)
def test_unknown_role_or_permission_fails_closed(role, permission):
    assert has_permission(role, permission) is False


def test_require_permission_raises_for_denied_action():
    with pytest.raises(AuthorizationDenied):
        require_permission(Role.SECURITY_OPERATOR, Permission.AGENT_REVOKE)


def test_require_permission_returns_none_for_allowed_action():
    assert require_permission(Role.AUDITOR, Permission.AUDIT_READ) is None
