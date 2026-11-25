import json
from uuid import UUID

import pytest
from fastapi import HTTPException
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy.orm import Session

from aegis_cloud.admin import (
    create_operator_credential,
    create_organization,
    issue_agent_credential,
)
from aegis_cloud.authorization import Permission
from aegis_cloud.models import (
    Operator,
    Organization,
    OrganizationMembership,
    utc_now,
)
from aegis_cloud.security import (
    AuthenticatedOperator,
    authenticate_agent,
    require_operator_permission,
    resolve_operator,
)


def provision_operator(db_session: Session, capsys, *, role="owner"):
    organization = create_organization(db_session, "Operator Auth Tenant")
    capsys.readouterr()
    create_operator_credential(
        db_session,
        organization.id,
        "operator@example.test",
        "Operator",
        role,
    )
    credentials = json.loads(capsys.readouterr().out)
    return organization, credentials


def test_operator_authentication_resolves_identity_and_role_from_membership(
    db_session: Session, capsys
):
    organization, credentials = provision_operator(
        db_session, capsys, role="auditor"
    )

    authenticated = resolve_operator(
        db_session, credentials["token"], organization.id
    )

    assert authenticated == AuthenticatedOperator(
        operator_id=UUID(credentials["operator_id"]),
        organization_id=organization.id,
        role="auditor",
    )


def test_agent_token_cannot_authenticate_as_operator(db_session: Session, capsys):
    organization = create_organization(db_session, "Credential Separation Tenant")
    capsys.readouterr()
    issue_agent_credential(db_session, organization.id, "edge-agent")
    agent_credentials = json.loads(capsys.readouterr().out)

    with pytest.raises(HTTPException) as error:
        resolve_operator(db_session, agent_credentials["token"], organization.id)

    assert error.value.status_code == 401


def test_operator_token_cannot_authenticate_as_agent(db_session: Session, capsys):
    _organization, credentials = provision_operator(db_session, capsys)

    with pytest.raises(HTTPException) as error:
        authenticate_agent(
            HTTPAuthorizationCredentials(
                scheme="Bearer",
                credentials=credentials["token"],
            ),
            db_session,
        )

    assert error.value.status_code == 401


def test_unknown_operator_token_is_rejected(db_session: Session, capsys):
    organization, _credentials = provision_operator(db_session, capsys)

    with pytest.raises(HTTPException) as error:
        resolve_operator(db_session, "not-a-valid-token", organization.id)

    assert error.value.status_code == 401


def test_inactive_operator_is_rejected(db_session: Session, capsys):
    organization, credentials = provision_operator(db_session, capsys)
    operator = db_session.get(Operator, UUID(credentials["operator_id"]))
    operator.is_active = False
    db_session.commit()

    with pytest.raises(HTTPException) as error:
        resolve_operator(db_session, credentials["token"], organization.id)

    assert error.value.status_code == 401


def test_revoked_operator_is_rejected(db_session: Session, capsys):
    organization, credentials = provision_operator(db_session, capsys)
    operator = db_session.get(Operator, UUID(credentials["operator_id"]))
    operator.revoked_at = utc_now()
    db_session.commit()

    with pytest.raises(HTTPException) as error:
        resolve_operator(db_session, credentials["token"], organization.id)

    assert error.value.status_code == 401


def test_inactive_membership_is_rejected(db_session: Session, capsys):
    organization, credentials = provision_operator(db_session, capsys)
    membership = (
        db_session.query(OrganizationMembership)
        .filter_by(operator_id=UUID(credentials["operator_id"]))
        .one()
    )
    membership.is_active = False
    db_session.commit()

    with pytest.raises(HTTPException) as error:
        resolve_operator(db_session, credentials["token"], organization.id)

    assert error.value.status_code == 403


def test_cross_tenant_selection_is_rejected(db_session: Session, capsys):
    _organization, credentials = provision_operator(db_session, capsys)
    other_tenant = create_organization(db_session, "Other Tenant")
    capsys.readouterr()

    with pytest.raises(HTTPException) as error:
        resolve_operator(db_session, credentials["token"], other_tenant.id)

    assert error.value.status_code == 403


def test_inactive_organization_is_rejected(db_session: Session, capsys):
    organization, credentials = provision_operator(db_session, capsys)
    tenant = db_session.get(Organization, organization.id)
    tenant.is_active = False
    db_session.commit()

    with pytest.raises(HTTPException) as error:
        resolve_operator(db_session, credentials["token"], organization.id)

    assert error.value.status_code == 403


def test_role_is_read_from_membership_not_from_caller_input(
    db_session: Session, capsys
):
    organization, credentials = provision_operator(
        db_session, capsys, role="auditor"
    )
    authenticated = resolve_operator(
        db_session, credentials["token"], organization.id
    )

    assert authenticated.role == "auditor"
    assert not hasattr(authenticated, "requested_role")


def test_permission_dependency_denies_auditor_agent_management():
    dependency = require_operator_permission(Permission.AGENT_REVOKE)
    operator = AuthenticatedOperator(
        operator_id=UUID("00000000-0000-0000-0000-000000000001"),
        organization_id=UUID("00000000-0000-0000-0000-000000000002"),
        role="auditor",
    )

    with pytest.raises(HTTPException) as error:
        dependency(operator)

    assert error.value.status_code == 403


def test_permission_dependency_allows_auditor_audit_read():
    dependency = require_operator_permission(Permission.AUDIT_READ)
    operator = AuthenticatedOperator(
        operator_id=UUID("00000000-0000-0000-0000-000000000001"),
        organization_id=UUID("00000000-0000-0000-0000-000000000002"),
        role="auditor",
    )

    assert dependency(operator) == operator
