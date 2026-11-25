from uuid import uuid4

import pytest
from sqlalchemy.exc import IntegrityError

from aegis_cloud.models import Operator, Organization, OrganizationMembership


def test_operator_membership_is_scoped_to_one_organization(db_session):
    organization = Organization(name="Example tenant")
    operator = Operator(
        email="security@example.test",
        display_name="Security Operator",
        token_hash="a" * 64,
    )
    db_session.add_all([organization, operator])
    db_session.flush()

    membership = OrganizationMembership(
        organization_id=organization.id,
        operator_id=operator.id,
        role="security_operator",
    )
    db_session.add(membership)
    db_session.commit()

    assert membership.organization_id == organization.id
    assert membership.operator_id == operator.id
    assert membership.role == "security_operator"


def test_membership_rejects_unknown_role(db_session):
    organization = Organization(name="Example tenant")
    operator = Operator(
        email="auditor@example.test",
        display_name="Auditor",
        token_hash="b" * 64,
    )
    db_session.add_all([organization, operator])
    db_session.flush()
    db_session.add(
        OrganizationMembership(
            organization_id=organization.id,
            operator_id=operator.id,
            role="superuser",
        )
    )

    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()


def test_membership_rejects_duplicate_operator_in_same_tenant(db_session):
    organization = Organization(name="Example tenant")
    operator = Operator(
        email="owner@example.test",
        display_name="Owner",
        token_hash="c" * 64,
    )
    db_session.add_all([organization, operator])
    db_session.flush()
    db_session.add_all(
        [
            OrganizationMembership(
                organization_id=organization.id,
                operator_id=operator.id,
                role="owner",
            ),
            OrganizationMembership(
                organization_id=organization.id,
                operator_id=operator.id,
                role="admin",
            ),
        ]
    )

    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()
