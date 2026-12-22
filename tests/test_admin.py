import json
import stat
from pathlib import Path
from uuid import UUID

import pytest
from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session
from cryptography.hazmat.primitives import serialization

from aegis_cloud.admin import (
    create_operator_credential,
    create_organization,
    issue_agent_credential,
    revoke_agent_credential,
    revoke_operator_credential,
    rotate_agent_credential,
    rotate_agent_signing_key,
    rotate_operator_credential,
)
from aegis_cloud.models import Agent, Operator, Organization, OrganizationMembership
from aegis_cloud.security import hash_token, resolve_operator


def test_local_provisioning_creates_org_and_stores_only_token_hash(
    db_session: Session, capsys
):
    organization = create_organization(db_session, "  Example Org  ")
    assert organization.name == "Example Org"
    assert UUID(capsys.readouterr().out.strip()) == organization.id

    issue_agent_credential(db_session, organization.id, "edge-a")
    output = json.loads(capsys.readouterr().out)
    stored_agent = db_session.scalar(
        select(Agent).where(Agent.id == UUID(output["agent_id"]))
    )
    assert output["organization_id"] == str(organization.id)
    assert stored_agent.token_hash == hash_token(output["token"])
    assert stored_agent.token_hash != output["token"]
    assert stored_agent.signing_key_id == UUID(output["signing_key_id"])
    assert stored_agent.signing_public_key is not None
    assert output["signing_private_key"]


def test_local_provisioning_rejects_inactive_organization(db_session: Session):
    organization = Organization(name="Suspended Org", is_active=False)
    db_session.add(organization)
    db_session.commit()

    with pytest.raises(SystemExit, match="not found or inactive"):
        issue_agent_credential(db_session, organization.id, "edge-a")



def test_local_operator_can_revoke_an_agent_credential(db_session: Session, capsys):
    organization = Organization(name="Revocation Org")
    db_session.add(organization)
    db_session.commit()
    issue_agent_credential(db_session, organization.id, "edge-revocable")
    output = json.loads(capsys.readouterr().out)
    agent_id = UUID(output["agent_id"])

    revoke_agent_credential(db_session, agent_id)
    assert capsys.readouterr().out.strip() == str(agent_id)
    agent = db_session.get(Agent, agent_id)
    assert agent.revoked_at is not None


def test_rotation_replaces_token_without_changing_agent_identity(db_session: Session, capsys):
    organization = Organization(name="Rotation Org")
    db_session.add(organization)
    db_session.commit()
    issue_agent_credential(db_session, organization.id, "edge-rotating")
    original = json.loads(capsys.readouterr().out)
    agent_id = UUID(original["agent_id"])
    original_hash = hash_token(original["token"])

    rotate_agent_credential(db_session, agent_id)
    replacement = json.loads(capsys.readouterr().out)
    agent = db_session.get(Agent, agent_id)

    assert replacement["agent_id"] == str(agent_id)
    assert replacement["token"] != original["token"]
    assert agent.token_hash == hash_token(replacement["token"])
    assert agent.token_hash != original_hash
    assert agent.revoked_at is None


def test_signing_key_rotation_replaces_public_key_and_reveals_private_key_once(
    db_session: Session, capsys
):
    organization = Organization(name="Signing Rotation Org")
    db_session.add(organization)
    db_session.commit()
    issue_agent_credential(db_session, organization.id, "edge-signed")
    original = json.loads(capsys.readouterr().out)
    agent_id = UUID(original["agent_id"])
    old_key_id = UUID(original["signing_key_id"])
    old_public_key = db_session.get(Agent, agent_id).signing_public_key

    rotate_agent_signing_key(db_session, agent_id)
    replacement = json.loads(capsys.readouterr().out)
    agent = db_session.get(Agent, agent_id)

    assert replacement["agent_id"] == str(agent_id)
    assert UUID(replacement["signing_key_id"]) != old_key_id
    assert replacement["signing_private_key"] != original["signing_private_key"]
    assert agent.signing_key_id == UUID(replacement["signing_key_id"])
    assert agent.signing_public_key != old_public_key


def test_rotation_rejects_revoked_agent_without_reactivating_it(db_session: Session, capsys):
    organization = Organization(name="Revoked Rotation Org")
    db_session.add(organization)
    db_session.commit()
    issue_agent_credential(db_session, organization.id, "edge-revoked")
    agent_id = UUID(json.loads(capsys.readouterr().out)["agent_id"])
    revoke_agent_credential(db_session, agent_id)
    capsys.readouterr()

    with pytest.raises(SystemExit, match="credential is revoked"):
        rotate_agent_credential(db_session, agent_id)
    assert db_session.get(Agent, agent_id).revoked_at is not None



def test_local_operator_provisioning_stores_only_hash_and_creates_membership(
    db_session: Session, capsys
):
    organization = create_organization(db_session, "Operator Tenant")
    capsys.readouterr()

    create_operator_credential(
        db_session,
        organization.id,
        "  SECURITY@EXAMPLE.TEST ",
        "  Security Lead  ",
        "security_operator",
    )
    output = json.loads(capsys.readouterr().out)
    operator = db_session.get(Operator, UUID(output["operator_id"]))
    membership = db_session.scalar(
        select(OrganizationMembership).where(
            OrganizationMembership.operator_id == operator.id
        )
    )

    assert output["email"] == "security@example.test"
    assert output["role"] == "security_operator"
    assert operator.display_name == "Security Lead"
    assert operator.token_hash == hash_token(output["token"])
    assert operator.token_hash != output["token"]
    assert membership.organization_id == organization.id
    assert membership.role == "security_operator"


def test_local_operator_provisioning_rejects_inactive_tenant(db_session: Session):
    organization = Organization(name="Inactive Operator Tenant", is_active=False)
    db_session.add(organization)
    db_session.commit()

    with pytest.raises(SystemExit, match="not found or inactive"):
        create_operator_credential(
            db_session, organization.id, "owner@example.test", "Owner", "owner"
        )


def test_local_operator_provisioning_rejects_duplicate_email(db_session: Session):
    organization = Organization(name="Duplicate Operator Tenant")
    db_session.add(organization)
    db_session.commit()
    create_operator_credential(
        db_session, organization.id, "owner@example.test", "Owner", "owner"
    )

    with pytest.raises(SystemExit, match="already exists"):
        create_operator_credential(
            db_session, organization.id, "OWNER@example.test", "Second Owner", "owner"
        )


def test_local_operator_provisioning_rejects_invalid_role(db_session: Session):
    organization = Organization(name="Invalid Role Tenant")
    db_session.add(organization)
    db_session.commit()

    with pytest.raises(SystemExit, match="Unsupported operator role"):
        create_operator_credential(
            db_session, organization.id, "admin@example.test", "Admin", "superuser"
        )



def test_operator_rotation_replaces_token_and_preserves_memberships(
    db_session: Session, capsys
):
    organization = create_organization(db_session, "Operator Rotation Tenant")
    capsys.readouterr()
    create_operator_credential(
        db_session, organization.id, "rotate@example.test", "Rotate", "admin"
    )
    original = json.loads(capsys.readouterr().out)
    operator_id = UUID(original["operator_id"])
    original_hash = hash_token(original["token"])

    rotate_operator_credential(db_session, operator_id)
    replacement = json.loads(capsys.readouterr().out)
    operator = db_session.get(Operator, operator_id)
    membership = db_session.scalar(
        select(OrganizationMembership).where(
            OrganizationMembership.operator_id == operator_id
        )
    )

    assert replacement["operator_id"] == str(operator_id)
    assert replacement["token"] != original["token"]
    assert operator.token_hash == hash_token(replacement["token"])
    assert operator.token_hash != original_hash
    assert operator.is_active is True
    assert operator.revoked_at is None
    assert membership.organization_id == organization.id
    assert resolve_operator(
        db_session, replacement["token"], organization.id
    ).operator_id == operator_id
    with pytest.raises(HTTPException) as error:
        resolve_operator(db_session, original["token"], organization.id)
    assert error.value.status_code == 401


def test_operator_revocation_disables_identity_and_is_idempotent(
    db_session: Session, capsys
):
    organization = create_organization(db_session, "Operator Revocation Tenant")
    capsys.readouterr()
    create_operator_credential(
        db_session, organization.id, "revoke@example.test", "Revoke", "owner"
    )
    credentials = json.loads(capsys.readouterr().out)
    operator_id = UUID(credentials["operator_id"])

    revoke_operator_credential(db_session, operator_id)
    assert capsys.readouterr().out.strip() == str(operator_id)
    operator = db_session.get(Operator, operator_id)
    revoked_at = operator.revoked_at
    assert operator.is_active is False
    assert revoked_at is not None

    revoke_operator_credential(db_session, operator_id)
    assert capsys.readouterr().out.strip() == str(operator_id)
    assert db_session.get(Operator, operator_id).revoked_at == revoked_at
    with pytest.raises(HTTPException) as error:
        resolve_operator(db_session, credentials["token"], organization.id)
    assert error.value.status_code == 401


def test_operator_rotation_rejects_revoked_identity(db_session: Session, capsys):
    organization = create_organization(db_session, "Revoked Operator Rotation Tenant")
    capsys.readouterr()
    create_operator_credential(
        db_session, organization.id, "revoked-rotate@example.test", "Revoked", "admin"
    )
    operator_id = UUID(json.loads(capsys.readouterr().out)["operator_id"])
    revoke_operator_credential(db_session, operator_id)
    capsys.readouterr()

    with pytest.raises(SystemExit, match="inactive or revoked"):
        rotate_operator_credential(db_session, operator_id)


def test_agent_issuance_writes_owner_only_bundle_without_printing_secrets(
    db_session: Session, capsys, tmp_path: Path
):
    organization = Organization(name="Protected Bundle Tenant")
    db_session.add(organization)
    db_session.commit()
    output_file = tmp_path / "edge-01.credentials.json"

    issue_agent_credential(
        db_session, organization.id, "edge-01", output_file=output_file
    )

    captured = capsys.readouterr().out
    assert "signing_private_key" not in captured
    assert str(output_file) in captured
    assert stat.S_IMODE(output_file.stat().st_mode) == 0o600
    bundle = json.loads(output_file.read_text(encoding="utf-8"))
    agent = db_session.get(Agent, UUID(bundle["agent_id"]))
    assert agent.token_hash == hash_token(bundle["token"])
    assert agent.signing_public_key is not None
    assert bundle["signing_private_key"]


def test_agent_bundle_refuses_to_overwrite_existing_file(
    db_session: Session, tmp_path: Path
):
    organization = Organization(name="No Overwrite Tenant")
    db_session.add(organization)
    db_session.commit()
    output_file = tmp_path / "already-exists.json"
    output_file.write_text("preserve-me", encoding="utf-8")

    with pytest.raises(SystemExit, match="refusing to overwrite"):
        issue_agent_credential(
            db_session, organization.id, "edge-02", output_file=output_file
        )

    assert output_file.read_text(encoding="utf-8") == "preserve-me"


def test_signing_key_rotation_writes_protected_bundle(
    db_session: Session, capsys, tmp_path: Path
):
    organization = Organization(name="Protected Rotation Tenant")
    db_session.add(organization)
    db_session.commit()
    issue_agent_credential(db_session, organization.id, "edge-03")
    agent_id = UUID(json.loads(capsys.readouterr().out)["agent_id"])
    output_file = tmp_path / "edge-03-signing-key.json"

    rotate_agent_signing_key(db_session, agent_id, output_file=output_file)

    assert "signing_private_key" not in capsys.readouterr().out
    assert stat.S_IMODE(output_file.stat().st_mode) == 0o600
    bundle = json.loads(output_file.read_text(encoding="utf-8"))
    assert bundle["agent_id"] == str(agent_id)
    assert bundle["signing_private_key"]



def test_p256_agent_provisioning_returns_matching_public_key_and_algorithm(
    db_session: Session, capsys
):
    import base64

    from cryptography.hazmat.primitives.asymmetric import ec

    organization = Organization(name="P-256 Provisioning Tenant")
    db_session.add(organization)
    db_session.commit()

    issue_agent_credential(
        db_session,
        organization.id,
        "edge-p256",
        signing_algorithm="ecdsa-p256-sha256",
    )
    bundle = json.loads(capsys.readouterr().out)
    agent = db_session.get(Agent, UUID(bundle["agent_id"]))

    assert bundle["signing_key_algorithm"] == "ecdsa-p256-sha256"
    assert agent.signing_key_algorithm == "ecdsa-p256-sha256"
    private_raw = base64.urlsafe_b64decode(
        bundle["signing_private_key"] + "=" * (-len(bundle["signing_private_key"]) % 4)
    )
    private_key = ec.derive_private_key(int.from_bytes(private_raw, "big"), ec.SECP256R1())
    expected_public = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    )
    actual_public = base64.urlsafe_b64decode(
        agent.signing_public_key + "=" * (-len(agent.signing_public_key) % 4)
    )
    assert actual_public == expected_public
