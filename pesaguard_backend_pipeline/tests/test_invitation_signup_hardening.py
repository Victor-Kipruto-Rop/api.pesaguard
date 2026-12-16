"""Invitation-bound signup and shared workspace approval invariants."""
from datetime import UTC, datetime, timedelta
import hashlib
import secrets
from types import SimpleNamespace
import uuid

import pytest

import app_4_advanced_features as api
from auth_rbac import AuthRBAC, User, _workspace_approval_is_granted
from models import Organization, OrganizationInvitation, OrganizationMembership, UserAccount
from workspace_activation_fixtures import seed_provisioned_application


def seed_invitation(*, status="pending", approved=True):
    key = uuid.uuid4().hex
    email, tenant, organization_id = f"{key}@example.test", f"tenant-{key}", f"org-{key}"
    token = secrets.token_urlsafe(32)
    with api.SessionLocal() as session:
        session.add(Organization(
            id=organization_id, tenant_id=tenant, name="Staging workspace", slug=key, owner_user_id="original-owner",
            status="active", settings={"activation": {"status": "ACTIVE",
                      "activated_by_user_id": "staff-approved" if approved else "original-owner"}},
        ))
        if approved:
            seed_provisioned_application(session, tenant, organization_id, "original-owner")
        session.add(OrganizationInvitation(
            id=f"invite-{key}", tenant_id=tenant, organization_id=organization_id, email=email, role="read-only",
            token_digest=hashlib.sha256(token.encode()).hexdigest(), status=status, purpose="TEAM_MEMBER",
            invitation_type="team", expires_at=datetime.now(UTC) + timedelta(days=1), invited_by_user_id="original-owner",
        ))
        session.commit()
    return email, tenant, organization_id, token


@pytest.fixture
def client(monkeypatch):
    api.app.config["TESTING"] = True
    accepted = lambda **_kw: SimpleNamespace(ok=True, message_id="test-mail", error_code=None, error_reason=None)
    monkeypatch.setattr(api, "send_verification_otp_email", accepted)
    monkeypatch.setattr(api, "send_welcome_onboarding_email", accepted)
    monkeypatch.setattr(api, "send_new_login_detected_email", accepted)
    return api.app.test_client()


def register(client, email, token, **fields):
    return client.post("/auth/register", json={
        "username": email, "email": email, "password": "Fjord-Larch-452!Comet", "invitation_token": token, **fields,
    })


def test_email_invitation_signs_up_in_invited_workspace_but_needs_explicit_acceptance(client):
    email, tenant, org, token = seed_invitation()
    created = register(client, email, token, tenant_id="unrelated-tenant")
    assert created.status_code == 201, created.get_json()
    issued = created.get_json()
    assert issued["user"]["tenant_id"] == tenant
    verified = client.post("/auth/verify-email", json={
        "email": email, "token": issued["verification_token"], "tenant_id": tenant,
    })
    assert verified.status_code == 200, verified.get_json()
    previous_access = verified.get_json()["access_token"]
    old_headers = {"Authorization": f"Bearer {previous_access}"}
    profile = client.get("/auth/onboarding", headers=old_headers)
    assert profile.get_json()["invitation_acceptance_required"] is True
    assert profile.get_json()["organization_id"] is None
    start = client.post("/auth/onboarding/start", headers=old_headers)
    assert start.status_code == 403 and start.get_json()["error"] == "invitation_acceptance_required"
    assert client.post("/auth/invitations/accept", headers=old_headers, json={"token": token}).status_code == 200
    assert AuthRBAC.verify_token(previous_access) is None
    with api.SessionLocal() as session:
        user = session.query(UserAccount).filter_by(email=email).one()
        assert user.attributes["organization_id"] == org
        assert "pending_signup_invitation_id" not in user.attributes
        membership = session.query(OrganizationMembership).filter_by(
            user_id=user.id, tenant_id=tenant, organization_id=org, active=True,
        ).one()
        principal = User(user.id, user.username, tenant, ["read-only"], [], organization_id=org)
        assert membership.role == "read-only"
        assert _workspace_approval_is_granted(principal)


def test_signup_declines_wrong_email_terminal_and_unapproved_invitations(client):
    wrong_email, _, _, valid_token = seed_invitation()
    revoked_email, _, _, revoked_token = seed_invitation(status="revoked")
    pending_email, _, _, pending_token = seed_invitation(approved=False)
    for email, token in [(wrong_email.replace("@", "-other@"), valid_token),
                         (revoked_email, revoked_token), (pending_email, pending_token)]:
        rejected = register(client, email, token)
        assert rejected.get_json()["error"] == "invalid_invitation"
        with api.SessionLocal() as session:
            assert session.query(UserAccount).filter_by(email=email).count() == 0


def test_legacy_self_activation_does_not_grant_member_access():
    _, tenant, org, _ = seed_invitation(approved=False)
    with api.SessionLocal() as session:
        for key, role in [("original-owner", "owner"), (f"member-{tenant}", "read-only")]:
            session.add(UserAccount(id=key, tenant_id=tenant, username=key, status="active",
                                    attributes={"organization_id": org, "email_verified": True}))
            session.add(OrganizationMembership(id=f"membership-{key}-{org}", user_id=key, tenant_id=tenant,
                                               organization_id=org, role=role, active=True))
        session.commit()
    owner = User("original-owner", "owner", tenant, ["org-admin"], [], organization_id=org)
    member = User(f"member-{tenant}", "member", tenant, ["read-only"], [], organization_id=org)
    assert not _workspace_approval_is_granted(owner)
    assert not _workspace_approval_is_granted(member)


def test_session_signing_rejects_a_stale_authorization_snapshot():
    from auth_rbac import AuthenticationUnavailable

    key = uuid.uuid4().hex
    with api.SessionLocal() as session:
        session.add(UserAccount(
            id=f"user-{key}", tenant_id=f"tenant-{key}", username=f"user-{key}", status="active",
            attributes={"email_verified": True}, authorization_version=2,
        ))
        session.commit()
    fields = dict(
        user_id=f"user-{key}", tenant_id=f"tenant-{key}", username=f"user-{key}",
        roles=["read-only"], session_id=f"sess_{key}", expected_authorization_version=1,
    )
    with pytest.raises(AuthenticationUnavailable, match="Authorization changed"):
        AuthRBAC.generate_token(**fields)
    with pytest.raises(AuthenticationUnavailable, match="Authorization changed"):
        AuthRBAC.generate_refresh_token(**fields)


@pytest.mark.parametrize("state", ["valid", "expired", "revoked", "accepted", "unapproved"])
def test_invitation_email_landing_preview_only_shows_current_invites(client, state):
    email, _, _, token = seed_invitation(approved=state != "unapproved")
    with api.SessionLocal() as session:
        invite = session.query(OrganizationInvitation).filter_by(email=email).one()
        if state == "expired":
            invite.expires_at = datetime.now(UTC) - timedelta(seconds=1)
        if state == "revoked":
            invite.revoked_at = datetime.now(UTC)
        if state == "accepted":
            invite.accepted_at = datetime.now(UTC)
        session.commit()
    result = client.get(f"/auth/onboarding/invitations/validate/{token}")
    if state == "valid":
        assert result.status_code == 200
        assert result.json["type"] == "team"
    else:
        assert result.status_code == 404
        assert result.json["error"] == "invitation_unavailable"
    assert email not in result.get_data(as_text=True)
    assert token not in result.get_data(as_text=True)
