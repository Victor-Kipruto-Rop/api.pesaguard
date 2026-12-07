from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest
from action_audit import ActionAuditEntry
from app_4_advanced_features import SessionLocal, app
from auth_rbac import AuthRBAC, User
from communications.models import CommunicationConsent, CommunicationPreference
from models import (
    AccountLifecycleRequest,
    UserAccount,
    UserIdentity,
    UserSession,
)


@pytest.fixture
def client():
    app.config["TESTING"] = True
    with app.test_client() as test_client:
        yield test_client


def test_account_profile_preferences_activity_and_lifecycle_requests_are_scoped(client, monkeypatch):
    tenant_id = f"self-profile-{uuid.uuid4().hex[:8]}"
    user_id = f"profile-user-{uuid.uuid4().hex[:12]}"
    session_id = f"profile-session-{uuid.uuid4().hex[:12]}"
    other_user_id = f"profile-other-{uuid.uuid4().hex[:12]}"
    email = f"profile-{uuid.uuid4().hex[:8]}@example.test"
    now = datetime.now(UTC)

    with SessionLocal() as session:
        account = UserAccount(
            id=user_id,
            tenant_id=tenant_id,
            username="Profile user",
            email=email,
            roles=["analyst"],
            permissions=[],
            attributes={"email_verified": True, "onboarding_completed": False},
            status="active",
        )
        other_account = UserAccount(
            id=other_user_id,
            tenant_id=tenant_id,
            username="Other user",
            email=f"other-{uuid.uuid4().hex[:8]}@example.test",
            roles=["analyst"],
            permissions=[],
            attributes={"email_verified": True},
            status="active",
        )
        session.add_all([
            account,
            other_account,
            UserIdentity(
                user_id=user_id,
                tenant_id=tenant_id,
                external_id=f"ext_{uuid.uuid4().hex}",
                email=email,
                email_verified=True,
                first_name="Profile",
                last_name="User",
                display_name="Profile User",
                status="ACTIVE",
            ),
            UserIdentity(
                user_id=other_user_id,
                tenant_id=tenant_id,
                external_id=f"ext_{uuid.uuid4().hex}",
                email=other_account.email,
                email_verified=True,
                display_name="Other User",
                status="ACTIVE",
            ),
            UserSession(
                id=session_id,
                tenant_id=tenant_id,
                user_id=user_id,
                active=True,
                state="ACTIVE",
                issued_at=now,
                last_activity_at=now,
                session_metadata={},
            ),
        ])
        session.commit()

    principal = User(
        user_id=user_id,
        username="Profile user",
        tenant_id=tenant_id,
        roles=["analyst"],
        permissions=[],
        session_id=session_id,
        email_verified=True,
        onboarding_completed=False,
    )
    monkeypatch.setattr(AuthRBAC, "verify_token", classmethod(lambda _cls, _token: principal))

    profile_response = client.get(
        "/auth/account/profile",
        headers={"Authorization": "Bearer profile-session"},
    )
    assert profile_response.status_code == 200, profile_response.get_data(as_text=True)
    assert profile_response.get_json()["data"]["profile"]["email"] == email
    assert profile_response.get_json()["data"]["profile"]["email_verified"] is True

    updated = client.patch(
        "/auth/account/profile",
        headers={"Authorization": "Bearer profile-session"},
        json={
            "first_name": "Ada",
            "last_name": "Lovelace",
            "display_name": "Ada Lovelace",
            "phone": "+254700000001",
        },
    )
    assert updated.status_code == 200, updated.get_data(as_text=True)
    assert updated.get_json()["data"]["profile"]["display_name"] == "Ada Lovelace"
    invalid_email_edit = client.patch(
        "/auth/account/profile",
        headers={"Authorization": "Bearer profile-session"},
        json={"email": "someone-else@example.test"},
    )
    assert invalid_email_edit.status_code == 400
    with SessionLocal() as session:
        identity = session.query(UserIdentity).filter_by(user_id=user_id, tenant_id=tenant_id).one()
        account = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).one()
        assert identity.first_name == "Ada"
        assert identity.phone == "+254700000001"
        assert identity.email == account.email == email

    preference_before = client.get(
        "/auth/account/preferences",
        headers={"Authorization": "Bearer profile-session"},
    )
    assert preference_before.status_code == 200
    assert preference_before.get_json()["data"]["product_emails"] is False
    preference_enabled = client.patch(
        "/auth/account/preferences",
        headers={"Authorization": "Bearer profile-session"},
        json={"product_emails": True},
    )
    assert preference_enabled.status_code == 200
    assert preference_enabled.get_json()["data"]["product_emails"] is True
    with SessionLocal() as session:
        preference = session.query(CommunicationPreference).filter_by(
            tenant_id=tenant_id,
            recipient=email,
        ).one()
        consent = session.query(CommunicationConsent).filter_by(
            tenant_id=tenant_id,
            recipient=email,
            channel="email",
        ).one()
        assert preference.marketing_opt_in == 1
        assert consent.granted == 1
        assert consent.purpose == "marketing"

    with SessionLocal() as session:
        session.add(ActionAuditEntry(
            tenant_id=tenant_id,
            actor=other_user_id,
            actor_id=other_user_id,
            actor_type="user",
            action="authentication.login",
            category="authentication",
            outcome="success",
            resource_type="user_identity",
            resource_id=other_user_id,
            details={},
            idempotency_key=f"profile-other-login:{uuid.uuid4().hex}",
        ))
        session.commit()
    activity_response = client.get(
        "/auth/account/activity?limit=100",
        headers={"Authorization": "Bearer profile-session"},
    )
    assert activity_response.status_code == 200
    activity_items = activity_response.get_json()["data"]["items"]
    assert any(item["action"] == "account.profile.updated" for item in activity_items)
    assert all(item.get("details") is None for item in activity_items)
    assert not any(item["action"] == "authentication.login" for item in activity_items)

    request_payload = {
        "request_type": "deactivation",
        "reason": "I no longer need this account.",
        "confirmation": "REQUEST ACCOUNT DEACTIVATION",
    }
    lifecycle_response = client.post(
        "/auth/account/lifecycle-requests",
        headers={"Authorization": "Bearer profile-session"},
        json=request_payload,
    )
    assert lifecycle_response.status_code == 201, lifecycle_response.get_data(as_text=True)
    request_record = lifecycle_response.get_json()["data"]["request"]
    assert request_record["status"] == "pending_review"
    assert request_record["reason"] == request_payload["reason"]
    assert lifecycle_response.get_json()["data"]["access_unchanged"] is True
    with SessionLocal() as session:
        stored_request = session.query(AccountLifecycleRequest).filter_by(
            id=request_record["request_id"],
            tenant_id=tenant_id,
            user_id=user_id,
        ).one()
        assert stored_request.reason.startswith("enc:v1:")
        assert request_payload["reason"] not in stored_request.reason

    duplicate_request = client.post(
        "/auth/account/lifecycle-requests",
        headers={"Authorization": "Bearer profile-session"},
        json=request_payload,
    )
    assert duplicate_request.status_code == 409
    assert duplicate_request.get_json()["error"]["details"]["request_id"] == request_record["request_id"]

    other_request_id = f"account_lifecycle_{uuid.uuid4().hex}"
    with SessionLocal() as session:
        session.add(AccountLifecycleRequest(
            id=other_request_id,
            tenant_id=tenant_id,
            user_id=other_user_id,
            request_type="deletion",
            status="pending_review",
            reason="Remove the second account.",
        ))
        session.commit()
    cross_user_cancel = client.post(
        f"/auth/account/lifecycle-requests/{other_request_id}/cancel",
        headers={"Authorization": "Bearer profile-session"},
        json={},
    )
    assert cross_user_cancel.status_code == 404

    cancelled = client.post(
        f"/auth/account/lifecycle-requests/{request_record['request_id']}/cancel",
        headers={"Authorization": "Bearer profile-session"},
        json={},
    )
    assert cancelled.status_code == 200
    assert cancelled.get_json()["data"]["request"]["status"] == "cancelled"
    deletion = client.post(
        "/auth/account/lifecycle-requests",
        headers={"Authorization": "Bearer profile-session"},
        environ_base={"REMOTE_ADDR": "192.0.2.77"},
        json={
            "request_type": "deletion",
            "reason": "I would like to close this account.",
            "confirmation": "REQUEST ACCOUNT DELETION",
        },
    )
    assert deletion.status_code == 201

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).one()
        requests = session.query(AccountLifecycleRequest).filter_by(
            tenant_id=tenant_id,
            user_id=user_id,
        ).all()
        assert account.status == "active"
        assert {record.status for record in requests} == {"cancelled", "pending_review"}
        assert session.query(ActionAuditEntry).filter_by(
            tenant_id=tenant_id,
            actor_id=user_id,
        ).filter(ActionAuditEntry.category == "compliance").count() == 3

        session.query(AccountLifecycleRequest).filter_by(tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(CommunicationConsent).filter_by(tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(CommunicationPreference).filter_by(tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(UserSession).filter_by(tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(UserIdentity).filter_by(tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(UserAccount).filter_by(tenant_id=tenant_id).delete(synchronize_session=False)
        session.commit()
