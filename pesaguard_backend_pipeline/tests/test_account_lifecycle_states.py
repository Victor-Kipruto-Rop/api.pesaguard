from __future__ import annotations

import uuid
from datetime import UTC, datetime

import app_4_advanced_features as advanced_features
import pytest
from action_audit import ActionAuditEntry
from app_4_advanced_features import SessionLocal, app
from auth_rbac import AuthRBAC, User
from communications.models import CommunicationNotification, CommunicationOutboxEntry
from models import (
    AccountLifecycleRequest,
    Organization,
    OrganizationMembership,
    UserAccount,
    UserIdentity,
    UserSession,
)


@pytest.fixture
def client():
    app.config["TESTING"] = True
    with app.test_client() as test_client:
        yield test_client


def test_admin_reviews_deactivation_and_soft_deletes_only_after_approval(client, monkeypatch):
    tenant_id = f"lifecycle-{uuid.uuid4().hex[:8]}"
    admin_id = f"lifecycle-admin-{uuid.uuid4().hex[:8]}"
    admin_session_id = f"lifecycle-admin-session-{uuid.uuid4().hex[:8]}"
    deactivation_user_id = f"lifecycle-deactivate-{uuid.uuid4().hex[:8]}"
    deletion_user_id = f"lifecycle-delete-{uuid.uuid4().hex[:8]}"
    pending_delete_user_id = f"lifecycle-pending-delete-{uuid.uuid4().hex[:8]}"
    last_admin_user_id = f"lifecycle-last-admin-{uuid.uuid4().hex[:8]}"
    deactivation_request_id = f"lifecycle-request-{uuid.uuid4().hex[:12]}"
    deletion_request_id = f"lifecycle-request-{uuid.uuid4().hex[:12]}"
    pending_delete_request_id = f"lifecycle-request-{uuid.uuid4().hex[:12]}"
    last_admin_request_id = f"lifecycle-request-{uuid.uuid4().hex[:12]}"
    deactivation_session_id = f"lifecycle-session-{uuid.uuid4().hex[:12]}"
    deletion_session_id = f"lifecycle-session-{uuid.uuid4().hex[:12]}"
    now = datetime.now(UTC)

    with SessionLocal() as session:
        admin = UserAccount(
            id=admin_id,
            tenant_id=tenant_id,
            username="Lifecycle administrator",
            email=f"{admin_id}@example.test",
            roles=["platform-admin"],
            permissions=["manage:all_tenants"],
            attributes={"email_verified": True},
            mfa_enabled=True,
            status="active",
        )
        accounts = [
            UserAccount(
                id=user_id,
                tenant_id=tenant_id,
                username=user_id,
                email=f"{user_id}@example.test",
                roles=["analyst"],
                attributes={"email_verified": True},
                status="active",
            )
            for user_id in (
                deactivation_user_id,
                deletion_user_id,
                pending_delete_user_id,
                last_admin_user_id,
            )
        ]
        session.add_all([admin, *accounts])
        for account in accounts:
            advanced_features._upsert_user_identity(session, account, email_verified=True)
        organization_id = f"lifecycle-org-{uuid.uuid4().hex[:8]}"
        session.add_all([
            Organization(
                id=organization_id,
                tenant_id=tenant_id,
                name="Last administrator organization",
                slug=organization_id,
                owner_user_id=last_admin_user_id,
                status="active",
            ),
            OrganizationMembership(
                id=f"lifecycle-membership-{uuid.uuid4().hex[:8]}",
                tenant_id=tenant_id,
                user_id=last_admin_user_id,
                organization_id=organization_id,
                role="owner",
                active=True,
            ),
            UserSession(
                id=admin_session_id,
                tenant_id=tenant_id,
                user_id=admin_id,
                active=True,
                state="ACTIVE",
                mfa_verified=True,
                issued_at=now,
                last_activity_at=now,
                session_metadata={},
            ),
            UserSession(
                id=deactivation_session_id,
                tenant_id=tenant_id,
                user_id=deactivation_user_id,
                active=True,
                state="ACTIVE",
                issued_at=now,
                last_activity_at=now,
                session_metadata={},
            ),
            UserSession(
                id=deletion_session_id,
                tenant_id=tenant_id,
                user_id=deletion_user_id,
                active=True,
                state="ACTIVE",
                issued_at=now,
                last_activity_at=now,
                session_metadata={},
            ),
            AccountLifecycleRequest(
                id=deactivation_request_id,
                tenant_id=tenant_id,
                user_id=deactivation_user_id,
                request_type="deactivation",
                status="pending_review",
                reason="The account is no longer needed.",
            ),
            AccountLifecycleRequest(
                id=deletion_request_id,
                tenant_id=tenant_id,
                user_id=deletion_user_id,
                request_type="deletion",
                status="pending_review",
                reason="Please close this account permanently.",
            ),
            AccountLifecycleRequest(
                id=pending_delete_request_id,
                tenant_id=tenant_id,
                user_id=pending_delete_user_id,
                request_type="deletion",
                status="pending_review",
                reason="The account owner wants to request deletion.",
            ),
            AccountLifecycleRequest(
                id=last_admin_request_id,
                tenant_id=tenant_id,
                user_id=last_admin_user_id,
                request_type="deactivation",
                status="pending_review",
                reason="The current organization administrator requested deactivation.",
            ),
        ])
        session.commit()


    administrator = User(
        user_id=admin_id,
        username="Lifecycle administrator",
        tenant_id=tenant_id,
        roles=["platform-admin"],
        permissions=["manage:all_tenants"],
        session_id=admin_session_id,
    )
    monkeypatch.setattr(AuthRBAC, "verify_token", classmethod(lambda _cls, _token: administrator))
    monkeypatch.setattr(
        advanced_features,
        "_auth_risk_policy_for_tenant",
        lambda _tenant_id: {"privileged_operation_requires_mfa": False},
    )

    headers = {"Authorization": "Bearer lifecycle-admin-session"}
    pending = client.get(
        f"/auth/admin/account-lifecycle-requests?status=pending_review&tenant_id={tenant_id}",
        headers=headers,
    )
    assert pending.status_code == 200, pending.get_data(as_text=True)
    assert {item["request_id"] for item in pending.get_json()["data"]["items"]} == {
        deactivation_request_id,
        deletion_request_id,
        pending_delete_request_id,
        last_admin_request_id,
    }
    last_admin_decision = client.post(
        f"/auth/admin/account-lifecycle-requests/{last_admin_request_id}/review",
        headers=headers,
        json={"decision": "approve", "reason": "No replacement organization owner is active."},
    )
    assert last_admin_decision.status_code == 409
    assert last_admin_decision.get_json()["error"]["code"] == "last_active_administrator"

    deactivation = client.post(
        f"/auth/admin/account-lifecycle-requests/{deactivation_request_id}/review",
        headers=headers,
        json={"decision": "approve", "reason": "The requester confirmed they no longer need access."},
    )
    assert deactivation.status_code == 200, deactivation.get_data(as_text=True)
    assert deactivation.get_json()["data"]["account_status"] == "deactivated"
    assert deactivation.get_json()["data"]["request"]["status"] == "completed"
    with SessionLocal() as session:
        assert session.get(UserIdentity, deactivation_user_id).status == "DEACTIVATED"

    restored = client.post(
        f"/auth/admin/accounts/{tenant_id}/{deactivation_user_id}/restore",
        headers=headers,
        json={"reason_category": "administrative_review"},
    )
    assert restored.status_code == 200, restored.get_data(as_text=True)
    disabled = client.post(
        f"/auth/admin/accounts/{tenant_id}/{deactivation_user_id}/disable",
        headers=headers,
        json={"reason_category": "policy_compliance"},
    )
    assert disabled.status_code == 200
    assert disabled.get_json()["data"]["status"] == "disabled"
    with SessionLocal() as session:
        assert session.get(UserIdentity, deactivation_user_id).status == "DISABLED"
    enabled = client.post(
        f"/auth/admin/accounts/{tenant_id}/{deactivation_user_id}/restore",
        headers=headers,
        json={"reason_category": "administrative_review"},
    )
    assert enabled.status_code == 200

    pending_delete_approval = client.post(
        f"/auth/admin/account-lifecycle-requests/{pending_delete_request_id}/review",
        headers=headers,
        json={"decision": "approve", "reason": "The account deletion request was reviewed."},
    )
    assert pending_delete_approval.status_code == 200
    assert pending_delete_approval.get_json()["data"]["account_status"] == "deletion_pending"
    restored_pending_deletion = client.post(
        f"/auth/admin/accounts/{tenant_id}/{pending_delete_user_id}/restore",
        headers=headers,
        json={"reason_category": "administrative_review"},
    )
    assert restored_pending_deletion.status_code == 200
    assert restored_pending_deletion.get_json()["data"]["status"] == "active"

    deletion_approval = client.post(
        f"/auth/admin/account-lifecycle-requests/{deletion_request_id}/review",
        headers=headers,
        json={"decision": "approve", "reason": "The deletion request passed review."},
    )
    assert deletion_approval.status_code == 200, deletion_approval.get_data(as_text=True)
    assert deletion_approval.get_json()["data"]["account_status"] == "deletion_pending"
    assert deletion_approval.get_json()["data"]["request"]["status"] == "approved"
    with SessionLocal() as session:
        assert session.get(UserIdentity, deletion_user_id).status == "DELETION_PENDING"

    completed = client.post(
        f"/auth/admin/account-lifecycle-requests/{deletion_request_id}/complete",
        headers=headers,
        json={"reason": "The approved deletion is complete."},
    )
    assert completed.status_code == 200, completed.get_data(as_text=True)
    assert completed.get_json()["data"]["account_status"] == "deleted"
    assert completed.get_json()["data"]["request"]["status"] == "completed"
    deleted_restore = client.post(
        f"/auth/admin/accounts/{tenant_id}/{deletion_user_id}/restore",
        headers=headers,
        json={"reason_category": "administrative_review"},
    )
    assert deleted_restore.status_code == 409

    with SessionLocal() as session:
        deactivated_account = session.get(UserAccount, deactivation_user_id)
        deactivated_identity = session.get(UserIdentity, deactivation_user_id)
        deleted_account = session.get(UserAccount, deletion_user_id)
        deleted_identity = session.get(UserIdentity, deletion_user_id)
        pending_delete_account = session.get(UserAccount, pending_delete_user_id)
        pending_delete_request = session.get(AccountLifecycleRequest, pending_delete_request_id)
        assert deactivated_account.status == "active"
        assert deactivated_identity.status == "ACTIVE"
        assert pending_delete_account.status == "active"
        assert pending_delete_request.status == "cancelled"
        assert deleted_account.status == "deleted"
        assert deleted_identity.status == "DELETED"
        assert session.get(UserSession, deactivation_session_id).active is False
        assert session.get(UserSession, deletion_session_id).active is False
        assert session.query(ActionAuditEntry).filter(
            ActionAuditEntry.tenant_id == tenant_id,
            ActionAuditEntry.action.in_([
                "account.lifecycle_request.approved",
                "account.deletion.completed",
            ]),
        ).count() == 4

        session.query(AccountLifecycleRequest).filter_by(tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(OrganizationMembership).filter_by(tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(Organization).filter_by(tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(CommunicationOutboxEntry).filter_by(tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(CommunicationNotification).filter_by(tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(UserSession).filter_by(tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(UserIdentity).filter_by(tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(UserAccount).filter_by(tenant_id=tenant_id).delete(synchronize_session=False)
        session.commit()


def test_confirmed_compromise_cannot_be_restored_before_credential_reset(client, monkeypatch):
    tenant_id = f"recovery-hold-{uuid.uuid4().hex[:8]}"
    admin_id = f"recovery-admin-{uuid.uuid4().hex[:8]}"
    target_id = f"recovery-target-{uuid.uuid4().hex[:8]}"
    admin_session_id = f"recovery-session-{uuid.uuid4().hex[:12]}"
    now = datetime.now(UTC)
    with SessionLocal() as session:
        admin = UserAccount(
            id=admin_id,
            tenant_id=tenant_id,
            username="Security administrator",
            email=f"{admin_id}@example.test",
            roles=["platform-admin"],
            permissions=["manage:all_tenants"],
            attributes={"email_verified": True},
            mfa_enabled=True,
            status="active",
        )
        target = UserAccount(
            id=target_id,
            tenant_id=tenant_id,
            username="Compromised account",
            email=f"{target_id}@example.test",
            roles=["operator"],
            attributes={
                "email_verified": True,
            },
            status="active",
        )
        session.add_all([admin, target])
        advanced_features._upsert_user_identity(session, admin, email_verified=True)
        advanced_features._upsert_user_identity(session, target, email_verified=True)
        session.add(UserSession(
            id=admin_session_id,
            tenant_id=tenant_id,
            user_id=admin_id,
            active=True,
            state="ACTIVE",
            mfa_verified=True,
            issued_at=now,
            last_activity_at=now,
            session_metadata={},
        ))
        session.commit()

    administrator = User(
        user_id=admin_id,
        username="Security administrator",
        tenant_id=tenant_id,
        roles=["platform-admin"],
        permissions=["manage:all_tenants"],
        session_id=admin_session_id,
    )
    monkeypatch.setattr(AuthRBAC, "verify_token", classmethod(lambda _cls, _token: administrator))
    monkeypatch.setattr(
        advanced_features,
        "_auth_risk_policy_for_tenant",
        lambda _tenant_id: {"privileged_operation_requires_mfa": False},
    )
    monkeypatch.setattr(advanced_features, "_verify_mfa_code", lambda *_args: True)

    suspended = client.post(
        f"/auth/admin/accounts/{tenant_id}/{target_id}/suspend",
        headers={"Authorization": "Bearer recovery-admin-session"},
        json={
            "reason_category": "security_review",
            "compromise_confirmed": True,
            "reason": "The user reported unauthorized credential use.",
            "mfa_code": "123456",
        },
    )
    assert suspended.status_code == 200, suspended.get_data(as_text=True)
    assert suspended.get_json()["data"]["credential_reset_required"] is True

    response = client.post(
        f"/auth/admin/accounts/{tenant_id}/{target_id}/restore",
        headers={"Authorization": "Bearer recovery-admin-session"},
        json={"reason_category": "security_review", "mfa_code": "123456"},
    )
    assert response.status_code == 409
    assert response.get_json()["error"]["code"] == "credential_reset_required"
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(
            id=target_id,
            tenant_id=tenant_id,
        ).one()
        assert account.status == "suspended"
        assert account.attributes["security_recovery_required"] is True
        session.query(CommunicationOutboxEntry).filter_by(tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(CommunicationNotification).filter_by(tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(UserSession).filter_by(tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(UserIdentity).filter_by(tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(UserAccount).filter_by(tenant_id=tenant_id).delete(synchronize_session=False)
        session.commit()
