import base64
import hashlib
import json
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from io import BytesIO
from types import SimpleNamespace

import app_4_advanced_features as advanced_features
import onboarding_workflow_routes
import pytest
from action_audit import ActionAuditEntry
from app_4_advanced_features import SessionLocal, _totp_code, app
from auth_rbac import (
    AuthRBAC,
    RefreshTokenRecord,
    RefreshTokenRotationInProgress,
    User,
    _organization_workspace_access_allowed,
    require_auth,
)
from communications.models import (
    CommunicationEmailDeliveryCapability,
    CommunicationNotification,
    CommunicationOtpChallenge,
    CommunicationOutboxEntry,
)
from flask import g
from sqlalchemy.exc import IntegrityError
from models import (
    AuditEvent,
    AssistedOnboardingCase,
    AssistedOnboardingRequest,
    AssistedOnboardingRequestEvent,
    AssistedOnboardingContactActivity,
    AssistedOnboardingFollowUpTask,
    AssistedOnboardingSession,
    IAMRole,
    IAMRoleBinding,
    OnboardingApplicationDecision,
    OnboardingAgreementAcceptance,
    OnboardingAppeal,
    OnboardingEvidenceDocument,
    OnboardingInformationRequest,
    OnboardingInAppNotification,
    OnboardingSubmission,
    OnboardingSubmissionRevision,
    OnboardingTimelineEvent,
    OnboardingVerificationRequest,
    OnboardingProvisioningJob,
    OnboardingProvisioningStep,
    OnboardingReapplication,
    OnboardingPartner,
    MpesaIntegration,
    MpesaServiceConfiguration,
    PaymentProvider,
    PartnerReferral,
    Organization,
    OrganizationApproval,
    OrganizationInvitation,
    OrganizationMembership,
    PasswordCredential,
    PasswordHistory,
    PasswordResetState,
    UserAccount,
    UserIdentity,
    UserSession,
)
from werkzeug.exceptions import BadRequest

TEST_PASSWORD = "Tamarind-Cobalt-451!Quartz"


def _seed_accepted_formal_application(session, *, tenant_id, organization_id, user_id):
    """Give a legacy review test the durable submission evidence its queue requires."""
    now = datetime.now(UTC)
    submission_id = f"formal-review-{uuid.uuid4().hex[:16]}"
    session.add(OnboardingSubmission(
        id=submission_id,
        tenant_id=tenant_id,
        organization_id=organization_id,
        requested_by_user_id=user_id,
        application_reference=f"PG-{uuid.uuid4().hex[:12].upper()}",
        application_status="SUBMITTED",
        organization_verification_status="SUBMITTED",
        activation_workflow_id=f"activation-{uuid.uuid4().hex[:12]}",
        idempotency_key=f"formal-review-{uuid.uuid4().hex}",
        status="submitted",
        submitted_at=now,
        created_at=now,
        updated_at=now,
    ))
    session.commit()
    return submission_id


def test_onboarding_agreements_use_published_documents_and_defer_unpublished_dpa(monkeypatch):
    for name in (
        "PESAGUARD_ENVIRONMENT",
        "PESAGUARD_ENV",
        "APP_ENV",
        "ENVIRONMENT",
        "FLASK_ENV",
        "PESAGUARD_ONBOARDING_TERMS_VERSION",
        "PESAGUARD_ONBOARDING_TERMS_URL",
        "PESAGUARD_ONBOARDING_PRIVACY_VERSION",
        "PESAGUARD_ONBOARDING_PRIVACY_URL",
        "PESAGUARD_ONBOARDING_DPA_VERSION",
        "PESAGUARD_ONBOARDING_DPA_URL",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "test")
    monkeypatch.setenv("PESAGUARD_PUBLIC_SITE_URL", "http://localhost:3000")

    agreements = advanced_features._configured_onboarding_agreements()
    by_id = {agreement["id"]: agreement for agreement in agreements}

    assert by_id["terms_of_service"]["required"] is True
    assert by_id["terms_of_service"]["available"] is True
    assert by_id["terms_of_service"]["url"] == "http://localhost:3000/terms"
    assert by_id["terms_of_service"]["version"] == "2026-10-11"
    assert by_id["privacy_policy"]["required"] is True
    assert by_id["privacy_policy"]["available"] is True
    assert by_id["privacy_policy"]["url"] == "http://localhost:3000/privacy"
    assert by_id["privacy_policy"]["version"] == "2026-10-11"
    assert by_id["data_processing_agreement"]["required"] is False
    assert by_id["data_processing_agreement"]["available"] is False
    assert by_id["data_processing_agreement"]["request_url"] == "http://localhost:3000/contact/sales"

    monkeypatch.setenv("PESAGUARD_ONBOARDING_DPA_VERSION", "approved-v1")
    monkeypatch.setenv("PESAGUARD_PUBLIC_SITE_URL", "https://www.pesaguard.co.ke")
    monkeypatch.setenv(
        "PESAGUARD_ONBOARDING_DPA_URL",
        "https://www.pesaguard.co.ke/legal/dpa",
    )
    configured_dpa = {
        agreement["id"]: agreement
        for agreement in advanced_features._configured_onboarding_agreements()
    }["data_processing_agreement"]
    assert configured_dpa["required"] is True
    assert configured_dpa["available"] is True
    assert configured_dpa["version"] == "approved-v1"

    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    for name in (
        "PESAGUARD_ONBOARDING_TERMS_VERSION",
        "PESAGUARD_ONBOARDING_TERMS_URL",
        "PESAGUARD_ONBOARDING_PRIVACY_VERSION",
        "PESAGUARD_ONBOARDING_PRIVACY_URL",
        "PESAGUARD_ONBOARDING_DPA_VERSION",
        "PESAGUARD_ONBOARDING_DPA_URL",
    ):
        monkeypatch.delenv(name, raising=False)
    production_agreements = {
        agreement["id"]: agreement
        for agreement in advanced_features._configured_onboarding_agreements()
    }
    assert production_agreements["terms_of_service"]["required"] is True
    assert production_agreements["terms_of_service"]["available"] is True
    assert production_agreements["terms_of_service"]["version"] == "2026-10-11"
    assert production_agreements["terms_of_service"]["url"] == "https://www.pesaguard.co.ke/terms"
    assert production_agreements["privacy_policy"]["required"] is True
    assert production_agreements["privacy_policy"]["available"] is True
    assert production_agreements["privacy_policy"]["version"] == "2026-10-11"
    assert production_agreements["privacy_policy"]["url"] == "https://www.pesaguard.co.ke/privacy"
    assert production_agreements["data_processing_agreement"]["required"] is False
    assert production_agreements["data_processing_agreement"]["available"] is False

    monkeypatch.setenv("PESAGUARD_ONBOARDING_TERMS_URL", "http://localhost:3000/terms")
    invalid_production_terms = advanced_features._configured_onboarding_agreements()[0]
    assert invalid_production_terms["required"] is True
    assert invalid_production_terms["available"] is False


def test_onboarding_review_includes_callback_status_and_production_agreements(monkeypatch):
    for name in (
        "PESAGUARD_ENVIRONMENT",
        "PESAGUARD_ENV",
        "APP_ENV",
        "ENVIRONMENT",
        "FLASK_ENV",
        "PESAGUARD_ONBOARDING_TERMS_VERSION",
        "PESAGUARD_ONBOARDING_TERMS_URL",
        "PESAGUARD_ONBOARDING_PRIVACY_VERSION",
        "PESAGUARD_ONBOARDING_PRIVACY_URL",
        "PESAGUARD_ONBOARDING_DPA_VERSION",
        "PESAGUARD_ONBOARDING_DPA_URL",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    tenant_id = f"review-contract-{uuid.uuid4().hex[:10]}"
    organization_id = f"review-org-{uuid.uuid4().hex[:10]}"
    user_id = f"review-user-{uuid.uuid4().hex[:10]}"
    provider_id = f"review-provider-{uuid.uuid4().hex[:10]}"
    integration_id = f"review-integration-{uuid.uuid4().hex[:10]}"
    service_id = f"review-service-{uuid.uuid4().hex[:10]}"
    with SessionLocal() as session:
        session.add(Organization(
            id=organization_id,
            tenant_id=tenant_id,
            name="Review Contract Test",
            slug=f"review-contract-{uuid.uuid4().hex[:8]}",
            owner_user_id=user_id,
            status="draft",
            settings={},
        ))
        session.flush()
        session.add(UserAccount(
            id=user_id,
            tenant_id=tenant_id,
            username="review-contract-user",
            email=f"{user_id}@example.test",
            roles=["admin"],
            attributes={
                "organization_id": organization_id,
                "email_verified": True,
                "onboarding_completed": False,
            },
            status="active",
        ))
        session.add(PaymentProvider(
            id=provider_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
            name="Review Contract M-Pesa",
            provider_type="mpesa",
            credentials={},
            api_configuration={},
            account_configuration={"shortcode": "123456"},
        ))
        session.flush()
        session.add(MpesaIntegration(
            id=integration_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
            provider_id=provider_id,
            account_type="PAYBILL",
            environment="sandbox",
            shortcode="123456",
            business_name="Review Contract M-Pesa",
            status="configured",
        ))
        session.add(MpesaServiceConfiguration(
            id=service_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
            integration_id=integration_id,
            service_code="C2B",
            callback_status="registered",
        ))
        session.commit()

    endpoint = advanced_features.get_onboarding_review
    while hasattr(endpoint, "__wrapped__"):
        endpoint = endpoint.__wrapped__
    try:
        with app.test_request_context(f"/auth/onboarding/review/{organization_id}"):
            g.user = User(
                user_id=user_id,
                username="review-contract-user",
                tenant_id=tenant_id,
                roles=["admin"],
                permissions=AuthRBAC._get_permissions_for_roles(["admin"]),
            )
            response, status_code = endpoint(organization_id)
        assert status_code == 200
        review_body = response.get_json()
        account = review_body["mpesa"]["accounts"][0]
        assert account["callback_status"] == "registered"
        assert account["services"][0]["callback_status"] == "registered"
        agreements = {agreement["id"]: agreement for agreement in review_body["agreements"]}
        assert agreements["terms_of_service"]["required"] is True
        assert agreements["terms_of_service"]["available"] is True
        assert agreements["terms_of_service"]["url"] == "https://www.pesaguard.co.ke/terms"
        assert agreements["privacy_policy"]["required"] is True
        assert agreements["privacy_policy"]["available"] is True
        assert agreements["privacy_policy"]["url"] == "https://www.pesaguard.co.ke/privacy"
        assert agreements["data_processing_agreement"]["required"] is False
        assert agreements["data_processing_agreement"]["available"] is False
        assert not any(
            blocker["code"] == "legal_documents_unavailable"
            for blocker in review_body["blockers"]
        )
    finally:
        with SessionLocal() as session:
            session.query(MpesaServiceConfiguration).filter_by(id=service_id).delete()
            session.query(MpesaIntegration).filter_by(id=integration_id).delete()
            session.query(PaymentProvider).filter_by(id=provider_id).delete()
            session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).delete()
            session.query(Organization).filter_by(id=organization_id, tenant_id=tenant_id).delete()
            session.commit()


@pytest.fixture
def client():
    app.config["TESTING"] = True
    with app.test_client() as client:
        yield client


@pytest.fixture(autouse=True)
def platform_admin_sessions_are_mfa_verified(monkeypatch):
    monkeypatch.setattr(
        AuthRBAC,
        "has_verified_mfa_session",
        classmethod(lambda _cls, _user: True),
    )


@pytest.fixture(autouse=True)
def mock_transactional_email_delivery(monkeypatch):
    def accepted(**_kwargs):
        return SimpleNamespace(ok=True, message_id="mock-email", error_code=None, error_reason=None)

    for limiter in advanced_features._LOGIN_PROTECTION_LIMITERS.values():
        monkeypatch.setattr(limiter, "fail_closed", False)

    for mailer_name in (
        "send_verification_otp_email",
        "send_resend_otp_email",
        "send_password_reset_otp_email",
        "send_login_security_otp_email",
        "send_welcome_onboarding_email",
        "send_new_login_detected_email",
        "send_credentials_changed_email",
        "send_excess_otp_attempts_email",
    ):
        monkeypatch.setattr(advanced_features, mailer_name, accepted)
    monkeypatch.setattr(advanced_features, "_send_password_changed_alert", lambda *_args: None)


def _clean_user_email(email: str, tenant_id: str = "test-tenant"):
    with SessionLocal() as session:
        session.query(CommunicationOtpChallenge).filter_by(
            recipient=email,
            tenant_id=tenant_id,
        ).delete(synchronize_session=False)
        session.query(UserIdentity).filter_by(email=email, tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).delete(synchronize_session=False)
        session.commit()


def test_roles_access_step_completes_after_optional_mpesa_setup():
    statuses = advanced_features._onboarding_step_statuses(
        {},
        "team_access",
        "verified",
    )
    assert statuses["sources"] == "COMPLETED"
    assert statuses["team_access"] == "IN_PROGRESS"
    assert advanced_features._onboarding_step_statuses({}, "review", "verified")["team_access"] == "COMPLETED"


def test_onboarding_progress_accepts_the_team_access_step():
    endpoint = advanced_features.save_onboarding_progress
    while hasattr(endpoint, "__wrapped__"):
        endpoint = endpoint.__wrapped__

    with app.test_request_context(
        "/auth/onboarding/progress",
        method="POST",
        json={"current_step": "team_access", "data": {}},
    ):
        g.user = User(
            user_id=f"missing-onboarding-user-{uuid.uuid4().hex}",
            username="Onboarding Test",
            tenant_id=f"onboarding-step-{uuid.uuid4().hex[:8]}",
            roles=["owner"],
            permissions=["manage:organization"],
        )
        response, status = endpoint()

    assert status == 404
    assert response.get_json()["error"]["code"] == "user_not_found"


def test_team_role_change_replaces_bindings_and_revokes_sessions(client, monkeypatch):
    suffix = uuid.uuid4().hex[:10]
    tenant_id = f"team-role-{suffix}"
    owner_id = f"team-owner-{suffix}"
    member_id = f"team-member-{suffix}"
    organization_id = f"team-org-{suffix}"
    membership_id = f"team-membership-{suffix}"
    with SessionLocal() as session:
        organization = Organization(
            id=organization_id,
            tenant_id=tenant_id,
            name="Role Change Organization",
            slug=organization_id,
            owner_user_id=owner_id,
            status="active",
        )
        session.add_all([
            organization,
            UserAccount(
                id=owner_id,
                tenant_id=tenant_id,
                username="Team owner",
                email=f"{owner_id}@example.test",
                roles=["owner"],
                attributes={
                    "email_verified": True,
                    "onboarding_completed": True,
                    "organization_id": organization_id,
                },
                status="active",
            ),
            UserAccount(
                id=member_id,
                tenant_id=tenant_id,
                username="Team member",
                email=f"{member_id}@example.test",
                roles=["analyst"],
                attributes={
                    "email_verified": True,
                    "onboarding_completed": True,
                    "organization_id": organization_id,
                },
                status="active",
            ),
            OrganizationMembership(
                id=f"team-owner-membership-{suffix}",
                tenant_id=tenant_id,
                user_id=owner_id,
                organization_id=organization_id,
                role="owner",
                active=True,
            ),
            OrganizationMembership(
                id=membership_id,
                tenant_id=tenant_id,
                user_id=member_id,
                organization_id=organization_id,
                role="analyst",
                active=True,
            ),
        ])
        from pesaguard.modules.identity.role_bindings import bind_organization_role

        bind_organization_role(
            session,
            tenant_id=tenant_id,
            organization_id=organization_id,
            user_id=member_id,
            role_name="analyst",
            granted_by=owner_id,
        )
        session.commit()

    principal = User(
        user_id=owner_id,
        username="Team owner",
        tenant_id=tenant_id,
        roles=["owner"],
        permissions=["manage:users"],
        organization_id=organization_id,
        email_verified=True,
        onboarding_completed=True,
    )
    monkeypatch.setattr(
        AuthRBAC,
        "verify_token",
        classmethod(lambda _cls, _token: principal),
    )
    revoked_sessions = []
    monkeypatch.setattr(
        advanced_features,
        "_revoke_user_sessions",
        lambda target_user_id, target_tenant_id, reason, **_kwargs: revoked_sessions.append(
            (target_user_id, target_tenant_id, reason)
        ),
    )
    monkeypatch.setattr(
        advanced_features,
        "dispatch_email_template",
        lambda _payload: SimpleNamespace(ok=True, error_code=None),
    )
    auth_module = advanced_features.require_auth.__globals__
    monkeypatch.setitem(auth_module, "_organization_lifecycle_restricts_access", lambda _user: False)
    monkeypatch.setitem(auth_module, "_organization_workspace_access_allowed", lambda _user: True)
    monkeypatch.setitem(auth_module, "_organization_verification_is_pending", lambda _user: False)

    headers = {
        "Authorization": "Bearer team-role-test",
        "Idempotency-Key": f"team-role-change-{suffix}",
    }
    changed = client.patch(
        f"/auth/onboarding/team/members/{membership_id}",
        headers=headers,
        json={"role": "auditor"},
    )
    assert changed.status_code == 200, changed.get_data(as_text=True)
    with SessionLocal() as session:
        membership = session.query(OrganizationMembership).filter_by(id=membership_id).one()
        assert membership.role == "auditor"
        bindings = session.query(IAMRoleBinding, IAMRole.name).join(
            IAMRole, IAMRole.id == IAMRoleBinding.role_id
        ).filter(
            IAMRoleBinding.tenant_id == tenant_id,
            IAMRoleBinding.subject_id == member_id,
            IAMRoleBinding.scope_type == "organization",
            IAMRoleBinding.scope_id == organization_id,
        ).all()
        assert {
            role_name: binding.status
            for binding, role_name in bindings
        } == {"builtin:analyst": "revoked", "builtin:auditor": "active"}
    assert revoked_sessions == [
        (member_id, tenant_id, "organization membership role changed")
    ]

    revoked = client.delete(
        f"/auth/onboarding/team/members/{membership_id}",
        headers={**headers, "Idempotency-Key": f"team-role-revoke-{suffix}"},
    )
    assert revoked.status_code == 200, revoked.get_data(as_text=True)
    with SessionLocal() as session:
        membership = session.query(OrganizationMembership).filter_by(id=membership_id).one()
        assert membership.active is False
        assert session.query(IAMRoleBinding).filter_by(
            tenant_id=tenant_id,
            subject_id=member_id,
            scope_type="organization",
            scope_id=organization_id,
            status="active",
        ).count() == 0
    assert revoked_sessions[-1] == (
        member_id,
        tenant_id,
        "organization membership revoked",
    )


def test_onboarding_team_invitations_accept_analyst_and_auditor_roles(monkeypatch):
    from pesaguard.workers.notifications import delivery_capabilities

    tenant_id = f"team-role-{uuid.uuid4().hex[:8]}"
    user_id = f"team-owner-{uuid.uuid4().hex[:12]}"
    organization_id = f"team-org-{uuid.uuid4().hex[:12]}"
    invitation_ids = []
    with SessionLocal() as session:
        session.add_all([
            UserAccount(
                id=user_id,
                tenant_id=tenant_id,
                username="Workspace Owner",
                email=f"{user_id}@example.com",
                status="active",
                attributes={"email_verified": True, "organization_id": organization_id},
            ),
            Organization(
                id=organization_id,
                tenant_id=tenant_id,
                name="Team Role Test",
                slug=f"team-role-{uuid.uuid4().hex[:8]}",
                owner_user_id=user_id,
            ),
        ])
        session.commit()

    monkeypatch.setattr(
        delivery_capabilities,
        "create_invitation_issuance_capability",
        lambda *_args, **_kwargs: None,
    )
    monkeypatch.setattr(advanced_features, "_add_onboarding_audit", lambda *_args, **_kwargs: None)
    sent_invites = []

    def accepted_invitation_email(**kwargs):
        sent_invites.append(kwargs)
        return SimpleNamespace(ok=True, message_id="mock-invite", error_code=None, error_reason=None)

    monkeypatch.setattr(advanced_features, "send_team_invite_email", accepted_invitation_email)
    endpoint = advanced_features.create_onboarding_team_invitation
    while hasattr(endpoint, "__wrapped__"):
        endpoint = endpoint.__wrapped__

    try:
        for role in ("analyst", "auditor"):
            email = f"{role}-{uuid.uuid4().hex[:8]}@example.com"
            invitee_name = "Avery Analyst" if role == "analyst" else "Robin Auditor"
            with app.test_request_context(
                "/auth/onboarding/team/invitations",
                method="POST",
                json={
                    "email": email,
                    "role": role,
                    "invitee_name": invitee_name,
                },
            ):
                g.user = User(
                    user_id=user_id,
                    username="Workspace Owner",
                    tenant_id=tenant_id,
                    roles=["owner"],
                    permissions=["manage:organization"],
                )
                response, status = endpoint()
            assert status == 201
            invitation = response.get_json()["invitation"]
            assert invitation["role"] == role
            assert invitation["email"] == email
            assert invitation["invitee_name"] == invitee_name
            invitation_ids.append(invitation["id"])

        assert [invite["role"] for invite in sent_invites] == ["analyst", "auditor"]
        assert sent_invites[0]["invitee_name"] == "Avery Analyst"
        for role in ("admin", "finance", "read-only"):
            with app.test_request_context(
                "/auth/onboarding/team/invitations",
                method="POST",
                json={"email": f"legacy-{role}@example.com", "role": role},
            ):
                g.user = User(
                    user_id=user_id,
                    username="Workspace Owner",
                    tenant_id=tenant_id,
                    roles=["owner"],
                    permissions=["manage:organization"],
                )
                response, status = endpoint()
            assert status == 400
            assert response.get_json()["error"]["code"] == "invalid_invitation"

        with app.test_request_context(
            "/auth/onboarding/team/invitations",
            method="POST",
            json={"email": "missing-name@example.com", "role": "analyst"},
        ):
            g.user = User(
                user_id=user_id,
                username="Workspace Owner",
                tenant_id=tenant_id,
                roles=["owner"],
                permissions=["manage:organization"],
            )
            response, status = endpoint()
        assert status == 400
        assert response.get_json()["error"]["code"] == "invalid_invitee_name"

        with SessionLocal() as session:
            now = datetime.now(UTC)
            session.add_all([
                OrganizationInvitation(
                    id=f"team-cap-{uuid.uuid4().hex[:12]}",
                    tenant_id=tenant_id,
                    organization_id=organization_id,
                    email=f"existing-{index}-{uuid.uuid4().hex[:8]}@example.com",
                    role="analyst",
                    invitation_type="team",
                    purpose="TEAM_MEMBER",
                    token_digest=uuid.uuid4().hex + uuid.uuid4().hex,
                    status="pending",
                    provider_status="unknown",
                    invited_by_user_id=user_id,
                    created_at=now,
                    expires_at=now,
                )
                for index in range(13)
            ])
            session.commit()

        with app.test_request_context(
            "/auth/onboarding/team/invitations",
            method="POST",
            json={
                "email": "additional-member@example.com",
                "role": "analyst",
                "invitee_name": "Additional Member",
            },
        ):
            g.user = User(
                user_id=user_id,
                username="Workspace Owner",
                tenant_id=tenant_id,
                roles=["owner"],
                permissions=["manage:organization"],
            )
            response, status = endpoint()
        assert status == 409
        assert response.get_json()["error"]["code"] == "invitation_limit_reached"

        with SessionLocal() as session:
            stored_invitations = {
                invitation.role: invitation
                for invitation in session.query(OrganizationInvitation).filter(
                    OrganizationInvitation.id.in_(invitation_ids),
                    OrganizationInvitation.tenant_id == tenant_id,
                ).all()
            }
        assert set(stored_invitations) == {"analyst", "auditor"}
        assert stored_invitations["analyst"].invitee_name == "Avery Analyst"
    finally:
        with SessionLocal() as session:
            session.query(CommunicationEmailDeliveryCapability).filter(
                CommunicationEmailDeliveryCapability.related_invitation_id.in_(invitation_ids),
            ).delete(synchronize_session=False)
            session.query(OrganizationInvitation).filter_by(
                tenant_id=tenant_id,
                organization_id=organization_id,
            ).delete(synchronize_session=False)
            session.query(Organization).filter_by(
                id=organization_id,
                tenant_id=tenant_id,
            ).delete(synchronize_session=False)
            session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).delete(synchronize_session=False)
            session.commit()


def test_onboarding_accepts_tax_identifier_as_unverified_text():
    assert advanced_features._validate_onboarding_data({
        "tax_identifier": "tax-reference / pending",
    }) is None


def test_admin_application_detail_projects_encrypted_snapshot_without_provider_secrets():
    import json

    from pesaguard_backend_pipeline.data_protection import encrypt_value

    tenant_id = f"application-detail-{uuid.uuid4().hex[:8]}"
    organization_id = f"org-{uuid.uuid4().hex[:10]}"
    submission_id = f"submission-{uuid.uuid4().hex[:10]}"
    application_reference = f"PG-{uuid.uuid4().hex[:12].upper()}"
    now = datetime.now(UTC)
    with SessionLocal() as session:
        session.add_all([
            Organization(
                id=organization_id,
                tenant_id=tenant_id,
                name="Application Detail Org",
                slug=f"application-detail-{uuid.uuid4().hex[:8]}",
                owner_user_id="application-detail-owner",
                status="pending",
            ),
            OnboardingSubmission(
                id=submission_id,
                tenant_id=tenant_id,
                organization_id=organization_id,
                requested_by_user_id="application-detail-owner",
                application_reference=application_reference,
                onboarding_method="SELF_SERVICE",
                application_status="SUBMITTED",
                current_step="review",
                organization_verification_status="SUBMITTED",
                provisioning_status="NOT_STARTED",
                integration_status="NOT_CONFIGURED",
                review_status="submitted",
                customer_status_explanation="Submitted for review.",
                activation_workflow_id=f"approval-{uuid.uuid4().hex[:10]}",
                idempotency_key=f"idempotency-{uuid.uuid4().hex}",
                status="queued",
                submitted_at=now,
                created_at=now,
                updated_at=now,
            ),
            OnboardingSubmissionRevision(
                id=f"revision-{uuid.uuid4().hex[:10]}",
                tenant_id=tenant_id,
                organization_id=organization_id,
                submission_id=submission_id,
                revision_number=1,
                submitted_by_user_id="application-detail-owner",
                idempotency_key=f"revision-key-{uuid.uuid4().hex}",
                status="SUBMITTED",
                encrypted_snapshot=encrypt_value({
                    "submitted_at": now.isoformat(),
                    "agreements": {"terms": "v1"},
                    "onboarding_data": {
                        "organization_name": "Application Detail Org",
                        "registration_number": "REG-123",
                        "tax_identifier": "TAX-456",
                        "organization_logo": "data:image/png;base64,private-image",
                        "mpesa_configuration_draft": {"consumer_secret": "private-secret"},
                        "financial_source_configurations": {"api_key": "private-key"},
                        "verification_people": [{
                            "name": "Director",
                            "role": "director",
                            "id_type": "national_id",
                            "id_number": "12345678",
                            "email": "director@example.com",
                            "phone": "+254700000000",
                            "api_key": "must-not-be-projected",
                        }],
                    },
                    "documents": [{
                        "id": "evidence-1",
                        "document_type": "certificate_of_incorporation",
                        "file_name": "certificate.pdf",
                        "verification_status": "UPLOADED",
                        "content_sha256": "private-hash",
                    }],
                }),
                queued_at=now,
                created_at=now,
            ),
        ])
        session.commit()

    reviewer = User(
        user_id="reviewer",
        username="reviewer",
        tenant_id="default",
        roles=["platform-admin"],
        permissions=["manage:all_tenants"],
    )
    try:
        with app.test_request_context(
            f"/auth/onboarding/admin/applications/{application_reference}",
            method="GET",
        ):
            g.user = reviewer
            response, status = onboarding_workflow_routes.onboarding_admin_application_detail.__wrapped__(
                application_reference,
            )
        assert status == 200
        assert response.headers["Cache-Control"] == "private, no-store"
        detail = response.get_json()["application"]["revision"]
        profile = detail["profile"]
        assert profile["registration_number"] == "REG-123"
        assert profile["tax_identifier"] == "TAX-456"
        assert profile["verification_people"] == [{
            "name": "Director",
            "role": "director",
            "id_type": "national_id",
            "id_number": "12345678",
            "email": "director@example.com",
            "phone": "+254700000000",
        }]
        assert "organization_logo" not in profile
        assert "mpesa_configuration_draft" not in profile
        assert "financial_source_configurations" not in profile
        assert "api_key" not in json.dumps(profile)
        assert detail["documents"] == [{
            "id": "evidence-1",
            "document_type": "certificate_of_incorporation",
            "file_name": "certificate.pdf",
            "verification_status": "UPLOADED",
        }]
        assert detail["agreement_versions"] == {"terms": "v1"}
    finally:
        with SessionLocal() as session:
            session.query(OnboardingSubmission).filter_by(
                tenant_id=tenant_id,
                id=submission_id,
            ).delete(synchronize_session=False)
            session.query(Organization).filter_by(
                tenant_id=tenant_id,
                id=organization_id,
            ).delete(synchronize_session=False)
            session.commit()


def test_onboarding_document_requirements_are_configurable_by_organization_type(monkeypatch):
    import json

    monkeypatch.delenv("PESAGUARD_ONBOARDING_DOCUMENT_REQUIREMENTS", raising=False)
    assert advanced_features._required_onboarding_documents({
        "organization_type": "SACCO",
        "license_sector": "not_applicable",
    }) == {
        "certificate_of_incorporation",
        "beneficial_ownership_disclosure",
        "kra_pin_certificate",
        "authorized_signatory_id",
    }

    monkeypatch.setenv(
        "PESAGUARD_ONBOARDING_DOCUMENT_REQUIREMENTS",
        json.dumps({
            "SACCO": ["certificate_of_incorporation"],
            "MERCHANT": ["bank_settlement_proof"],
            "DEFAULT": ["kra_pin_certificate"],
        }),
    )
    assert advanced_features._required_onboarding_documents({
        "organization_type": "sacco",
        "license_sector": "not_applicable",
        "submitter_is_director": True,
    }) == {"certificate_of_incorporation"}
    assert advanced_features._required_onboarding_documents({
        "organization_type": "MERCHANT",
        "license_sector": "regulated",
        "submitter_is_director": False,
    }) == {
        "bank_settlement_proof",
        "regulatory_license",
        "authorization_letter",
    }
    assert advanced_features._required_onboarding_documents({
        "organization_type": "OTHER",
        "license_sector": "not_applicable",
    }) == {"kra_pin_certificate"}

    monkeypatch.setenv("PESAGUARD_ONBOARDING_DOCUMENT_REQUIREMENTS", '{"SACCO": ["unknown"]}')
    with pytest.raises(ValueError, match="unsupported document type"):
        advanced_features._required_onboarding_documents({"organization_type": "SACCO"})


def test_supported_onboarding_methods(client):
    assert onboarding_workflow_routes.METHODS == {"SELF_SERVICE", "ASSISTED"}
    assert advanced_features._onboarding_method_from_attributes({
        "onboarding_method": "PARTNER_REFERRAL",
    }) == "SELF_SERVICE"
    assert advanced_features._onboarding_method_from_attributes({
        "onboarding_method": "INVITATION",
    }) == "SELF_SERVICE"
    assert advanced_features._onboarding_method_from_attributes({
        "onboarding_method": "ADMIN_PROVISIONED",
    }) == "ASSISTED"
    assert client.post("/auth/onboarding/admin/organizations", json={
        "method": "INVITATION",
        "organization_name": "Unsupported path",
        "administrator_email": "admin@example.com",
    }).status_code == 404



def test_mfa_enrollment_is_optional_unless_administrator_enforcement_is_explicit(monkeypatch):
    account = SimpleNamespace(tenant_id="test-tenant", roles=["owner"])
    monkeypatch.setattr(
        advanced_features,
        "_mfa_policy_for_tenant",
        lambda _tenant_id: {"required_for_roles": ["admin", "owner", "org-admin"]},
    )
    monkeypatch.delenv("PESAGUARD_MFA_ADMIN_ENFORCED", raising=False)
    assert advanced_features._mfa_is_required(account) is False

    monkeypatch.setenv("PESAGUARD_MFA_ADMIN_ENFORCED", "1")
    assert advanced_features._mfa_is_required(account) is True


def test_mfa_policy_rejects_nonstandard_json_constants(monkeypatch):
    monkeypatch.setenv("PESAGUARD_MFA_POLICY", '{"attempt_limit":NaN}')
    assert advanced_features._mfa_policy_for_tenant(None)["attempt_limit"] == 5


def test_enforced_mfa_policy_does_not_block_login_without_authenticator(client, monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "development")
    monkeypatch.setenv("PESAGUARD_ENV", "development")
    monkeypatch.setenv("PESAGUARD_MFA_ADMIN_ENFORCED", "1")
    email = f"mfa-enrollment-{uuid.uuid4().hex}@example.com"
    tenant_id = "default"
    _clean_user_email(email, tenant_id)
    registration_response = client.post("/auth/register", json={
        "username": email,
        "email": email,
        "password": "OriginalPass123!",
        "terms_accepted": True,
    })
    assert registration_response.status_code == 201, registration_response.get_data(as_text=True)
    registration = registration_response.get_json()
    tenant_id = registration["user"]["tenant_id"]
    if "verification_token" not in registration:
        registration = client.post("/auth/verify-email/resend", json={
            "email": email,
            "tenant_id": tenant_id,
        }).get_json()
    assert "verification_token" in registration, registration
    assert client.post("/auth/verify-email", json={
        "email": email,
        "token": registration["verification_token"],
        "tenant_id": tenant_id,
    }).status_code == 200
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        account.roles = ["admin"]
        session.commit()

    login = client.post("/auth/login", json={
        "username": email,
        "password": "OriginalPass123!",
        "tenant_id": tenant_id,
    })
    assert login.status_code == 200
    body = login.get_json()
    assert body["access_token"]
    assert "mfaEnrollmentToken" not in body
    headers = {"Authorization": f"Bearer {body['access_token']}"}
    assert client.get("/auth/verify", headers=headers).status_code == 200
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        assert account.mfa_enabled is False
        assert session.query(UserSession).filter_by(
            user_id=account.id,
            active=True,
            authentication_method="password",
        ).count() == 1
    _clean_user_email(email, tenant_id)


def test_webauthn_production_requires_explicit_https_origin(monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    monkeypatch.setenv("PESAGUARD_ENV", "production")
    monkeypatch.delenv("PESAGUARD_WEBAUTHN_ORIGIN", raising=False)

    with app.test_request_context(base_url="https://untrusted.example"):
        with pytest.raises(ValueError, match="must be configured in production"):
            advanced_features._webauthn_settings()


def test_auth_http_errors_hide_internal_diagnostics(client):
    with app.test_request_context("/auth/login"):
        response, status_code = advanced_features.handle_http_exception(
            BadRequest(description="CORS failure at https://internal.example/private.py"),
        )

    assert status_code == 400
    assert response.get_json()["message"] == "Some information is missing or invalid. Review the required fields and try again."
    assert "CORS" not in response.get_data(as_text=True)
    assert "internal.example" not in response.get_data(as_text=True)


def test_auth_preflight_allows_production_app_origin(client, monkeypatch):
    monkeypatch.setenv(
        "PESAGUARD_CORS_ALLOWED_ORIGINS",
        "https://app.pesaguard.co.ke",
    )

    response = client.options(
        "/auth/login",
        headers={
            "Origin": "https://app.pesaguard.co.ke",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        },
    )

    assert response.status_code == 200
    assert response.headers["Access-Control-Allow-Origin"] == "https://app.pesaguard.co.ke"
    assert response.headers["Access-Control-Allow-Credentials"] == "true"


def test_sign_in_options_supports_dashboard_get_contract(client):
    response = client.get("/auth/sign-in/options")

    assert response.status_code == 200
    assert response.get_json()["password_enabled"] is True
    assert response.get_json()["social"] == ["google"]
    assert "sso_providers" not in response.get_json()
    assert "sso_exchange_available" not in response.get_json()


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/auth/sso/oidc/authorize"),
        ("GET", "/auth/sso/oidc/callback"),
        ("GET", "/auth/sso/oidc/config"),
        ("GET", "/auth/sso/policy"),
        ("GET", "/auth/sso/providers"),
        ("POST", "/auth/sso/oidc/token"),
        ("POST", "/auth/sso/oidc/validate"),
        ("POST", "/auth/sso/policy"),
        ("POST", "/auth/sso/policy/review"),
        ("POST", "/auth/sso/providers"),
        ("GET", "/api/auth/sso/oidc/authorize"),
        ("GET", "/api/v1/auth/sso/oidc/callback"),
        ("POST", "/api/v1/auth/sso/oidc/token"),
    ],
)
def test_enterprise_sso_endpoints_are_unavailable(client, method, path):
    response = client.open(path, method=method, json={} if method == "POST" else None)

    assert response.status_code == 404


def test_refresh_cookie_is_http_only_secure_and_shared_by_production_subdomains(monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    monkeypatch.delenv("PESAGUARD_COOKIE_DOMAIN", raising=False)
    monkeypatch.delenv("PESAGUARD_REFRESH_COOKIE_SECURE", raising=False)

    with app.test_request_context("/", base_url="https://api.pesaguard.co.ke"):
        response = app.response_class()
        advanced_features._set_auth_refresh_cookie(response, "rotated-refresh-token")

    cookie = response.headers["Set-Cookie"]
    assert "pesaguard_refresh_token=rotated-refresh-token" in cookie
    assert "Domain=pesaguard.co.ke" in cookie
    assert "Path=/" in cookie
    assert "HttpOnly" in cookie
    assert "Secure" in cookie
    assert "SameSite=Lax" in cookie


def test_access_session_cookie_uses_production_security_attributes(monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    monkeypatch.delenv("PESAGUARD_COOKIE_DOMAIN", raising=False)

    with app.test_request_context("/", base_url="https://api.pesaguard.co.ke"):
        response = app.response_class()
        advanced_features._set_auth_session_cookie(response, "short-lived-access-token")

    cookie = response.headers["Set-Cookie"]
    assert "pesaguard_session=short-lived-access-token" in cookie
    assert "Domain=pesaguard.co.ke" in cookie
    assert "Path=/" in cookie
    assert "HttpOnly" in cookie
    assert "Secure" in cookie
    assert "SameSite=Lax" in cookie


def test_staging_auth_cookies_are_secure_and_host_only_by_default(monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "staging")
    monkeypatch.delenv("PESAGUARD_COOKIE_DOMAIN", raising=False)

    with app.test_request_context("/", base_url="https://api.staging.pesaguard.co.ke"):
        response = app.response_class()
        advanced_features._set_auth_refresh_cookie(response, "staging-refresh-token")

    cookie = response.headers["Set-Cookie"]
    assert "Domain=" not in cookie
    assert "Path=/" in cookie
    assert "HttpOnly" in cookie
    assert "Secure" in cookie
    assert "SameSite=Lax" in cookie


def test_auth_cors_preflight_allows_credentials_only_for_configured_app_origin(client, monkeypatch):
    monkeypatch.setenv("PESAGUARD_CORS_ALLOWED_ORIGINS", "https://app.pesaguard.co.ke")

    response = client.options(
        "/auth/refresh",
        headers={
            "Origin": "https://app.pesaguard.co.ke",
            "Access-Control-Request-Method": "POST",
        },
    )

    assert response.headers["Access-Control-Allow-Origin"] == "https://app.pesaguard.co.ke"
    assert response.headers["Access-Control-Allow-Credentials"] == "true"
    assert response.headers["Access-Control-Allow-Origin"] != "*"


def test_refresh_cookie_is_host_only_and_not_secure_on_local_http(monkeypatch):
    monkeypatch.delenv("PESAGUARD_COOKIE_DOMAIN", raising=False)
    monkeypatch.delenv("PESAGUARD_REFRESH_COOKIE_SECURE", raising=False)

    with app.test_request_context("/", base_url="http://127.0.0.1:5001"):
        response = app.response_class()
        advanced_features._set_auth_refresh_cookie(response, "local-refresh-token")

    cookie = response.headers["Set-Cookie"]
    assert "Domain=" not in cookie
    assert "Secure" not in cookie
    assert "HttpOnly" in cookie
    assert "SameSite=Lax" in cookie


def test_auth_default_cors_includes_admin_origin(client, monkeypatch):
    monkeypatch.delenv("PESAGUARD_CORS_ALLOWED_ORIGINS", raising=False)
    monkeypatch.delenv("PESAGUARD_ALLOWED_ORIGIN", raising=False)
    response = client.options("/auth/refresh", headers={
        "Origin": "https://admin.pesaguard.co.ke",
        "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "content-type",
    })
    assert response.status_code == 200
    assert response.headers.get("Access-Control-Allow-Origin") == "https://admin.pesaguard.co.ke"
    assert response.headers.get("Access-Control-Allow-Credentials") == "true"


def test_auth_explicit_cors_allowlist_is_not_broadened_for_admin(client, monkeypatch):
    monkeypatch.setenv("PESAGUARD_CORS_ALLOWED_ORIGINS", "https://app.pesaguard.co.ke")
    monkeypatch.delenv("PESAGUARD_ALLOWED_ORIGIN", raising=False)
    response = client.options("/auth/refresh", headers={
        "Origin": "https://admin.pesaguard.co.ke",
        "Access-Control-Request-Method": "POST",
    })
    assert "Access-Control-Allow-Origin" not in response.headers


def test_refresh_without_a_token_is_classified_as_an_expired_session(client):
    response = client.post("/auth/refresh", json={})

    assert response.status_code == 401
    assert response.get_json()["error"]["code"] == "session_expired"


def test_refresh_cookie_rejects_untrusted_origins(client):
    client.set_cookie("pesaguard_refresh_token", "untrusted-origin-test")

    response = client.post(
        "/auth/refresh",
        headers={"Origin": "https://untrusted.example"},
        json={},
    )

    assert response.status_code == 403
    assert response.get_json()["error"]["code"] == "csrf_origin_denied"


@pytest.mark.parametrize(
    "path",
    [
        "/auth/logout",
        "/auth/logout-all",
        "/auth/password/change",
        "/auth/password-reset/confirm",
        "/auth/reset-password",
    ],
)
def test_session_ending_auth_responses_clear_both_cookies(path):
    with app.test_request_context(
        path,
        base_url="http://127.0.0.1:5001",
        headers={
            "Cookie": "pesaguard_session=stale-access; pesaguard_refresh_token=stale-refresh",
        },
    ):
        response = app.response_class("", status=200)
        processed = advanced_features._inject_security_headers(response)

    expired_cookies = [
        value.lower()
        for value in processed.headers.getlist("Set-Cookie")
        if "max-age=0" in value.lower()
    ]
    assert any(value.startswith("pesaguard_session=") for value in expired_cookies)
    assert any(value.startswith("pesaguard_refresh_token=") for value in expired_cookies)


def test_stale_refresh_401_does_not_clear_a_newer_rotated_cookie():
    with app.test_request_context(
        "/api/v1/auth/refresh",
        headers={
            "Cookie": "pesaguard_refresh_token=stale-token; pesaguard_session=stale-access-token",
        },
    ):
        response, _status = advanced_features._api_error("session_expired", "Session expired.", 401)
        response = app.make_response((response, _status))

        processed = advanced_features._inject_security_headers(response)

    assert not any(
        header.lower().startswith(("pesaguard_refresh_token=", "pesaguard_session="))
        and "max-age=0" in header.lower()
        for header in processed.headers.getlist("Set-Cookie")
    )


def test_refresh_cookie_takes_precedence_over_a_stale_request_body_token(client):
    email = f"refresh-cookie-{uuid.uuid4().hex}@example.com"
    device_id = f"refresh-device-{uuid.uuid4().hex[:8]}"
    registration_response = client.post(
        "/auth/register",
        json={
            "username": "refresh-cookie",
            "email": email,
            "password": TEST_PASSWORD,
            "terms_accepted": True,
        },
    )
    assert registration_response.status_code == 201, registration_response.get_data(as_text=True)
    registration = registration_response.get_json()
    tenant_id = registration["user"]["tenant_id"]
    assert client.post(
        "/auth/verify-email",
        json={"email": email, "token": registration["verification_token"], "tenant_id": tenant_id},
    ).status_code == 200
    login = client.post(
        "/auth/login",
        json={"username": email, "password": TEST_PASSWORD, "tenant_id": tenant_id, "device_id": device_id},
    )
    assert login.status_code == 200, login.get_data(as_text=True)
    stale_body_token = client.get_cookie("pesaguard_refresh_token").value
    rotated = AuthRBAC.rotate_refresh_token(stale_body_token, device_id=device_id)
    assert rotated is not None
    _, current_cookie_token = rotated
    client.set_cookie("pesaguard_refresh_token", current_cookie_token)

    response = client.post(
        "/auth/refresh",
        headers={"Origin": "https://app.pesaguard.co.ke"},
        json={"refresh_token": stale_body_token},
    )

    assert response.status_code == 200, response.get_data(as_text=True)
    assert "refresh_token" not in response.get_json()
    rotated_cookie = client.get_cookie("pesaguard_refresh_token").value
    assert rotated_cookie != current_cookie_token
    assert AuthRBAC.verify_refresh_token(rotated_cookie) is not None

    user_id = login.get_json()["user"]["id"]
    with SessionLocal() as session:
        session.query(RefreshTokenRecord).filter_by(user_id=user_id, tenant_id=tenant_id).delete(
            synchronize_session=False
        )
        session.query(UserSession).filter_by(user_id=user_id, tenant_id=tenant_id).delete(
            synchronize_session=False
        )
        session.query(PasswordResetState).filter_by(user_id=user_id, tenant_id=tenant_id).delete(
            synchronize_session=False
        )
        session.query(PasswordHistory).filter_by(user_id=user_id, tenant_id=tenant_id).delete(
            synchronize_session=False
        )
        session.query(PasswordCredential).filter_by(user_id=user_id, tenant_id=tenant_id).delete(
            synchronize_session=False
        )
        session.query(UserIdentity).filter_by(user_id=user_id, tenant_id=tenant_id).delete(
            synchronize_session=False
        )
        account = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).one()
        session.delete(account)
        session.commit()


def test_webauthn_uses_configured_origin_and_rp_id(monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    monkeypatch.setenv("PESAGUARD_ENV", "production")
    monkeypatch.setenv("PESAGUARD_WEBAUTHN_ORIGIN", "https://developers.example.com")
    monkeypatch.setenv("PESAGUARD_WEBAUTHN_RP_ID", "example.com")
    monkeypatch.setenv("PESAGUARD_WEBAUTHN_RP_NAME", "PesaGuard Portal")

    with app.test_request_context(base_url="https://attacker.example"):
        assert advanced_features._webauthn_settings() == (
            "example.com",
            "PesaGuard Portal",
            "https://developers.example.com",
        )


def test_webauthn_rejects_http_origin_in_production(monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    monkeypatch.setenv("PESAGUARD_ENV", "production")
    monkeypatch.setenv("PESAGUARD_WEBAUTHN_ORIGIN", "http://developers.example.com")
    monkeypatch.setenv("PESAGUARD_WEBAUTHN_RP_ID", "example.com")

    with app.test_request_context(base_url="https://developers.example.com"):
        with pytest.raises(ValueError, match="must use HTTPS"):
            advanced_features._webauthn_settings()


def test_uncompleted_user_is_limited_to_onboarding_endpoints():
    @require_auth()
    def protected_resource():
        return {"ok": True}, 200

    principal = User(
        "onboarding-user",
        "onboarding-user",
        "test-tenant",
        ["operator"],
        [],
        email_verified=True,
        onboarding_completed=False,
    )

    with app.test_request_context("/api/v1/search", headers={"Authorization": "Bearer test"}):
        g.user = principal
        denied_response, denied_status = protected_resource()
    assert denied_status == 403
    assert denied_response.get_json()["code"] == "ONBOARDING_REQUIRED"

    with app.test_request_context(
        "/api/v1/auth/onboarding/progress",
        method="POST",
        headers={"Authorization": "Bearer test"},
    ):
        g.user = principal
        allowed_response, allowed_status = protected_resource()
    assert allowed_status == 200
    assert allowed_response == {"ok": True}
    with app.test_request_context(
        "/api/v1/auth/mfa/enroll",
        method="POST",
        headers={"Authorization": "Bearer test"},
    ):
        g.user = principal
        allowed_response, allowed_status = protected_resource()
    assert allowed_status == 200
    assert allowed_response == {"ok": True}


def test_unverified_user_is_limited_to_verification_endpoints():
    @require_auth()
    def protected_resource():
        return {"ok": True}, 200

    principal = User(
        "unverified-user",
        "unverified-user",
        "test-tenant",
        ["operator"],
        [],
        email_verified=False,
        onboarding_completed=False,
    )
    with app.test_request_context("/api/v1/search", headers={"Authorization": "Bearer test"}):
        g.user = principal
        denied_response, denied_status = protected_resource()
    assert denied_status == 403
    assert denied_response.get_json()["code"] == "EMAIL_VERIFICATION_REQUIRED"


def test_unapproved_user_cannot_access_dashboard_after_email_and_onboarding_completion(monkeypatch):
    @require_auth("read:transactions")
    def protected_resource():
        return {"ok": True}, 200

    principal = User(
        "pending-approval-user",
        "pending-approval-user",
        "pending-approval-tenant",
        ["operator"],
        ["read:transactions"],
        email_verified=True,
        onboarding_completed=True,
    )
    monkeypatch.setattr(
        "auth_rbac._organization_workspace_access_allowed",
        lambda _user: False,
    )
    monkeypatch.setattr(
        "auth_rbac._organization_lifecycle_restricts_access",
        lambda _user: False,
    )

    with app.test_request_context(
        "/api/v1/dashboard",
        headers={"Authorization": "Bearer test"},
    ):
        g.user = principal
        denied_response, denied_status = protected_resource()

    assert denied_status == 403
    assert denied_response.get_json()["code"] == "ORGANIZATION_ACCESS_REQUIRED"
    assert denied_response.get_json()["next"] == "/onboarding/status"

def test_platform_admin_is_not_blocked_by_customer_workspace_approval(monkeypatch):
    @require_auth("read:transactions")
    def protected_resource():
        return {"ok": True}, 200

    principal = User(
        "platform-admin",
        "platform-admin",
        "platform-tenant",
        ["platform-admin"],
        ["manage:all_tenants", "read:transactions"],
        email_verified=True,
        onboarding_completed=True,
    )
    monkeypatch.setattr(
        "auth_rbac._organization_workspace_access_allowed",
        lambda _user: (_ for _ in ()).throw(AssertionError("admin approval lookup must be bypassed")),
    )
    monkeypatch.setattr(
        "auth_rbac._organization_lifecycle_restricts_access",
        lambda _user: False,
    )

    with app.test_request_context(
        "/api/v1/dashboard",
        headers={"Authorization": "Bearer test"},
    ):
        g.user = principal
        response, status_code = protected_resource()

    assert status_code == 200
    assert response == {"ok": True}


def test_workspace_approval_requires_admin_activation_and_active_membership():
    suffix = uuid.uuid4().hex[:12]
    tenant_id = f"approval-gate-{suffix}"
    user_id = f"approval-user-{suffix}"
    organization_id = f"approval-org-{suffix}"
    submission_id = f"approval-submission-{suffix}"
    now = datetime.now(UTC)
    principal = User(
        user_id,
        f"approval-user-{suffix}",
        tenant_id,
        ["owner"],
        [],
        email_verified=True,
        onboarding_completed=True,
    )

    try:
        with SessionLocal() as session:
            session.add_all([
                Organization(
                    id=organization_id,
                    tenant_id=tenant_id,
                    name="Approval Gate Test Organization",
                    slug=f"approval-gate-{suffix}",
                    owner_user_id=user_id,
                    status="active",
                    settings={},
                    created_at=now,
                    updated_at=now,
                ),
                UserAccount(
                    id=user_id,
                    tenant_id=tenant_id,
                    username=f"approval-user-{suffix}",
                    email=f"approval-user-{suffix}@example.invalid",
                    status="active",
                    roles=["owner"],
                    attributes={
                        "email_verified": True,
                        "onboarding_completed": True,
                        "organization_id": organization_id,
                    },
                ),
                OrganizationMembership(
                    id=f"approval-membership-{suffix}",
                    tenant_id=tenant_id,
                    user_id=user_id,
                    organization_id=organization_id,
                    role="owner",
                    active=True,
                ),
                OnboardingSubmission(
                    id=submission_id,
                    tenant_id=tenant_id,
                    organization_id=organization_id,
                    requested_by_user_id=user_id,
                    application_reference=f"PG-{suffix.upper()}",
                    onboarding_method="SELF_SERVICE",
                    application_status="SUBMITTED",
                    current_step="review",
                    organization_verification_status="SUBMITTED",
                    provisioning_status="NOT_STARTED",
                    integration_status="NOT_CONFIGURED",
                    review_status="submitted",
                    activation_workflow_id=f"approval-workflow-{suffix}",
                    idempotency_key=f"approval-idempotency-{suffix}",
                    status="submitted",
                    submitted_at=now,
                    created_at=now,
                    updated_at=now,
                ),
            ])
            session.commit()

        assert _organization_workspace_access_allowed(principal) is False

        # A legacy activation marker cannot grant access while a current
        # application still lacks completed provisioning evidence.
        with SessionLocal() as session:
            organization = session.query(Organization).filter_by(
                id=organization_id,
                tenant_id=tenant_id,
            ).one()
            organization.settings = {
                "activation": {
                    "status": "ACTIVE",
                    "activated_by_user_id": f"admin-{suffix}",
                },
            }
            session.commit()
        assert _organization_workspace_access_allowed(principal) is False
        with SessionLocal() as session:
            submission = session.query(OnboardingSubmission).filter_by(
                id=submission_id, tenant_id=tenant_id,
            ).one()
            submission.application_status = "ACTIVE"
            submission.provisioning_status = "ACTIVE"
            submission.organization_verification_status = "VERIFIED"
            session.commit()
        assert _organization_workspace_access_allowed(principal) is True

        with SessionLocal() as session:
            organization = session.query(Organization).filter_by(
                id=organization_id,
                tenant_id=tenant_id,
            ).one()
            organization.settings = {}
            submission = session.query(OnboardingSubmission).filter_by(
                id=submission_id,
                tenant_id=tenant_id,
            ).one()
            submission.application_status = "ACTIVE"
            submission.provisioning_status = "ACTIVE"
            session.commit()
        assert _organization_workspace_access_allowed(principal) is True

        with SessionLocal() as session:
            membership = session.query(OrganizationMembership).filter_by(
                tenant_id=tenant_id,
                user_id=user_id,
                organization_id=organization_id,
            ).one()
            membership.active = False
            session.commit()
        assert _organization_workspace_access_allowed(principal) is False
    finally:
        with SessionLocal() as session:
            session.query(OnboardingSubmission).filter_by(
                id=submission_id,
                tenant_id=tenant_id,
            ).delete()
            session.query(OrganizationMembership).filter_by(
                tenant_id=tenant_id,
                user_id=user_id,
            ).delete()
            session.query(Organization).filter_by(
                id=organization_id,
                tenant_id=tenant_id,
            ).delete()
            session.query(UserAccount).filter_by(
                id=user_id,
                tenant_id=tenant_id,
            ).delete()
            session.commit()


def test_workspace_approval_gate_recognizes_platform_admin_role(monkeypatch):
    principal = User(
        "platform-admin-approval",
        "platform-admin-approval",
        "platform-admin-tenant",
        ["platform-admin"],
        [],
        email_verified=True,
        onboarding_completed=False,
    )
    monkeypatch.setattr(
        "auth_rbac.AuthRBAC.check_permission",
        classmethod(lambda _cls, _user, permission: permission == "manage:all_tenants"),
    )

    assert _organization_workspace_access_allowed(principal) is True


def test_access_resolution_keeps_unapproved_owner_on_status_until_admin_activation():
    suffix = uuid.uuid4().hex[:12]
    tenant_id = f"access-resolution-{suffix}"
    user_id = f"access-owner-{suffix}"
    organization_id = f"access-org-{suffix}"
    now = datetime.now(UTC)
    applicant = User(
        user_id,
        f"access-owner-{suffix}",
        tenant_id,
        ["owner"],
        [],
        email_verified=True,
        onboarding_completed=True,
        organization_id=organization_id,
    )

    try:
        with SessionLocal() as session:
            session.add_all([
                Organization(
                    id=organization_id,
                    tenant_id=tenant_id,
                    name="Pending Approval Workspace",
                    slug=f"pending-approval-{suffix}",
                    owner_user_id=user_id,
                    status="active",
                    settings={},
                    created_at=now,
                    updated_at=now,
                ),
                UserAccount(
                    id=user_id,
                    tenant_id=tenant_id,
                    username=f"access-owner-{suffix}",
                    email=f"access-owner-{suffix}@example.invalid",
                    status="active",
                    roles=["owner"],
                    attributes={
                        "email_verified": True,
                        "onboarding_completed": True,
                        "organization_id": organization_id,
                    },
                ),
                OrganizationMembership(
                    id=f"access-membership-{suffix}",
                    tenant_id=tenant_id,
                    user_id=user_id,
                    organization_id=organization_id,
                    role="owner",
                    active=True,
                ),
            ])
            session.commit()

        with app.test_request_context(
            "/auth/onboarding/access-resolution",
            method="GET",
            headers={"Authorization": "Bearer test"},
        ):
            g.user = applicant
            response = onboarding_workflow_routes.resolve_onboarding_access()
            body = response[0].get_json() if isinstance(response, tuple) else response.get_json()
            assert body["destination"] == "pending_admin_approval"
            assert body["code"] == "ADMIN_APPROVAL_REQUIRED"

        with SessionLocal() as session:
            organization = session.query(Organization).filter_by(
                id=organization_id,
                tenant_id=tenant_id,
            ).one()
            organization.settings = {
                "activation": {
                    "status": "ACTIVE",
                    "activated_by_user_id": f"reviewer-{suffix}",
                },
            }
            session.commit()

        with app.test_request_context(
            "/auth/onboarding/access-resolution",
            method="GET",
            headers={"Authorization": "Bearer test"},
        ):
            g.user = applicant
            response = onboarding_workflow_routes.resolve_onboarding_access()
            body = response[0].get_json() if isinstance(response, tuple) else response.get_json()
            assert body["destination"] == "dashboard"
            assert body["code"] == "ACTIVE_LEGACY_APPROVAL"
    finally:
        with SessionLocal() as session:
            session.query(OrganizationMembership).filter_by(
                tenant_id=tenant_id,
                user_id=user_id,
            ).delete()
            session.query(Organization).filter_by(
                id=organization_id,
                tenant_id=tenant_id,
            ).delete()
            session.query(UserAccount).filter_by(
                id=user_id,
                tenant_id=tenant_id,
            ).delete()
            session.commit()


def test_onboarding_progress_validation_logs_only_safe_metadata(client, caplog):
    email = f"onboarding-validation-{uuid.uuid4().hex}@example.com"
    tenant_id = "default"
    username = f"onboarding-validation-{uuid.uuid4().hex[:12]}"
    registration = client.post(
        "/auth/register",
        json={
            "username": username,
            "email": email,
            "password": TEST_PASSWORD,
            "terms_accepted": True,
            "first_name": "Onboarding",
            "last_name": "Tester",
            "display_name": "Onboarding Tester",
            "phone": "+254700000001",
        },
    )
    assert registration.status_code == 201
    tenant_id = registration.get_json()["user"]["tenant_id"]
    verified = client.post(
        "/auth/verify-email",
        json={
            "email": email,
            "token": registration.get_json()["verification_token"],
            "tenant_id": tenant_id,
        },
    )
    assert verified.status_code == 200
    login = client.post(
        "/auth/login",
        json={"username": email, "password": TEST_PASSWORD, "tenant_id": tenant_id},
    )
    assert login.status_code == 200

    saved = client.post(
        "/auth/onboarding/progress",
        headers={"Authorization": f"Bearer {login.get_json()['access_token']}"},
        json={
            "current_step": "verification",
            "data": {"submitter_is_director": True},
        },
    )
    assert saved.status_code == 200, saved.get_data(as_text=True)

    skipped_sources = client.post(
        "/auth/onboarding/progress",
        headers={"Authorization": f"Bearer {login.get_json()['access_token']}"},
        json={"current_step": "security", "data": {}},
    )
    assert skipped_sources.status_code == 200, skipped_sources.get_data(as_text=True)
    resumed = client.get(
        "/auth/onboarding",
        headers={"Authorization": f"Bearer {login.get_json()['access_token']}"},
    )
    assert resumed.status_code == 200
    assert resumed.get_json()["current_step"] == "review"

    caplog.set_level("INFO", logger="pesaguard.advanced_features")
    caplog.clear()
    request_id = "onboarding-validation-test"
    invalid = client.post(
        "/auth/onboarding/progress",
        headers={
            "Authorization": f"Bearer {login.get_json()['access_token']}",
            "X-Request-ID": request_id,
        },
        json={
            "current_step": "organization",
            "data": {"business_website": "javascript:alert(1)"},
        },
    )
    assert invalid.status_code == 400
    assert invalid.get_json()["error"]["details"]["field"] == "business_website"
    rejection_logs = [
        record.getMessage()
        for record in caplog.records
        if record.name == "pesaguard.advanced_features"
    ]
    assert rejection_logs == [
        "Onboarding progress rejected "
        f"(request_id={request_id}, code=invalid_onboarding_data, field=business_website)."
    ]
    assert "javascript:alert(1)" not in caplog.text


def test_assigned_representative_can_prepare_safe_applicant_draft_with_attribution():
    from pesaguard_backend_pipeline.data_protection import decrypt_value, encrypt_value

    tenant_id = f"assisted-draft-{uuid.uuid4().hex[:8]}"
    organization_id = f"org-{uuid.uuid4().hex[:12]}"
    case_id = f"assist-{uuid.uuid4().hex[:12]}"
    applicant_id = f"applicant-{uuid.uuid4().hex[:12]}"
    representative_id = f"operator-{uuid.uuid4().hex[:12]}"
    unassigned_representative_id = f"operator-{uuid.uuid4().hex[:12]}"
    now = datetime.now(UTC)
    applicant_data = {
        "organization_name": "Draft Business",
        "organization_type": "limited_company",
        "registration_number": "",
        "business_email": "business@example.com",
        "contact_phone": "+254700000002",
        "workspace_name": "Draft Business",
        "workspace_slug": "draft-business",
        "verification_people": [{
            "name": "Applicant Person",
            "id_type": "national_id",
            "id_number": "PRIVATE-ID-1234",
            "role": "director",
            "email": "business@example.com",
            "phone": "+254700000002",
        }],
        "mpesa_configuration_draft": {
            "consumer_secret": "PRIVATE-DARAJA-SECRET",
        },
    }
    with SessionLocal() as session:
        session.add_all([
            Organization(
                id=organization_id,
                tenant_id=tenant_id,
                name="Draft Business",
                slug="draft-business",
                owner_user_id=applicant_id,
                onboarding_method="ASSISTED",
                status="draft",
                settings={"onboarding_state": {"current_step": "organization"}},
            ),
            UserAccount(
                id=applicant_id,
                tenant_id=tenant_id,
                username="Applicant",
                email="business@example.com",
                status="active",
                roles=["owner"],
                attributes={
                    "email_verified": True,
                    "onboarding_method": "ASSISTED",
                    "organization_id": organization_id,
                    "assisted_case_id": case_id,
                    "onboarding_data": encrypt_value(applicant_data),
                },
            ),
            UserAccount(
                id=representative_id,
                tenant_id=tenant_id,
                username="Representative",
                status="active",
                roles=["super-admin"],
                attributes={},
            ),
            UserAccount(
                id=unassigned_representative_id,
                tenant_id=tenant_id,
                username="Unassigned Representative",
                status="active",
                roles=["super-admin"],
                attributes={},
            ),
            AssistedOnboardingCase(
                id=case_id,
                tenant_id=tenant_id,
                organization_id=organization_id,
                assigned_to_user_id=representative_id,
                created_by_user_id=f"manager-{uuid.uuid4().hex[:8]}",
                status="in_progress",
                encrypted_details=encrypt_value({}),
                created_at=now,
                updated_at=now,
            ),
        ])
        session.commit()

    representative = User(
        user_id=representative_id,
        username="Representative",
        tenant_id=tenant_id,
        roles=["super-admin"],
        permissions=[],
    )
    with app.test_request_context(
        f"/auth/onboarding/representative-draft/{case_id}",
        method="GET",
    ):
        g.user = representative
        draft_response, draft_status = (
            advanced_features.get_representative_assisted_onboarding_draft.__wrapped__(
                case_id,
            )
        )
    assert draft_status == 200
    draft_payload = draft_response.get_json()
    assert draft_payload["onboarding_data"]["organization_name"] == "Draft Business"
    assert "id_number" not in draft_payload["onboarding_data"]["verification_people"][0]
    assert "mpesa_configuration_draft" not in draft_payload["onboarding_data"]
    assert "PRIVATE-ID-1234" not in str(draft_payload)
    assert "PRIVATE-DARAJA-SECRET" not in str(draft_payload)

    unassigned_representative = User(
        user_id=unassigned_representative_id,
        username="Unassigned Representative",
        tenant_id=tenant_id,
        roles=["super-admin"],
        permissions=[],
    )
    with app.test_request_context(
        f"/auth/onboarding/representative-draft/{case_id}",
        method="GET",
    ):
        g.user = unassigned_representative
        forbidden_draft, forbidden_draft_status = (
            advanced_features.get_representative_assisted_onboarding_draft.__wrapped__(
                case_id,
            )
        )
    assert forbidden_draft_status == 404
    assert forbidden_draft.get_json()["error"]["code"] == "assisted_case_not_found"

    with app.test_request_context(
        "/auth/onboarding/progress",
        method="POST",
        json={
            "current_step": "sources",
            "assisted_case_id": case_id,
            "data": {"mpesa_configuration_draft": {"consumer_secret": "NOT-ALLOWED"}},
        },
    ):
        g.user = unassigned_representative
        forbidden_save, forbidden_save_status = advanced_features.save_onboarding_progress.__wrapped__()
    assert forbidden_save_status == 403
    assert forbidden_save.get_json()["error"]["code"] == "assisted_representative_step_not_allowed"

    with app.test_request_context(
        "/auth/onboarding/progress",
        method="POST",
        json={
            "current_step": "sources",
            "assisted_case_id": case_id,
            "data": {"mpesa_configuration_draft": {"consumer_secret": "NOT-ALLOWED"}},
        },
    ):
        g.user = representative
        blocked_save, blocked_save_status = advanced_features.save_onboarding_progress.__wrapped__()
    assert blocked_save_status == 403
    assert blocked_save.get_json()["error"]["code"] == "assisted_representative_step_not_allowed"

    with app.test_request_context(
        "/auth/onboarding/progress",
        method="POST",
        json={
            "current_step": "sources",
            "assisted_case_id": case_id,
            "data": {
                "use_cases": ["online_payments"],
                "monthly_volume": "Business estimate: 500-1000",
            },
        },
    ):
        g.user = representative
        prepared_sources, prepared_sources_status = advanced_features.save_onboarding_progress.__wrapped__()
    assert prepared_sources_status == 200
    assert prepared_sources.get_json()["data"]["use_cases"] == ["online_payments"]
    assert prepared_sources.get_json()["data"]["monthly_volume"] == "Business estimate: 500-1000"

    with app.test_request_context(
        "/auth/onboarding/progress",
        method="POST",
        json={
            "current_step": "organization",
            "assisted_case_id": case_id,
            "data": {"organization_name": "Updated Draft Business"},
        },
    ):
        g.user = representative
        save_response, save_status = advanced_features.save_onboarding_progress.__wrapped__()
    assert save_status == 200
    assert save_response.get_json()["data"]["organization_name"] == "Updated Draft Business"

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(
            id=applicant_id,
            tenant_id=tenant_id,
        ).one()
        stored_data = decrypt_value(account.attributes["onboarding_data"])
        provenance = account.attributes["onboarding_field_provenance"]["organization_name"]
        assert stored_data["organization_name"] == "Updated Draft Business"
        assert stored_data["use_cases"] == ["online_payments"]
        assert stored_data["monthly_volume"] == "Business estimate: 500-1000"
        assert account.attributes["onboarding_field_provenance"]["use_cases"]["entry_method"] == "representative"
        assert provenance == {
            "actor_user_id": representative_id,
            "entry_method": "representative",
            "entered_at": provenance["entered_at"],
            "business_confirmed": False,
        }
        events = session.query(OnboardingTimelineEvent).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
            event_type="onboarding_step_saved",
        ).all()
        assert len(events) == 2
        assert all(event.actor_user_id == representative_id for event in events)
        assert {tuple(event.details["changed_fields"]) for event in events} == {
            ("organization_name",),
            ("monthly_volume", "use_cases"),
        }
        session.query(OnboardingTimelineEvent).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
        ).delete(synchronize_session=False)
        session.query(OrganizationMembership).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
        ).delete(synchronize_session=False)
        session.query(AssistedOnboardingCase).filter_by(
            tenant_id=tenant_id,
            id=case_id,
        ).delete(synchronize_session=False)
        session.query(UserAccount).filter_by(
            tenant_id=tenant_id,
            id=representative_id,
        ).delete(synchronize_session=False)
        session.query(UserAccount).filter_by(
            tenant_id=tenant_id,
            id=unassigned_representative_id,
        ).delete(synchronize_session=False)
        session.query(UserAccount).filter_by(
            tenant_id=tenant_id,
            id=applicant_id,
        ).delete(synchronize_session=False)
        session.query(Organization).filter_by(
            tenant_id=tenant_id,
            id=organization_id,
        ).delete(synchronize_session=False)
        session.commit()


def test_fresh_onboarding_status_and_legacy_welcome_attention_are_normalized(client):
    email = f"onboarding-welcome-{uuid.uuid4().hex}@example.com"
    username = f"onboarding-welcome-{uuid.uuid4().hex[:12]}"
    registration = client.post(
        "/auth/register",
        json={
            "username": username,
            "email": email,
            "password": TEST_PASSWORD,
            "terms_accepted": True,
            "first_name": "Welcome",
            "last_name": "Tester",
            "phone": "+254700000001",
        },
    )
    assert registration.status_code == 201
    tenant_id = registration.get_json()["user"]["tenant_id"]
    verified = client.post(
        "/auth/verify-email",
        json={
            "email": email,
            "token": registration.get_json()["verification_token"],
            "tenant_id": tenant_id,
        },
    )
    assert verified.status_code == 200
    login = client.post(
        "/auth/login",
        json={"username": email, "password": TEST_PASSWORD, "tenant_id": tenant_id},
    )
    assert login.status_code == 200
    headers = {"Authorization": f"Bearer {login.get_json()['access_token']}"}

    initial = client.get("/auth/onboarding", headers=headers).get_json()
    assert initial["current_step"] == "welcome"
    assert initial["step_statuses"]["welcome"] == "IN_PROGRESS"
    assert "welcome" not in initial["completed_steps"]

    user_id = login.get_json()["user"]["id"]
    organization_id = f"org_{uuid.uuid4().hex[:12]}"
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(
            id=user_id,
            tenant_id=tenant_id,
        ).one()
        account.attributes = {
            **dict(account.attributes or {}),
            "organization_id": organization_id,
        }
        session.add(Organization(
            id=organization_id,
            tenant_id=tenant_id,
            name="Welcome Test Workspace",
            slug=f"welcome-{uuid.uuid4().hex[:8]}",
            owner_user_id=user_id,
            status="draft",
            settings={
                "onboarding_state": {
                    "current_step": "organization",
                    "step_statuses": {"welcome": "NEEDS_ATTENTION"},
                    "completed_steps": [],
                },
            },
        ))
        session.commit()

    resumed = client.get("/auth/onboarding", headers=headers).get_json()
    assert resumed["current_step"] == "organization"
    assert resumed["step_statuses"]["welcome"] == "COMPLETED"
    assert "welcome" in resumed["completed_steps"]


def test_draft_application_overrides_stale_onboarding_completion(client):
    suffix = uuid.uuid4().hex[:12]
    email = f"draft-resume-{suffix}@example.com"
    username = f"draft-resume-{suffix}"
    registration = client.post(
        "/auth/register",
        json={
            "username": username,
            "email": email,
            "password": TEST_PASSWORD,
            "terms_accepted": True,
            "first_name": "Draft",
            "last_name": "Applicant",
            "phone": "+254700000003",
        },
    )
    assert registration.status_code == 201
    tenant_id = registration.get_json()["user"]["tenant_id"]
    verified = client.post(
        "/auth/verify-email",
        json={
            "email": email,
            "token": registration.get_json()["verification_token"],
            "tenant_id": tenant_id,
        },
    )
    assert verified.status_code == 200
    login = client.post(
        "/auth/login",
        json={"username": email, "password": TEST_PASSWORD, "tenant_id": tenant_id},
    )
    assert login.status_code == 200
    headers = {"Authorization": f"Bearer {login.get_json()['access_token']}"}
    user_id = login.get_json()["user"]["id"]
    organization_id = f"org-draft-resume-{suffix}"
    submission_id = f"draft-resume-{suffix}"
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(
            id=user_id,
            tenant_id=tenant_id,
        ).one()
        account.attributes = {
            **dict(account.attributes or {}),
            "email_verified": True,
            "onboarding_completed": True,
            "onboarding_current_step": "complete",
            "organization_id": organization_id,
        }
        session.add(Organization(
            id=organization_id,
            tenant_id=tenant_id,
            name="Draft Resume Organization",
            slug=f"draft-resume-{suffix}",
            owner_user_id=user_id,
            status="draft",
            settings={"onboarding_state": {"current_step": "review"}},
        ))
        session.add(OnboardingSubmission(
            id=submission_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
            requested_by_user_id=user_id,
            application_reference=f"PG-{suffix.upper()}",
            application_status="DRAFT",
            current_step="review",
            activation_workflow_id=f"approval-{suffix}",
            idempotency_key=f"draft-resume-{suffix}",
            status="queued",
        ))
        session.commit()

    onboarding = client.get("/auth/onboarding", headers=headers)
    assert onboarding.status_code == 200
    assert onboarding.get_json()["onboarding_required"] is True
    assert onboarding.get_json()["current_step"] == "review"
    access = client.get("/auth/onboarding/access-resolution", headers=headers)
    assert access.status_code == 200
    assert access.get_json()["destination"] == "onboarding"


def test_assisted_case_evidence_is_versioned_and_shared_with_its_administrator(client, monkeypatch):
    monkeypatch.setenv("PESAGUARD_DOCUMENT_STORAGE", "database")
    suffix = uuid.uuid4().hex[:12]
    tenant_id = f"assisted-evidence-{suffix}"
    organization_id = f"org-assisted-evidence-{suffix}"
    case_id = f"case-assisted-evidence-{suffix}"
    customer_id = f"customer-assisted-evidence-{suffix}"
    unassigned_id = f"unassigned-operator-{suffix}"
    now = datetime.now(UTC)
    with SessionLocal() as session:
        session.add(Organization(
            id=organization_id,
            tenant_id=tenant_id,
            name="Assisted Evidence Organization",
            slug=f"assisted-evidence-{suffix}",
            owner_user_id=customer_id,
            onboarding_method="ASSISTED",
            status="draft",
            settings={},
            created_at=now,
            updated_at=now,
        ))
        session.add(UserAccount(
            id=customer_id,
            tenant_id=tenant_id,
            username=f"assisted-admin-{suffix}",
            email=f"assisted-admin-{suffix}@example.com",
            attributes={
                "organization_id": organization_id,
                "assisted_case_id": case_id,
                "onboarding_method": "ASSISTED",
                "email_verified": True,
                "assisted_document_assistance": {
                    "authorized": True,
                    "consent_version": "assisted-document-upload-v1",
                },
            },
        ))
        session.add(AssistedOnboardingCase(
            id=case_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
            assigned_to_user_id=f"operations-{suffix}",
            created_by_user_id=f"operations-{suffix}",
            status="document_collection",
            encrypted_details="encrypted-assisted-case",
            created_at=now,
            updated_at=now,
        ))
        session.add(UserAccount(
            id=unassigned_id,
            tenant_id=tenant_id,
            username=f"unassigned-operator-{suffix}",
            roles=["operator"],
            status="active",
        ))
        session.commit()

    monkeypatch.setattr(
        AuthRBAC,
        "check_permission",
        classmethod(lambda _cls, principal, permission: permission in principal.permissions),
    )
    list_case_documents = advanced_features.list_assisted_case_evidence_documents.__wrapped__
    unassigned_operator = User(
        user_id=unassigned_id,
        username=unassigned_id,
        tenant_id=tenant_id,
        roles=["operator"],
        permissions=[],
    )
    with app.test_request_context(f"/auth/onboarding/admin/assisted-cases/{case_id}/documents"):
        g.user = unassigned_operator
        denied_documents, denied_status = list_case_documents(case_id)
    assert denied_status == 404
    cross_tenant_operator = User(
        user_id=unassigned_id,
        username=unassigned_id,
        tenant_id=f"foreign-{suffix}",
        roles=["operator"],
        permissions=[],
    )
    with app.test_request_context(f"/auth/onboarding/admin/assisted-cases/{case_id}/documents"):
        g.user = cross_tenant_operator
        denied_cross_tenant, cross_tenant_status = list_case_documents(case_id)
    assert cross_tenant_status == 404

    first_operator = User(
        user_id=f"operations-first-{suffix}",
        username="first-operator",
        tenant_id=tenant_id,
        roles=["platform-admin"],
        permissions=["manage:all_tenants"],
    )
    second_operator = User(
        user_id=f"operations-second-{suffix}",
        username="second-operator",
        tenant_id=tenant_id,
        roles=["platform-admin"],
        permissions=["manage:all_tenants"],
    )
    operations_headers = {"Authorization": "Bearer assisted-evidence-operations"}
    first_content = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF"
    second_content = b"%PDF-1.4\n2 0 obj\n<<>>\nendobj\n%%EOF"
    with monkeypatch.context() as operations_auth:
        operations_auth.setattr(
            AuthRBAC,
            "verify_token",
            classmethod(lambda _cls, _token: first_operator),
        )
        operations_auth.setattr(
            AuthRBAC,
            "check_permission",
            classmethod(lambda _cls, user, permission: permission in user.permissions),
        )
        first_upload = client.post(
            f"/auth/onboarding/admin/assisted-cases/{case_id}/documents",
            headers=operations_headers,
            data={
                "document_type": "certificate_of_incorporation",
                "file": (BytesIO(first_content), "certificate.pdf", "application/pdf"),
            },
        )
        assert first_upload.status_code == 201, first_upload.get_data(as_text=True)
        first_document_id = first_upload.get_json()["document"]["id"]

        operations_auth.setattr(
            AuthRBAC,
            "verify_token",
            classmethod(lambda _cls, _token: second_operator),
        )
        second_upload = client.post(
            f"/auth/onboarding/admin/assisted-cases/{case_id}/documents",
            headers=operations_headers,
            data={
                "document_type": "certificate_of_incorporation",
                "file": (BytesIO(second_content), "certificate-current.pdf", "application/pdf"),
            },
        )
        assert second_upload.status_code == 201, second_upload.get_data(as_text=True)
        second_document = second_upload.get_json()["document"]
        assert second_document["version"] == 2
        assert second_document["assisted_case_id"] == case_id

        case_documents = client.get(
            f"/auth/onboarding/admin/assisted-cases/{case_id}/documents",
            headers=operations_headers,
        )
        assert case_documents.status_code == 200
        assert [item["id"] for item in case_documents.get_json()["items"]] == [second_document["id"]]

    customer = User(
        user_id=customer_id,
        username=f"assisted-admin-{suffix}",
        tenant_id=tenant_id,
        roles=[],
        permissions=[],
    )
    with monkeypatch.context() as customer_auth:
        customer_auth.setattr(
            AuthRBAC,
            "verify_token",
            classmethod(lambda _cls, _token: customer),
        )
        evidence_headers = {"Authorization": "Bearer assisted-evidence-customer"}
        evidence = client.get(
            "/auth/onboarding/verification-documents",
            headers=evidence_headers,
        )
        assert evidence.status_code == 200
        assert [item["id"] for item in evidence.get_json()["documents"]] == [second_document["id"]]
        private_document = client.get(
            f"/auth/onboarding/verification-documents/{second_document['id']}/download",
            headers=evidence_headers,
        )
        assert private_document.status_code == 200
        assert private_document.data == second_content
        assert private_document.headers["Cache-Control"] == "private, no-store"
        assert client.get(
            f"/auth/onboarding/verification-documents/{first_document_id}/download",
            headers=evidence_headers,
        ).data == first_content

        unrelated_customer = User(
            user_id=f"unrelated-customer-{suffix}",
            username="unrelated-customer",
            tenant_id=tenant_id,
            roles=[],
            permissions=[],
        )
        customer_auth.setattr(
            AuthRBAC,
            "verify_token",
            classmethod(lambda _cls, _token: unrelated_customer),
        )
        assert client.get(
            "/auth/onboarding/verification-documents",
            headers=evidence_headers,
        ).status_code == 409

    with SessionLocal() as session:
        uploaded_emails = session.query(CommunicationNotification).filter_by(
            tenant_id=tenant_id,
            template_id="email.catalog.document_uploaded_confirmation",
        ).order_by(CommunicationNotification.created_at.asc()).all()
        assert len(uploaded_emails) == 2
        assert all(
            notification.recipient == f"assisted-admin-{suffix}@example.com"
            and notification.status == "queued"
            and notification.metadata_json["catalog_key"] == "document_uploaded_confirmation"
            and "encrypted-assisted-case" not in notification.message
            for notification in uploaded_emails
        )

    with monkeypatch.context() as foreign_operations_auth:
        foreign_operator = User(
            user_id=f"foreign-operations-{suffix}",
            username="foreign-operator",
            tenant_id=f"foreign-{tenant_id}",
            roles=["platform-admin"],
            permissions=["manage:all_tenants"],
        )
        foreign_operations_auth.setattr(
            AuthRBAC,
            "verify_token",
            classmethod(lambda _cls, _token: foreign_operator),
        )
        foreign_operations_auth.setattr(
            AuthRBAC,
            "check_permission",
            classmethod(lambda _cls, user, permission: permission in user.permissions),
        )
        assert client.get(
            f"/auth/onboarding/admin/assisted-cases/{case_id}/documents",
            headers=operations_headers,
        ).status_code == 404

    with SessionLocal() as session:
        document_ids = [
            row[0]
            for row in session.query(OnboardingEvidenceDocument.id).filter_by(
                tenant_id=tenant_id,
                assisted_case_id=case_id,
            ).all()
        ]
        if document_ids:
            assert session.query(ActionAuditEntry).filter(
                ActionAuditEntry.tenant_id == tenant_id,
                ActionAuditEntry.resource_id.in_(document_ids),
                ActionAuditEntry.action == "assisted_onboarding.document_uploaded",
            ).count() == len(document_ids)
            session.query(OnboardingTimelineEvent).filter(
                OnboardingTimelineEvent.tenant_id == tenant_id,
                OnboardingTimelineEvent.organization_id == organization_id,
            ).delete(synchronize_session=False)
            session.query(OnboardingInAppNotification).filter_by(
                tenant_id=tenant_id,
                organization_id=organization_id,
            ).delete(synchronize_session=False)
            session.query(OnboardingEvidenceDocument).filter(
                OnboardingEvidenceDocument.id.in_(document_ids),
            ).delete(synchronize_session=False)
        session.query(CommunicationOutboxEntry).filter_by(tenant_id=tenant_id).delete(
            synchronize_session=False,
        )
        session.query(CommunicationNotification).filter_by(tenant_id=tenant_id).delete(
            synchronize_session=False,
        )
        session.query(AssistedOnboardingCase).filter_by(
            id=case_id,
            tenant_id=tenant_id,
        ).delete(synchronize_session=False)
        session.query(UserAccount).filter_by(
            id=customer_id,
            tenant_id=tenant_id,
        ).delete(synchronize_session=False)
        session.query(Organization).filter_by(
            id=organization_id,
            tenant_id=tenant_id,
        ).delete(synchronize_session=False)
        session.commit()


def test_onboarding_progress_resumes_and_completion_is_idempotent(client, monkeypatch):
    email_payloads = []
    import r2_storage

    class FakeOnboardingR2Store:
        def __init__(self):
            self.objects = {}

        def put(self, object_key, content, content_type):
            self.objects[object_key] = content

        def get(self, object_key):
            return self.objects[object_key]

        def delete(self, object_key):
            self.objects.pop(object_key, None)

    r2_store = FakeOnboardingR2Store()
    monkeypatch.setenv("PESAGUARD_DOCUMENT_STORAGE", "r2")
    monkeypatch.setenv("CLOUDFLARE_R2_ACCOUNT_ID", "a" * 32)
    monkeypatch.setenv("CLOUDFLARE_R2_ACCESS_KEY_ID", "test-access")
    monkeypatch.setenv("CLOUDFLARE_R2_SECRET_ACCESS_KEY", "test-secret")
    monkeypatch.setenv("CLOUDFLARE_R2_BUCKET", "pesaguard-test")
    monkeypatch.setenv("PESAGUARD_APP_URL", "https://app.pesaguard.co.ke")
    monkeypatch.setattr(r2_storage, "R2ObjectStore", lambda: r2_store)
    monkeypatch.setattr(
        advanced_features,
        "dispatch_email_template",
        lambda payload: email_payloads.append(dict(payload))
        or SimpleNamespace(ok=True, message_id="email-message", error_code=None),
    )
    email = f"onboarding-{uuid.uuid4().hex}@example.com"
    username = f"onboarding-{uuid.uuid4().hex[:12]}"
    registration = client.post(
        "/auth/register",
        json={
            "username": username,
            "email": email,
            "password": TEST_PASSWORD,
            "terms_accepted": True,
            "first_name": "Onboarding",
            "last_name": "Tester",
            "display_name": "Onboarding Tester",
            "phone": "+254700000001",
        },
    )
    assert registration.status_code == 201, registration.get_data(as_text=True)
    tenant_id = registration.get_json()["user"]["tenant_id"]
    verified = client.post(
        "/auth/verify-email",
        json={
            "email": email,
            "token": registration.get_json()["verification_token"],
            "tenant_id": tenant_id,
        },
    )
    assert verified.status_code == 200
    login = client.post(
        "/auth/login",
        json={"username": email, "password": TEST_PASSWORD, "tenant_id": tenant_id},
    )
    assert login.status_code == 200
    headers = {"Authorization": f"Bearer {login.get_json()['access_token']}"}
    user_id = login.get_json()["user"]["id"]

    kra_verification = client.post(
        "/auth/onboarding/kra-pin/verify",
        headers=headers,
        json={"tax_identifier": "A123456789B"},
    )
    assert kra_verification.status_code == 503
    assert kra_verification.get_json()["error"]["code"] == "kra_verification_unavailable"
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(
            id=login.get_json()["user"]["id"],
            tenant_id=tenant_id,
        ).one()
        assert "kra_pin_verification" not in dict(account.attributes or {})

    initial = client.get("/auth/onboarding", headers=headers)
    assert initial.status_code == 200
    assert initial.headers["Cache-Control"] == "no-store"
    initial_state = initial.get_json()
    assert initial_state["current_step"] == "welcome"
    assert initial_state["step_statuses"]["welcome"] == "IN_PROGRESS"
    assert initial_state["step_statuses"]["organization"] == "NOT_STARTED"
    assert initial_state["organization_id"] is None
    assert "welcome" not in initial_state["completed_steps"]

    saved_data = {
        "organization_name": "Retained Name",
        "organization_type": "SACCO",
        "registration_number": f"BR-{uuid.uuid4().hex[:8].upper()}",
        "tax_identifier": "A123456789B",
        "business_email": email,
        "contact_phone": "+254700000001",
        "region": "Nairobi",
        "city": "Nairobi",
        "business_website": "https://example.co.ke",
        "workspace_name": "Retained Workspace",
        "workspace_slug": f"retained-workspace-{uuid.uuid4().hex[:8]}",
        "terms_accepted": True,
    }
    saved = client.post(
        "/auth/onboarding/progress",
        headers=headers,
        json={"current_step": "organization", "data": saved_data, "save_for_later": True},
    )
    assert saved.status_code == 200, saved.get_data(as_text=True)
    organization_id = saved.get_json()["organization_id"]
    assert organization_id
    saved_status = client.get("/auth/onboarding", headers=headers).get_json()
    assert saved_status["organization_id"] == organization_id
    assert saved_status["data"]["workspace_name"] == "Retained Workspace"
    assert saved_status["data"]["workspace_slug"] == saved_data["workspace_slug"]
    assert saved_status["step_statuses"]["organization"] == "COMPLETED"
    assert [payload["template"] for payload in email_payloads] == ["onboarding_saved_reminder"]

    invalid_document = client.post(
        "/auth/onboarding/verification-documents",
        headers=headers,
        data={
            "document_type": "certificate_of_incorporation",
            "file": (BytesIO(b"not a PDF"), "certificate.pdf", "application/pdf"),
        },
    )
    assert invalid_document.status_code == 400
    assert invalid_document.get_json()["error"]["details"]["field"] == "file"
    uploaded_document = client.post(
        "/auth/onboarding/verification-documents",
        headers=headers,
        data={
            "document_type": "certificate_of_incorporation",
            "file": (
                BytesIO(b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF"),
                "certificate.pdf",
                "application/pdf",
            ),
        },
    )
    assert uploaded_document.status_code == 201, uploaded_document.get_data(as_text=True)
    assert len(r2_store.objects) == 1
    first_document = uploaded_document.get_json()["document"]
    replacement_content = b"%PDF-1.4\n2 0 obj\n<<>>\nendobj\n%%EOF"
    replacement = client.post(
        "/auth/onboarding/verification-documents",
        headers=headers,
        data={
            "document_type": "certificate_of_incorporation",
            "file": (
                BytesIO(replacement_content),
                "certificate-replacement.pdf",
                "application/pdf",
            ),
        },
    )
    assert replacement.status_code == 201
    assert replacement.get_json()["document"]["version"] == 2
    assert replacement.get_json()["document"]["verification_status"] == "UPLOADED"
    assert len(r2_store.objects) == 2
    evidence = client.get("/auth/onboarding/verification-documents", headers=headers).get_json()["documents"]
    assert len(evidence) == 1
    assert evidence[0]["storage_status"] == "stored"
    assert evidence[0]["id"] == replacement.get_json()["document"]["id"]
    previous_version = client.get(
        f"/auth/onboarding/verification-documents/{first_document['id']}/download",
        headers=headers,
    )
    assert previous_version.status_code == 200
    assert previous_version.data == b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF"

    with SessionLocal() as session:
        formal_submission_id = _seed_accepted_formal_application(
            session, tenant_id=tenant_id, organization_id=organization_id, user_id=user_id,
        )
    operations_admin = User(
        user_id=f"evidence-reviewer-{uuid.uuid4().hex[:8]}",
        username="evidence-reviewer",
        tenant_id="platform-system",
        roles=["platform-admin"],
        permissions=["manage:all_tenants"],
    )
    operations_headers = {"Authorization": "Bearer evidence-review-token"}
    with monkeypatch.context() as operations_auth:
        operations_auth.setattr(
            AuthRBAC,
            "verify_token",
            classmethod(lambda _cls, _token: operations_admin),
        )
        operations_auth.setattr(
            AuthRBAC,
            "check_permission",
            classmethod(lambda _cls, principal, permission: permission in principal.permissions),
        )
        queue = client.get(
            "/auth/onboarding/admin/document-reviews",
            headers=operations_headers,
        )
        assert queue.status_code == 200
        queued_document = next(
            item for item in queue.get_json()["items"]
            if item["id"] == replacement.get_json()["document"]["id"]
        )
        assert queued_document["organization_id"] == organization_id
        private_file = client.get(
            f"/auth/onboarding/admin/organizations/{organization_id}/documents/{queued_document['id']}/download",
            headers=operations_headers,
        )
        assert private_file.status_code == 200
        assert private_file.data == replacement_content
        assert private_file.headers["Cache-Control"] == "private, no-store"
        wrong_organization_file = client.get(
            f"/auth/onboarding/admin/organizations/{organization_id}-other/documents/{queued_document['id']}/download",
            headers=operations_headers,
        )
        assert wrong_organization_file.status_code == 404

        with SessionLocal() as session:
            reviewed_document = session.query(OnboardingEvidenceDocument).filter_by(
                id=queued_document["id"],
            ).one()
            original_digest = reviewed_document.content_sha256
            reviewed_document.content_sha256 = "0" * 64
            session.commit()
        try:
            integrity_failure = client.get(
                f"/auth/onboarding/admin/organizations/{organization_id}/documents/{queued_document['id']}/download",
                headers=operations_headers,
            )
            assert integrity_failure.status_code == 409
            assert integrity_failure.get_json()["error"]["code"] == "document_integrity_failed"
        finally:
            with SessionLocal() as session:
                reviewed_document = session.query(OnboardingEvidenceDocument).filter_by(
                    id=queued_document["id"],
                ).one()
                reviewed_document.content_sha256 = original_digest
                session.commit()

        reupload_key = f"document-review-{uuid.uuid4().hex[:12]}"
        invalid_review = client.post(
            f"/auth/onboarding/admin/documents/{queued_document['id']}/review",
            headers={**operations_headers, "Idempotency-Key": f"invalid-review-{uuid.uuid4().hex[:8]}"},
            json={"decision": "request_reupload", "reason": "  "},
        )
        assert invalid_review.status_code == 400
        reupload = client.post(
            f"/auth/onboarding/admin/documents/{queued_document['id']}/review",
            headers={**operations_headers, "Idempotency-Key": reupload_key},
            json={"decision": "request_reupload", "reason": "Upload a current signed certificate."},
        )
        assert reupload.status_code == 200
        assert reupload.get_json()["status"] == "REUPLOAD_REQUIRED"
        assert client.post(
            f"/auth/onboarding/admin/documents/{queued_document['id']}/review",
            headers={**operations_headers, "Idempotency-Key": reupload_key},
            json={"decision": "request_reupload", "reason": "Upload a current signed certificate."},
        ).status_code == 200
        with SessionLocal() as session:
            rejection_email = session.query(CommunicationNotification).filter_by(
                tenant_id=tenant_id,
                template_id="email.catalog.document_rejected",
            ).one()
            assert rejection_email.recipient == email.lower()
            assert rejection_email.status == "queued"
            assert "Upload a current signed certificate." in rejection_email.metadata_json["text"]
            assert queued_document["file_name"] in rejection_email.metadata_json["text"]
            assert "consumer_secret" not in rejection_email.metadata_json["html"]

    assert client.get("/auth/onboarding/admin/document-reviews").status_code in {401, 403}
    customer_evidence = client.get(
        "/auth/onboarding/verification-documents",
        headers=headers,
    ).get_json()["documents"]
    assert customer_evidence[0]["verification_status"] == "REUPLOAD_REQUIRED"
    third_upload = client.post(
        "/auth/onboarding/verification-documents",
        headers=headers,
        data={
            "document_type": "certificate_of_incorporation",
            "file": (
                BytesIO(replacement_content),
                "certificate-final.pdf",
                "application/pdf",
            ),
        },
    )
    assert third_upload.status_code == 201
    assert third_upload.get_json()["document"]["version"] == 3
    with SessionLocal() as session:
        uploaded_emails = session.query(CommunicationNotification).filter_by(
            tenant_id=tenant_id,
            recipient=email.lower(),
            template_id="email.catalog.document_uploaded_confirmation",
        ).all()
        assert len(uploaded_emails) == 3
        assert all(notification.recipient == email.lower() for notification in uploaded_emails)
        assert {
            notification.metadata_json["event_reference"] for notification in uploaded_emails
        } == {
            item["id"]
            for item in (
                uploaded_document.get_json()["document"],
                replacement.get_json()["document"],
                third_upload.get_json()["document"],
            )
        }
    def reject_upload_notification(*_args, **_kwargs):
        raise advanced_features._OnboardingEvidenceEmailQueueError("queue unavailable")

    with monkeypatch.context() as queue_failure:
        queue_failure.setattr(
            advanced_features,
            "_queue_onboarding_document_uploaded_email",
            reject_upload_notification,
        )
        failed_upload = client.post(
            "/auth/onboarding/verification-documents",
            headers=headers,
            data={
                "document_type": "authorized_signatory_id",
                "file": (
                    BytesIO(replacement_content),
                    "queue-failure.pdf",
                    "application/pdf",
                ),
            },
        )
    assert failed_upload.status_code == 503
    assert failed_upload.get_json()["error"]["code"] == "document_notification_failed"
    assert len(r2_store.objects) == 3
    with SessionLocal() as session:
        assert session.query(OnboardingEvidenceDocument).filter_by(
            tenant_id=tenant_id,
            user_id=user_id,
        ).count() == 3
    with monkeypatch.context() as operations_auth:
        operations_auth.setattr(
            AuthRBAC,
            "verify_token",
            classmethod(lambda _cls, _token: operations_admin),
        )
        operations_auth.setattr(
            AuthRBAC,
            "check_permission",
            classmethod(lambda _cls, principal, permission: permission in principal.permissions),
        )
        verify_key = f"document-verify-{uuid.uuid4().hex[:12]}"
        verified = client.post(
            f"/auth/onboarding/admin/documents/{third_upload.get_json()['document']['id']}/review",
            headers={
                **operations_headers,
                "Idempotency-Key": verify_key,
            },
            json={"decision": "verify", "reason": ""},
        )
        assert verified.status_code == 200
        assert verified.get_json()["status"] == "VERIFIED"
        verified_again = client.post(
            f"/auth/onboarding/admin/documents/{third_upload.get_json()['document']['id']}/review",
            headers={**operations_headers, "Idempotency-Key": verify_key},
            json={"decision": "verify", "reason": ""},
        )
        assert verified_again.status_code == 200
        review_digest = hashlib.sha256(verify_key.encode()).hexdigest()
        with SessionLocal() as session:
            assert session.query(OnboardingTimelineEvent).filter_by(
                tenant_id=tenant_id,
                idempotency_key=f"evidence-review:{third_upload.get_json()['document']['id']}:{review_digest}",
            ).count() == 1
            assert session.query(OnboardingInAppNotification).filter_by(
                tenant_id=tenant_id,
                idempotency_key=f"evidence-review-notification:{third_upload.get_json()['document']['id']}:{review_digest}",
            ).count() == 1
            assert session.query(ActionAuditEntry).filter_by(
                tenant_id=tenant_id,
                idempotency_key=f"onboarding.document-review:{third_upload.get_json()['document']['id']}:{review_digest}",
            ).count() == 1
        remaining_reviews = client.get(
            "/auth/onboarding/admin/document-reviews",
            headers=operations_headers,
        ).get_json()["items"]
        assert all(
            item["id"] != third_upload.get_json()["document"]["id"]
            for item in remaining_reviews
        )
    with SessionLocal() as session:
        session.query(OnboardingSubmission).filter_by(id=formal_submission_id).delete()
        session.commit()

    invalid = client.post(
        "/auth/onboarding/progress",
        headers=headers,
        json={
            "current_step": "organization",
            "data": {"organization_name": "Retained Name", "business_website": "javascript:alert(1)"},
        },
    )
    assert invalid.status_code == 400
    assert invalid.get_json()["error"]["details"]["field"] == "business_website"
    unchanged = client.get("/auth/onboarding", headers=headers).get_json()
    assert unchanged["data"]["organization_name"] == "Retained Name"

    repeated_save_for_later = client.post(
        "/auth/onboarding/progress",
        headers=headers,
        json={"current_step": "organization", "data": saved_data, "save_for_later": True},
    )
    assert repeated_save_for_later.status_code == 200
    assert [payload["template"] for payload in email_payloads] == ["onboarding_saved_reminder"]
    review_saved = client.post(
        "/auth/onboarding/progress",
        headers=headers,
        json={"current_step": "review", "data": {"terms_accepted": True}},
    )
    assert review_saved.status_code == 200
    resumed = client.get("/auth/onboarding", headers=headers).get_json()
    assert resumed["current_step"] == "review"
    assert resumed["data"]["organization_name"] == "Retained Name"
    assert resumed["data"]["workspace_name"] == "Retained Workspace"
    assert resumed["data"]["workspace_slug"] == saved_data["workspace_slug"]
    assert resumed["organization_id"] == organization_id
    assert resumed["step_statuses"]["organization"] == "COMPLETED"
    assert resumed["data"]["registration_number"] == saved_data["registration_number"]

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).one()
        attributes = dict(account.attributes or {})
        attributes["organization_verification"] = {"status": "review_required"}
        account.attributes = attributes
        session.commit()

    completion_headers = {**headers, "Idempotency-Key": str(uuid.uuid4())}
    wrong_workspace = client.post(
        "/auth/onboarding/complete",
        headers=completion_headers,
        json={"organization_id": "org-from-another-workspace"},
    )
    assert wrong_workspace.status_code == 404
    activation_payload = {"organization_id": organization_id}
    first = client.post(
        "/auth/onboarding/complete",
        headers=completion_headers,
        json=activation_payload,
    )
    second = client.post(
        "/auth/onboarding/complete",
        headers=completion_headers,
        json=activation_payload,
    )
    assert first.status_code == 200, first.get_data(as_text=True)
    assert second.status_code == 200
    assert first.get_json()["organization_id"] == second.get_json()["organization_id"]
    assert [payload["template"] for payload in email_payloads] == ["onboarding_saved_reminder"]
    with SessionLocal() as session:
        organizations = session.query(Organization).filter_by(
            tenant_id=tenant_id, owner_user_id=user_id,
        ).all()
        memberships = session.query(OrganizationMembership).filter_by(
            tenant_id=tenant_id, user_id=user_id,
        ).all()
        account = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).one()
        assert len(organizations) == 1
        assert len(memberships) == 1
        assert organizations[0].status == "pending_verification"
        assert memberships[0].role == "owner"
        assert memberships[0].active is True
        assert account.attributes["onboarding_completed"] is True
        assert account.attributes["onboarding_current_step"] == "complete"
        assert account.attributes["onboarding_activation"]["status"] == "PENDING_VERIFICATION"
        assert account.attributes["organization_verification"]["status"] == "review_required"
        dashboard_state = organizations[0].settings["dashboard_state"]
        assert dashboard_state["currency"] == "KES"
        assert dashboard_state["time_zone"] == "Africa/Nairobi"
        assert dashboard_state["mpesa"] == {
            "configuration_status": "not_configured",
            "accounts": [],
        }
        assert dashboard_state["security_access"] == {
            "owner_user_id": user_id,
            "owner_role": "owner",
            "owner_email_verified": True,
        }
        assert "credentials" not in repr(dashboard_state).lower()
    final = client.get("/auth/onboarding", headers=headers).get_json()
    assert final["onboarding_required"] is False
    assert final["current_step"] == "complete"
    assert final["activation_status"] == "PENDING_VERIFICATION"

    completed_login = client.post(
        "/auth/login",
        json={"username": email, "password": TEST_PASSWORD, "tenant_id": tenant_id},
    )
    assert completed_login.status_code == 200
    completed_headers = {
        "Authorization": f"Bearer {completed_login.get_json()['access_token']}",
    }
    after_login = client.get("/auth/onboarding", headers=completed_headers).get_json()
    assert after_login["onboarding_required"] is False
    assert after_login["current_step"] == "complete"
    assert after_login["activation_status"] == "PENDING_VERIFICATION"

    refreshed_principal = AuthRBAC.verify_token(login.get_json()["access_token"])
    assert refreshed_principal is not None
    assert refreshed_principal.onboarding_completed is True
    assert refreshed_principal.organization_id == organization_id

    @require_auth("read:analytics")
    def protected_dashboard_action():
        return {"ok": True}, 200

    with app.test_request_context(
        "/api/v1/dashboard/overview",
        method="GET",
        headers={"Authorization": "Bearer test"},
    ):
        g.user = refreshed_principal
        read_response, read_status = protected_dashboard_action()
    assert read_status == 403
    assert read_response.get_json()["code"] == "ORGANIZATION_ACCESS_RESTRICTED"

    protected_financial_action = require_auth("write:transactions")(
        lambda: ({"ok": True}, 200)
    )
    with app.test_request_context(
        "/api/v1/mpesa/payments",
        method="POST",
        headers={"Authorization": "Bearer test"},
    ):
        g.user = refreshed_principal
        blocked_financial_write, blocked_status = protected_financial_action()
    assert blocked_status == 403
    assert blocked_financial_write.get_json()["code"] == "ORGANIZATION_ACCESS_RESTRICTED"

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).one()
        attributes = dict(account.attributes or {})
        attributes["organization_verification"] = {"status": "verified"}
        account.attributes = attributes
        session.commit()
    verification_ready_completion = client.post(
        "/auth/onboarding/complete",
        headers={**headers, "Idempotency-Key": str(uuid.uuid4())},
        json=activation_payload,
    )
    assert verification_ready_completion.status_code == 200
    assert verification_ready_completion.get_json()["activation_status"] == "PENDING_APPROVAL"
    with SessionLocal() as session:
        organization = session.query(Organization).filter_by(
            id=organization_id,
            tenant_id=tenant_id,
        ).one()
        assert organization.status == "pending_approval"
        assert session.query(OnboardingSubmission).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
        ).count() == 0
        assert session.query(onboarding_workflow_routes.TenantLifecycleEvent).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
            event_type="approval_required",
        ).count() == 1

    foreign_email = f"foreign-{uuid.uuid4().hex}@example.com"
    foreign_username = f"foreign-{uuid.uuid4().hex[:12]}"
    foreign_registration = client.post(
        "/auth/register",
        json={
            "username": foreign_username,
            "email": foreign_email,
            "password": TEST_PASSWORD,
            "terms_accepted": True,
            "first_name": "Foreign",
            "last_name": "Owner",
            "display_name": "Foreign Owner",
            "phone": "+254700000003",
        },
    )
    assert foreign_registration.status_code == 201
    foreign_tenant = foreign_registration.get_json()["user"]["tenant_id"]
    foreign_verified = client.post(
        "/auth/verify-email",
        json={
            "email": foreign_email,
            "token": foreign_registration.get_json()["verification_token"],
            "tenant_id": foreign_tenant,
        },
    )
    assert foreign_verified.status_code == 200
    foreign_login = client.post(
        "/auth/login",
        json={"username": foreign_email, "password": TEST_PASSWORD, "tenant_id": foreign_tenant},
    )
    assert foreign_login.status_code == 200
    assert foreign_login.get_json()["user"]["tenant_id"] == foreign_tenant
    foreign_user_id = foreign_login.get_json()["user"]["id"]
    with SessionLocal() as session:
        foreign_account = session.query(UserAccount).filter_by(
            id=foreign_user_id,
            tenant_id=foreign_tenant,
        ).one()
        foreign_attributes = dict(foreign_account.attributes or {})
        foreign_attributes["organization_id"] = organization_id
        foreign_account.attributes = foreign_attributes
        session.commit()
    foreign_activation = client.post(
        "/auth/onboarding/complete",
        headers={
            "Authorization": f"Bearer {foreign_login.get_json()['access_token']}",
            "Idempotency-Key": str(uuid.uuid4()),
        },
        json=activation_payload,
    )
    assert foreign_activation.status_code == 404
    target_user_id = f"member-{uuid.uuid4().hex[:12]}"
    target_email = f"{target_user_id}@example.com"
    with SessionLocal() as session:
        organization = session.query(Organization).filter_by(
            tenant_id=tenant_id,
            owner_user_id=user_id,
        ).one()
        session.add_all([
            UserAccount(
                id=target_user_id,
                tenant_id=tenant_id,
                username="Workspace member",
                email=target_email,
                attributes={"email_verified": True},
            ),
            OrganizationMembership(
                id=f"membership-{uuid.uuid4().hex[:12]}",
                tenant_id=tenant_id,
                user_id=target_user_id,
                organization_id=organization.id,
                role="analyst",
                active=True,
            ),
        ])
        session.commit()
        member_id = session.query(OrganizationMembership).filter_by(
            tenant_id=tenant_id,
            user_id=target_user_id,
        ).one().id
    role_change = client.patch(
        f"/auth/onboarding/team/members/{member_id}",
        headers=headers,
        json={"role": "read-only"},
    )
    assert role_change.status_code == 403
    assert role_change.get_json()["code"] == "ORGANIZATION_ACCESS_RESTRICTED"
    access_revoked = client.delete(
        f"/auth/onboarding/team/members/{member_id}",
        headers=headers,
    )
    assert access_revoked.status_code == 403
    assert access_revoked.get_json()["code"] == "ORGANIZATION_ACCESS_RESTRICTED"
    with SessionLocal() as session:
        membership = session.query(OrganizationMembership).filter_by(
            id=member_id,
            tenant_id=tenant_id,
        ).one()
        assert membership.active is True
    with SessionLocal() as session:
        session.query(CommunicationOutboxEntry).filter_by(tenant_id=tenant_id).delete()
        session.query(CommunicationNotification).filter_by(tenant_id=tenant_id).delete()
        session.query(OnboardingEvidenceDocument).filter_by(user_id=user_id, tenant_id=tenant_id).delete()
        session.query(OrganizationMembership).filter_by(user_id=target_user_id, tenant_id=tenant_id).delete()
        session.query(UserAccount).filter_by(id=target_user_id, tenant_id=tenant_id).delete()
        session.query(OrganizationMembership).filter_by(user_id=user_id, tenant_id=tenant_id).delete()
        session.query(Organization).filter_by(owner_user_id=user_id, tenant_id=tenant_id).delete()
        session.query(UserSession).filter_by(user_id=user_id, tenant_id=tenant_id).delete()
        session.query(UserIdentity).filter_by(email=email, tenant_id=tenant_id).delete()
        session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).delete()
        session.query(UserSession).filter_by(user_id=foreign_user_id, tenant_id=foreign_tenant).delete()
        session.query(UserIdentity).filter_by(email=foreign_email, tenant_id=foreign_tenant).delete()
        session.query(UserAccount).filter_by(email=foreign_email, tenant_id=foreign_tenant).delete()
        session.commit()


def test_verification_review_submission_and_decision_are_idempotent(client, monkeypatch):
    verification_email_payloads = []
    monkeypatch.setattr(
        advanced_features,
        "dispatch_email_template",
        lambda payload: verification_email_payloads.append(dict(payload))
        or SimpleNamespace(ok=True, message_id="verification-update", error_code=None),
    )
    email = f"verification-review-{uuid.uuid4().hex}@example.com"
    username = f"review-{uuid.uuid4().hex[:12]}"
    registration = client.post(
        "/auth/register",
        json={
            "username": username,
            "email": email,
            "password": TEST_PASSWORD,
            "terms_accepted": True,
            "first_name": "Review",
            "last_name": "Tester",
            "display_name": "Review Tester",
            "phone": "+254700000002",
        },
    )
    assert registration.status_code == 201, registration.get_data(as_text=True)
    tenant_id = registration.get_json()["user"]["tenant_id"]
    verified = client.post(
        "/auth/verify-email",
        json={
            "email": email,
            "token": registration.get_json()["verification_token"],
            "tenant_id": tenant_id,
        },
    )
    assert verified.status_code == 200
    login = client.post(
        "/auth/login",
        json={"username": email, "password": TEST_PASSWORD, "tenant_id": tenant_id},
    )
    assert login.status_code == 200, login.get_data(as_text=True)
    user_id = login.get_json()["user"]["id"]
    auth_headers = {"Authorization": f"Bearer {login.get_json()['access_token']}"}

    progress = client.post(
        "/auth/onboarding/progress",
        headers=auth_headers,
        json={
            "current_step": "verification",
            "data": {
                "organization_name": "Review Test Organization",
                "registration_number": "BR-10422",
                "submitter_is_director": True,
            },
        },
    )
    assert progress.status_code == 200

    missing_submission = client.post(
        "/auth/onboarding/verification/submit",
        headers=auth_headers,
    )
    assert missing_submission.status_code == 400
    assert set(missing_submission.get_json()["error"]["details"]["missing_document_types"]) == {
        "certificate_of_incorporation",
        "kra_pin_certificate",
        "beneficial_ownership_disclosure",
        "authorized_signatory_id",
    }
    progress = client.post(
        "/auth/onboarding/progress",
        headers=auth_headers,
        json={
            "current_step": "verification",
            "data": {"submitter_is_director": False},
        },
    )
    assert progress.status_code == 200
    missing_authorization = client.post(
        "/auth/onboarding/verification/submit",
        headers=auth_headers,
    )
    assert missing_authorization.status_code == 400
    assert set(missing_authorization.get_json()["error"]["details"]["missing_document_types"]) == {
        "certificate_of_incorporation",
        "kra_pin_certificate",
        "beneficial_ownership_disclosure",
        "authorized_signatory_id",
        "authorization_letter",
    }

    evidence_content = b"%PDF-1.4\n%%EOF"
    for document_type in (
        "certificate_of_incorporation",
        "kra_pin_certificate",
        "beneficial_ownership_disclosure",
        "authorized_signatory_id",
    ):
        upload_response = client.post(
            "/auth/onboarding/verification-documents",
            headers=auth_headers,
            data={
                "document_type": document_type,
                "file": (
                    BytesIO(evidence_content),
                    f"{document_type}.pdf",
                    "application/pdf",
                ),
            },
        )
        assert upload_response.status_code == 201, upload_response.get_data(as_text=True)

    still_missing_authorization = client.post(
        "/auth/onboarding/verification/submit",
        headers=auth_headers,
    )
    assert still_missing_authorization.status_code == 400
    assert still_missing_authorization.get_json()["error"]["details"]["missing_document_types"] == [
        "authorization_letter",
    ]
    authorization_upload = client.post(
        "/auth/onboarding/verification-documents",
        headers=auth_headers,
        data={
            "document_type": "authorization_letter",
            "file": (BytesIO(evidence_content), "authorization_letter.pdf", "application/pdf"),
        },
    )
    assert authorization_upload.status_code == 201, authorization_upload.get_data(as_text=True)

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).one()
        organization_id = (account.attributes or {}).get("organization_id")
        assert organization_id
        foreign_organization_evidence = session.query(OnboardingEvidenceDocument).filter_by(
            tenant_id=tenant_id,
            user_id=user_id,
            document_type="certificate_of_incorporation",
            is_current=True,
        ).one()
        foreign_organization_evidence.organization_id = f"other-{uuid.uuid4().hex}"
        session.commit()
    cross_organization_submission = client.post(
        "/auth/onboarding/verification/submit",
        headers=auth_headers,
    )
    assert cross_organization_submission.status_code == 400
    assert cross_organization_submission.get_json()["error"]["details"]["missing_document_types"] == [
        "certificate_of_incorporation",
    ]
    with SessionLocal() as session:
        foreign_organization_evidence = session.query(OnboardingEvidenceDocument).filter_by(
            tenant_id=tenant_id,
            user_id=user_id,
            document_type="certificate_of_incorporation",
            is_current=True,
        ).one()
        foreign_organization_evidence.organization_id = organization_id
        session.commit()

    first_submission = client.post("/auth/onboarding/verification/submit", headers=auth_headers)
    assert first_submission.status_code == 200
    for document_type in ("mpesa_account_proof", "bank_settlement_proof"):
        optional_upload = client.post(
            "/auth/onboarding/verification-documents",
            headers=auth_headers,
            data={
                "document_type": document_type,
                "file": (
                    BytesIO(evidence_content),
                    f"{document_type}.pdf",
                    "application/pdf",
                ),
            },
        )
        assert optional_upload.status_code == 201, optional_upload.get_data(as_text=True)
    retry_submission = client.post("/auth/onboarding/verification/submit", headers=auth_headers)
    assert retry_submission.status_code == 200
    job_id = first_submission.get_json()["job_id"]
    assert first_submission.get_json()["status"] == "review_required"
    assert retry_submission.get_json()["job_id"] == job_id

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).one()
        attributes = dict(account.attributes or {})
        attributes["onboarding_completed"] = True
        account.attributes = attributes
        session.commit()
    with SessionLocal() as session:
        formal_submission_id = _seed_accepted_formal_application(
            session, tenant_id=tenant_id, organization_id=organization_id, user_id=user_id,
        )
    reviewer_login = client.post(
        "/auth/login",
        json={"username": email, "password": TEST_PASSWORD, "tenant_id": tenant_id},
    )
    assert reviewer_login.status_code == 200
    assert reviewer_login.get_json()["user"]["tenant_id"] == tenant_id
    reviewer_headers = {
        "Authorization": f"Bearer {reviewer_login.get_json()['access_token']}",
    }
    monkeypatch.setattr(
        advanced_features.AuthRBAC,
        "check_permission",
        staticmethod(lambda *_args: True),
    )

    queue = client.get("/auth/review/onboarding-verification", headers=reviewer_headers)
    assert queue.status_code == 200
    assert [item["job_id"] for item in queue.get_json()["items"]] == [job_id]
    detail = client.get(
        f"/auth/review/onboarding-verification/{job_id}",
        headers=reviewer_headers,
    )
    assert detail.status_code == 200
    assert detail.get_json()["integrity_status"] == "passed"
    assert len(detail.get_json()["documents"]) == 7

    decision_headers = {
        **reviewer_headers,
        "Idempotency-Key": "review-decision-1",
    }
    decision_body = {"decision": "approve", "reason": "Evidence matches the submitted profile."}
    decision = client.post(
        f"/auth/review/onboarding-verification/{job_id}",
        headers=decision_headers,
        json=decision_body,
    )
    assert decision.status_code == 200, decision.get_data(as_text=True)
    assert decision.get_json()["status"] == "verified", decision.get_data(as_text=True)
    assert len(verification_email_payloads) == 1
    assert verification_email_payloads[0]["template"] == "verification_status"
    assert verification_email_payloads[0]["status"] == "VERIFIED"
    assert "Evidence matches the submitted profile." not in str(verification_email_payloads[0])
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).one()
        organization = session.query(Organization).filter_by(
            tenant_id=tenant_id,
            owner_user_id=user_id,
        ).one()
        assert account.attributes["organization_verification"]["status"] == "verified", (
            account.attributes["organization_verification"]
        )
        assert account.attributes["organization_verification"]["review_decision"]["idempotency_key"] == "review-decision-1"
        assert organization.status == "pending_approval"
        assert account.attributes["onboarding_activation"]["status"] == "PENDING_APPROVAL"
        assert session.query(advanced_features.TenantLifecycleEvent).filter_by(
            tenant_id=tenant_id,
            organization_id=organization.id,
            event_type="approval_required",
        ).count() == 1
        activation_emails = session.query(CommunicationNotification).filter_by(
            tenant_id=tenant_id,
            template_id="email.catalog.organization_provisioned_successfully",
        ).all()
        assert activation_emails == []
    retry = client.post(
        f"/auth/review/onboarding-verification/{job_id}",
        headers=decision_headers,
        json=decision_body,
    )
    reused_key = client.post(
        f"/auth/review/onboarding-verification/{job_id}",
        headers=decision_headers,
        json={"decision": "reject", "reason": "Different decision."},
    )
    assert decision.status_code == 200
    assert retry.status_code == 200
    assert retry.get_json()["review_id"] == decision.get_json()["review_id"]
    assert reused_key.status_code == 409
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).one()
        assert account.attributes["organization_verification"]["status"] == "verified"
        session.query(OnboardingEvidenceDocument).filter_by(
            user_id=user_id, tenant_id=tenant_id,
        ).delete()
        session.query(CommunicationOutboxEntry).filter_by(tenant_id=tenant_id).delete()
        session.query(CommunicationNotification).filter_by(tenant_id=tenant_id).delete()
        session.query(OnboardingSubmission).filter_by(id=formal_submission_id).delete()
        session.query(UserSession).filter_by(user_id=user_id, tenant_id=tenant_id).delete()
        session.query(UserIdentity).filter_by(email=email, tenant_id=tenant_id).delete()
        session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).delete()
        session.commit()


def test_staging_registration_requires_approved_invitation(client, monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "staging")
    monkeypatch.setenv("PESAGUARD_ENV", "staging")
    monkeypatch.setenv("PESAGUARD_AUDIT_SIGNING_KEY", base64.b64encode(bytes(32)).decode())
    email = f"staging-user-{uuid.uuid4().hex}@example.com"
    _clean_user_email(email, "default")
    response = client.post(
        "/auth/register",
        json={
            "username": f"staging-{uuid.uuid4().hex[:10]}",
            "email": email,
            "password": TEST_PASSWORD,
            "terms_accepted": True,
            "first_name": "Staging",
            "last_name": "User",
            "display_name": "Staging User",
            "phone": "+254700000003",
        },
    )
    assert response.status_code == 403, response.get_data(as_text=True)
    assert response.get_json()["error"] == "invitation_required"
    assert "verification_token" not in response.get_json()
    with SessionLocal() as session:
        assert session.query(UserAccount).filter_by(email=email).count() == 0


def test_registration_assigns_unique_tenant_admin_and_rejects_client_tenant(client):
    email = f"tenant-admin-{uuid.uuid4().hex}@example.com"
    _clean_user_email(email, "default")

    rejected = client.post(
        "/auth/register",
        json={
            "username": f"tenant-admin-{uuid.uuid4().hex[:10]}",
            "email": email,
            "password": TEST_PASSWORD,
            "tenant_id": "attacker-selected-tenant",
            "terms_accepted": True,
        },
    )
    assert rejected.status_code == 400
    assert rejected.get_json()["error"] == "invalid_request"

    created = client.post(
        "/auth/register",
        json={
            "username": f"tenant-admin-{uuid.uuid4().hex[:10]}",
            "email": email,
            "password": TEST_PASSWORD,
            "terms_accepted": True,
        },
    )
    assert created.status_code == 201, created.get_data(as_text=True)
    registration_user = created.get_json()["user"]
    assert len(registration_user["tenant_id"]) == 8
    assert registration_user["tenant_id"].startswith("TD")
    assert registration_user["tenant_id"][2:].isdigit()
    assert registration_user["roles"] == ["owner"]

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(id=registration_user["id"]).one()
        assert account.tenant_id == registration_user["tenant_id"]
        assert account.roles == ["owner"]
        assert "manage:settings" in account.permissions

    _clean_user_email(email, registration_user["tenant_id"])


def _retired_partner_management_test_is_cross_tenant_scoped_and_requires_ready_accounts():
    email = f"partner-account-{uuid.uuid4().hex}@example.com"
    tenant_id = f"partner-tenant-{uuid.uuid4().hex[:12]}"
    user_id = f"partner-user-{uuid.uuid4().hex[:12]}"
    with SessionLocal() as session:
        session.add(UserAccount(
            id=user_id,
            tenant_id=tenant_id,
            username=email,
            email=email,
            roles=["admin"],
            permissions=[],
            attributes={"email_verified": True, "onboarding_completed": True},
            status="active",
        ))
        session.commit()

    platform_admin = User(
        user_id="partner-platform-admin",
        username="partner-platform-admin",
        tenant_id="platform-system",
        roles=["platform-admin"],
        permissions=["manage:all_tenants"],
    )
    with app.test_request_context(
        "/auth/onboarding/admin/partners",
        method="POST",
        headers={"Authorization": "Bearer test"},
        json={"tenant_id": tenant_id, "email": email.upper(), "display_name": "Referral Partner"},
    ):
        g.user = platform_admin
        response, status = onboarding_workflow_routes.create_onboarding_partner()
    assert status == 201
    partner_id = response.get_json()["partner"]["id"]

    with SessionLocal() as session:
        partner = session.query(OnboardingPartner).filter_by(id=partner_id).one()
        assert partner.tenant_id == tenant_id
        assert partner.user_id == user_id

    with app.test_request_context(
        "/auth/onboarding/admin/partners",
        method="GET",
        headers={"Authorization": "Bearer test"},
    ):
        g.user = platform_admin
        response, status = onboarding_workflow_routes.list_onboarding_partners()
    assert status == 200
    assert any(item["id"] == partner_id and item["tenant_id"] == tenant_id for item in response.get_json()["items"])

    with app.test_request_context(
        f"/auth/onboarding/admin/partners/{partner_id}",
        method="PATCH",
        headers={"Authorization": "Bearer test"},
        json={"status": "active"},
    ):
        g.user = platform_admin
        response, status = onboarding_workflow_routes.update_onboarding_partner(partner_id)
    assert status == 200
    assert response.get_json()["status"] == "active"

    partner_user = User(
        user_id=user_id,
        username=email,
        tenant_id=tenant_id,
        roles=["partner"],
        permissions=[],
    )
    with app.test_request_context(
        "/auth/onboarding/partner/referrals",
        method="POST",
        headers={"Authorization": "Bearer test"},
        json={},
    ):
        g.user = partner_user
        response, status = onboarding_workflow_routes.create_partner_referral()
    assert status == 201
    referral = response.get_json()
    assert referral["path"].startswith("/refer/")
    referral_id = referral["id"]
    referral_code = referral["code"]

    with app.test_request_context(f"/auth/onboarding/referrals/{referral_code}"):
        response, status = onboarding_workflow_routes.validate_partner_referral(referral_code)
    assert status == 200
    assert response.get_json()["partner_name"] == "Referral Partner"
    assert response.get_json()["source"] == "PARTNER_REFERRAL"

    with app.test_request_context(
        f"/auth/onboarding/partner/referrals/{referral_id}/revoke",
        method="POST",
        headers={"Authorization": "Bearer test"},
        json={},
    ):
        g.user = partner_user
        response, status = onboarding_workflow_routes.revoke_partner_referral(referral_id)
    assert status == 200
    assert response.get_json()["status"] == "revoked"
    with app.test_request_context(f"/auth/onboarding/referrals/{referral_code}"):
        _response, revoked_status = onboarding_workflow_routes.validate_partner_referral(referral_code)
    assert revoked_status == 404

    with app.test_request_context(
        "/auth/onboarding/admin/partners",
        method="POST",
        headers={"Authorization": "Bearer test"},
        json={"tenant_id": "another-tenant", "email": email, "display_name": "Wrong Tenant"},
    ):
        g.user = platform_admin
        _response, missing_status = onboarding_workflow_routes.create_onboarding_partner()
    assert missing_status == 404

    unready_email = f"unready-partner-{uuid.uuid4().hex}@example.com"
    unready_tenant = "default"
    with SessionLocal() as session:
        session.add(UserAccount(
            id=f"unready-user-{uuid.uuid4().hex[:12]}",
            tenant_id=unready_tenant,
            username=unready_email,
            email=unready_email,
            roles=["admin"],
            permissions=[],
            attributes={"email_verified": False, "onboarding_completed": False},
            status="active",
        ))
        session.commit()
    with app.test_request_context(
        "/auth/onboarding/admin/partners",
        method="POST",
        headers={"Authorization": "Bearer test"},
        json={"tenant_id": unready_tenant, "email": unready_email, "display_name": "Unready Partner"},
    ):
        g.user = platform_admin
        _response, not_ready_status = onboarding_workflow_routes.create_onboarding_partner()
    assert not_ready_status == 409

    tenant_admin = User(
        user_id="tenant-admin",
        username="tenant-admin",
        tenant_id=tenant_id,
        roles=["owner"],
        permissions=[],
    )
    with app.test_request_context(
        "/auth/onboarding/admin/partners",
        method="GET",
        headers={"Authorization": "Bearer test"},
    ):
        g.user = tenant_admin
        _response, denied_status = onboarding_workflow_routes.list_onboarding_partners()
    assert denied_status == 403

    with SessionLocal() as session:
        session.query(PartnerReferral).filter_by(partner_id=partner_id).delete(synchronize_session=False)
        session.query(OnboardingPartner).filter_by(id=partner_id).delete(synchronize_session=False)
        session.commit()
    _clean_user_email(email, tenant_id)
    _clean_user_email(unready_email, unready_tenant)


def test_onboarding_application_submission_is_persisted_and_tenant_isolated(client, monkeypatch):
    import importlib
    import json
    import r2_storage

    from pesaguard_backend_pipeline.data_protection import decrypt_value, encrypt_value
    onboarding_queue = importlib.import_module(
        "pesaguard.workers.onboarding.queue"
    )

    class FakeOnboardingR2Store:
        def __init__(self):
            self.objects = {}

        def put(self, object_key, content, content_type):
            self.objects[object_key] = content

        def get(self, object_key):
            return self.objects[object_key]

        def delete(self, object_key):
            self.objects.pop(object_key, None)

    monkeypatch.setenv("PESAGUARD_DOCUMENT_STORAGE", "r2")
    monkeypatch.setenv("PESAGUARD_PUBLIC_SITE_URL", "https://www.pesaguard.co.ke")
    monkeypatch.setenv("PESAGUARD_APP_URL", "https://app.pesaguard.co.ke")
    monkeypatch.setenv("PESAGUARD_ADMIN_APP_URL", "https://admin.pesaguard.co.ke")
    monkeypatch.setenv("CLOUDFLARE_R2_ACCOUNT_ID", "a" * 32)
    monkeypatch.setenv("CLOUDFLARE_R2_ACCESS_KEY_ID", "test-access")
    monkeypatch.setenv("CLOUDFLARE_R2_SECRET_ACCESS_KEY", "test-secret")
    monkeypatch.setenv("CLOUDFLARE_R2_BUCKET", "pesaguard-test")
    monkeypatch.setattr(r2_storage, "R2ObjectStore", FakeOnboardingR2Store)
    queue_result = {"status": "queued", "job_id": "job-onboarding-test"}
    monkeypatch.setattr(
        onboarding_queue,
        "enqueue_onboarding_submission",
        lambda *_args, **_kwargs: dict(queue_result),
    )
    agreement_configs = {
        "PESAGUARD_ONBOARDING_TERMS": ("2026-10-11", "https://www.pesaguard.co.ke/terms"),
        "PESAGUARD_ONBOARDING_PRIVACY": ("2026-10-11", "https://www.pesaguard.co.ke/privacy"),
    }
    for prefix, (version, url) in agreement_configs.items():
        monkeypatch.setenv(f"{prefix}_VERSION", version)
        monkeypatch.setenv(f"{prefix}_URL", url)
    monkeypatch.delenv("PESAGUARD_ONBOARDING_DPA_VERSION", raising=False)
    monkeypatch.delenv("PESAGUARD_ONBOARDING_DPA_URL", raising=False)
    monkeypatch.delenv("PESAGUARD_ONBOARDING_DOCUMENT_REQUIREMENTS", raising=False)

    email = f"application-{uuid.uuid4().hex}@example.com"
    username = f"application-{uuid.uuid4().hex[:12]}"
    registration = client.post(
        "/auth/register",
        json={
            "username": username,
            "email": email,
            "password": TEST_PASSWORD,
            "terms_accepted": True,
            "first_name": "Application",
            "last_name": "Owner",
            "display_name": "Application Owner",
            "phone": "+254700000011",
        },
    )
    assert registration.status_code == 201
    tenant_id = registration.get_json()["user"]["tenant_id"]
    verified = client.post(
        "/auth/verify-email",
        json={
            "email": email,
            "token": registration.get_json()["verification_token"],
            "tenant_id": tenant_id,
        },
    )
    assert verified.status_code == 200
    login = client.post(
        "/auth/login",
        json={"username": email, "password": TEST_PASSWORD, "tenant_id": tenant_id},
    )
    assert login.status_code == 200
    headers = {"Authorization": f"Bearer {login.get_json()['access_token']}"}
    published_agreements = [
        {"id": "terms_of_service", "version": "2026-10-11"},
        {"id": "privacy_policy", "version": "2026-10-11"},
    ]
    unavailable = client.post(
        "/auth/onboarding/submissions",
        headers={**headers, "Idempotency-Key": "missing-legal-12345678"},
        json={
            "organization_id": "organization-not-created",
            "agreements": published_agreements,
        },
    )
    assert unavailable.status_code == 404, unavailable.get_data(as_text=True)
    assert unavailable.get_json()["error"]["code"] == "workspace_not_found"

    organization_data = {
        "organization_name": "Application Organization",
        "organization_type": "SACCO",
        "registration_number": f"REG-{uuid.uuid4().hex[:10]}",
        "registration_status": "Yes",
        "registration_country": "Kenya",
        "registration_authority": "Business Registration Service",
        "tax_identifier": "A123456789B",
        "business_email": email,
        "contact_phone": "+254700000011",
        "industry": "Financial Services",
        "region": "Nairobi",
        "city": "Nairobi",
        "physical_address": "1 Sample Road",
        "workspace_name": "Application Workspace",
        "workspace_slug": f"application-{uuid.uuid4().hex[:8]}",
        "default_currency": "KES",
        "time_zone": "Africa/Nairobi",
    }
    saved = client.post(
        "/auth/onboarding/progress",
        headers=headers,
        json={"current_step": "organization", "data": organization_data},
    )
    assert saved.status_code == 200, saved.get_data(as_text=True)
    organization_id = saved.get_json()["organization_id"]
    verification_saved = client.post(
        "/auth/onboarding/progress",
        headers=headers,
        json={
            "current_step": "verification",
            "data": {"license_sector": "not_applicable", "submitter_is_director": True},
        },
    )
    assert verification_saved.status_code == 200, verification_saved.get_data(as_text=True)
    review_saved = client.post(
        "/auth/onboarding/progress",
        headers=headers,
        json={"current_step": "review", "data": {"terms_accepted": True}},
    )
    assert review_saved.status_code == 200, review_saved.get_data(as_text=True)

    pdf_content = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF"
    for document_type in (
        "certificate_of_incorporation",
        "beneficial_ownership_disclosure",
        "kra_pin_certificate",
        "authorized_signatory_id",
    ):
        uploaded = client.post(
            "/auth/onboarding/verification-documents",
            headers=headers,
            data={
                "document_type": document_type,
                "file": (BytesIO(pdf_content), f"{document_type}.pdf", "application/pdf"),
            },
        )
        assert uploaded.status_code == 201, uploaded.get_data(as_text=True)

    with SessionLocal() as session:
        uploaded_emails = session.query(CommunicationNotification).filter_by(
            tenant_id=tenant_id,
            recipient=email.lower(),
            template_id="email.catalog.document_uploaded_confirmation",
        ).all()
        assert len(uploaded_emails) == 4
        assert all(notification.recipient == email.lower() for notification in uploaded_emails)

    platform_admin = User(
        user_id=f"onboarding-platform-admin-{uuid.uuid4().hex[:8]}",
        username="onboarding-platform-admin",
        tenant_id="platform-system",
        roles=["platform-admin"],
        permissions=["manage:all_tenants"],
    )
    provisioning_admin_email = (
        f"provisioning-admin-{uuid.uuid4().hex[:8]}@example.com"
    )
    with SessionLocal() as session:
        session.add(UserAccount(
            id=platform_admin.user_id,
            tenant_id="platform-system",
            username="Onboarding Operations Admin",
            email=provisioning_admin_email,
            roles=["platform-admin"],
            permissions=["manage:all_tenants"],
            attributes={"email_verified": True},
            status="active",
        ))
        session.commit()

    user_id = login.get_json()["user"]["id"]
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).one()
        account.attributes = {
            **(account.attributes or {}),
            "onboarding_method": "SELF_SERVICE",
            "organization_verification": {"status": "review_required", "policy_version": "test-policy"},
        }
        session.commit()

    def review_self_service_version():
        response = client.get(f"/auth/onboarding/review/{organization_id}", headers=headers)
        assert response.status_code == 200, response.get_data(as_text=True)
        payload = response.get_json()
        assert payload["onboarding_method"] == "SELF_SERVICE"
        assert payload["can_submit"] is True
        return payload["application_version"]

    old_snapshot = review_self_service_version()
    # Syncing the legacy checkbox is not a change to the reviewed application
    # or the accepted agreement versions sent by final submission.
    checkbox_save = client.post(
        "/auth/onboarding/progress", headers=headers,
        json={"current_step": "review", "data": {"terms_accepted": False}},
    )
    assert checkbox_save.status_code == 200
    assert review_self_service_version() == old_snapshot

    changed = client.post(
        "/auth/onboarding/progress", headers=headers,
        json={"current_step": "organization", "data": {"physical_address": "2 Sample Road"}},
    )
    assert changed.status_code == 200, changed.get_data(as_text=True)
    assert review_self_service_version() != old_snapshot
    for index, (version, error_code) in enumerate((
        (None, "applicant_confirmation_required"),
        (old_snapshot, "application_changed_since_confirmation"),
    )):
        payload = {"organization_id": organization_id, "agreements": published_agreements}
        if version is not None:
            payload["confirmed_application_version"] = version
        rejection = client.post(
            "/auth/onboarding/submissions",
            headers={**headers, "Idempotency-Key": f"self-service-review-stale-{index}"},
            json=payload,
        )
        assert rejection.status_code == 409, rejection.get_data(as_text=True)
        assert rejection.get_json()["error"]["code"] == error_code
    with SessionLocal() as session:
        assert session.query(OnboardingSubmission).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
        ).count() == 0

    review_state = client.post(
        "/auth/onboarding/progress", headers=headers,
        json={"current_step": "review", "data": {"terms_accepted": True}},
    )
    assert review_state.status_code == 200

    assisted_case_id = f"assist-application-{uuid.uuid4().hex[:12]}"
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).one()
        attributes = dict(account.attributes or {})
        attributes.update({
            "assisted_case_id": assisted_case_id,
            "onboarding_method": "ASSISTED",
        })
        attributes["organization_verification"] = {
            "status": "review_required",
            "policy_version": "test-policy",
        }
        account.attributes = attributes
        organization = session.query(Organization).filter_by(
            id=organization_id,
            tenant_id=tenant_id,
        ).one()
        organization.onboarding_method = "ASSISTED"
        session.add(AssistedOnboardingCase(
            id=assisted_case_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
            assigned_to_user_id="application-operations-actor",
            created_by_user_id="application-operations-actor",
            status="awaiting_administrator",
            encrypted_details=encrypt_value(json.dumps({
                "organization_name": organization_data["organization_name"],
                "administrator_email": email,
            })),
            created_at=datetime.now(UTC),
            updated_at=datetime.now(UTC),
        ))
        session.commit()

    operations_user = User(
        user_id="application-operations-actor",
        username="application-operations-actor",
        tenant_id=tenant_id,
        roles=["platform-admin"],
        permissions=["manage:all_tenants"],
    )
    with monkeypatch.context() as operations_auth:
        operations_auth.setattr(
            AuthRBAC,
            "verify_token",
            classmethod(lambda _cls, _token: operations_user),
        )
        operations_auth.setattr(
            AuthRBAC,
            "check_permission",
            classmethod(lambda _cls, principal, permission: permission in principal.permissions),
        )
        unauthorized_assisted_document = client.post(
            f"/auth/onboarding/admin/assisted-cases/{assisted_case_id}/documents",
            headers={"Authorization": "Bearer assisted-application-operations"},
            data={
                "document_type": "authorized_signatory_id",
                "file": (
                    BytesIO(pdf_content),
                    "unauthorized-signatory-id.pdf",
                    "application/pdf",
                ),
            },
        )
        assert unauthorized_assisted_document.status_code == 403
        assert unauthorized_assisted_document.get_json()["error"]["code"] == "document_assistance_not_authorized"
    consent = client.post(
        "/auth/onboarding/representative-document-assistance",
        headers=headers,
        json={"authorized": True},
    )
    assert consent.status_code == 200, consent.get_data(as_text=True)
    assert consent.get_json()["authorized"] is True
    with monkeypatch.context() as operations_auth:
        operations_auth.setattr(
            AuthRBAC,
            "verify_token",
            classmethod(lambda _cls, _token: operations_user),
        )
        operations_auth.setattr(
            AuthRBAC,
            "check_permission",
            classmethod(lambda _cls, principal, permission: permission in principal.permissions),
        )
        assisted_document = client.post(
            f"/auth/onboarding/admin/assisted-cases/{assisted_case_id}/documents",
            headers={"Authorization": "Bearer assisted-application-operations"},
            data={
                "document_type": "authorized_signatory_id",
                "file": (
                    BytesIO(pdf_content),
                    "assisted-signatory-id.pdf",
                    "application/pdf",
                ),
            },
        )
        assert assisted_document.status_code == 201, assisted_document.get_data(as_text=True)
    assisted_document_id = assisted_document.get_json()["document"]["id"]
    with SessionLocal() as session:
        uploaded_document = session.query(OnboardingEvidenceDocument).filter_by(
            id=assisted_document_id,
            tenant_id=tenant_id,
        ).one()
        assert uploaded_document.verification_status == "UPLOADED"
    revoked = client.post(
        "/auth/onboarding/representative-document-assistance",
        headers={**headers, "Idempotency-Key": "revoke-document-assistance-12345"},
        json={"authorized": False},
    )
    assert revoked.status_code == 200
    assert revoked.get_json()["authorized"] is False
    with monkeypatch.context() as revoked_document_auth:
        revoked_document_auth.setattr(
            AuthRBAC,
            "verify_token",
            classmethod(lambda _cls, _token: operations_user),
        )
        revoked_document_auth.setattr(
            AuthRBAC,
            "check_permission",
            classmethod(lambda _cls, principal, permission: permission in principal.permissions),
        )
        unavailable_documents = client.get(
            f"/auth/onboarding/admin/assisted-cases/{assisted_case_id}/documents",
            headers={"Authorization": "Bearer assisted-application-operations"},
        )
        assert unavailable_documents.status_code == 403
        assert unavailable_documents.get_json()["error"]["code"] == "document_assistance_not_authorized"

    agreements = published_agreements
    with monkeypatch.context() as invalid_requirements:
        invalid_requirements.setenv("PESAGUARD_ONBOARDING_DOCUMENT_REQUIREMENTS", "{invalid")
        unavailable_review = client.get(
            f"/auth/onboarding/review/{organization_id}",
            headers=headers,
        )
        assert unavailable_review.status_code == 503
        assert unavailable_review.get_json()["error"]["code"] == "document_requirements_unavailable"
    review = client.get(
        f"/auth/onboarding/review/{organization_id}",
        headers=headers,
    )
    assert review.status_code == 200, review.get_data(as_text=True)
    assert review.get_json()["can_submit"] is True
    application_version = review.get_json()["application_version"]
    assert len(application_version) == 64
    assert review.get_json()["onboarding_method"] == "ASSISTED"
    assert review.get_json()["mpesa"]["selected"] is False
    assert all(
        agreement["available"]
        for agreement in review.get_json()["agreements"]
        if agreement["required"]
    )
    dpa = next(
        agreement
        for agreement in review.get_json()["agreements"]
        if agreement["id"] == "data_processing_agreement"
    )
    assert dpa["available"] is False
    assert dpa["required"] is False
    assert "consumer_secret" not in review.get_data(as_text=True).lower()

    unconfirmed_submission = client.post(
        "/auth/onboarding/submissions",
        headers={**headers, "Idempotency-Key": "application-unconfirmed-12345"},
        json={"organization_id": organization_id, "agreements": agreements},
    )
    assert unconfirmed_submission.status_code == 409
    assert unconfirmed_submission.get_json()["error"]["code"] == "applicant_confirmation_required"
    stale_confirmation = client.post(
        "/auth/onboarding/submissions",
        headers={**headers, "Idempotency-Key": "application-stale-12345678"},
        json={
            "organization_id": organization_id,
            "agreements": agreements,
            "confirmed_application_version": "0" * 64,
        },
    )
    assert stale_confirmation.status_code == 409
    assert stale_confirmation.get_json()["error"]["code"] == "application_changed_since_confirmation"

    queue_result.update({"status": "failed"})
    failed_queue = client.post(
        "/auth/onboarding/submissions",
        headers={**headers, "Idempotency-Key": "application-failure-12345678"},
        json={
            "organization_id": organization_id,
            "agreements": agreements,
            "confirmed_application_version": application_version,
        },
    )
    assert failed_queue.status_code == 503
    with SessionLocal() as session:
        failed_submission = session.query(OnboardingSubmission).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
        ).one()
        assert failed_submission.status == "queue_failed"
        failed_account = session.query(UserAccount).filter_by(
            id=user_id,
            tenant_id=tenant_id,
        ).one()
        failed_attributes = dict(failed_account.attributes or {})
        assert failed_attributes.get("onboarding_completed") is False
        assert failed_attributes.get("onboarding_current_step") == "review"
        assert failed_attributes["onboarding_activation"]["status"] == "DRAFT"
        assert failed_attributes["onboarding_completion"]["status"] == "QUEUE_FAILED"
        failed_organization = session.query(Organization).filter_by(
            id=organization_id,
            tenant_id=tenant_id,
        ).one()
        assert failed_organization.status == "draft"
        assert failed_organization.settings["onboarding_state"]["current_step"] == "review"
        assert failed_organization.settings.get("activation") is None

    queue_result.update({"status": "queued"})
    submission = client.post(
        "/auth/onboarding/submissions",
        headers={**headers, "Idempotency-Key": "application-submit-12345678"},
        json={
            "organization_id": organization_id,
            "agreements": agreements,
            "confirmed_application_version": application_version,
        },
    )
    assert submission.status_code == 202, submission.get_data(as_text=True)
    reference = submission.get_json()["application_reference"]

    with SessionLocal() as session:
        submitted_account = session.query(UserAccount).filter_by(
            id=user_id,
            tenant_id=tenant_id,
        ).one()
        assert dict(submitted_account.attributes or {}).get("onboarding_completed") is True
        submitted_organization = session.query(Organization).filter_by(
            id=organization_id,
            tenant_id=tenant_id,
        ).one()
        assert submitted_organization.status == "pending_verification"
        assert submitted_organization.settings["activation"]["status"] == "PENDING_VERIFICATION"
        persisted_submission = session.query(OnboardingSubmission).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
            application_reference=reference,
        ).one()
        assert persisted_submission.integration_status == "SKIPPED"
        admin_notification = (
            session.query(CommunicationNotification)
            .filter_by(
                recipient=provisioning_admin_email.lower(),
                template_id="email.catalog.organization_awaiting_approval",
            )
            .filter(CommunicationNotification.message.contains(reference))
            .order_by(CommunicationNotification.created_at.desc())
            .first()
        )
        assert admin_notification is not None
        assert reference in admin_notification.message
        assert "Application Organization" in admin_notification.message
        assert "Application Organization" in admin_notification.metadata_json["html"]
        assert "Review application" in admin_notification.metadata_json["html"]

    status = client.get("/auth/onboarding", headers=headers)
    assert status.status_code == 200
    status_body = status.get_json()
    assert status_body["onboarding_required"] is False
    assert status_body["current_step"] == "complete"
    assert status_body["activation_status"] == "PENDING_VERIFICATION"
    assert status_body["completion_percentage"] == 100
    assert status_body["application"]["reference"] == reference
    assert status_body["application"]["status"] == "SUBMITTED"
    assert status_body["application"]["legacy_status"] == "submitted"
    assert status_body["application"]["organization_verification_status"] == "SUBMITTED"

    with SessionLocal() as session:
        persisted = session.query(OnboardingSubmission).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
            application_reference=reference,
        ).one()
        acceptances = session.query(OnboardingAgreementAcceptance).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
            submission_id=persisted.id,
        ).all()
        assert persisted.status == "submitted"
        assert {acceptance.agreement_id for acceptance in acceptances} == {
            "terms_of_service",
            "privacy_policy",
        }
        confirmation_event = session.query(OnboardingTimelineEvent).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
            submission_id=persisted.id,
            event_type="applicant_application_confirmed",
        ).order_by(OnboardingTimelineEvent.created_at.desc()).first()
        assert confirmation_event is not None
        assert confirmation_event.actor_user_id == user_id
        assert confirmation_event.details["application_version"] == application_version
        latest_revision = session.query(OnboardingSubmissionRevision).filter_by(
            tenant_id=tenant_id,
            submission_id=persisted.id,
        ).order_by(OnboardingSubmissionRevision.revision_number.desc()).first()
        revision_snapshot = decrypt_value(latest_revision.encrypted_snapshot)
        assert revision_snapshot["applicant_confirmation"]["applicant_user_id"] == user_id
        assert revision_snapshot["applicant_confirmation"]["application_version"] == application_version
        submission_id = persisted.id

    import api_core_jobs
    import reconciliation_job

    monkeypatch.setattr(reconciliation_job, "AuditSession", SessionLocal)
    worker_result = api_core_jobs.process_onboarding_submission(
        tenant_id,
        organization_id,
        submission_id,
    )
    assert worker_result["status"] == "revision_managed"
    submitted_status = client.get("/auth/onboarding", headers=headers).get_json()
    assert submitted_status["application"]["status"] == "SUBMITTED"
    assert submitted_status["application"]["legacy_status"] == "submitted"
    assert submitted_status["activation_status"] == "PENDING_VERIFICATION"
    with SessionLocal() as session:
        session.add(OnboardingTimelineEvent(
            id=f"onboard_internal_{uuid.uuid4().hex[:16]}",
            tenant_id=tenant_id,
            organization_id=organization_id,
            submission_id=submission_id,
            event_type="internal_review_note",
            visibility="internal",
            details={"reason": "Do not expose internal review notes."},
            idempotency_key=f"internal-review-note:{submission_id}",
            created_at=datetime.now(UTC),
        ))
        session.commit()
    application_detail = client.get(
        f"/auth/onboarding/submission/{reference}",
        headers=headers,
    )
    assert application_detail.status_code == 200
    application_timeline = application_detail.get_json()["timeline"]
    application_event_types = [event["event_type"] for event in application_timeline]
    assert "applicant_application_confirmed" in application_event_types
    assert "application_submitted" in application_event_types
    assert "internal_review_note" not in application_detail.get_data(as_text=True)
    assert "Do not expose internal review notes." not in application_detail.get_data(as_text=True)

    with SessionLocal() as session:
        upload_notifications = session.query(CommunicationNotification).filter_by(
            tenant_id=tenant_id,
            recipient=email.lower(),
            template_id="email.catalog.document_uploaded_confirmation",
        ).all()
        assert len(upload_notifications) == 5
        assert all(notification.status == "queued" for notification in upload_notifications)
        notification = session.query(CommunicationNotification).filter_by(
            tenant_id=tenant_id,
            correlation_id=reference,
            template_id="email.catalog.organization_application_submitted",
        ).one()
        assert notification.status == "queued"
        assert "Application Organization" in notification.metadata_json["html"]
        assert "Hello Application," in notification.metadata_json["html"]
        assert "Your organization’s onboarding has been successfully completed" in notification.message
        assert "Application Details" in notification.message
        assert "Submission Date:" in notification.message
        assert "Status: Submission received" in notification.message
        assert reference in notification.metadata_json["html"]
        assert "View application" in notification.metadata_json["html"]
        assert "https://app.pesaguard.co.ke/applications/submitted" in notification.metadata_json["html"]
        assert 'href="mailto:support@pesaguard.co.ke"' in notification.metadata_json["html"]
        assert 'href="https://www.pesaguard.co.ke/"' in notification.metadata_json["html"]
        assert "consumer_secret" not in notification.metadata_json["html"]
        email_notification_id = notification.id

    replay_result = api_core_jobs.process_onboarding_submission(
        tenant_id,
        organization_id,
        submission_id,
    )
    assert replay_result["status"] == "revision_managed"
    with SessionLocal() as session:
        assert session.query(CommunicationNotification).filter_by(
            tenant_id=tenant_id,
            template_id="email.catalog.organization_application_submitted",
        ).count() == 1

    from communications.core.exceptions import TransientCommunicationError
    from communications.core.interfaces import ProviderMessage
    from communications.webhooks import process_resend_delivery_event
    from communications.worker import process_outbox_once

    class FailingEmailProvider:
        def send(self, _request):
            raise TransientCommunicationError(
                "transactional email delivery failed",
                code="PROVIDER_UNAVAILABLE",
            )

    with SessionLocal() as session:
        processed = process_outbox_once(
            session,
            provider_factory=FailingEmailProvider,
            publish_events=False,
        )
        assert processed >= 1
        notification = session.query(CommunicationNotification).filter_by(
            id=email_notification_id,
        ).one()
        assert notification.status == "retrying"
        persisted = session.query(OnboardingSubmission).filter_by(id=submission_id).one()
        assert persisted.status == "submitted"
        outbox = session.query(CommunicationOutboxEntry).filter_by(
            notification_id=email_notification_id,
        ).one()
        outbox.available_at = datetime.now(UTC) - timedelta(seconds=1)
        session.commit()

    class AcceptedEmailProvider:
        def send(self, _request):
            return ProviderMessage(
                provider="resend",
                provider_message_id="resend-application-test",
                status="accepted",
            )

    with SessionLocal() as session:
        assert process_outbox_once(
            session,
            provider_factory=AcceptedEmailProvider,
            publish_events=False,
        ) == 1
        notification = session.query(CommunicationNotification).filter_by(
            id=email_notification_id,
        ).one()
        assert notification.status == "accepted"
        assert notification.provider == "resend"
        webhook_result = process_resend_delivery_event(
            session,
            provider_event_id="evt-application-delivered",
            event_type="email.delivered",
            payload={"data": {"email_id": "resend-application-test"}},
            raw_body=b'{"type":"email.delivered","data":{"email_id":"resend-application-test"}}',
        )
        assert webhook_result["delivery_status"] == "delivered"
        persisted = session.query(OnboardingSubmission).filter_by(id=submission_id).one()
        assert persisted.status == "submitted"
        session.commit()

    with SessionLocal() as session:
        persisted = session.query(OnboardingSubmission).filter_by(id=submission_id).one()
        workflow = session.query(OrganizationApproval).filter_by(
            id=persisted.activation_workflow_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
        ).one()
        persisted.status = "needs_information"
        workflow.status = "needs_information"
        workflow.reason = "Please provide an updated organization contact number."
        session.commit()

    needs_information = client.get("/auth/onboarding", headers=headers)
    assert needs_information.status_code == 200
    assert needs_information.get_json()["application"]["review_message"] == (
        "Please provide an updated organization contact number."
    )
    saved_correction = client.post(
        "/auth/onboarding/progress",
        headers=headers,
        json={
            "current_step": "organization",
            "data": {"contact_phone": "+254700000019"},
        },
    )
    assert saved_correction.status_code == 200, saved_correction.get_data(as_text=True)
    assert saved_correction.get_json()["onboarding_required"] is False
    updated_review = client.get(
        f"/auth/onboarding/review/{organization_id}",
        headers=headers,
    )
    assert updated_review.status_code == 200
    updated_application_version = updated_review.get_json()["application_version"]
    assert updated_application_version != application_version
    stale_resubmission = client.post(
        "/auth/onboarding/submissions",
        headers={**headers, "Idempotency-Key": "application-stale-resubmit-1234"},
        json={
            "organization_id": organization_id,
            "agreements": agreements,
            "confirmed_application_version": application_version,
        },
    )
    assert stale_resubmission.status_code == 409
    assert stale_resubmission.get_json()["error"]["code"] == "application_changed_since_confirmation"
    queue_result.update({"status": "failed"})
    failed_resubmission = client.post(
        "/auth/onboarding/submissions",
        headers={**headers, "Idempotency-Key": "application-resubmit-failed-1234"},
        json={
            "organization_id": organization_id,
            "agreements": agreements,
            "confirmed_application_version": updated_application_version,
        },
    )
    assert failed_resubmission.status_code == 503
    with SessionLocal() as session:
        failed_resubmitted_application = session.query(OnboardingSubmission).filter_by(
            id=submission_id,
            tenant_id=tenant_id,
        ).one()
        assert failed_resubmitted_application.status == "queue_failed"
        assert failed_resubmitted_application.metadata_json["queue_failure_from_action_required"] is True
        account = session.query(UserAccount).filter_by(
            id=user_id,
            tenant_id=tenant_id,
        ).one()
        assert account.attributes["onboarding_completed"] is True
        assert account.attributes["onboarding_current_step"] == "complete"
        assert account.attributes["onboarding_activation"]["status"] == "PENDING_VERIFICATION"
        assert account.attributes["onboarding_completion"]["completed_at"]
        organization = session.query(Organization).filter_by(
            id=organization_id,
            tenant_id=tenant_id,
        ).one()
        assert organization.status == "draft"
        assert organization.settings["activation"]["status"] == "PENDING_VERIFICATION"

    queue_result.update({"status": "queued"})
    resubmitted = client.post(
        "/auth/onboarding/submissions",
        headers={**headers, "Idempotency-Key": "application-resubmit-12345678"},
        json={
            "organization_id": organization_id,
            "agreements": agreements,
            "confirmed_application_version": updated_application_version,
        },
    )
    assert resubmitted.status_code == 202, resubmitted.get_data(as_text=True)
    duplicate_resubmission = client.post(
        "/auth/onboarding/submissions",
        headers={**headers, "Idempotency-Key": "application-resubmit-12345678"},
        json={
            "organization_id": organization_id,
            "agreements": agreements,
            "confirmed_application_version": updated_application_version,
        },
    )
    assert duplicate_resubmission.status_code == 200
    with SessionLocal() as session:
        persisted = session.query(OnboardingSubmission).filter_by(id=submission_id).one()
        assert persisted.status == "submitted"
        assert persisted.submitted_at is not None

    resubmission_result = api_core_jobs.process_onboarding_submission(
        tenant_id,
        organization_id,
        submission_id,
    )
    assert resubmission_result["status"] == "revision_managed"
    with SessionLocal() as session:
        persisted = session.query(OnboardingSubmission).filter_by(id=submission_id).one()
        assert persisted.onboarding_method == "ASSISTED"
        assert persisted.assisted_case_id == assisted_case_id
        revisions = session.query(OnboardingSubmissionRevision).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
            submission_id=submission_id,
        ).order_by(OnboardingSubmissionRevision.revision_number.asc()).all()
        assert [revision.revision_number for revision in revisions] == [1, 2, 3, 4]
        assert [revision.status for revision in revisions] == [
            "QUEUE_FAILED",
            "SUBMITTED",
            "QUEUE_FAILED",
            "SUBMITTED",
        ]
        snapshots = [decrypt_value(revision.encrypted_snapshot) for revision in revisions]
        assert snapshots[1]["onboarding_data"]["contact_phone"] == "+254700000011"
        assert snapshots[2]["onboarding_data"]["contact_phone"] == "+254700000019"
        assert snapshots[3]["onboarding_data"]["contact_phone"] == "+254700000019"
        accepted_agreements = {item["id"]: item["version"] for item in agreements}
        assert all(item["agreements"] == accepted_agreements for item in snapshots)
        assert all(item["documents"] for item in snapshots)
        assert any(
            document["id"] == assisted_document_id
            and document["document_type"] == "authorized_signatory_id"
            for document in snapshots[1]["documents"]
        )
    resubmitted_detail = client.get(
        f"/auth/onboarding/submission/{reference}",
        headers=headers,
    )
    resubmitted_event_types = [
        event["event_type"] for event in resubmitted_detail.get_json()["timeline"]
    ]
    assert resubmitted_event_types.count("applicant_application_confirmed") == 4
    assert "application_submitted" in resubmitted_event_types
    assert "application_resubmitted" in resubmitted_event_types
    with SessionLocal() as session:
        notifications = session.query(CommunicationNotification).filter_by(
            tenant_id=tenant_id,
            correlation_id=reference,
            template_id="email.catalog.organization_application_submitted",
        ).order_by(CommunicationNotification.created_at.asc()).all()
        assert len(notifications) == 2
        assert notifications[0].idempotency_key != notifications[1].idempotency_key
        assert all(
            notification.metadata_json["catalog_key"] == "organization_application_submitted"
            for notification in notifications
        )

    with app.test_request_context(
        f"/auth/onboarding/admin/organizations/{organization_id}/provisioning",
        method="GET",
        headers={"Authorization": "Bearer test"},
    ):
        g.user = platform_admin
        provisioning_status, status_code = onboarding_workflow_routes.onboarding_provisioning_status(organization_id)
    assert status_code == 200
    assert provisioning_status.get_json()["application_status"] == "SUBMITTED"

    with SessionLocal() as session:
        persisted = session.query(OnboardingSubmission).filter_by(id=submission_id).one()
        persisted.application_status = "APPROVED"
        persisted.status = "approved"
        session.commit()
    activate_workspace = onboarding_workflow_routes._activate_workspace
    monkeypatch.setattr(onboarding_workflow_routes, "_activate_workspace", lambda *_args: False)
    with app.test_request_context(
        f"/auth/onboarding/admin/organizations/{organization_id}/provisioning/retry",
        method="POST",
        headers={"Authorization": "Bearer test"},
    ):
        g.user = platform_admin
        failed_retry, status_code = onboarding_workflow_routes.retry_onboarding_provisioning(organization_id)
    assert status_code == 202
    assert failed_retry.get_json()["status"] == "queued"
    assert onboarding_workflow_routes.process_queued_onboarding_provisioning(
        SessionLocal,
        now=datetime.now(UTC),
    ) == {"claimed": 1, "completed": 0, "failed": 1}
    with SessionLocal() as session:
        failed_retry_submission = session.query(OnboardingSubmission).filter_by(
            id=submission_id,
        ).one()
        assert failed_retry_submission.provisioning_status == "PROVISIONING_FAILED"
    with SessionLocal() as session:
        failed_job = session.query(OnboardingProvisioningJob).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
        ).one()
        failure_notice = session.query(CommunicationNotification).filter_by(
            template_id="email.catalog.organization_provisioning_failed",
            recipient=provisioning_admin_email,
            correlation_id=(
                f"{failed_job.id}-cycle-{failed_job.cycle_number}-failed"
            ),
        ).one()
        failed_organization = session.query(Organization).filter_by(
            id=organization_id,
            tenant_id=tenant_id,
        ).one()
        assert failure_notice.tenant_id == "platform-system"
        assert failed_organization.name in failure_notice.message
        assert organization_id in failure_notice.message
        assert reference in failure_notice.message
        assert "workspace_activation_preconditions" in failure_notice.message
        assert "Workspace activation requirements are unmet." in failure_notice.message
        assert "activation_requirements_pending" not in failure_notice.message
        assert (
            f"https://admin.pesaguard.co.ke/onboarding?reference={reference}"
            in failure_notice.message
        )
        assert session.query(CommunicationOutboxEntry).filter_by(
            notification_id=failure_notice.id,
        ).count() == 1

    with SessionLocal() as session:
        persisted = session.query(OnboardingSubmission).filter_by(id=submission_id).one()
        persisted.organization_verification_status = "VERIFIED"
        owner = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).one()
        attributes = dict(owner.attributes or {})
        attributes["organization_verification"] = {"status": "verified"}
        attributes["email_verified"] = True
        owner.email = ""
        owner.attributes = attributes
        organization = session.query(Organization).filter_by(
            id=organization_id,
            tenant_id=tenant_id,
        ).one()
        organization.owner_user_id = owner.id
        session.commit()
    with app.test_request_context(
        f"/auth/onboarding/admin/organizations/{organization_id}/provisioning/retry",
        method="POST",
        headers={"Authorization": "Bearer test"},
    ):
        g.user = platform_admin
        missing_email_retry, status_code = onboarding_workflow_routes.retry_onboarding_provisioning(organization_id)
    assert status_code == 202
    assert missing_email_retry.get_json()["status"] == "queued"
    assert onboarding_workflow_routes.process_queued_onboarding_provisioning(
        SessionLocal,
        now=datetime.now(UTC),
    ) == {"claimed": 1, "completed": 0, "failed": 1}
    with app.test_request_context(
        f"/auth/onboarding/admin/organizations/{organization_id}/provisioning",
        method="GET",
        headers={"Authorization": "Bearer test"},
    ):
        g.user = platform_admin
        missing_email_status, status_code = onboarding_workflow_routes.onboarding_provisioning_status(organization_id)
    assert status_code == 200
    assert missing_email_status.get_json()["activation_email"]["reason"] == "owner_email_missing"
    with SessionLocal() as session:
        owner = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).one()
        owner.email = email
        owner.attributes = {**(owner.attributes or {}), "email_verified": False}
        session.commit()
    with app.test_request_context(
        f"/auth/onboarding/admin/organizations/{organization_id}/provisioning/retry",
        method="POST",
        headers={"Authorization": "Bearer test"},
    ):
        g.user = platform_admin
        unverified_retry, status_code = onboarding_workflow_routes.retry_onboarding_provisioning(organization_id)
    assert status_code == 202
    assert unverified_retry.get_json()["status"] == "queued"
    assert onboarding_workflow_routes.process_queued_onboarding_provisioning(
        SessionLocal,
        now=datetime.now(UTC),
    ) == {"claimed": 1, "completed": 0, "failed": 1}
    with app.test_request_context(
        f"/auth/onboarding/admin/organizations/{organization_id}/provisioning",
        method="GET",
        headers={"Authorization": "Bearer test"},
    ):
        g.user = platform_admin
        email_block_status, status_code = onboarding_workflow_routes.onboarding_provisioning_status(organization_id)
    assert status_code == 200
    assert email_block_status.get_json()["activation_email"]["reason"] == "owner_email_not_verified"
    with SessionLocal() as session:
        organization = session.query(Organization).filter_by(
            id=organization_id,
            tenant_id=tenant_id,
        ).one()
        assert organization.status == "pending_verification"
        assert (
            session.query(CommunicationNotification)
            .filter_by(
                tenant_id=tenant_id,
                template_id="email.catalog.organization_provisioned_successfully",
            )
            .one_or_none()
            is None
        )
        owner = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).one()
        owner.attributes = {**(owner.attributes or {}), "email_verified": True}
        session.commit()
    monkeypatch.setattr(onboarding_workflow_routes, "_activate_workspace", activate_workspace)
    with app.test_request_context(
        f"/auth/onboarding/admin/organizations/{organization_id}/provisioning/retry",
        method="POST",
        headers={"Authorization": "Bearer test"},
    ):
        g.user = platform_admin
        provisioning_retry, status_code = onboarding_workflow_routes.retry_onboarding_provisioning(organization_id)
    assert status_code == 202
    assert provisioning_retry.get_json()["status"] == "queued"
    assert onboarding_workflow_routes.process_queued_onboarding_provisioning(
        SessionLocal,
        now=datetime.now(UTC),
    ) == {"claimed": 1, "completed": 1, "failed": 0}
    with SessionLocal() as session:
        activated_retry_submission = session.query(OnboardingSubmission).filter_by(
            id=submission_id,
        ).one()
        assert activated_retry_submission.application_status == "ACTIVE"
        assert activated_retry_submission.provisioning_status == "ACTIVE"
    with SessionLocal() as session:
        job = session.query(OnboardingProvisioningJob).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
        ).one()
        assert job.cycle_number == 4
        assert job.attempt_count == 1
        assert job.status == "completed"
        steps = session.query(OnboardingProvisioningStep).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
            job_id=job.id,
            attempt_number=4,
        ).order_by(OnboardingProvisioningStep.step_order.asc()).all()
        assert [step.step_key for step in steps] == [
            "organization_validation",
            "administrator_membership",
            "tenant_defaults",
            "tenant_activation",
            "activation_notification",
            "provisioning_completion",
        ]
        assert all(step.status == "completed" for step in steps)
        assert all(step.step_order > 0 for step in steps)
        activation_email = (
            session.query(CommunicationNotification)
            .filter_by(
                tenant_id=tenant_id,
                template_id="email.catalog.organization_provisioned_successfully",
            )
            .one()
        )
        assert activation_email.channel == "email"
        assert activation_email.recipient == email.lower()
        assert activation_email.idempotency_key == f"workspace-activated/{user_id}/{organization_id}"
        assert activation_email.metadata_json["catalog_key"] == "organization_provisioned_successfully"
        assert activation_email.metadata_json["event_reference"] == organization_id
        assert 'data-pesaguard-email-design="PG-E26"' in activation_email.metadata_json["html"]
        assert "Review integration settings" in activation_email.metadata_json["text"]
        assert activation_email.status == "queued"
        outbox_entry = (
            session.query(CommunicationOutboxEntry)
            .filter_by(
                notification_id=activation_email.id,
            )
            .one()
        )
        assert outbox_entry.status == "pending"
        outbox_entry.status = "dead_letter"
        activation_email.status = "dead_letter"
        activation_email.failure_code = "PROVIDER_UNAVAILABLE"
        activation_email.failure_reason = "Do not expose provider details."
        session.commit()

    with app.test_request_context(
        f"/auth/onboarding/admin/organizations/{organization_id}/provisioning",
        method="GET",
        headers={"Authorization": "Bearer test"},
    ):
        g.user = platform_admin
        provisioning_status, status_code = onboarding_workflow_routes.onboarding_provisioning_status(organization_id)
    assert status_code == 200
    email_status = provisioning_status.get_json()["activation_email"]
    assert email_status == {
        "status": "dead_letter",
        "outbox_status": "dead_letter",
        "attempt_count": 0,
        "max_attempts": 5,
        "failure_code": "PROVIDER_UNAVAILABLE",
        "reason": None,
        "retryable": True,
    }
    assert "owner@example.com" not in provisioning_status.get_data(as_text=True)
    assert "Do not expose provider details." not in provisioning_status.get_data(as_text=True)

    with SessionLocal() as session:
        organization = session.query(Organization).filter_by(
            id=organization_id,
            tenant_id=tenant_id,
        ).one()
        organization.status = "pending_verification"
        session.commit()
    with app.test_request_context(
        f"/auth/onboarding/admin/organizations/{organization_id}/provisioning",
        method="GET",
        headers={"Authorization": "Bearer test"},
    ):
        g.user = platform_admin
        inactive_provisioning_status, status_code = onboarding_workflow_routes.onboarding_provisioning_status(organization_id)
    assert status_code == 200
    assert inactive_provisioning_status.get_json()["activation_email"]["retryable"] is False
    with SessionLocal() as session:
        organization = session.query(Organization).filter_by(
            id=organization_id,
            tenant_id=tenant_id,
        ).one()
        organization.status = "active"
        session.commit()

    with app.test_request_context(
        f"/auth/onboarding/admin/organizations/{organization_id}/activation-email/retry",
        method="POST",
        headers={"Authorization": "Bearer test"},
    ):
        g.user = User("tenant-user", "tenant-user", tenant_id, ["owner"], ["read:communications"])
        denied_retry, status_code = onboarding_workflow_routes.retry_workspace_activation_email(organization_id)
    assert status_code == 403
    assert denied_retry.get_json()["error"] == "insufficient_scope"

    with app.test_request_context(
        f"/auth/onboarding/admin/organizations/{organization_id}/activation-email/retry",
        method="POST",
        headers={"Authorization": "Bearer test"},
    ):
        g.user = platform_admin
        email_retry, status_code = onboarding_workflow_routes.retry_workspace_activation_email(organization_id)
    assert status_code == 202
    assert email_retry.get_json()["status"] == "queued"
    with app.test_request_context(
        f"/auth/onboarding/admin/organizations/{organization_id}/activation-email/retry",
        method="POST",
        headers={"Authorization": "Bearer test"},
    ):
        g.user = platform_admin
        idempotent_email_retry, status_code = onboarding_workflow_routes.retry_workspace_activation_email(organization_id)
    assert status_code == 200
    assert idempotent_email_retry.get_json()["status"] == "queued"
    with SessionLocal() as session:
        activation_email = (
            session.query(CommunicationNotification)
            .filter_by(
                tenant_id=tenant_id,
                template_id="email.catalog.organization_provisioned_successfully",
            )
            .one()
        )
        outbox_entry = (
            session.query(CommunicationOutboxEntry)
            .filter_by(
                notification_id=activation_email.id,
            )
            .one()
        )
        assert activation_email.status == "queued"
        assert outbox_entry.status == "pending"
        retry_audit = session.query(ActionAuditEntry).filter_by(
            tenant_id=tenant_id,
            action="onboarding.activation_email_retry_queued",
        ).one()
        assert retry_audit.resource_id == organization_id

    foreign_email = f"foreign-application-{uuid.uuid4().hex}@example.com"
    foreign_username = f"foreign-app-{uuid.uuid4().hex[:12]}"
    foreign_registration = client.post(
        "/auth/register",
        json={
            "username": foreign_username,
            "email": foreign_email,
            "password": TEST_PASSWORD,
            "terms_accepted": True,
            "first_name": "Foreign",
            "last_name": "Owner",
            "display_name": "Foreign Owner",
            "phone": "+254700000012",
        },
    )
    assert foreign_registration.status_code == 201
    foreign_tenant = foreign_registration.get_json()["user"]["tenant_id"]
    foreign_verification = client.post(
        "/auth/verify-email",
        json={
            "email": foreign_email,
            "token": foreign_registration.get_json()["verification_token"],
            "tenant_id": foreign_tenant,
        },
    )
    assert foreign_verification.status_code == 200
    foreign_login = client.post(
        "/auth/login",
        json={"username": foreign_email, "password": TEST_PASSWORD, "tenant_id": foreign_tenant},
    )
    assert foreign_login.status_code == 200
    assert foreign_login.get_json()["user"]["tenant_id"] == foreign_tenant
    foreign_headers = {"Authorization": f"Bearer {foreign_login.get_json()['access_token']}"}

    foreign_review = client.get(
        f"/auth/onboarding/review/{organization_id}",
        headers=foreign_headers,
    )
    assert foreign_review.status_code == 404
    foreign_submission = client.get(
        f"/auth/onboarding/submission/{reference}",
        headers=foreign_headers,
    )
    assert foreign_submission.status_code == 404
    foreign_submit = client.post(
        "/auth/onboarding/submissions",
        headers={**foreign_headers, "Idempotency-Key": "foreign-submit-12345678"},
        json={"organization_id": organization_id, "agreements": agreements},
    )
    assert foreign_submit.status_code == 404
    with SessionLocal() as session:
        session.query(CommunicationOutboxEntry).filter_by(tenant_id=tenant_id).delete(
            synchronize_session=False,
        )
        session.query(CommunicationNotification).filter_by(tenant_id=tenant_id).delete(
            synchronize_session=False,
        )
        session.commit()


def test_register_verify_and_login(client):
    email = "newuser@example.com"
    tenant_id = "default"
    _clean_user_email(email, tenant_id)
    response = client.post(
        "/auth/register",
        json={
            "username": "newuser",
            "email": email,
            "password": TEST_PASSWORD,
            "terms_accepted": True,
            "first_name": "New",
            "last_name": "User",
            "display_name": "New User",
            "phone": "+254700000001",
        },
    )
    assert response.status_code == 201, response.get_data(as_text=True)
    payload = response.get_json()
    tenant_id = payload["user"]["tenant_id"]
    assert payload["status"] == "NEW_REGISTRATION"
    assert payload["verificationSessionId"]
    assert payload["user"]["username"] == "newuser"
    assert payload["redirectTo"] == "/verify-email"
    assert payload["deliveryStatus"] == "SENT"
    assert "verification_token" in payload
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        identity = session.query(UserIdentity).filter_by(email=email, tenant_id=tenant_id).one()
        assert account.status == "pending_verification"
        assert account.attributes["email_verified"] is False
        assert identity.email_verified is False

    invalid_verification = client.post(
        "/auth/verify-email",
        json={"email": email, "token": "wrong-token", "tenant_id": tenant_id},
    )
    assert invalid_verification.status_code == 400
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        assert account.attributes["email_verified"] is False

    verify_response = client.post(
        "/auth/verify-email",
        json={
            "email": email,
            "token": payload["verification_token"],
            "tenant_id": "untrusted-verification-tenant",
            "verification_session_id": payload["verificationSessionId"],
        },
    )
    assert verify_response.status_code == 200, verify_response.get_data(as_text=True)
    with SessionLocal() as session:
        identity = session.query(UserIdentity).filter_by(email=email, tenant_id=tenant_id).one()
        assert identity.external_id
        assert identity.email_verified is True
        assert identity.email_verified_at is not None
        assert identity.first_name == "New"
        assert identity.last_name == "User"
        assert identity.display_name == "New User"
        assert identity.phone == "+254700000001"
        assert identity.status == "ACTIVE"


def test_email_verification_rolls_back_identity_and_refresh_state_if_session_creation_fails(
    client, monkeypatch
):
    email = "atomic-registration@example.com"
    tenant_id = "default"
    _clean_user_email(email, tenant_id)
    registration = client.post(
        "/auth/register",
        json={
            "username": email,
            "email": email,
            "password": TEST_PASSWORD,
            "terms_accepted": True,
        },
    )
    assert registration.status_code == 201
    tenant_id = registration.get_json()["user"]["tenant_id"]
    verification_code = registration.get_json()["verification_token"]
    user_id = registration.get_json()["user"]["id"]

    def fail_session_creation(*_args, **_kwargs):
        raise RuntimeError("synthetic session persistence failure")

    monkeypatch.setattr(advanced_features, "_create_session_record", fail_session_creation)
    verified = client.post(
        "/auth/verify-email",
        json={"email": email, "token": verification_code, "tenant_id": tenant_id},
    )

    assert verified.status_code == 500
    assert verified.get_json()["error"]["code"] == "session_creation_failed"
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).one()
        challenge = session.query(CommunicationOtpChallenge).filter_by(
            tenant_id=tenant_id,
            recipient=email,
            purpose="email_verification",
        ).one()
        assert account.attributes["email_verified"] is False
        assert challenge.consumed_at is None
        assert session.query(RefreshTokenRecord).filter_by(
            user_id=user_id,
            tenant_id=tenant_id,
        ).count() == 0


def test_unverified_login_requires_step_up_and_valid_email_code(client):
    email = f"unverified-login-{uuid.uuid4().hex}@example.com"
    tenant_id = "default"
    _clean_user_email(email, tenant_id)
    registration = client.post(
        "/auth/register",
        json={
            "username": email,
            "email": email,
            "password": TEST_PASSWORD,
            "terms_accepted": True,
        },
    )
    assert registration.status_code == 201
    tenant_id = registration.get_json()["user"]["tenant_id"]
    verification_code = registration.get_json()["verification_token"]

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        account.status = "active"
        session.commit()

    login = client.post(
        "/auth/login",
        json={"username": email, "password": TEST_PASSWORD, "tenant_id": tenant_id},
    )
    assert login.status_code == 403
    login_payload = login.get_json()
    assert login_payload["error"] == "email_verification_required"
    assert login_payload["status"] == "LOGIN_REQUIRES_VERIFICATION"
    assert login_payload["redirectTo"] == "/verify-email"
    assert login_payload["verification_session_id"]
    assert login_payload["deliveryStatus"] == "SENT"

    step_up = client.post(
        "/auth/session-step-up",
        json={"identifier": email, "tenant_id": tenant_id, "next": "/onboarding"},
    )
    assert step_up.status_code == 202
    assert step_up.get_json()["delivery_status"] == "SENT"

    invalid_code = "000000" if verification_code != "000000" else "000001"
    invalid = client.post(
        "/auth/session-step-up/verify",
        json={"identifier": email, "tenant_id": tenant_id, "code": invalid_code},
    )
    assert invalid.status_code == 400
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        assert account.attributes["email_verified"] is False

    verified = client.post(
        "/auth/session-step-up/verify",
        json={"identifier": email, "tenant_id": tenant_id, "code": verification_code},
    )
    assert verified.status_code == 200
    assert verified.get_json()["email_verified"] is True
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        assert account.attributes["email_verified"] is True
    _clean_user_email(email, tenant_id)


def test_registration_delivery_failure_is_reported_and_can_be_retried_immediately(client, monkeypatch):
    email = f"resend-retry-{uuid.uuid4().hex}@example.com"
    tenant_id = "default"
    _clean_user_email(email, tenant_id)
    monkeypatch.setattr(
        advanced_features,
        "send_verification_otp_email",
        lambda **_kwargs: SimpleNamespace(
            ok=False,
            error_code="EMAIL_DELIVERY_FAILED",
            error_reason="EMAIL_PROVIDER_ERROR",
        ),
    )
    monkeypatch.setattr(
        advanced_features,
        "send_resend_otp_email",
        lambda **_kwargs: SimpleNamespace(
            ok=True,
            message_id="resend-success",
            error_code=None,
            provider="resend",
            fallback_used=False,
        ),
    )

    registration = client.post(
        "/auth/register",
        json={
            "username": "resend-retry",
            "email": email,
            "password": TEST_PASSWORD,
            "terms_accepted": True,
        },
    )
    assert registration.status_code == 201
    registration_payload = registration.get_json()
    tenant_id = registration_payload["user"]["tenant_id"]
    assert registration_payload["delivery_status"] == "FAILED"
    assert registration_payload["cooldown_seconds"] == 0
    assert registration_payload["error_reason"] == "EMAIL_PROVIDER_ERROR"
    assert registration_payload["provider"] == "none"
    assert registration_payload["failureReason"] == "EMAIL_PROVIDER_ERROR"

    resent = client.post(
        "/auth/verify-email/resend",
        json={"email": email, "tenant_id": "untrusted-resend-tenant"},
    )
    assert resent.status_code == 202
    assert resent.get_json()["delivery_status"] == "SENT"
    assert resent.get_json()["cooldown_seconds"] == 60
    assert resent.get_json()["provider"] == "resend"
    _clean_user_email(email, tenant_id)


def test_verification_sends_welcome_once_and_new_device_alert_queues_without_blocking_login(client, monkeypatch):
    email = f"login-alert-{uuid.uuid4().hex}@example.com"
    username = f"login-alert-{uuid.uuid4().hex[:10]}"
    welcome_calls = []
    login_alert_calls = []
    monkeypatch.setattr(
        advanced_features,
        "send_verification_otp_email",
        lambda **_kwargs: SimpleNamespace(ok=True, message_id="verification-message", error_code=None),
    )
    monkeypatch.setattr(
        advanced_features,
        "send_welcome_onboarding_email",
        lambda **kwargs: welcome_calls.append(kwargs) or SimpleNamespace(ok=True, message_id="welcome-message"),
    )
    monkeypatch.setattr(
        advanced_features,
        "send_new_login_detected_email",
        lambda **kwargs: login_alert_calls.append(kwargs) or SimpleNamespace(
            ok=False,
            error_code="EMAIL_DELIVERY_FAILED",
        ),
    )
    monkeypatch.setenv("PESAGUARD_TRUSTED_PROXY_COUNT", "1")
    monkeypatch.setenv("PESAGUARD_TRUSTED_PROXY_CIDRS", "127.0.0.1/32")
    monkeypatch.setenv("PESAGUARD_TRUSTED_FORWARDED_PROXY_CIDRS", "")
    monkeypatch.setenv("PESAGUARD_TRUST_GEO_HEADERS", "1")

    registration = client.post(
        "/auth/register",
        json={
            "username": username,
            "email": email,
            "password": TEST_PASSWORD,
            "terms_accepted": True,
            "first_name": "Alex",
            "last_name": "Example",
            "display_name": "Alex Example",
        },
    )
    assert registration.status_code == 201
    registration_body = registration.get_json()
    tenant_id = registration_body["user"]["tenant_id"]
    token = registration_body["verification_token"]
    verified = client.post(
        "/auth/verify-email",
        json={"email": email, "token": token, "tenant_id": tenant_id},
    )
    assert verified.status_code == 200
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        assert account.attributes["welcome_email_sent_at"]
        advanced_features._send_welcome_email_once(account)
    assert len(welcome_calls) == 1
    assert welcome_calls[0]["full_name"] == "Alex Example"
    assert welcome_calls[0]["user_id"] == registration.get_json()["user"]["id"]

    login = client.post(
        "/auth/login",
        headers={
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/124.0",
            "X-Forwarded-For": "203.0.113.17",
            "CF-IPCountry": "KE",
        },
        json={"email": email, "password": TEST_PASSWORD, "tenant_id": tenant_id},
    )
    assert login.status_code == 200
    assert login_alert_calls == []
    with SessionLocal() as session:
        notification = session.query(CommunicationNotification).filter_by(
            tenant_id=tenant_id,
            recipient=email,
            template_id="email.catalog.new_device_sign_in",
        ).one()
        assert notification.status == "queued"
        assert notification.metadata_json["event_reference"] == login.get_json()["session_id"]
        outbox = session.query(CommunicationOutboxEntry).filter_by(
            notification_id=notification.id,
        ).one()
        assert outbox.status == "pending"
    _clean_user_email(email, tenant_id)


def test_email_verification_lockout_sends_one_security_alert(client, monkeypatch):
    email = f"otp-lockout-{uuid.uuid4().hex}@example.com"
    username = f"otp-lockout-{uuid.uuid4().hex[:10]}"
    alerts = []
    monkeypatch.setattr(
        advanced_features,
        "send_verification_otp_email",
        lambda **_kwargs: SimpleNamespace(
            ok=True,
            message_id="verification-message",
            error_code=None,
        ),
    )
    monkeypatch.setattr(
        advanced_features,
        "send_excess_otp_attempts_email",
        lambda **kwargs: alerts.append(kwargs) or SimpleNamespace(ok=True, message_id="security-message"),
    )

    registration = client.post(
        "/auth/register",
        json={
            "username": username,
            "email": email,
            "password": TEST_PASSWORD,
            "terms_accepted": True,
        },
    )
    assert registration.status_code == 201
    registration_body = registration.get_json()
    tenant_id = registration_body["user"]["tenant_id"]
    valid_code = registration_body["verification_token"]
    wrong_code = "000000" if valid_code != "000000" else "000001"

    responses = [
        client.post(
            "/auth/verify-email",
            json={"email": email, "token": wrong_code, "tenant_id": tenant_id},
        )
        for _ in range(5)
    ]

    assert [response.status_code for response in responses] == [400, 400, 400, 400, 423]
    assert responses[-1].get_json()["error"] == "OTP_MAX_ATTEMPTS"
    assert len(alerts) == 1
    assert alerts[0]["to"] == email
    assert alerts[0]["purpose"] == "email verification"
    _clean_user_email(email, tenant_id)


def test_login_alert_device_names_cover_mobile_and_linux_user_agents():
    assert advanced_features._login_alert_device(
        "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Version/17.0 Mobile Safari/604.1",
    ) == "Safari on iPhone"
    assert advanced_features._login_alert_device(
        "Mozilla/5.0 (X11; Linux x86_64) Firefox/124.0",
    ) == "Firefox on Linux"


def test_session_expiry_step_up_issues_and_verifies_a_fresh_otp(client, monkeypatch):
    email = "stepup-user@example.com"
    username = "stepup-user"
    tenant_id = "default"
    _clean_user_email(email, tenant_id)

    registration = client.post(
        "/auth/register",
        json={
            "username": username,
            "email": email,
            "password": TEST_PASSWORD,
            "terms_accepted": True,
            "first_name": "Stepup",
            "last_name": "User",
            "display_name": "Stepup User",
            "phone": "+254700000002",
        },
    )
    assert registration.status_code == 201
    tenant_id = registration.get_json()["user"]["tenant_id"]
    unverified_login = client.post(
        "/auth/login",
        json={"email": email, "password": TEST_PASSWORD, "tenant_id": tenant_id},
    )
    assert unverified_login.status_code == 403
    assert unverified_login.get_json()["error"] == "email_verification_required"
    verify_response = client.post(
        "/auth/verify-email",
        json={
            "email": email,
            "token": registration.get_json()["verification_token"],
            "tenant_id": tenant_id,
        },
    )
    assert verify_response.status_code == 200
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(username=username, tenant_id=tenant_id).one()
        attrs = dict(account.attributes or {})
        attrs["onboarding_completed"] = True
        account.attributes = attrs
        session.commit()

    delivered_codes = []

    def capture_login_code(**kwargs):
        delivered_codes.append(kwargs["code"])
        return SimpleNamespace(ok=True)

    monkeypatch.setattr(advanced_features, "send_login_security_otp_email", capture_login_code)
    challenge = client.post(
        "/auth/session-step-up",
        json={
            "identifier": username,
            "tenant_id": tenant_id,
            "next": "/transactions?q=failed",
        },
    )
    assert challenge.status_code == 202
    assert challenge.get_json()["delivery_status"] == "SENT"
    assert len(delivered_codes) == 1

    invalid = client.post(
        "/auth/session-step-up/verify",
        json={"identifier": username, "tenant_id": tenant_id, "code": "000000"},
    )
    assert invalid.status_code == 400
    assert invalid.get_json()["error"]["details"]["remaining_attempts"] == 4

    verified = client.post(
        "/auth/session-step-up/verify",
        json={"identifier": username, "tenant_id": tenant_id, "code": delivered_codes[0]},
    )
    assert verified.status_code == 200
    assert verified.get_json()["redirectTo"] == "/transactions?q=failed"
    assert verified.get_json()["email_verified"] is True
    assert verified.get_json()["onboarding_completed"] is True

    login_response = client.post(
        "/auth/login",
        json={"username": email, "password": TEST_PASSWORD, "tenant_id": tenant_id, "device_id": "device-verify"},
    )
    assert login_response.status_code == 200, login_response.get_data(as_text=True)
    body = login_response.get_json()
    assert body["access_token"]
    assert "refresh_token" not in body
    assert client.get_cookie("pesaguard_refresh_token") is not None
    assert client.get_cookie("pesaguard_session") is not None
    assert body["expires_in"] <= 15 * 60
    assert body["email_verified"] is True
    assert body["onboarding_completed"] is True

    with SessionLocal() as session:
        session_record = session.query(UserSession).filter_by(user_id=body["user"]["id"], tenant_id=tenant_id).first()
        assert session_record is not None
        identity = session.query(UserIdentity).filter_by(user_id=body["user"]["id"], tenant_id=tenant_id).one()
        assert identity.last_login_at is not None
        assert identity.last_activity_at is not None

    _clean_user_email(email, tenant_id)


def test_session_step_up_attempt_limit_sends_security_alert(client, monkeypatch):
    email = f"stepup-lockout-{uuid.uuid4().hex}@example.com"
    username = f"stepup-lockout-{uuid.uuid4().hex[:12]}"
    registration = client.post(
        "/auth/register",
        json={
            "username": username,
            "email": email,
            "password": TEST_PASSWORD,
            "terms_accepted": True,
        },
    )
    assert registration.status_code == 201
    registration_body = registration.get_json()
    tenant_id = registration_body["user"]["tenant_id"]
    verified = client.post(
        "/auth/verify-email",
        json={
            "email": email,
            "token": registration_body["verification_token"],
            "tenant_id": tenant_id,
        },
    )
    assert verified.status_code == 200
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(username=username, tenant_id=tenant_id).one()
        attrs = dict(account.attributes or {})
        attrs["onboarding_completed"] = True
        account.attributes = attrs
        session.commit()

    delivered_codes = []
    alerts = []
    monkeypatch.setattr(
        advanced_features,
        "send_login_security_otp_email",
        lambda **kwargs: delivered_codes.append(kwargs["code"]) or SimpleNamespace(ok=True),
    )
    monkeypatch.setattr(
        advanced_features,
        "send_excess_otp_attempts_email",
        lambda **kwargs: alerts.append(kwargs) or SimpleNamespace(ok=True),
    )
    challenge = client.post(
        "/auth/session-step-up",
        json={"identifier": username, "tenant_id": tenant_id},
    )
    assert challenge.status_code == 202
    assert len(delivered_codes) == 1

    responses = [
        client.post(
            "/auth/session-step-up/verify",
            json={"identifier": username, "tenant_id": tenant_id, "code": "000000"},
        )
        for _ in range(5)
    ]

    assert [response.status_code for response in responses] == [400, 400, 400, 400, 423]
    assert len(alerts) == 1
    assert alerts[0]["to"] == email
    assert alerts[0]["purpose"] == "session step up"
    _clean_user_email(email, tenant_id)


def test_authenticated_api_routes_require_verified_email(client, monkeypatch):
    principal = User(
        user_id="pending-user",
        username="pending-user",
        tenant_id="test-tenant",
        roles=["operator"],
        permissions=[],
        email_verified=False,
        onboarding_completed=False,
    )
    monkeypatch.setattr(
        AuthRBAC,
        "verify_token",
        classmethod(lambda _cls, _token: principal),
    )

    response = client.get("/auth/verify", headers={"Authorization": "Bearer pending-token"})

    assert response.status_code == 403
    assert response.get_json()["code"] == "EMAIL_VERIFICATION_REQUIRED"
    assert response.get_json()["next"] == "/verify-email"


def test_refresh_rotation_and_reuse_revoke_the_entire_family(client):
    email = f"refresh-user-{uuid.uuid4().hex}@example.com"
    registration = client.post(
        "/auth/register",
        json={
            "username": "refresh-user",
            "email": email,
            "password": TEST_PASSWORD,
            "terms_accepted": True,
        },
    )
    assert registration.status_code == 201
    tenant_id = registration.get_json()["user"]["tenant_id"]
    assert client.post(
        "/auth/verify-email",
        json={"email": email, "token": registration.get_json()["verification_token"], "tenant_id": tenant_id},
    ).status_code == 200
    login = client.post(
        "/auth/login",
        json={
            "username": email,
            "password": TEST_PASSWORD,
            "tenant_id": tenant_id,
            "device_id": "refresh-device",
        },
    )
    assert login.status_code == 200
    original = client.get_cookie("pesaguard_refresh_token").value

    rotation = AuthRBAC.rotate_refresh_token(original, device_id="refresh-device")
    assert rotation is not None
    _, replacement = rotation
    assert AuthRBAC.verify_refresh_token(original) is None
    assert AuthRBAC.verify_refresh_token(replacement) is not None

    with SessionLocal() as session:
        original_record = session.query(RefreshTokenRecord).filter_by(
            token_hash=AuthRBAC._hash_refresh_token(original),
        ).one()
        refresh_context = {
            "user_agent": original_record.user_agent,
            "ip_address": original_record.ip_address,
        }

    with pytest.raises(RefreshTokenRotationInProgress):
        AuthRBAC.rotate_refresh_token(
            original,
            device_id="refresh-device",
            **refresh_context,
        )
    assert AuthRBAC.verify_refresh_token(replacement) is not None

    with SessionLocal() as session:
        record = session.query(RefreshTokenRecord).filter_by(
            token_hash=AuthRBAC._hash_refresh_token(original),
        ).one()
        record.used_at = datetime.now(UTC) - timedelta(seconds=30)
        session.commit()

    assert AuthRBAC.rotate_refresh_token(
        original,
        device_id="refresh-device",
        **refresh_context,
    ) is None
    assert AuthRBAC.verify_refresh_token(replacement) is None

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        session.query(RefreshTokenRecord).filter_by(user_id=account.id, tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(UserSession).filter_by(user_id=account.id, tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(PasswordResetState).filter_by(user_id=account.id, tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(PasswordHistory).filter_by(user_id=account.id, tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(PasswordCredential).filter_by(user_id=account.id, tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(UserIdentity).filter_by(user_id=account.id, tenant_id=tenant_id).delete(synchronize_session=False)
        session.delete(account)
        session.commit()


def test_password_reset_and_lockout(client, monkeypatch):
    email = f"resetuser-{uuid.uuid4().hex}@example.com"
    registration = client.post(
        "/auth/register",
        json={
            "username": "resetuser",
            "email": email,
            "password": "OriginalPass123!",
            "terms_accepted": True,
        },
    ).get_json()
    tenant_id = registration["user"]["tenant_id"]
    assert client.post(
        "/auth/verify-email",
        json={"email": email, "token": registration["verification_token"], "tenant_id": tenant_id},
    ).status_code == 200

    clock = [datetime.now(UTC)]
    monkeypatch.setattr(advanced_features, "_now_utc", lambda: clock[0])
    failed_attempts = 0
    while failed_attempts < 5:
        response = client.post(
            "/auth/login",
            json={"username": email, "password": "WrongPass123!", "tenant_id": tenant_id},
        )
        assert response.status_code in {401, 423, 429}
        if response.status_code == 423:
            break
        if response.status_code == 429:
            clock[0] += timedelta(seconds=int(response.get_json()["retry_after"]) + 1)
            continue
        failed_attempts += 1
        clock[0] += timedelta(seconds=int(response.headers.get("Retry-After", "1")))
    assert response.status_code == 423
    assert client.post(
        "/auth/login",
        json={"username": email, "password": "OriginalPass123!", "tenant_id": tenant_id},
    ).status_code in {423, 429}

    reset_request = client.post("/auth/password-reset/request", json={"email": email, "tenant_id": tenant_id})
    reset_confirm = client.post(
        "/auth/password-reset/confirm",
        json={"email": email, "token": reset_request.get_json()["reset_token"], "new_password": "NewPass45678!", "tenant_id": tenant_id},
    )
    assert reset_confirm.status_code == 200
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        assert account.status == "active"
        assert account.attributes["failed_login_count"] == 0
        assert "locked_until" not in account.attributes
    monkeypatch.setattr(
        advanced_features,
        "_reserve_login_attempt",
        lambda *_args, **_kwargs: {"allowed": True, "unavailable": False, "retry_after": 0, "scope": None},
    )
    login_after_reset = client.post(
        "/auth/login",
        json={"username": email, "password": "NewPass45678!", "tenant_id": tenant_id},
    )
    assert login_after_reset.status_code == 200
    _clean_user_email(email, tenant_id)


def test_password_reset_cannot_reactivate_an_administratively_blocked_account(client):
    email = f"blocked-reset-{uuid.uuid4().hex}@example.com"
    registration = client.post(
        "/auth/register",
        json={
            "username": "blocked-reset",
            "email": email,
            "password": "OriginalPass123!",
            "terms_accepted": True,
        },
    ).get_json()
    tenant_id = registration["user"]["tenant_id"]
    assert client.post(
        "/auth/verify-email",
        json={"email": email, "token": registration["verification_token"], "tenant_id": tenant_id},
    ).status_code == 200

    reset_request = client.post(
        "/auth/password-reset/request",
        json={"email": email, "tenant_id": tenant_id},
    )
    assert reset_request.status_code == 200
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        active_session_count = session.query(UserSession).filter_by(
            user_id=account.id,
            tenant_id=tenant_id,
            active=True,
        ).count()
        account.status = "suspended"
        account.authorization_version += 1
        session.commit()

    reset_confirm = client.post(
        "/auth/password-reset/confirm",
        json={
            "email": email,
            "token": reset_request.get_json()["reset_token"],
            "new_password": "NewPass45678!",
            "tenant_id": tenant_id,
        },
    )

    assert reset_confirm.status_code == 403
    assert reset_confirm.get_json()["error"] == "account_not_recoverable"
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        assert account.status == "suspended"
        assert account.authorization_version == 2
        assert session.query(UserSession).filter_by(
            user_id=account.id,
            tenant_id=tenant_id,
            active=True,
        ).count() == active_session_count
    _clean_user_email(email, tenant_id)


def test_expired_password_and_reset_revoke_existing_session(client):
    email = f"expireduser-{uuid.uuid4().hex}@example.com"
    registration = client.post(
        "/auth/register",
        json={
            "username": "expireduser",
            "email": email,
            "password": "OriginalPass123!",
            "terms_accepted": True,
        },
    ).get_json()
    tenant_id = registration["user"]["tenant_id"]
    assert client.post(
        "/auth/verify-email",
        json={"email": email, "token": registration["verification_token"], "tenant_id": tenant_id},
    ).status_code == 200
    login = client.post(
        "/auth/login",
        json={"username": email, "password": "OriginalPass123!", "tenant_id": tenant_id, "device_id": "reset-device"},
    )
    assert login.status_code == 200
    old_token = login.get_json()["access_token"]
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        credential = session.query(PasswordCredential).filter_by(user_id=account.id, tenant_id=tenant_id, status="ACTIVE").one()
        credential.expires_at = datetime.now(UTC) - timedelta(minutes=1)
        session.commit()
    expired = client.post("/auth/login", json={"username": email, "password": "OriginalPass123!", "tenant_id": tenant_id})
    assert expired.status_code == 403
    assert expired.get_json()["error"] == "password_expired"
    reset_request = client.post("/auth/password-reset/request", json={"email": email, "tenant_id": tenant_id})
    reset_confirm = client.post(
        "/auth/password-reset/confirm",
        json={"email": email, "token": reset_request.get_json()["reset_token"], "new_password": "NewPass45678!", "tenant_id": tenant_id},
    )
    assert reset_confirm.status_code == 200
    assert client.get("/auth/verify", headers={"Authorization": f"Bearer {old_token}"}).status_code == 401
    _clean_user_email(email, tenant_id)


def test_totp_recovery_email_and_reset_workflow(client, monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "development")
    monkeypatch.setenv("PESAGUARD_ENV", "development")
    email = f"mfauser-{uuid.uuid4().hex}@example.com"
    tenant_id = "default"
    _clean_user_email(email, tenant_id)

    registration_response = client.post(
        "/auth/register",
        json={
            "username": "mfauser",
            "email": email,
            "password": "OriginalPass123!",
            "terms_accepted": True,
        },
    )
    assert registration_response.status_code == 201
    registration = registration_response.get_json()
    tenant_id = registration["user"]["tenant_id"]
    if "verification_token" not in registration:
        registration = client.post(
            "/auth/verify-email/resend",
            json={"email": email, "tenant_id": tenant_id},
        ).get_json()
    assert client.post(
        "/auth/verify-email",
        json={"email": email, "token": registration["verification_token"], "tenant_id": tenant_id},
    ).status_code == 200

    login = client.post(
        "/auth/login",
        json={"username": email, "password": "OriginalPass123!", "tenant_id": tenant_id},
    )
    token = login.get_json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    enrollment = client.post("/auth/mfa/enroll", headers=headers, json={})
    assert enrollment.status_code == 201, enrollment.get_data(as_text=True)
    enrollment_body = enrollment.get_json()
    secret = enrollment_body["secret"]
    recovery_code = enrollment_body["recovery_codes"][0]

    enabled = client.post(
        "/auth/mfa/enroll/verify",
        headers=headers,
        json={"code": _totp_code(secret)},
    )
    assert enabled.status_code == 200, enabled.get_data(as_text=True)

    missing_mfa = client.post(
        "/auth/login",
        json={"username": email, "password": "OriginalPass123!", "tenant_id": tenant_id},
    )
    assert missing_mfa.status_code == 403
    assert missing_mfa.get_json()["error"] == "login_email_mfa_required"
    assert missing_mfa.get_json()["login_challenge_id"]

    recovery_login = client.post(
        "/auth/login",
        json={"username": email, "password": "OriginalPass123!", "tenant_id": tenant_id, "recovery_code": recovery_code},
    )
    assert recovery_login.status_code == 200, recovery_login.get_data(as_text=True)
    headers = {"Authorization": f"Bearer {recovery_login.get_json()['access_token']}"}

    reused_recovery = client.post(
        "/auth/login",
        json={"username": email, "password": "OriginalPass123!", "tenant_id": tenant_id, "recovery_code": recovery_code},
    )
    assert reused_recovery.status_code == 401

    email_challenge = client.post("/auth/mfa/email/request", headers=headers, json={})
    assert email_challenge.status_code == 201, email_challenge.get_data(as_text=True)
    email_body = email_challenge.get_json()
    email_verified = client.post(
        "/auth/mfa/email/verify",
        headers=headers,
        json={"challenge_id": email_body["challenge_id"], "code": email_body["verification_code"]},
    )
    assert email_verified.status_code == 200
    assert email_verified.get_json()["verified"] is True

    reset_request = client.post("/auth/mfa/reset/request", headers=headers, json={})
    assert reset_request.status_code == 201
    reset_body = reset_request.get_json()
    reset_confirm = client.post(
        "/auth/mfa/reset/confirm",
        headers=headers,
        json={"challenge_id": reset_body["challenge_id"], "code": reset_body["verification_code"]},
    )
    assert reset_confirm.status_code == 200, reset_confirm.get_data(as_text=True)
    with SessionLocal() as session:
        disabled_email = session.query(CommunicationNotification).filter_by(
            tenant_id=tenant_id,
            recipient=email,
            template_id="email.catalog.mfa_disabled",
        ).one()
        assert disabled_email.status == "queued"
        assert disabled_email.metadata_json["catalog_key"] == "mfa_disabled"
        session.query(CommunicationOutboxEntry).filter_by(
            tenant_id=tenant_id,
            notification_id=disabled_email.id,
        ).delete(synchronize_session=False)
        session.query(CommunicationNotification).filter_by(id=disabled_email.id).delete(
            synchronize_session=False,
        )
        session.commit()

    after_reset = client.post(
        "/auth/login",
        json={"username": email, "password": "OriginalPass123!", "tenant_id": tenant_id},
    )
    assert after_reset.status_code == 200

    _clean_user_email(email, tenant_id)


def test_approved_public_request_invitation_queues_one_provisioning_job(client):
    from pesaguard_backend_pipeline.data_protection import encrypt_value

    email = f"direct-invite-{uuid.uuid4().hex}@example.com"
    registration = client.post("/auth/register", json={
        "username": f"direct-invite-{uuid.uuid4().hex[:12]}",
        "email": email,
        "password": TEST_PASSWORD,
        "terms_accepted": True,
    })
    assert registration.status_code == 201
    tenant_id = registration.get_json()["user"]["tenant_id"]
    verified = client.post("/auth/verify-email", json={
        "email": email,
        "token": registration.get_json()["verification_token"],
        "tenant_id": tenant_id,
    })
    assert verified.status_code == 200
    login = client.post("/auth/login", json={
        "username": email, "password": TEST_PASSWORD, "tenant_id": tenant_id,
    })
    assert login.status_code == 200
    user_id = login.get_json()["user"]["id"]
    token = f"direct-invitation-{uuid.uuid4().hex}{uuid.uuid4().hex}"
    organization_id = f"org-direct-{uuid.uuid4().hex[:12]}"
    invitation_id = f"invite-direct-{uuid.uuid4().hex[:12]}"
    request_id = f"assisted_request_{uuid.uuid4().hex[:20]}"
    now = datetime.now(UTC)
    with SessionLocal() as session:
        organization = Organization(
            id=organization_id, tenant_id=tenant_id,
            name="Direct Organization", slug=f"direct-{uuid.uuid4().hex[:10]}",
            onboarding_method="ASSISTED", status="draft", settings={},
        )
        invitation = OrganizationInvitation(
            id=invitation_id, tenant_id=tenant_id, organization_id=organization_id,
            email=email, role="owner", invitation_type="onboarding_admin",
            token_digest=hashlib.sha256(token.encode()).hexdigest(), status="pending",
            provider_status="accepted", invited_by_user_id="platform-operator",
            created_at=now, expires_at=now + timedelta(days=1),
        )
        session.add_all([organization, invitation, AssistedOnboardingRequest(
            id=request_id, reference_number=f"PG-ASSIST-2026-{uuid.uuid4().hex[:10].upper()}",
            idempotency_key=str(uuid.uuid4()),
            payload_fingerprint=hashlib.sha256(uuid.uuid4().bytes).hexdigest(),
            idempotency_client_fingerprint=hashlib.sha256(uuid.uuid4().bytes).hexdigest(),
            full_name="Direct Owner", work_email=email, organization_name="Direct Organization",
            request_type="access_application", requested_role="owner", status="APPROVED",
            encrypted_details=encrypt_value(json.dumps({"intake_version": "unified_v1"})),
            tracking_token_hash=hashlib.sha256(uuid.uuid4().bytes).hexdigest(),
            tracking_expires_at=now + timedelta(days=30), consent_at=now,
            created_at=now, updated_at=now,
        )])
        session.flush()
        submission = onboarding_workflow_routes._create_invited_submission(
            session, tenant_id=tenant_id, organization=organization,
            invitation=invitation, applicant_user_id="platform-operator",
        )
        submission.metadata_json = {"direct_access": True, "source_access_request_id": request_id}
        session.commit()

    accepted = client.post("/auth/invitations/accept", json={"token": token}, headers={
        "Authorization": f"Bearer {login.get_json()['access_token']}",
    })
    assert accepted.status_code == 200, accepted.get_data(as_text=True)
    with SessionLocal() as session:
        submission = session.query(OnboardingSubmission).filter_by(organization_id=organization_id).one()
        job = session.query(OnboardingProvisioningJob).filter_by(organization_id=organization_id).one()
        account = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).one()
        source_request = session.query(AssistedOnboardingRequest).filter_by(id=request_id).one()
        assert submission.application_status == "APPROVED"
        assert submission.requested_by_user_id == user_id
        assert submission.submitted_at is not None
        assert job.status == "queued"
        assert account.attributes["onboarding_completed"] is False
        assert account.attributes["organization_verification"]["status"] == "verified"
        assert source_request.status == "APPROVED"
        assert session.query(Organization).filter_by(id=organization_id).one().status == "pending_verification"
    provisioned = onboarding_workflow_routes.process_queued_onboarding_provisioning(
        SessionLocal, now=datetime.now(UTC),
    )
    assert provisioned == {"claimed": 1, "completed": 1, "failed": 0}
    with SessionLocal() as session:
        submission = session.query(OnboardingSubmission).filter_by(organization_id=organization_id).one()
        source_request = session.query(AssistedOnboardingRequest).filter_by(id=request_id).one()
        assert submission.application_status == "ACTIVE"
        assert source_request.status == "FULFILLED"
        assert session.query(Organization).filter_by(id=organization_id).one().status == "active"
    _clean_user_email(email, tenant_id)


def test_onboarding_invitation_acceptance_attaches_the_owner_and_stays_tenant_scoped(client, monkeypatch):
    import json

    from pesaguard_backend_pipeline.data_protection import encrypt_value

    email = f"onboarding-invite-{uuid.uuid4().hex}@example.com"
    username = f"onboarding-invite-{uuid.uuid4().hex[:12]}"
    registration = client.post(
        "/auth/register",
        json={
            "username": username,
            "email": email,
            "password": TEST_PASSWORD,
            "terms_accepted": True,
            "first_name": "Invited",
            "last_name": "Administrator",
            "display_name": "Invited Administrator",
            "phone": "+254700000019",
        },
    )
    assert registration.status_code == 201
    tenant_id = registration.get_json()["user"]["tenant_id"]
    verified = client.post(
        "/auth/verify-email",
        json={
            "email": email,
            "token": registration.get_json()["verification_token"],
            "tenant_id": tenant_id,
        },
    )
    assert verified.status_code == 200
    login = client.post(
        "/auth/login",
        json={"username": email, "password": TEST_PASSWORD, "tenant_id": tenant_id},
    )
    assert login.status_code == 200
    headers = {"Authorization": f"Bearer {login.get_json()['access_token']}"}
    user_id = login.get_json()["user"]["id"]
    token = f"onboarding-invitation-{uuid.uuid4().hex}{uuid.uuid4().hex}"
    organization_id = f"org-onboarding-{uuid.uuid4().hex[:12]}"
    invitation_id = f"invite-onboarding-{uuid.uuid4().hex[:12]}"
    case_id = f"assist-onboarding-{uuid.uuid4().hex[:12]}"
    request_id = f"assisted_request_{uuid.uuid4().hex[:20]}"
    request_reference = f"PG-ASSIST-2026-{uuid.uuid4().hex[:10].upper()}"
    with SessionLocal() as session:
        session.add(Organization(
            id=organization_id,
            tenant_id=tenant_id,
            name="Invited Organization",
            slug=f"invited-{uuid.uuid4().hex[:8]}",
            owner_user_id=None,
            onboarding_method="ASSISTED",
            status="draft",
            settings={"activation": {"status": "DRAFT"}},
        ))
        submitted_at = datetime.now(UTC)
        session.add(AssistedOnboardingRequest(
            id=request_id,
            reference_number=request_reference,
            idempotency_key=str(uuid.uuid4()),
            payload_fingerprint=hashlib.sha256(uuid.uuid4().bytes).hexdigest(),
            idempotency_client_fingerprint=hashlib.sha256(uuid.uuid4().bytes).hexdigest(),
            full_name="Invited Administrator",
            work_email=email.strip().lower(),
            organization_name="Invited Organization",
            request_type="access_application",
            requested_role="owner",
            status="CONVERTED_TO_CASE",
            encrypted_details=encrypt_value(json.dumps({"requested_role": "owner"})),
            tracking_token_hash=hashlib.sha256(uuid.uuid4().bytes).hexdigest(),
            tracking_expires_at=submitted_at + timedelta(days=30),
            consent_at=submitted_at,
            created_at=submitted_at,
            updated_at=submitted_at,
        ))
        session.add(AssistedOnboardingCase(
            id=case_id,
            tenant_id=tenant_id,
            source_request_id=request_id,
            organization_id=organization_id,
            assigned_to_user_id="private-operations-actor",
            created_by_user_id="private-operations-actor",
            status="awaiting_administrator",
            invitation_id=invitation_id,
            encrypted_details=encrypt_value(json.dumps({
                "organization_name": "Invited Organization",
                "organization_type": "SACCO",
                "administrator_email": email,
                "notes": "private operations note",
            })),
            created_at=datetime.now(UTC),
            updated_at=datetime.now(UTC),
        ))
        session.add(UserAccount(
            id="private-operations-actor",
            tenant_id=tenant_id,
            username="Onboarding Specialist",
            roles=["super-admin"],
            status="active",
        ))
        session.add(AssistedOnboardingSession(
            id=f"assisted-session-{uuid.uuid4().hex[:12]}",
            tenant_id=tenant_id,
            case_id=case_id,
            representative_user_id="private-operations-actor",
            created_by_user_id="private-operations-actor",
            starts_at=datetime.now(UTC) + timedelta(days=2),
            ends_at=datetime.now(UTC) + timedelta(days=2, hours=1),
            time_zone="Africa/Nairobi",
            session_type="in_person",
            status="scheduled",
            encrypted_details=encrypt_value(json.dumps({
                "location_or_link": "PesaGuard office",
                "agenda": "Review the onboarding checklist.",
                "internal_notes": "Private staff preparation notes.",
            })),
            created_at=datetime.now(UTC),
            updated_at=datetime.now(UTC),
        ))
        session.add(OrganizationInvitation(
            id=invitation_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
            email=email.strip().lower(),
            role="owner",
            invitation_type="onboarding_admin",
            assisted_case_id=case_id,
            token_digest=hashlib.sha256(token.encode("utf-8")).hexdigest(),
            status="pending",
            provider_status="accepted",
            invited_by_user_id="platform-operator",
            created_at=datetime.now(UTC),
            expires_at=datetime.now(UTC) + timedelta(days=1),
        ))
        session.commit()

    preview = client.get(f"/auth/onboarding/invitations/validate/{token}")
    assert preview.status_code == 200
    assert preview.get_json()["organization_name"] == "Invited Organization"
    assert preview.get_json()["method"] == "ASSISTED"

    accepted = client.post(
        "/auth/invitations/accept",
        headers=headers,
        json={"token": token},
    )
    assert accepted.status_code == 200, accepted.get_data(as_text=True)
    assert accepted.get_json()["organization_id"] == organization_id
    assert accepted.get_json()["role"] == "owner"
    headers = {"Authorization": f"Bearer {accepted.get_json()['access_token']}"}
    with SessionLocal() as session:
        fulfilled_request = session.query(AssistedOnboardingRequest).filter_by(
            id=request_id,
        ).one()
        fulfillment_event = session.query(AssistedOnboardingRequestEvent).filter_by(
            request_id=request_id,
            event_type="request_fulfilled",
        ).one()
        assert fulfilled_request.status == "FULFILLED"
        assert fulfillment_event.from_status == "CONVERTED_TO_CASE"
        assert fulfillment_event.to_status == "FULFILLED"
        assert fulfillment_event.details["invitation_id"] == invitation_id
        assert fulfillment_event.details["membership_user_id"] == user_id
    consent = client.post(
        "/auth/onboarding/representative-document-assistance",
        headers=headers,
        json={"authorized": True},
    )
    assert consent.status_code == 200, consent.get_data(as_text=True)
    assert consent.get_json()["authorized"] is True
    monkeypatch.setenv("PESAGUARD_DOCUMENT_STORAGE", "database")
    operations_user = User(
        user_id="assisted-document-operator",
        username="assisted-document-operator",
        tenant_id=tenant_id,
        roles=["platform-admin"],
        permissions=["manage:all_tenants"],
    )
    with monkeypatch.context() as operations_auth:
        operations_auth.setattr(
            AuthRBAC,
            "verify_token",
            classmethod(lambda _cls, _token: operations_user),
        )
        operations_auth.setattr(
            AuthRBAC,
            "check_permission",
            classmethod(lambda _cls, principal, permission: permission in principal.permissions),
        )
        prepared_document = client.post(
            f"/auth/onboarding/admin/assisted-cases/{case_id}/documents",
            headers={"Authorization": "Bearer assisted-document-operations"},
            data={
                "document_type": "certificate_of_incorporation",
                "file": (
                    BytesIO(b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF"),
                    "incorporation.pdf",
                    "application/pdf",
                ),
            },
        )
        assert prepared_document.status_code == 201, prepared_document.get_data(as_text=True)
        prepared_document_id = prepared_document.get_json()["document"]["id"]
    onboarding = client.get("/auth/onboarding", headers=headers)
    assert onboarding.status_code == 200, onboarding.get_data(as_text=True)
    assert onboarding.get_json()["organization_id"] == organization_id
    prepared_documents = client.get("/auth/onboarding/verification-documents", headers=headers)
    assert prepared_documents.status_code == 200
    assert [item["id"] for item in prepared_documents.get_json()["documents"]] == [prepared_document_id]
    downloaded_prepared_document = client.get(
        f"/auth/onboarding/verification-documents/{prepared_document_id}/download",
        headers=headers,
    )
    assert downloaded_prepared_document.status_code == 200
    assert downloaded_prepared_document.data == b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF"
    assisted_case = client.get("/auth/onboarding/assisted-case", headers=headers)
    assert assisted_case.status_code == 200, assisted_case.get_data(as_text=True)
    assisted_case_body = assisted_case.get_json()["case"]
    assert assisted_case_body["details"]["organization_name"] == "Invited Organization"
    assert assisted_case_body["details"]["administrator_email"] == email
    assert assisted_case_body["assigned_representative"] == {"name": "Onboarding Specialist"}
    assert len(assisted_case_body["sessions"]) == 1
    assert assisted_case_body["sessions"][0]["agenda"] == "Review the onboarding checklist."
    assert assisted_case_body["sessions"][0]["location_or_link"] == "PesaGuard office"
    assert assisted_case_body["sessions"][0]["representative_name"] == "Onboarding Specialist"
    assert "private-operations-actor" not in assisted_case.get_data(as_text=True)
    assert "private staff preparation notes" not in assisted_case.get_data(as_text=True)
    assert "internal_notes" not in assisted_case_body["sessions"][0]
    assert "notes" not in assisted_case_body["details"]
    assert "private operations note" not in assisted_case.get_data(as_text=True)
    assert "private-operations-actor" not in assisted_case.get_data(as_text=True)
    assert "assigned_to_user_id" not in assisted_case_body
    assert "created_by_user_id" not in assisted_case_body

    with SessionLocal() as session:
        organization = session.query(Organization).filter_by(
            id=organization_id,
            tenant_id=tenant_id,
        ).one()
        membership = session.query(OrganizationMembership).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
            user_id=user_id,
        ).first()
        account = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).one()
        assert organization.owner_user_id == user_id
        assert membership is not None
        assert membership.role == "owner"
        assert membership.active is True
        assert account.attributes["organization_id"] == organization_id
        assert account.attributes["onboarding_method"] == "ASSISTED"
        assert account.attributes["invitation_id"] == invitation_id

    replay = client.post(
        "/auth/invitations/accept",
        headers=headers,
        json={"token": token},
    )
    assert replay.status_code == 410
    invalid_preview = client.get(
        f"/auth/onboarding/invitations/validate/{uuid.uuid4().hex * 2}",
    )
    assert invalid_preview.status_code == 404
    unauthorized_admin_access = client.get(
        "/auth/onboarding/admin/applications",
        headers=headers,
    )
    assert unauthorized_admin_access.status_code == 403

    foreign_tenant_id = f"foreign-onboarding-{uuid.uuid4().hex[:8]}"
    foreign_token = f"foreign-onboarding-invitation-{uuid.uuid4().hex}{uuid.uuid4().hex}"
    with SessionLocal() as session:
        foreign_organization_id = f"org-foreign-{uuid.uuid4().hex[:12]}"
        session.add(Organization(
            id=foreign_organization_id,
            tenant_id=foreign_tenant_id,
            name="Foreign Organization",
            slug=f"foreign-{uuid.uuid4().hex[:8]}",
            owner_user_id=None,
            onboarding_method="ASSISTED",
            status="draft",
            settings={},
        ))
        session.add(OrganizationInvitation(
            id=f"invite-foreign-{uuid.uuid4().hex[:12]}",
            tenant_id=foreign_tenant_id,
            organization_id=foreign_organization_id,
            email=email.strip().lower(),
            role="owner",
            invitation_type="onboarding_admin",
            token_digest=hashlib.sha256(foreign_token.encode("utf-8")).hexdigest(),
            status="pending",
            provider_status="accepted",
            invited_by_user_id="platform-operator",
            created_at=datetime.now(UTC),
            expires_at=datetime.now(UTC) + timedelta(days=1),
        ))
        session.commit()
    cross_tenant_acceptance = client.post(
        "/auth/invitations/accept",
        headers=headers,
        json={"token": foreign_token},
    )
    assert cross_tenant_acceptance.status_code == 404


def test_team_invitation_acceptance_queues_catalog_email_for_verified_inviter(client, monkeypatch):
    monkeypatch.setenv(
        "PESAGUARD_EMAIL_DELIVERY_ENCRYPTION_KEY",
        base64.b64encode(b"t" * 32).decode(),
    )
    monkeypatch.setenv("PESAGUARD_EMAIL_DELIVERY_KEY_VERSION", "1")
    from pesaguard.workers.notifications.delivery_capabilities import (
        create_invitation_issuance_capability,
    )

    suffix = uuid.uuid4().hex[:10]
    tenant_id = f"team-invite-{suffix}"
    inviter_id = f"inviter-{suffix}"
    invitee_id = f"invitee-{suffix}"
    organization_id = f"org-team-invite-{suffix}"
    invitation_id = f"invite-team-{suffix}"
    token = secrets.token_urlsafe(32)
    now = datetime.now(UTC)
    with SessionLocal() as session:
        session.add_all([
            UserAccount(
                id=inviter_id,
                tenant_id=tenant_id,
                username="Verified Workspace Owner",
                email=f"inviter-{suffix}@example.com",
                attributes={"email_verified": True, "display_name": "Workspace Owner"},
                status="active",
            ),
            UserAccount(
                id=invitee_id,
                tenant_id=tenant_id,
                username="Invited Finance Member",
                email=f"invitee-{suffix}@example.com",
                attributes={"email_verified": True, "display_name": "Finance Member"},
                status="active",
            ),
            Organization(
                id=organization_id,
                tenant_id=tenant_id,
                name="Team Invitation Organization",
                slug=f"team-invite-{suffix}",
                owner_user_id=inviter_id,
                status="active",
                settings={},
            ),
            OrganizationMembership(
                id=f"membership-owner-{suffix}",
                tenant_id=tenant_id,
                user_id=inviter_id,
                organization_id=organization_id,
                role="owner",
                active=True,
            ),
            OrganizationInvitation(
                id=invitation_id,
                tenant_id=tenant_id,
                organization_id=organization_id,
                email=f"invitee-{suffix}@example.com",
                role="analyst",
                invitation_type="team",
                purpose="TEAM_MEMBER",
                token_digest=hashlib.sha256(token.encode("utf-8")).hexdigest(),
                status="pending",
                provider_status="accepted",
                invited_by_user_id=inviter_id,
                created_at=now,
                expires_at=now + timedelta(days=1),
            ),
        ])
        invitation = session.get(OrganizationInvitation, invitation_id)
        create_invitation_issuance_capability(session, invitation, token)
        session.commit()

    invitee = User(
        user_id=invitee_id,
        username="Invited Finance Member",
        tenant_id=tenant_id,
        roles=[],
        permissions=[],
    )
    headers = {"Authorization": "Bearer team-invitation-acceptance"}
    with monkeypatch.context() as auth:
        auth.setattr(
            AuthRBAC,
            "verify_token",
            classmethod(lambda _cls, _token: invitee),
        )
        accepted = client.post(
            "/auth/invitations/accept",
            headers=headers,
            json={"token": token},
        )
    assert accepted.status_code == 200, accepted.get_data(as_text=True)
    accepted_payload = accepted.get_json()
    assert accepted_payload["role"] == "analyst"
    assert accepted_payload["roles"] == ["analyst"]
    assert accepted_payload["session_id"]
    assert accepted_payload["access_token"]
    assert "refresh_token" not in accepted_payload
    assert any(cookie.startswith("pesaguard_session=") for cookie in accepted.headers.getlist("Set-Cookie"))
    with SessionLocal() as session:
        notification = session.query(CommunicationNotification).filter_by(
            tenant_id=tenant_id,
            template_id="email.catalog.invitation_accepted",
        ).one()
        outbox = session.query(CommunicationOutboxEntry).filter_by(
            tenant_id=tenant_id,
            notification_id=notification.id,
        ).one()
        membership = session.query(OrganizationMembership).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
            user_id=invitee_id,
        ).one()
        assert membership.role == "analyst"
        assert membership.active is True
        account = session.query(UserAccount).filter_by(
            id=invitee_id,
            tenant_id=tenant_id,
        ).one()
        assert account.roles == ["analyst"]
        assert "execute:reconciliation" in account.permissions
        assert "review:discrepancies" in account.permissions
        assert "write:investigation_notes" in account.permissions
        assert "write:discrepancies" not in account.permissions
        assert account.attributes["onboarding_completed"] is True
        accepted_session = session.query(UserSession).filter_by(
            id=accepted_payload["session_id"],
            tenant_id=tenant_id,
            user_id=invitee_id,
        ).one()
        assert accepted_session.active is True
        assert accepted_session.session_metadata["roles"] == ["analyst"]
        assert session.query(CommunicationEmailDeliveryCapability).filter_by(
            related_invitation_id=invitation_id,
        ).count() == 0
        assert notification.recipient == f"inviter-{suffix}@example.com"
        assert notification.status == "queued"
        assert notification.metadata_json["catalog_key"] == "invitation_accepted"
        assert notification.metadata_json["event_reference"] == invitation_id
        assert "Finance Member" in notification.metadata_json["text"]
        assert outbox.status == "pending"
        session.query(CommunicationOutboxEntry).filter_by(tenant_id=tenant_id).delete(
            synchronize_session=False,
        )
        session.query(CommunicationNotification).filter_by(tenant_id=tenant_id).delete(
            synchronize_session=False,
        )
        session.query(OrganizationInvitation).filter_by(
            id=invitation_id,
            tenant_id=tenant_id,
        ).delete(synchronize_session=False)
        session.query(OrganizationMembership).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
        ).delete(synchronize_session=False)
        session.query(Organization).filter_by(
            id=organization_id,
            tenant_id=tenant_id,
        ).delete(synchronize_session=False)
        session.query(UserSession).filter_by(
            id=accepted_payload["session_id"],
            tenant_id=tenant_id,
        ).delete(synchronize_session=False)
        session.query(UserAccount).filter(
            UserAccount.tenant_id == tenant_id,
            UserAccount.id.in_([inviter_id, invitee_id]),
        ).delete(synchronize_session=False)
        session.commit()


def test_organization_access_request_approval_uses_team_invitation_and_fulfills_on_acceptance(
    client,
    monkeypatch,
):
    from urllib.parse import parse_qs, urlparse

    from pesaguard_backend_pipeline.data_protection import encrypt_value

    suffix = uuid.uuid4().hex[:12]
    tenant_id = f"access-request-{suffix}"
    organization_id = f"org-access-request-{suffix}"
    owner_id = f"owner-access-request-{suffix}"
    applicant_id = f"applicant-access-request-{suffix}"
    request_id = f"membership-request-{suffix}"
    now = datetime.now(UTC)
    applicant_email = f"applicant-{suffix}@example.com"
    with SessionLocal() as session:
        session.add_all([
            UserAccount(
                id=owner_id,
                tenant_id=tenant_id,
                username="Workspace Owner",
                email=f"owner-{suffix}@example.com",
                roles=["owner"],
                permissions=["manage:organization"],
                attributes={"email_verified": True, "organization_id": organization_id},
                status="active",
            ),
            UserAccount(
                id=applicant_id,
                tenant_id=tenant_id,
                username="Workspace Applicant",
                email=applicant_email,
                roles=["analyst"],
                permissions=[],
                attributes={"email_verified": True},
                status="active",
            ),
            Organization(
                id=organization_id,
                tenant_id=tenant_id,
                name="Access Request Workspace",
                slug=f"access-request-{suffix}",
                owner_user_id=owner_id,
                status="active",
                settings={},
            ),
            AssistedOnboardingRequest(
                id=request_id,
                reference_number=f"PG-ASSIST-2026-{suffix.upper()}",
                idempotency_key=str(uuid.uuid4()),
                payload_fingerprint="a" * 64,
                idempotency_client_fingerprint="b" * 64,
                full_name="Workspace Applicant",
                work_email=applicant_email,
                organization_name="Access Request Workspace",
                request_type="membership_access",
                requested_role="analyst",
                requested_organization_id=organization_id,
                requester_user_id=applicant_id,
                status="RECEIVED",
                encrypted_details=encrypt_value(json.dumps({
                    "phone": "+254712345678",
                    "job_title": "Finance analyst",
                    "department": "Finance",
                    "preferred_contact_method": "email",
                    "description": "I need access to reconcile organization transactions.",
                })),
                tracking_token_hash="c" * 64,
                tracking_expires_at=now + timedelta(days=30),
                consent_at=now,
                created_at=now,
                updated_at=now,
            ),
        ])
        session.commit()

    from pesaguard.workers.notifications import delivery_capabilities

    monkeypatch.setattr(
        delivery_capabilities,
        "create_invitation_issuance_capability",
        lambda *_args, **_kwargs: None,
    )
    sent_invites = []
    monkeypatch.setattr(
        advanced_features,
        "send_team_invite_email",
        lambda **kwargs: sent_invites.append(kwargs)
        or SimpleNamespace(ok=True, message_id="mock-access-invite", error_code=None, error_reason=None),
    )
    monkeypatch.setattr(advanced_features, "_add_onboarding_audit", lambda *_args, **_kwargs: None)
    endpoint = advanced_features.decide_onboarding_access_request
    while hasattr(endpoint, "__wrapped__"):
        endpoint = endpoint.__wrapped__

    owner = User(
        user_id=owner_id,
        username="Workspace Owner",
        tenant_id=tenant_id,
        roles=["owner"],
        permissions=["manage:organization"],
    )
    with app.test_request_context(
        f"/auth/onboarding/team/access-requests/{request_id}/decision",
        method="POST",
        json={"decision": "approve"},
    ):
        g.user = owner
        response, status_code = endpoint(request_id)
    assert status_code == 200
    assert response.get_json()["status"] == "APPROVED"
    assert response.get_json()["invitation"]["role"] == "analyst"
    assert len(sent_invites) == 1
    invitation_token = parse_qs(urlparse(sent_invites[0]["invite_url"]).query)["token"][0]

    with SessionLocal() as session:
        request_record = session.query(AssistedOnboardingRequest).filter_by(id=request_id).one()
        invitation = session.query(OrganizationInvitation).filter_by(
            source_access_request_id=request_id,
        ).one()
        approval_event = session.query(AssistedOnboardingRequestEvent).filter_by(
            request_id=request_id,
            event_type="organization_request_approved",
        ).one()
        assert request_record.status == "APPROVED"
        assert invitation.role == "analyst"
        assert invitation.email == applicant_email
        assert approval_event.actor_user_id == owner_id
        assert approval_event.details["invitation_id"] == invitation.id
        assert session.query(OrganizationMembership).filter_by(
            organization_id=organization_id,
            user_id=applicant_id,
            active=True,
        ).count() == 0

    applicant = User(
        user_id=applicant_id,
        username="Workspace Applicant",
        tenant_id=tenant_id,
        roles=["analyst"],
        permissions=[],
    )
    monkeypatch.setattr(
        AuthRBAC,
        "verify_token",
        classmethod(lambda _cls, _token: applicant),
    )
    with SessionLocal() as session:
        session.query(UserAccount).filter_by(
            id=applicant_id,
            tenant_id=tenant_id,
        ).one().status = "suspended"
        session.commit()
    suspended_acceptance = client.post(
        "/auth/invitations/accept",
        headers={"Authorization": "Bearer membership-access-acceptance"},
        json={"token": invitation_token},
    )
    assert suspended_acceptance.status_code == 403
    with SessionLocal() as session:
        session.query(UserAccount).filter_by(
            id=applicant_id,
            tenant_id=tenant_id,
        ).one().status = "active"
        session.commit()
    accepted = client.post(
        "/auth/invitations/accept",
        headers={"Authorization": "Bearer membership-access-acceptance"},
        json={"token": invitation_token},
    )
    assert accepted.status_code == 200, accepted.get_data(as_text=True)
    assert accepted.get_json()["role"] == "analyst"
    with SessionLocal() as session:
        request_record = session.query(AssistedOnboardingRequest).filter_by(id=request_id).one()
        invitation = session.query(OrganizationInvitation).filter_by(
            source_access_request_id=request_id,
        ).one()
        membership = session.query(OrganizationMembership).filter_by(
            organization_id=organization_id,
            user_id=applicant_id,
            active=True,
        ).one()
        fulfillment_event = session.query(AssistedOnboardingRequestEvent).filter_by(
            request_id=request_id,
            event_type="request_fulfilled",
        ).one()
        assert request_record.status == "FULFILLED"
        assert invitation.status == "accepted"
        assert membership.role == "analyst"
        assert fulfillment_event.actor_user_id == applicant_id
        assert fulfillment_event.details["invitation_id"] == invitation.id

    with SessionLocal() as session:
        session.query(AssistedOnboardingRequestEvent).filter_by(request_id=request_id).delete()
        session.query(AssistedOnboardingRequest).filter_by(id=request_id).delete()
        session.query(OrganizationMembership).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
        ).delete()
        session.query(OrganizationInvitation).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
        ).delete()
        session.query(Organization).filter_by(id=organization_id, tenant_id=tenant_id).delete()
        session.query(UserAccount).filter(
            UserAccount.tenant_id == tenant_id,
            UserAccount.id.in_([owner_id, applicant_id]),
        ).delete(synchronize_session=False)
        session.commit()


def test_team_directory_is_scoped_to_the_authenticated_organization(client, monkeypatch):
    suffix = uuid.uuid4().hex[:10]
    tenant_id = f"team-directory-{suffix}"
    caller_id = f"directory-caller-{suffix}"
    local_member_id = f"directory-local-{suffix}"
    foreign_member_id = f"directory-foreign-{suffix}"
    organization_id = f"org-directory-{suffix}"
    foreign_organization_id = f"org-directory-other-{suffix}"
    with SessionLocal() as session:
        session.add_all([
            Organization(
                id=organization_id,
                tenant_id=tenant_id,
                name="Directory Organization",
                slug=f"directory-{suffix}",
                status="active",
                settings={"activation": {"status": "ACTIVE", "activated_by_user_id": f"admin-{suffix}"}},
            ),
            Organization(
                id=foreign_organization_id,
                tenant_id=tenant_id,
                name="Other Organization",
                slug=f"directory-other-{suffix}",
                status="active",
                settings={},
            ),
            UserAccount(
                id=caller_id,
                tenant_id=tenant_id,
                username="Directory Auditor",
                attributes={
                    "organization_id": organization_id,
                    "email_verified": True,
                    "onboarding_completed": True,
                },
                roles=["auditor"],
                status="active",
            ),
            UserAccount(
                id=local_member_id,
                tenant_id=tenant_id,
                username="Local Analyst",
                attributes={
                    "organization_id": organization_id,
                    "email_verified": True,
                    "onboarding_completed": True,
                },
                roles=["analyst"],
                status="active",
            ),
            UserAccount(
                id=foreign_member_id,
                tenant_id=tenant_id,
                username="Foreign Analyst",
                attributes={
                    "organization_id": foreign_organization_id,
                    "email_verified": True,
                    "onboarding_completed": True,
                },
                roles=["analyst"],
                status="active",
            ),
            OrganizationMembership(
                id=f"membership-directory-caller-{suffix}",
                tenant_id=tenant_id,
                user_id=caller_id,
                organization_id=organization_id,
                role="auditor",
                active=True,
            ),
            OrganizationMembership(
                id=f"membership-directory-local-{suffix}",
                tenant_id=tenant_id,
                user_id=local_member_id,
                organization_id=organization_id,
                role="analyst",
                active=True,
            ),
            OrganizationMembership(
                id=f"membership-directory-foreign-{suffix}",
                tenant_id=tenant_id,
                user_id=foreign_member_id,
                organization_id=foreign_organization_id,
                role="analyst",
                active=True,
            ),
        ])
        session.commit()

    principal = User(
        user_id=caller_id,
        username="Directory Auditor",
        tenant_id=tenant_id,
        roles=["auditor"],
        permissions=["read:team_directory"],
        organization_id=organization_id,
    )
    with monkeypatch.context() as auth:
        auth.setattr(
            AuthRBAC,
            "verify_token",
            classmethod(lambda _cls, _token: principal),
        )
        response = client.get(
            "/auth/team/directory",
            headers={"Authorization": "Bearer team-directory-test"},
        )

    assert response.status_code == 200
    items = response.get_json()["items"]
    assert {item["id"] for item in items} == {
        f"membership-directory-caller-{suffix}",
        f"membership-directory-local-{suffix}",
    }
    assert all(item["name"] != "Foreign Analyst" for item in items)
    assert all("email" not in item for item in items)
    with SessionLocal() as session:
        session.query(OrganizationMembership).filter(
            OrganizationMembership.tenant_id == tenant_id,
        ).delete(synchronize_session=False)
        session.query(UserAccount).filter(
            UserAccount.tenant_id == tenant_id,
        ).delete(synchronize_session=False)
        session.query(Organization).filter(
            Organization.tenant_id == tenant_id,
        ).delete(synchronize_session=False)
        session.commit()


def test_auditor_document_records_are_organization_scoped_and_analyst_denied(client, monkeypatch):
    suffix = uuid.uuid4().hex[:10]
    tenant_id = f"document-records-{suffix}"
    caller_id = f"document-auditor-{suffix}"
    organization_id = f"org-documents-{suffix}"
    foreign_organization_id = f"org-documents-other-{suffix}"
    document_ids = {f"document-local-{suffix}", f"document-foreign-{suffix}"}
    with SessionLocal() as session:
        session.add_all([
            Organization(
                id=organization_id,
                tenant_id=tenant_id,
                name="Document Organization",
                slug=f"documents-{suffix}",
                status="active",
                settings={"activation": {"status": "ACTIVE", "activated_by_user_id": f"admin-{suffix}"}},
            ),
            Organization(
                id=foreign_organization_id,
                tenant_id=tenant_id,
                name="Other Document Organization",
                slug=f"documents-other-{suffix}",
                status="active",
                settings={},
            ),
            UserAccount(
                id=caller_id,
                tenant_id=tenant_id,
                username="Document Auditor",
                attributes={
                    "organization_id": organization_id,
                    "email_verified": True,
                    "onboarding_completed": True,
                },
                roles=["auditor"],
                status="active",
            ),
            OrganizationMembership(
                id=f"membership-documents-{suffix}",
                tenant_id=tenant_id,
                user_id=caller_id,
                organization_id=organization_id,
                role="auditor",
                active=True,
            ),
            OnboardingEvidenceDocument(
                id=f"document-local-{suffix}",
                tenant_id=tenant_id,
                organization_id=organization_id,
                user_id=caller_id,
                document_type="certificate_of_incorporation",
                file_name="private-filename.pdf",
                content_type="application/pdf",
                size_bytes=123,
                content_sha256="a" * 64,
                encrypted_content="encrypted-document",
            ),
            OnboardingEvidenceDocument(
                id=f"document-foreign-{suffix}",
                tenant_id=tenant_id,
                organization_id=foreign_organization_id,
                user_id=caller_id,
                document_type="kra_pin_certificate",
                file_name="other-private-filename.pdf",
                content_type="application/pdf",
                size_bytes=456,
                content_sha256="b" * 64,
                encrypted_content="other-encrypted-document",
            ),
        ])
        session.commit()

    auditor = User(
        user_id=caller_id,
        username="Document Auditor",
        tenant_id=tenant_id,
        roles=["auditor"],
        permissions=["read:organization_documents"],
        organization_id=organization_id,
    )
    analyst = User(
        user_id=caller_id,
        username="Document Analyst",
        tenant_id=tenant_id,
        roles=["analyst"],
        permissions=[],
        organization_id=organization_id,
    )
    with monkeypatch.context() as auth:
        auth.setattr(AuthRBAC, "verify_token", classmethod(lambda _cls, _token: auditor))
        response = client.get(
            "/auth/organization/documents?page=1&per_page=10",
            headers={"Authorization": "Bearer document-records-auditor"},
        )
    assert response.status_code == 200
    result = response.get_json()
    assert result["total"] == 1
    assert {item["id"] for item in result["items"]} == {f"document-local-{suffix}"}
    assert "private-filename.pdf" not in response.get_data(as_text=True)
    assert "content_sha256" not in result["items"][0]
    with monkeypatch.context() as auth:
        auth.setattr(AuthRBAC, "verify_token", classmethod(lambda _cls, _token: analyst))
        denied = client.get(
            "/auth/organization/documents",
            headers={"Authorization": "Bearer document-records-analyst"},
        )
    assert denied.status_code == 403
    with SessionLocal() as session:
        session.query(OnboardingEvidenceDocument).filter(
            OnboardingEvidenceDocument.id.in_(document_ids),
        ).delete(synchronize_session=False)
        session.query(OrganizationMembership).filter_by(tenant_id=tenant_id).delete(
            synchronize_session=False,
        )
        session.query(UserAccount).filter_by(tenant_id=tenant_id).delete(
            synchronize_session=False,
        )
        session.query(Organization).filter_by(tenant_id=tenant_id).delete(
            synchronize_session=False,
        )
        session.commit()


def test_assisted_case_profile_edits_validate_sync_draft_org_and_audit_changes():
    import json

    from pesaguard_backend_pipeline.data_protection import decrypt_value, encrypt_value

    tenant_id = f"assisted-profile-{uuid.uuid4().hex[:8]}"
    organization_id = f"org-{uuid.uuid4().hex[:12]}"
    case_id = f"assist-{uuid.uuid4().hex[:12]}"
    with SessionLocal() as session:
        session.add(Organization(
            id=organization_id,
            tenant_id=tenant_id,
            name="Original Organization",
            slug=f"original-{uuid.uuid4().hex[:8]}",
            owner_user_id=None,
            onboarding_method="ASSISTED",
            status="draft",
            settings={},
        ))
        session.add(AssistedOnboardingCase(
            id=case_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
            created_by_user_id="profile-operator",
            status="open",
            encrypted_details=encrypt_value(json.dumps({
                "organization_name": "Original Organization",
                "organization_type": "SACCO",
                "registration_number": "",
                "administrator_name": "Authorized Administrator",
                "administrator_email": "admin@example.co.ke",
                "notes": "",
            })),
            created_at=datetime.now(UTC),
            updated_at=datetime.now(UTC),
        ))
        session.add(Organization(
            id=f"org-duplicate-{uuid.uuid4().hex[:12]}",
            tenant_id=tenant_id,
            name="Existing Organization",
            slug="existing-organization",
            owner_user_id=None,
            onboarding_method="ASSISTED",
            status="draft",
            settings={},
        ))
        session.commit()

    operator = User(
        user_id="profile-operator",
        username="profile-operator",
        tenant_id=tenant_id,
        roles=["platform-admin"],
        permissions=["manage:all_tenants"],
    )
    update_case = onboarding_workflow_routes.update_assisted_onboarding_case.__wrapped__
    with app.test_request_context(
        f"/auth/onboarding/admin/assisted-cases/{case_id}",
        method="PATCH",
        json={
            "details": {
                "organization_name": "Updated Cooperative",
                "registration_number": "REG 12345",
                "administrator_email": " NEWADMIN@EXAMPLE.CO.KE ",
            },
            "notes": "Reviewed source documents.",
        },
    ):
        g.user = operator
        response, status = update_case(case_id)
    assert status == 200
    assert response.get_json()["case"]["details"]["administrator_email"] == "newadmin@example.co.ke"

    with SessionLocal() as session:
        organization = session.query(Organization).filter_by(
            id=organization_id,
            tenant_id=tenant_id,
        ).one()
        case = session.query(AssistedOnboardingCase).filter_by(id=case_id, tenant_id=tenant_id).one()
        event = session.query(OnboardingTimelineEvent).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
            event_type="assisted_case_updated",
        ).one()
        details = json.loads(decrypt_value(case.encrypted_details))
        assert organization.name == "Updated Cooperative"
        assert organization.slug == "updated-cooperative"
        assert organization.registration_number_digest == onboarding_workflow_routes._registration_digest("REG 12345")
        assert details["notes"] == "Reviewed source documents."
        assert event.actor_user_id == operator.user_id
        assert set(event.details["changed_fields"]) == {
            "administrator_email",
            "notes",
            "organization_name",
            "registration_number",
            "status",
        }
        assert "ADMIN@EXAMPLE.CO.KE" not in json.dumps(event.details)

    with app.test_request_context(
        f"/auth/onboarding/admin/assisted-cases/{case_id}",
        method="PATCH",
        json={"details": {"private_override": "not permitted"}},
    ):
        g.user = operator
        response, status = update_case(case_id)
    assert status == 400
    assert response.get_json()["error"] == "invalid_case_details"

    with app.test_request_context(
        f"/auth/onboarding/admin/assisted-cases/{case_id}",
        method="PATCH",
        json={"details": {"organization_name": "Existing Organization"}},
    ):
        g.user = operator
        response, status = update_case(case_id)
    assert status == 409
    assert response.get_json()["error"] == "organization_already_exists"

    with SessionLocal() as session:
        organization = session.query(Organization).filter_by(
            id=organization_id,
            tenant_id=tenant_id,
        ).one()
        assert organization.name == "Updated Cooperative"
        case = session.query(AssistedOnboardingCase).filter_by(
            id=case_id,
            tenant_id=tenant_id,
        ).one()
        token = secrets.token_urlsafe(32)
        invitation_id = f"invite-{uuid.uuid4().hex[:12]}"
        session.add(OrganizationInvitation(
            id=invitation_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
            email="newadmin@example.co.ke",
            role="owner",
            invitation_type="onboarding_admin",
            assisted_case_id=case_id,
            token_digest=hashlib.sha256(token.encode("utf-8")).hexdigest(),
            status="pending",
            provider_status="accepted",
            invited_by_user_id=operator.user_id,
            created_at=datetime.now(UTC),
            expires_at=datetime.now(UTC) + timedelta(days=1),
        ))
        case.invitation_id = invitation_id
        session.commit()

    with app.test_request_context(
        f"/auth/onboarding/admin/assisted-cases/{case_id}",
        method="PATCH",
        json={"details": {"organization_name": "Changed After Invitation"}},
    ):
        g.user = operator
        response, status = update_case(case_id)
    assert status == 409
    assert response.get_json()["error"] == "case_profile_locked_after_invitation"

    with app.test_request_context(
        f"/auth/onboarding/admin/assisted-cases/{case_id}",
        method="PATCH",
        json={"status": "approved"},
    ):
        g.user = operator
        response, status = update_case(case_id)
    assert status == 400
    assert response.get_json()["error"] == "invalid_case_status"


def test_expired_team_invitation_queues_catalog_email_for_invited_recipient(client, monkeypatch):
    suffix = uuid.uuid4().hex[:10]
    tenant_id = f"expired-team-invite-{suffix}"
    inviter_id = f"inviter-{suffix}"
    invitee_id = f"invitee-{suffix}"
    organization_id = f"org-expired-team-invite-{suffix}"
    invitation_id = f"invite-expired-{suffix}"
    token = f"expired-team-invitation-{uuid.uuid4().hex}"
    now = datetime.now(UTC)
    with SessionLocal() as session:
        session.add_all([
            UserAccount(
                id=inviter_id,
                tenant_id=tenant_id,
                username="Verified Workspace Owner",
                email=f"inviter-{suffix}@example.com",
                attributes={"email_verified": True},
                status="active",
            ),
            UserAccount(
                id=invitee_id,
                tenant_id=tenant_id,
                username="Invited Finance Member",
                email=f"invitee-{suffix}@example.com",
                attributes={"email_verified": True},
                status="active",
            ),
            Organization(
                id=organization_id,
                tenant_id=tenant_id,
                name="Expired Invitation Organization",
                slug=f"expired-team-invite-{suffix}",
                owner_user_id=inviter_id,
                status="active",
                settings={},
            ),
            OrganizationInvitation(
                id=invitation_id,
                tenant_id=tenant_id,
                organization_id=organization_id,
                email=f"invitee-{suffix}@example.com",
                role="analyst",
                invitation_type="team",
                purpose="TEAM_MEMBER",
                token_digest=hashlib.sha256(token.encode("utf-8")).hexdigest(),
                status="pending",
                provider_status="accepted",
                invited_by_user_id=inviter_id,
                created_at=now - timedelta(days=8),
                expires_at=now - timedelta(minutes=1),
            ),
        ])
        session.commit()

    invitee = User(
        user_id=invitee_id,
        username="Invited Finance Member",
        tenant_id=tenant_id,
        roles=[],
        permissions=[],
    )
    with monkeypatch.context() as auth:
        auth.setattr(
            AuthRBAC,
            "verify_token",
            classmethod(lambda _cls, _token: invitee),
        )
        response = client.post(
            "/auth/invitations/accept",
            headers={"Authorization": "Bearer expired-invitation"},
            json={"token": token},
        )
    assert response.status_code == 410
    with SessionLocal() as session:
        invitation = session.query(OrganizationInvitation).filter_by(
            id=invitation_id,
            tenant_id=tenant_id,
        ).one()
        notification = session.query(CommunicationNotification).filter_by(
            tenant_id=tenant_id,
            template_id="email.catalog.invitation_expired",
        ).one()
        outbox = session.query(CommunicationOutboxEntry).filter_by(
            notification_id=notification.id,
        ).one()
        in_app_notice = session.query(OnboardingInAppNotification).filter_by(
            tenant_id=tenant_id,
            user_id=invitee_id,
            notification_type="account_security",
            title="Organization invitation expired",
        ).one()
        assert invitation.status == "expired"
        assert notification.recipient == f"invitee-{suffix}@example.com"
        assert notification.status == "queued"
        assert token not in notification.metadata_json["text"]
        assert outbox.status == "pending"
        assert in_app_notice.organization_id == organization_id
        session.delete(invitation)
        session.query(Organization).filter_by(
            id=organization_id,
            tenant_id=tenant_id,
        ).delete(synchronize_session=False)
        session.query(UserAccount).filter_by(tenant_id=tenant_id).delete(synchronize_session=False)
        session.commit()


def test_operations_can_list_resend_and_revoke_onboarding_invitations(monkeypatch):
    monkeypatch.setenv(
        "PESAGUARD_EMAIL_DELIVERY_ENCRYPTION_KEY",
        base64.b64encode(b"i" * 32).decode(),
    )
    monkeypatch.setenv("PESAGUARD_EMAIL_DELIVERY_KEY_VERSION", "1")
    tenant_id = f"invitation-management-{uuid.uuid4().hex[:8]}"
    organization_id = f"org-{uuid.uuid4().hex[:12]}"
    invitation_id = f"invite-{uuid.uuid4().hex[:12]}"
    original_token = secrets.token_urlsafe(32)
    original_digest = hashlib.sha256(original_token.encode("utf-8")).hexdigest()
    with SessionLocal() as session:
        session.add(Organization(
            id=organization_id,
            tenant_id=tenant_id,
            name="Invitation Management Test",
            slug=f"invitation-management-{uuid.uuid4().hex[:8]}",
            owner_user_id=None,
            onboarding_method="ASSISTED",
            status="draft",
            settings={},
        ))
        session.add(OrganizationInvitation(
            id=invitation_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
            email="admin@example.com",
            role="owner",
            invitation_type="onboarding_admin",
            token_digest=original_digest,
            status="pending",
            provider_status="unknown",
            invited_by_user_id="operations-user",
            created_at=datetime.now(UTC),
            expires_at=datetime.now(UTC) + timedelta(days=2),
        ))
        session.commit()

    administrator = User(
        user_id="invitation-management-operator",
        username="invitation-management-operator",
        tenant_id="platform-system",
        roles=["platform-admin"],
        permissions=["manage:all_tenants"],
    )
    with app.test_request_context(
        "/auth/onboarding/admin/invitations",
        method="GET",
        headers={"Authorization": "Bearer test"},
    ):
        g.user = administrator
        response, status = onboarding_workflow_routes.list_onboarding_invitations()
    assert status == 200
    invitation_json = next(
        item for item in response.get_json()["items"] if item["id"] == invitation_id
    )
    assert invitation_json["organization_name"] == "Invitation Management Test"
    assert "token_digest" not in invitation_json

    sent_tokens = []

    def accept_email(**kwargs):
        sent_tokens.append(kwargs["token"])
        return SimpleNamespace(ok=True, message_id="mock-email", error_code=None, error_reason=None)

    monkeypatch.setattr(onboarding_workflow_routes, "_invitation_email", accept_email)
    with app.test_request_context(
        f"/auth/onboarding/admin/invitations/{invitation_id}/resend",
        method="POST",
        headers={"Authorization": "Bearer test"},
        json={},
    ):
        g.user = administrator
        response, status = onboarding_workflow_routes.resend_onboarding_invitation(invitation_id)
    assert status == 200
    assert response.get_json()["email_provider_accepted"] is True
    assert response.get_json()["delivery_confirmed"] is False
    assert len(sent_tokens) == 1
    assert "token_digest" not in response.get_json()["invitation"]

    with app.test_request_context(
        f"/auth/onboarding/invitations/validate/{original_token}",
        method="GET",
    ):
        response, status = onboarding_workflow_routes.validate_onboarding_invitation(original_token)
    assert status == 404
    with app.test_request_context(
        f"/auth/onboarding/invitations/validate/{sent_tokens[0]}",
        method="GET",
    ):
        response, status = onboarding_workflow_routes.validate_onboarding_invitation(sent_tokens[0])
    assert status == 200

    with app.test_request_context(
        f"/auth/onboarding/admin/invitations/{invitation_id}/extend",
        method="POST",
        headers={"Authorization": "Bearer test"},
        json={"days": 14},
    ):
        g.user = administrator
        response, status = onboarding_workflow_routes.extend_onboarding_invitation(invitation_id)
    assert status == 200

    with SessionLocal() as session:
        invitation = session.query(OrganizationInvitation).filter_by(id=invitation_id).one()
        rotated_digest = invitation.token_digest
        assert rotated_digest != original_digest
        assert rotated_digest == hashlib.sha256(sent_tokens[0].encode("utf-8")).hexdigest()
        assert session.query(CommunicationEmailDeliveryCapability).filter_by(
            related_invitation_id=invitation_id,
        ).count() == 0
        assert invitation.status == "pending"
        assert invitation.provider_status == "accepted"
        expires_at = invitation.expires_at
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=UTC)
        assert expires_at > datetime.now(UTC) + timedelta(days=6)

    with app.test_request_context(
        f"/auth/onboarding/admin/invitations/{invitation_id}/revoke",
        method="POST",
        headers={"Authorization": "Bearer test"},
        json={},
    ):
        g.user = administrator
        response, status = onboarding_workflow_routes.revoke_onboarding_invitation(invitation_id)
    assert status == 200
    assert response.get_json()["status"] == "revoked"

    with app.test_request_context(
        f"/auth/onboarding/invitations/validate/{sent_tokens[0]}",
        method="GET",
    ):
        response, status = onboarding_workflow_routes.validate_onboarding_invitation(sent_tokens[0])
    assert status == 404

    with SessionLocal() as session:
        invitation = session.query(OrganizationInvitation).filter_by(id=invitation_id).one()
        assert invitation.status == "revoked"
        assert invitation.revoked_at is not None
        session.delete(invitation)
        session.query(Organization).filter_by(id=organization_id, tenant_id=tenant_id).delete()
        session.commit()


def test_rejected_application_reapplication_appeal_and_tenant_lifecycle(monkeypatch):
    tenant_id = f"lifecycle-{uuid.uuid4().hex[:10]}"
    user_id = f"user-{uuid.uuid4().hex[:10]}"
    organization_id = f"org-{uuid.uuid4().hex[:10]}"
    submission_id = f"submission-{uuid.uuid4().hex[:10]}"
    application_reference = f"PG-{uuid.uuid4().hex[:12].upper()}"
    now = datetime.now(UTC)

    with SessionLocal() as session:
        account = UserAccount(
            id=user_id,
            tenant_id=tenant_id,
            username="lifecycle-user",
            email="lifecycle@example.com",
            attributes={
                "email_verified": True,
                "onboarding_completed": True,
                "organization_id": organization_id,
            },
            roles=["owner"],
            permissions=[],
            status="active",
        )
        organization = Organization(
            id=organization_id,
            tenant_id=tenant_id,
            name="Lifecycle Organization",
            slug=f"lifecycle-{uuid.uuid4().hex[:8]}",
            owner_user_id=user_id,
            status="rejected",
        )
        membership = OrganizationMembership(
            id=f"member-{uuid.uuid4().hex[:10]}",
            tenant_id=tenant_id,
            user_id=user_id,
            organization_id=organization_id,
            role="owner",
            active=False,
        )
        submission = OnboardingSubmission(
            id=submission_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
            requested_by_user_id=user_id,
            application_reference=application_reference,
            onboarding_method="SELF_SERVICE",
            application_status="REJECTED",
            current_step="review",
            organization_verification_status="SUBMITTED",
            provisioning_status="NOT_STARTED",
            integration_status="NOT_CONFIGURED",
            review_status="rejected",
            customer_status_explanation="Application rejected for verification review.",
            activation_workflow_id=f"approval-{uuid.uuid4().hex[:10]}",
            idempotency_key=f"idempotency-{uuid.uuid4().hex}",
            status="rejected",
            submitted_at=now,
            created_at=now,
            updated_at=now,
        )
        decision = OnboardingApplicationDecision(
            id=f"decision-{uuid.uuid4().hex[:10]}",
            tenant_id=tenant_id,
            organization_id=organization_id,
            submission_id=submission_id,
            decision="reject",
            category="incomplete_documentation",
            customer_reason="Please replace the missing verification documents.",
            internal_reason="Evidence package incomplete.",
            reviewer_id="reviewer-1",
            reapplication_allowed=True,
            appeal_allowed=True,
            appeal_deadline=now + timedelta(days=14),
            decided_at=now,
        )
        session.add_all([account, organization, membership, submission, decision])
        session.commit()

    applicant = User(
        user_id=user_id,
        username="lifecycle-user",
        tenant_id=tenant_id,
        roles=["owner"],
        permissions=[],
    )
    with app.test_request_context(
        f"/auth/onboarding/submission/{application_reference}",
        method="GET",
    ):
        g.user = applicant
        applicant_status, applicant_status_code = (
            advanced_features.get_onboarding_submission.__wrapped__(application_reference)
        )
    assert applicant_status_code == 200
    status_body = applicant_status.get_json()
    assert status_body["customer_reason"] == "Please replace the missing verification documents."
    assert status_body["reapplication_allowed"] is True
    assert status_body["appeal_allowed"] is True
    assert status_body["appeal_deadline"] == decision.appeal_deadline.isoformat()
    assert "Evidence package incomplete." not in applicant_status.get_data(as_text=True)

    with app.test_request_context(
        "/auth/onboarding/access-resolution",
        method="GET",
        headers={"Authorization": "Bearer test"},
    ):
        g.user = applicant
        response = onboarding_workflow_routes.resolve_onboarding_access()
        assert response[1] == 200 if isinstance(response, tuple) else True
        body = response[0].get_json() if isinstance(response, tuple) else response.get_json()
        assert body["destination"] == "membership_revoked"
        assert body["code"] == "MEMBERSHIP_REVOKED"

    with SessionLocal() as session:
        membership = session.query(OrganizationMembership).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
            user_id=user_id,
        ).one()
        membership.active = True
        session.commit()

    with app.test_request_context(
        f"/auth/onboarding/applications/{application_reference}/reapply",
        method="POST",
        headers={"Authorization": "Bearer test"},
        json={},
    ):
        g.user = applicant
        response = onboarding_workflow_routes.reapply_for_onboarding(application_reference)
        if isinstance(response, tuple):
            reapply_response, reapply_status = response
        else:
            reapply_response, reapply_status = response, response.status_code
    assert reapply_status == 201
    new_reference = reapply_response.get_json()["application_reference"]

    with SessionLocal() as session:
        new_submission = session.query(OnboardingSubmission).filter_by(
            tenant_id=tenant_id,
            application_reference=new_reference,
        ).one()
        assert new_submission.application_status == "DRAFT"
        reapplication = session.query(OnboardingReapplication).filter_by(
            tenant_id=tenant_id,
            previous_submission_id=submission_id,
            new_submission_id=new_submission.id,
        ).one()
        assert reapplication.requested_by_user_id == user_id

    with app.test_request_context(
        f"/auth/onboarding/applications/{application_reference}/appeal",
        method="POST",
        headers={"Authorization": "Bearer test"},
        json={"explanation": "The missing document was already uploaded.", "evidence": ["replacement.pdf"]},
    ):
        g.user = applicant
        response = onboarding_workflow_routes.submit_application_appeal(application_reference)
        if isinstance(response, tuple):
            appeal_response, appeal_status = response
        else:
            appeal_response, appeal_status = response, response.status_code
    assert appeal_status == 201
    appeal_id = appeal_response.get_json()["appeal_id"]

    administrator = User(
        user_id="platform-admin",
        username="platform-admin",
        tenant_id="platform-system",
        roles=["platform-admin"],
        permissions=["manage:all_tenants"],
    )
    monkeypatch.setattr(
        AuthRBAC,
        "has_verified_mfa_session",
        classmethod(lambda _cls, _user: True),
    )
    with app.test_request_context(
        f"/auth/onboarding/admin/appeals/{appeal_id}/review",
        method="POST",
        headers={"Authorization": "Bearer test"},
        json={"decision": "overturned", "reason": "Appeal evidence accepted."},
    ):
        g.user = administrator
        response = onboarding_workflow_routes.review_application_appeal(appeal_id)
        if isinstance(response, tuple):
            appeal_review, appeal_review_status = response
        else:
            appeal_review, appeal_review_status = response, response.status_code
    assert appeal_review_status == 200
    assert appeal_review.get_json()["status"] == "OVERTURNED"

    with SessionLocal() as session:
        appeal = session.query(OnboardingAppeal).filter_by(id=appeal_id).one()
        assert appeal.status == "OVERTURNED"


@pytest.mark.parametrize("initial_status", ["DRAFT", "SUBMITTED", "UNDER_REVIEW", "ACTION_REQUIRED"])
def test_application_withdrawal_queues_email_and_creates_one_restart_draft(monkeypatch, initial_status):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    tenant_id = f"withdrawal-{uuid.uuid4().hex[:10]}"
    user_id = f"user-{uuid.uuid4().hex[:10]}"
    organization_id = f"org-{uuid.uuid4().hex[:10]}"
    submission_id = f"submission-{uuid.uuid4().hex[:10]}"
    application_reference = f"PG-{uuid.uuid4().hex[:12].upper()}"
    now = datetime.now(UTC)
    queued_emails = []

    with SessionLocal() as session:
        account = UserAccount(
            id=user_id,
            tenant_id=tenant_id,
            username="withdrawal-owner",
            email="withdrawal@example.com",
            attributes={
                "email_verified": True,
                "onboarding_completed": True,
                "organization_id": organization_id,
            },
            roles=["owner"],
            permissions=[],
            status="active",
        )
        organization = Organization(
            id=organization_id,
            tenant_id=tenant_id,
            name="Withdrawal Test Organization",
            slug=f"withdrawal-{uuid.uuid4().hex[:8]}",
            owner_user_id=user_id,
            status="pending_verification",
        )
        membership = OrganizationMembership(
            id=f"member-{uuid.uuid4().hex[:10]}",
            tenant_id=tenant_id,
            user_id=user_id,
            organization_id=organization_id,
            role="owner",
            active=True,
        )
        submission = OnboardingSubmission(
            id=submission_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
            requested_by_user_id=user_id,
            application_reference=application_reference,
            onboarding_method="SELF_SERVICE",
            application_status=initial_status,
            current_step="review",
            organization_verification_status="SUBMITTED",
            provisioning_status="NOT_STARTED",
            integration_status="NOT_CONFIGURED",
            review_status="submitted",
            activation_workflow_id=f"approval-{uuid.uuid4().hex[:10]}",
            idempotency_key=f"idempotency-{uuid.uuid4().hex}",
            status="submitted",
            submitted_at=now,
            created_at=now,
            updated_at=now,
        )
        workflow = OrganizationApproval(
            id=submission.activation_workflow_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
            request_type="create",
            requested_by=user_id,
            status="pending",
        )
        provisioning_job = OnboardingProvisioningJob(
            id=f"provision-{uuid.uuid4().hex[:12]}",
            tenant_id=tenant_id,
            organization_id=organization_id,
            submission_id=submission_id,
            status="queued",
            attempt_count=0,
            cycle_number=1,
            idempotency_key=f"provision-withdrawal-{uuid.uuid4().hex}",
            created_at=now,
            updated_at=now,
        )
        session.add_all([account, organization, membership, submission, workflow, provisioning_job])
        session.commit()

    def capture_withdrawal_email(_session, **kwargs):
        queued_emails.append(kwargs)
        return SimpleNamespace(id="queued-withdrawal-email")

    queued_admin_emails = []

    def capture_admin_email(_session, **kwargs):
        queued_admin_emails.append(kwargs)
        return 1

    import communications.email_catalog as email_catalog

    monkeypatch.setattr(email_catalog, "queue_catalog_email_for_account", capture_withdrawal_email)
    monkeypatch.setattr(email_catalog, "queue_catalog_email_for_platform_admins", capture_admin_email)
    applicant = User(
        user_id=user_id,
        username="withdrawal-owner",
        tenant_id=tenant_id,
        roles=["owner"],
        permissions=[],
    )
    unauthorized_user = User(
        user_id=f"unrelated-{uuid.uuid4().hex[:8]}",
        username="unrelated-applicant",
        tenant_id=tenant_id,
        roles=["owner"],
        permissions=[],
    )

    def withdraw(reason="No longer required"):
        with app.test_request_context(
            f"/auth/onboarding/applications/{application_reference}/withdraw",
            method="POST",
            headers={"Authorization": "Bearer test"},
            json={"reason": reason},
        ):
            g.user = applicant
            response = onboarding_workflow_routes.withdraw_self_service_application(application_reference)
            return response if isinstance(response, tuple) else (response, response.status_code)

    with app.test_request_context(
        f"/auth/onboarding/applications/{application_reference}/withdraw",
        method="POST",
        headers={"Authorization": "Bearer test"},
        json={"reason": "Not my application."},
    ):
        g.user = unauthorized_user
        response = onboarding_workflow_routes.withdraw_self_service_application(application_reference)
        _response, unauthorized_status = response if isinstance(response, tuple) else (response, response.status_code)
    assert unauthorized_status == 404

    response, status = withdraw()
    assert status == 200
    body = response.get_json()
    new_reference = body["new_application_reference"]
    assert body["application_reference"] == application_reference
    assert body["status"] == "WITHDRAWN"

    with SessionLocal() as session:
        previous = session.query(OnboardingSubmission).filter_by(id=submission_id).one()
        restarted = session.query(OnboardingSubmission).filter_by(
            tenant_id=tenant_id,
            application_reference=new_reference,
        ).one()
        reapplication = session.query(OnboardingReapplication).filter_by(
            tenant_id=tenant_id,
            previous_submission_id=submission_id,
            new_submission_id=restarted.id,
        ).one()
        organization = session.query(Organization).filter_by(id=organization_id).one()
        membership = session.query(OrganizationMembership).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
            user_id=user_id,
        ).one()
        event = session.query(OnboardingTimelineEvent).filter_by(
            tenant_id=tenant_id,
            submission_id=submission_id,
            event_type="application_withdrawn",
        ).one()
        audit_event = session.query(AuditEvent).filter_by(
            tenant_id=tenant_id,
            event_key=f"application-withdrawal:{submission_id}",
        ).one()
        cancelled_job = session.query(OnboardingProvisioningJob).filter_by(
            tenant_id=tenant_id,
            submission_id=submission_id,
        ).one()
        cancelled_workflow = session.query(OrganizationApproval).filter_by(
            id=submission.activation_workflow_id,
        ).one()
        assert previous.application_status == "WITHDRAWN"
        assert restarted.application_status == "DRAFT"
        assert restarted.current_step == "welcome"
        assert json.loads(reapplication.policy_snapshot)["restart_reason"] == "applicant_withdrawal"
        assert organization.status == "draft"
        assert membership.active is True
        assert event.to_status == "WITHDRAWN"
        assert event.from_status == initial_status
        assert event.details["reason"] == "No longer required"
        assert audit_event.actor == user_id
        assert audit_event.details["previous_status"] == initial_status
        assert audit_event.details["reason"] == "No longer required"
        assert cancelled_job.status == "cancelled"
        assert cancelled_workflow.status == "cancelled"

    assert len(queued_emails) == 1
    assert len(queued_admin_emails) == 1
    assert queued_emails[0]["key"] == "organization_application_withdrawn"
    assert queued_emails[0]["idempotency_key"] == f"application-withdrawn-email:{submission_id}"
    assert queued_emails[0]["action_url"] == "https://app.pesaguard.co.ke/onboarding"
    assert queued_emails[0]["details"]["new_application_reference"] == new_reference
    assert queued_admin_emails[0]["key"] == "application_withdrawal_admin_notice"
    assert queued_admin_emails[0]["details"]["previous_status"] == initial_status
    assert queued_admin_emails[0]["action_url"] == (
        f"https://admin.pesaguard.co.ke/onboarding?reference={application_reference}"
    )

    retry_response, retry_status = withdraw()
    assert retry_status == 200
    assert retry_response.get_json()["new_application_reference"] == new_reference
    assert len(queued_emails) == 1
    assert len(queued_admin_emails) == 1

    with SessionLocal() as session:
        restarted = session.query(OnboardingSubmission).filter_by(
            tenant_id=tenant_id,
            application_reference=new_reference,
        ).one()
        restarted.application_status = "IN_PROGRESS"
        session.commit()
    progressed_response, progressed_status = withdraw()
    assert progressed_status == 200
    assert progressed_response.get_json()["new_application_reference"] == new_reference
    with SessionLocal() as session:
        assert session.query(OnboardingReapplication).filter_by(
            tenant_id=tenant_id,
            previous_submission_id=submission_id,
        ).count() == 1
        restarted = session.query(OnboardingSubmission).filter_by(
            tenant_id=tenant_id,
            application_reference=new_reference,
        ).one()
        restarted.application_status = "DRAFT"
        session.commit()
    assert len(queued_emails) == 1
    assert len(queued_admin_emails) == 1

    with SessionLocal() as session:
        session.add(OnboardingReapplication(
            id=f"onboard_reapplication_{uuid.uuid4().hex[:20]}",
            tenant_id=tenant_id,
            organization_id=organization_id,
            previous_submission_id=submission_id,
            new_submission_id=f"different_submission_{uuid.uuid4().hex[:12]}",
            requested_by_user_id=user_id,
            policy_snapshot='{"restart_reason":"duplicate_test"}',
            created_at=datetime.now(UTC),
        ))
        with pytest.raises(IntegrityError):
            session.flush()

    administrator = User(
        user_id="withdrawal-reviewer",
        username="withdrawal-reviewer",
        tenant_id="platform-system",
        roles=["super-admin"],
        permissions=["manage:all_tenants"],
    )
    with app.test_request_context(
        f"/auth/onboarding/admin/applications?status=WITHDRAWN",
        headers={"Authorization": "Bearer test"},
    ):
        g.user = administrator
        response = onboarding_workflow_routes.onboarding_admin_applications()
        applications, list_status = response if isinstance(response, tuple) else (response, response.status_code)
    assert list_status == 200
    withdrawn_row = next(
        item for item in applications.get_json()["items"]
        if item["application_reference"] == application_reference
    )
    assert withdrawn_row["status"] == "WITHDRAWN"
    assert withdrawn_row["withdrawal"]["previous_status"] == initial_status
    assert withdrawn_row["withdrawal"]["reason"] == "No longer required"

    with app.test_request_context(
        f"/auth/onboarding/admin/applications/{application_reference}/review",
        method="POST",
        headers={"Authorization": "Bearer test"},
        json={"decision": "approve", "reason": "Attempt to approve a withdrawn application."},
    ):
        g.user = administrator
        response = onboarding_workflow_routes.review_onboarding_application(application_reference)
        _response, approval_status = response if isinstance(response, tuple) else (response, response.status_code)
    assert approval_status == 409

    with app.test_request_context(
        f"/auth/onboarding/admin/applications/{application_reference}",
        headers={"Authorization": "Bearer test"},
    ):
        g.user = administrator
        response = onboarding_workflow_routes.onboarding_admin_application_detail(application_reference)
        application_detail, detail_status = response if isinstance(response, tuple) else (response, response.status_code)
    assert detail_status == 200
    assert application_detail.get_json()["application"]["withdrawal"]["reason"] == "No longer required"
    assert any(
        event["event_type"] == "application_withdrawn"
        for event in application_detail.get_json()["application"]["history"]
    )

    unauthorized_admin = User(
        user_id="withdrawal-non-super-admin",
        username="withdrawal-non-super-admin",
        tenant_id="platform-system",
        roles=["admin"],
        permissions=["manage:all_tenants"],
    )
    with app.test_request_context(
        f"/auth/onboarding/admin/applications/{application_reference}/reopen",
        method="POST",
        headers={"Authorization": "Bearer test"},
        json={"reason": "Support asked for a review."},
    ):
        g.user = unauthorized_admin
        response = onboarding_workflow_routes.reopen_withdrawn_application(application_reference)
        _response, unauthorized_status = response if isinstance(response, tuple) else (response, response.status_code)
    assert unauthorized_status == 403

    with app.test_request_context(
        f"/auth/onboarding/admin/applications/{application_reference}/reopen",
        method="POST",
        headers={"Authorization": "Bearer test"},
        json={"reason": "Support confirmed that this application should resume review."},
    ):
        g.user = administrator
        response = onboarding_workflow_routes.reopen_withdrawn_application(application_reference)
        reopened_response, reopened_status = response if isinstance(response, tuple) else (response, response.status_code)
    assert reopened_status == 200
    assert reopened_response.get_json()["status"] == "UNDER_REVIEW"

    with SessionLocal() as session:
        reopened = session.query(OnboardingSubmission).filter_by(id=submission_id).one()
        restart = session.query(OnboardingSubmission).filter_by(
            tenant_id=tenant_id,
            application_reference=new_reference,
        ).one()
        reopen_audit = session.query(AuditEvent).filter(
            AuditEvent.tenant_id == tenant_id,
            AuditEvent.aggregate_id == submission_id,
            AuditEvent.event_type == "application_reopened",
        ).one()
        assert reopened.application_status == "UNDER_REVIEW"
        assert restart.application_status == "EXPIRED"
        assert reopen_audit.actor == administrator.user_id
        session.query(OnboardingReapplication).filter_by(
            tenant_id=tenant_id,
            previous_submission_id=submission_id,
        ).delete(synchronize_session=False)
        session.query(OnboardingTimelineEvent).filter_by(
            tenant_id=tenant_id,
            submission_id=submission_id,
        ).delete(synchronize_session=False)
        session.query(AuditEvent).filter_by(tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(OnboardingProvisioningJob).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
        ).delete(synchronize_session=False)
        session.query(OnboardingSubmission).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
        ).delete(synchronize_session=False)
        session.query(OrganizationApproval).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
        ).delete(synchronize_session=False)
        session.query(OrganizationMembership).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
        ).delete(synchronize_session=False)
        session.query(Organization).filter_by(id=organization_id, tenant_id=tenant_id).delete(
            synchronize_session=False,
        )
        session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).delete(
            synchronize_session=False,
        )
        session.commit()


def test_tenant_lifecycle_preserves_membership_state_and_blocks_suspended_access(monkeypatch):
    tenant_id = f"lifecycle-guard-{uuid.uuid4().hex[:10]}"
    owner_id = f"owner-{uuid.uuid4().hex[:10]}"
    organization_id = f"org-{uuid.uuid4().hex[:10]}"
    now = datetime.now(UTC)
    owner = User(
        user_id=owner_id,
        username="lifecycle-owner",
        tenant_id=tenant_id,
        roles=["owner"],
        permissions=["read:settings"],
        organization_id=organization_id,
        email_verified=True,
        onboarding_completed=True,
    )
    administrator = User(
        user_id="lifecycle-platform-admin",
        username="lifecycle-platform-admin",
        tenant_id="platform-system",
        roles=["platform-admin"],
        permissions=["manage:all_tenants"],
    )
    organization_slug = f"lifecycle-{uuid.uuid4().hex[:8]}"

    with SessionLocal() as session:
        session.add_all([
            UserAccount(
                id=owner_id,
                tenant_id=tenant_id,
                username="lifecycle-owner",
                email="owner@example.com",
                attributes={
                    "email_verified": True,
                    "onboarding_completed": True,
                    "organization_id": organization_id,
                },
                roles=["owner"],
                permissions=["read:settings"],
                status="active",
                authorization_version=1,
            ),
            Organization(
                id=organization_id,
                tenant_id=tenant_id,
                name="Lifecycle Guard Organization",
                slug=organization_slug,
                owner_user_id=owner_id,
                status="active",
            ),
            OrganizationMembership(
                id=f"membership-owner-{uuid.uuid4().hex[:8]}",
                tenant_id=tenant_id,
                user_id=owner_id,
                organization_id=organization_id,
                role="owner",
                active=True,
            ),
            OrganizationMembership(
                id=f"membership-revoked-{uuid.uuid4().hex[:8]}",
                tenant_id=tenant_id,
                user_id=f"revoked-{uuid.uuid4().hex[:8]}",
                organization_id=organization_id,
                role="auditor",
                active=False,
            ),
            OnboardingSubmission(
                id=f"submission-{uuid.uuid4().hex[:8]}",
                tenant_id=tenant_id,
                organization_id=organization_id,
                requested_by_user_id=owner_id,
                application_reference=f"PG-{uuid.uuid4().hex[:12].upper()}",
                onboarding_method="SELF_SERVICE",
                application_status="ACTIVE",
                current_step="complete",
                organization_verification_status="VERIFIED",
                provisioning_status="ACTIVE",
                integration_status="NOT_CONFIGURED",
                review_status="approved",
                activation_workflow_id=f"workflow-{uuid.uuid4().hex[:8]}",
                idempotency_key=f"idempotency-{uuid.uuid4().hex}",
                status="approved",
                created_at=now,
                updated_at=now,
            ),
        ])
        session.commit()

    revoked_users = []
    monkeypatch.setattr(
    AuthRBAC,
    "verify_token",
    classmethod(lambda _cls, _token: administrator),
    )
    monkeypatch.setattr(
        AuthRBAC,
        "check_permission",
        classmethod(lambda _cls, user, permission: permission in user.permissions),
    )
    monkeypatch.setattr(
        AuthRBAC,
        "has_verified_mfa_session",
        classmethod(lambda _cls, _user: True),
    )
    monkeypatch.setattr(
        AuthRBAC,
        "revoke_user_access",
        classmethod(
            lambda _cls, user_id, _tenant_id, reason="": revoked_users.append((user_id, reason))
        ),
    )

    unconfirmed = app.test_client().post(
        f"/auth/onboarding/admin/organizations/{organization_id}/lifecycle",
        headers={"Authorization": "Bearer lifecycle-admin-token"},
        json={"action": "suspend", "reason": "Customer requested a temporary pause."},
    )
    assert unconfirmed.status_code == 400
    assert unconfirmed.get_json()["error"] == "lifecycle_confirmation_required"

    suspended = app.test_client().post(
        f"/auth/onboarding/admin/organizations/{organization_id}/lifecycle",
        headers={"Authorization": "Bearer lifecycle-admin-token"},
        json={
            "action": "suspend",
            "reason": "Customer requested a temporary pause.",
            "confirmation": f"SUSPEND {organization_id}",
        },
    )
    assert suspended.status_code == 200
    assert suspended.get_json()["status"] == "suspended"
    assert suspended.get_json()["email_notification_status"] == "queued"
    assert revoked_users == [(owner_id, "tenant suspend")]

    with SessionLocal() as session:
        status_email = session.query(CommunicationNotification).filter_by(
            tenant_id=tenant_id,
            template_id="email.catalog.organization_status_changed",
        ).one()
        status_outbox = session.query(CommunicationOutboxEntry).filter_by(
            tenant_id=tenant_id,
            notification_id=status_email.id,
        ).one()
        assert status_email.recipient == "owner@example.com"
        assert status_email.status == "queued"
        assert "Customer requested a temporary pause." in status_email.metadata_json["text"]
        assert status_outbox.status == "pending"
        memberships = session.query(OrganizationMembership).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
        ).order_by(OrganizationMembership.user_id.asc()).all()
        assert sorted(row.active for row in memberships) == [False, True]

    from flask import Flask, jsonify

    access_app = Flask("organization-lifecycle-access-test")

    @access_app.get("/protected")
    @require_auth("read:settings")
    def protected_workspace():
        return jsonify({"status": "available"}), 200

    monkeypatch.setattr(
        AuthRBAC,
        "verify_token",
        classmethod(lambda _cls, _token: owner),
    )
    with access_app.test_client() as access_client:
        denied = access_client.get(
            "/protected",
            headers={"Authorization": "Bearer owner-access-token"},
        )
    assert denied.status_code == 403
    assert denied.get_json()["code"] == "ORGANIZATION_ACCESS_RESTRICTED"

    api_key_principal = User(
        user_id="lifecycle-api-key",
        username="lifecycle-api-key",
        tenant_id=tenant_id,
        roles=[],
        permissions=["read:settings"],
        organization_id=organization_id,
        principal_type="api_key",
    )
    monkeypatch.setattr(
        AuthRBAC,
        "verify_token",
        classmethod(lambda _cls, _token: api_key_principal),
    )
    with access_app.test_client() as access_client:
        api_key_denied = access_client.get(
            "/protected",
            headers={"Authorization": "Bearer organization-api-key"},
        )
    assert api_key_denied.status_code == 403
    assert api_key_denied.get_json()["code"] == "ORGANIZATION_ACCESS_RESTRICTED"

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(id=owner_id, tenant_id=tenant_id).one()
        account.attributes = {**account.attributes, "email_verified": False}
        session.commit()
    monkeypatch.setattr(
        AuthRBAC,
        "verify_token",
        classmethod(lambda _cls, _token: administrator),
    )
    reactivation_blocked = app.test_client().post(
        f"/auth/onboarding/admin/organizations/{organization_id}/lifecycle",
        headers={"Authorization": "Bearer lifecycle-admin-token"},
        json={
            "action": "reactivate",
            "reason": "Temporary issue resolved.",
            "confirmation": f"REACTIVATE {organization_id}",
        },
    )
    assert reactivation_blocked.status_code == 409
    assert reactivation_blocked.get_json()["error"] == "reactivation_owner_not_ready"

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(id=owner_id, tenant_id=tenant_id).one()
        account.attributes = {**account.attributes, "email_verified": True}
        session.commit()
    reactivated = app.test_client().post(
        f"/auth/onboarding/admin/organizations/{organization_id}/lifecycle",
        headers={"Authorization": "Bearer lifecycle-admin-token"},
        json={
            "action": "reactivate",
            "reason": "Temporary issue resolved.",
            "confirmation": f"REACTIVATE {organization_id}",
        },
    )
    assert reactivated.status_code == 200
    assert reactivated.get_json()["status"] == "active"
    assert reactivated.get_json()["email_notification_status"] == "queued"

    with SessionLocal() as session:
        memberships = session.query(OrganizationMembership).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
        ).order_by(OrganizationMembership.user_id.asc()).all()
        assert sorted(row.active for row in memberships) == [False, True]

    monkeypatch.setattr(
        AuthRBAC,
        "verify_token",
        classmethod(lambda _cls, _token: owner),
    )
    with access_app.test_client() as access_client:
        restored = access_client.get(
            "/protected",
            headers={"Authorization": "Bearer owner-access-token"},
        )
    assert restored.status_code == 200

    monkeypatch.setattr(
        AuthRBAC,
        "verify_token",
        classmethod(lambda _cls, _token: administrator),
    )
    suspended_again = app.test_client().post(
        f"/auth/onboarding/admin/organizations/{organization_id}/lifecycle",
        headers={"Authorization": "Bearer lifecycle-admin-token"},
        json={
            "action": "suspend",
            "reason": "Revalidation test.",
            "confirmation": f"SUSPEND {organization_id}",
        },
    )
    assert suspended_again.status_code == 200
    with SessionLocal() as session:
        from pesaguard.modules.audit.action_audit import ActionAuditEntry

        lifecycle_audits = session.query(ActionAuditEntry).filter_by(
            tenant_id=tenant_id,
            action="platform_admin.organization_lifecycle_changed",
            resource_id=organization_id,
        ).order_by(ActionAuditEntry.created_at.asc()).all()
        assert len(lifecycle_audits) == 3
        assert lifecycle_audits[0].details["previous_status"] == "active"
        assert lifecycle_audits[0].details["new_status"] == "suspended"
        assert lifecycle_audits[0].details["reason"] == "Customer requested a temporary pause."
        assert all(row.actor_id == administrator.user_id for row in lifecycle_audits)

        assert session.query(CommunicationNotification).filter_by(
            tenant_id=tenant_id,
            template_id="email.catalog.organization_status_changed",
        ).count() == 3
        session.query(CommunicationOutboxEntry).filter_by(tenant_id=tenant_id).delete(
            synchronize_session=False,
        )
        session.query(CommunicationNotification).filter_by(tenant_id=tenant_id).delete(
            synchronize_session=False,
        )
        session.commit()
    with SessionLocal() as session:
        submission = session.query(OnboardingSubmission).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
        ).one()
        session.delete(submission)
        session.commit()
    reactivation_without_submission = app.test_client().post(
        f"/auth/onboarding/admin/organizations/{organization_id}/lifecycle",
        headers={"Authorization": "Bearer lifecycle-admin-token"},
        json={
            "action": "reactivate",
            "reason": "No approved application remains.",
            "confirmation": f"REACTIVATE {organization_id}",
        },
    )
    assert reactivation_without_submission.status_code == 409
    assert reactivation_without_submission.get_json()["error"] == "reactivation_approval_not_ready"


def test_account_email_change_notifies_both_addresses_after_verification(client, monkeypatch):
    tenant_id = f"email-change-{uuid.uuid4().hex[:8]}"
    user_id = f"email-change-user-{uuid.uuid4().hex[:8]}"
    session_id = f"email-change-session-{uuid.uuid4().hex[:8]}"
    organization_id = f"email-change-org-{uuid.uuid4().hex[:8]}"
    old_email = f"old-{uuid.uuid4().hex[:8]}@example.test"
    new_email = f"new-{uuid.uuid4().hex[:8]}@example.test"
    with SessionLocal() as session:
        account = UserAccount(
            id=user_id,
            tenant_id=tenant_id,
            username="Email change user",
            email=old_email,
            roles=["operator"],
            permissions=[],
            attributes={
                "email_verified": True,
                "onboarding_completed": True,
                "organization_id": organization_id,
            },
            mfa_enabled=True,
            status="active",
        )
        organization = Organization(
            id=organization_id,
            tenant_id=tenant_id,
            name="Email Change Organization",
            slug=organization_id,
            owner_user_id=user_id,
            status="active",
        )
        membership = OrganizationMembership(
            id=f"membership-{organization_id}",
            tenant_id=tenant_id,
            user_id=user_id,
            organization_id=organization_id,
            role="owner",
            active=True,
        )
        session.add_all([account, organization, membership])
        _upsert = advanced_features._upsert_user_identity(session, account, email_verified=True)
        session.add(UserSession(
            id=session_id,
            tenant_id=tenant_id,
            user_id=user_id,
            active=True,
            state="ACTIVE",
            issued_at=datetime.now(UTC),
            last_activity_at=datetime.now(UTC),
            session_metadata={},
        ))
        session.commit()

    principal = User(
        user_id=user_id,
        username="Email change user",
        tenant_id=tenant_id,
        roles=["operator"],
        permissions=[],
        session_id=session_id,
    )
    monkeypatch.setattr(AuthRBAC, "verify_token", classmethod(lambda _cls, _token: principal))
    monkeypatch.setattr(advanced_features, "_verify_mfa_code", lambda *_args: True)
    monkeypatch.setattr(
        advanced_features,
        "_evaluate_session_risk",
        lambda **_kwargs: {"action": "allow", "signals": {}},
    )
    monkeypatch.setattr(advanced_features, "_allow_test_verification_tokens", lambda: True)
    sent = []

    def accepted_email(**kwargs):
        sent.append(kwargs)
        return SimpleNamespace(ok=True, message_id="email-change-otp", error_code=None, error_reason=None)

    monkeypatch.setattr(advanced_features, "send_email_change_verification_email", accepted_email)

    requested = client.post(
        "/auth/account/email/change/request",
        headers={"Authorization": "Bearer email-change-session"},
        json={"email": f"  {new_email.upper()}  ", "mfa_code": "123456"},
    )
    assert requested.status_code == 202, requested.get_data(as_text=True)
    body = requested.get_json()
    assert body["status"] == "verification_required"
    assert body["masked_email"]
    assert sent[0]["to"] == new_email
    assert len(sent[0]["code"]) == 6

    changed = client.post(
        "/auth/account/email/change/verify",
        headers={"Authorization": "Bearer email-change-session"},
        json={
            "verification_session_id": body["verification_session_id"],
            "code": sent[0]["code"],
            "mfa_code": "123456",
        },
    )
    assert changed.status_code == 200, changed.get_data(as_text=True)
    assert changed.get_json()["email"] == new_email
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).one()
        identity = session.query(UserIdentity).filter_by(user_id=user_id, tenant_id=tenant_id).one()
        notifications = session.query(CommunicationNotification).filter_by(
            tenant_id=tenant_id,
            template_id="email.catalog.account_email_changed",
        ).all()
        by_recipient = {notification.recipient: notification for notification in notifications}
        outboxes = session.query(CommunicationOutboxEntry).filter_by(
            tenant_id=tenant_id,
        ).all()
        assert account.email == identity.email == new_email
        assert identity.email_verified is True
        assert set(by_recipient) == {old_email, new_email}
        assert new_email in by_recipient[new_email].message
        assert old_email not in by_recipient[new_email].message
        assert new_email not in by_recipient[old_email].message
        assert by_recipient[new_email].idempotency_key == (
            f"account-email-changed/{user_id}/{body['verification_session_id']}"
        )
        assert by_recipient[old_email].idempotency_key == (
            f"account-email-changed/{user_id}/{body['verification_session_id']}/previous"
        )
        assert len(outboxes) == 2
        assert all(outbox.status == "pending" for outbox in outboxes)
        in_app_notices = session.query(OnboardingInAppNotification).filter_by(
            tenant_id=tenant_id,
            user_id=user_id,
            notification_type="account_security",
        ).all()
        assert len(in_app_notices) == 1
        assert in_app_notices[0].title == "Account email changed"
        assert in_app_notices[0].href == "http://127.0.0.1:5173/dashboard"

    duplicate = client.post(
        "/auth/account/email/change/verify",
        headers={"Authorization": "Bearer email-change-session"},
        json={
            "verification_session_id": body["verification_session_id"],
            "code": sent[0]["code"],
            "mfa_code": "123456",
        },
    )
    assert duplicate.status_code == 400
    with SessionLocal() as session:
        conflicting_account = UserAccount(
            id=f"existing-email-{uuid.uuid4().hex[:8]}",
            tenant_id=tenant_id,
            username="Existing account",
            email=f"existing-{uuid.uuid4().hex[:8]}@example.test",
            roles=["operator"],
            permissions=[],
            attributes={"email_verified": True},
            status="active",
        )
        session.add(conflicting_account)
        advanced_features._upsert_user_identity(session, conflicting_account, email_verified=True)
        conflicting_email = conflicting_account.email
        session.commit()
        assert session.query(CommunicationNotification).filter_by(
            tenant_id=tenant_id,
            template_id="email.catalog.account_email_changed",
        ).count() == 2
    conflict = client.post(
        "/auth/account/email/change/request",
        headers={"Authorization": "Bearer email-change-session"},
        json={"email": conflicting_email, "mfa_code": "123456"},
    )
    assert conflict.status_code == 409
    assert len(sent) == 1
    with SessionLocal() as session:
        session.query(CommunicationOutboxEntry).filter_by(tenant_id=tenant_id).delete(
            synchronize_session=False,
        )
        session.query(CommunicationNotification).filter_by(tenant_id=tenant_id).delete(
            synchronize_session=False,
        )
        session.query(CommunicationOtpChallenge).filter_by(tenant_id=tenant_id).delete(
            synchronize_session=False,
        )
        session.query(UserSession).filter_by(tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(OrganizationMembership).filter_by(tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(Organization).filter_by(tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(UserIdentity).filter_by(tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(UserAccount).filter_by(tenant_id=tenant_id).delete(synchronize_session=False)
        session.commit()


def test_admin_account_suspension_and_restoration_queue_once_and_revoke_sessions(client, monkeypatch):
    tenant_id = f"account-status-{uuid.uuid4().hex[:8]}"
    admin_id = f"account-status-admin-{uuid.uuid4().hex[:8]}"
    admin_session_id = f"account-status-admin-session-{uuid.uuid4().hex[:8]}"
    target_id = f"account-status-target-{uuid.uuid4().hex[:8]}"
    target_session_id = f"account-status-target-session-{uuid.uuid4().hex[:8]}"
    with SessionLocal() as session:
        admin = UserAccount(
            id=admin_id,
            tenant_id=tenant_id,
            username="Platform administrator",
            email=f"admin-{uuid.uuid4().hex[:8]}@example.test",
            roles=["platform-admin"],
            permissions=["manage:all_tenants"],
            attributes={"email_verified": True},
            mfa_enabled=True,
            status="active",
        )
        target = UserAccount(
            id=target_id,
            tenant_id=tenant_id,
            username="Account owner",
            email=f"target-{uuid.uuid4().hex[:8]}@example.test",
            roles=["operator"],
            permissions=[],
            attributes={"email_verified": True},
            status="active",
        )
        session.add_all([admin, target])
        advanced_features._upsert_user_identity(session, admin, email_verified=True)
        advanced_features._upsert_user_identity(session, target, email_verified=True)
        session.add_all([
            UserSession(
                id=admin_session_id,
                tenant_id=tenant_id,
                user_id=admin_id,
                active=True,
                state="ACTIVE",
                issued_at=datetime.now(UTC),
                last_activity_at=datetime.now(UTC),
                session_metadata={},
            ),
            UserSession(
                id=target_session_id,
                tenant_id=tenant_id,
                user_id=target_id,
                active=True,
                state="ACTIVE",
                issued_at=datetime.now(UTC),
                last_activity_at=datetime.now(UTC),
                session_metadata={},
            ),
        ])
        session.commit()

    administrator = User(
        user_id=admin_id,
        username="Platform administrator",
        tenant_id=tenant_id,
        roles=["platform-admin"],
        permissions=["manage:all_tenants"],
        session_id=admin_session_id,
    )
    monkeypatch.setattr(AuthRBAC, "verify_token", classmethod(lambda _cls, _token: administrator))
    monkeypatch.setattr(advanced_features, "_verify_mfa_code", lambda *_args: True)
    monkeypatch.setattr(
        advanced_features,
        "_evaluate_session_risk",
        lambda **_kwargs: {"action": "allow", "signals": {}},
    )
    revoked_sessions = []
    monkeypatch.setattr(
        AuthRBAC,
        "revoke_session_tokens",
        classmethod(lambda _cls, session_id, reason: revoked_sessions.append((session_id, reason))),
    )

    unauthorized_admin = User(
        user_id=admin_id,
        username="Platform administrator",
        tenant_id=tenant_id,
        roles=["operator"],
        permissions=[],
        session_id=admin_session_id,
    )
    monkeypatch.setattr(
        AuthRBAC,
        "verify_token",
        classmethod(lambda _cls, _token: unauthorized_admin),
    )
    permission_denied = client.post(
        f"/auth/admin/accounts/{tenant_id}/{target_id}/suspend",
        headers={"Authorization": "Bearer platform-admin-session"},
        json={"reason_category": "security_review", "mfa_code": "123456"},
    )
    assert permission_denied.status_code == 403
    monkeypatch.setattr(AuthRBAC, "verify_token", classmethod(lambda _cls, _token: administrator))

    monkeypatch.setattr(advanced_features, "_verify_mfa_code", lambda *_args: False)
    mfa_denied = client.post(
        f"/auth/admin/accounts/{tenant_id}/{target_id}/suspend",
        headers={"Authorization": "Bearer platform-admin-session"},
        json={"reason_category": "security_review", "mfa_code": "000000"},
    )
    assert mfa_denied.status_code == 401
    monkeypatch.setattr(advanced_features, "_verify_mfa_code", lambda *_args: True)

    suspended = client.post(
        f"/auth/admin/accounts/{tenant_id}/{target_id}/suspend",
        headers={"Authorization": "Bearer platform-admin-session"},
        json={"reason_category": "security_review", "mfa_code": "123456"},
    )
    assert suspended.status_code == 200, suspended.get_data(as_text=True)
    assert suspended.get_json()["data"]["status"] == "suspended"
    duplicate_suspend = client.post(
        f"/auth/admin/accounts/{tenant_id}/{target_id}/suspend",
        headers={"Authorization": "Bearer platform-admin-session"},
        json={"reason_category": "security_review", "mfa_code": "123456"},
    )
    assert duplicate_suspend.status_code == 200
    restored = client.post(
        f"/auth/admin/accounts/{tenant_id}/{target_id}/restore",
        headers={"Authorization": "Bearer platform-admin-session"},
        json={"reason_category": "administrative_review", "mfa_code": "123456"},
    )
    assert restored.status_code == 200, restored.get_data(as_text=True)
    assert restored.get_json()["data"]["status"] == "active"

    with SessionLocal() as session:
        target = session.query(UserAccount).filter_by(id=target_id, tenant_id=tenant_id).one()
        identity = session.query(UserIdentity).filter_by(user_id=target_id, tenant_id=tenant_id).one()
        target_session = session.query(UserSession).filter_by(id=target_session_id).one()
        assert target.status == "active"
        assert identity.status == "ACTIVE"
        assert target_session.active is False
        assert session.query(CommunicationNotification).filter_by(
            tenant_id=tenant_id,
            template_id="email.catalog.account_suspended",
        ).count() == 1
        assert session.query(CommunicationNotification).filter_by(
            tenant_id=tenant_id,
            template_id="email.catalog.account_restored",
        ).count() == 1
        assert revoked_sessions == [(target_session_id, "account suspended")]
        session.query(CommunicationOutboxEntry).filter_by(tenant_id=tenant_id).delete(
            synchronize_session=False,
        )
        session.query(CommunicationNotification).filter_by(tenant_id=tenant_id).delete(
            synchronize_session=False,
        )
        session.query(UserSession).filter_by(tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(UserIdentity).filter_by(tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(UserAccount).filter_by(tenant_id=tenant_id).delete(synchronize_session=False)
        session.commit()


def test_assisted_case_assignment_requires_active_staff_and_records_audit_and_notification():
    import json

    from pesaguard_backend_pipeline.data_protection import encrypt_value

    tenant_id = f"assisted-assignment-{uuid.uuid4().hex[:8]}"
    case_id = f"assist-{uuid.uuid4().hex[:12]}"
    representative_id = f"operations-{uuid.uuid4().hex[:12]}"
    replacement_id = f"operator-{uuid.uuid4().hex[:12]}"
    inactive_id = f"inactive-{uuid.uuid4().hex[:12]}"
    foreign_id = f"foreign-{uuid.uuid4().hex[:12]}"
    manager_id = f"manager-{uuid.uuid4().hex[:12]}"
    foreign_tenant_id = f"foreign-assignment-{uuid.uuid4().hex[:8]}"
    now = datetime.now(UTC)

    with SessionLocal() as session:
        session.add_all([
            UserAccount(
                id=representative_id,
                tenant_id=tenant_id,
                username="Operations Representative",
                roles=["super-admin"],
                status="active",
                attributes={"full_name": "Operations Representative"},
            ),
            UserAccount(
                id=inactive_id,
                tenant_id=tenant_id,
                username="Inactive Representative",
                roles=["super-admin"],
                status="disabled",
            ),
            UserAccount(
                id=replacement_id,
                tenant_id=tenant_id,
                username="Replacement Representative",
                roles=["super-admin"],
                status="active",
            ),
            UserAccount(
                id=foreign_id,
                tenant_id=foreign_tenant_id,
                username="Foreign Representative",
                roles=["super-admin"],
                status="active",
            ),
            AssistedOnboardingCase(
                id=case_id,
                tenant_id=tenant_id,
                created_by_user_id="request-manager",
                status="open",
                encrypted_details=encrypt_value(json.dumps({})),
                created_at=now,
                updated_at=now,
            ),
        ])
        session.commit()

    manager = User(
        user_id=manager_id,
        username="onboarding-manager",
        tenant_id=tenant_id,
        roles=["platform-admin"],
        permissions=["manage:all_tenants"],
    )
    update_case = onboarding_workflow_routes.update_assisted_onboarding_case.__wrapped__
    with app.test_request_context(
        f"/auth/onboarding/admin/assisted-cases/{case_id}",
        method="PATCH",
        json={
            "assigned_to_user_id": representative_id,
            "assignment_reason": "Business requested a Kiswahili-speaking representative.",
        },
    ):
        g.user = manager
        response, status = update_case(case_id)
    assert status == 200
    assert response.get_json()["case"]["assigned_to_user_id"] == representative_id

    with SessionLocal() as session:
        audit = session.query(AuditEvent).filter_by(
            tenant_id=tenant_id,
            aggregate_type="assisted_onboarding_case",
            aggregate_id=case_id,
            event_type="assisted_case_assignment_changed",
        ).one()
        notification = session.query(OnboardingInAppNotification).filter_by(
            tenant_id=tenant_id,
            user_id=representative_id,
            notification_type="assisted_case_assignment",
        ).one()
        assert audit.actor == manager_id
        assert audit.details["assigned_to_user_id"] == representative_id
        assert audit.details["reason"] == "Business requested a Kiswahili-speaking representative."
        assert notification.idempotency_key.startswith(f"assisted-case-assignment:{case_id}:")

    list_representatives = onboarding_workflow_routes.list_assisted_onboarding_representatives.__wrapped__
    with app.test_request_context("/auth/onboarding/admin/assisted-representatives"):
        g.user = manager
        response, status = list_representatives()
    assert status == 200
    items = response.get_json()["items"]
    assert {item["user_id"] for item in items} == {representative_id, replacement_id}
    assert next(item for item in items if item["user_id"] == representative_id)["open_case_count"] == 1
    assert next(item for item in items if item["user_id"] == replacement_id)["open_case_count"] == 0

    for ineligible_id in (inactive_id, foreign_id):
        with app.test_request_context(
            f"/auth/onboarding/admin/assisted-cases/{case_id}",
            method="PATCH",
            json={"assigned_to_user_id": ineligible_id},
        ):
            g.user = manager
            response, status = update_case(case_id)
        assert status == 400
        assert response.get_json()["error"] == "ineligible_case_assignee"

    with app.test_request_context(
        f"/auth/onboarding/admin/assisted-cases/{case_id}",
        method="PATCH",
        json={
            "assigned_to_user_id": replacement_id,
            "assignment_reason": "Original representative is unavailable.",
        },
    ):
        g.user = manager
        response, status = update_case(case_id)
    assert status == 200
    with app.test_request_context(
        f"/auth/onboarding/admin/assisted-cases/{case_id}",
        method="PATCH",
        json={
            "assigned_to_user_id": None,
            "assignment_reason": "No eligible representative is currently available.",
        },
    ):
        g.user = manager
        response, status = update_case(case_id)
    assert status == 200
    assert response.get_json()["case"]["assigned_to_user_id"] is None

    assignment_history = onboarding_workflow_routes.get_assisted_onboarding_assignment_history.__wrapped__
    with app.test_request_context(
        f"/auth/onboarding/admin/assisted-cases/{case_id}/assignment-history",
    ):
        g.user = manager
        response, status = assignment_history(case_id)
    assert status == 200
    history = response.get_json()["items"]
    assert len(history) == 3
    assert history[0]["actor_user_id"] == manager_id
    assert history[0]["previous_assignee_user_id"] is None
    assert history[0]["assigned_to_user_id"] == representative_id
    assert history[0]["action"] == "assigned"
    assert history[0]["reason"] == "Business requested a Kiswahili-speaking representative."
    assert datetime.fromisoformat(history[0]["created_at"]).tzinfo is not None
    assert history[1]["previous_assignee_user_id"] == representative_id
    assert history[1]["assigned_to_user_id"] == replacement_id
    assert history[1]["action"] == "reassigned"
    assert history[2]["previous_assignee_user_id"] == replacement_id
    assert history[2]["assigned_to_user_id"] is None
    assert history[2]["action"] == "unassigned"

    with SessionLocal() as session:
        session.query(OnboardingInAppNotification).filter_by(
            tenant_id=tenant_id,
        ).filter(
            OnboardingInAppNotification.user_id.in_([representative_id, replacement_id]),
        ).delete(synchronize_session=False)
        session.query(AuditEvent).filter_by(tenant_id=tenant_id, aggregate_id=case_id).delete(
            synchronize_session=False,
        )
        session.query(AssistedOnboardingCase).filter_by(id=case_id, tenant_id=tenant_id).delete(
            synchronize_session=False,
        )
        session.query(UserAccount).filter(
            UserAccount.tenant_id == tenant_id,
            UserAccount.id.in_([representative_id, replacement_id, inactive_id]),
        ).delete(synchronize_session=False)
        session.query(UserAccount).filter_by(
            id=foreign_id,
            tenant_id=foreign_tenant_id,
        ).delete(synchronize_session=False)
        session.commit()


def test_assisted_representative_access_is_limited_to_current_assignments():
    import json

    from pesaguard_backend_pipeline.data_protection import encrypt_value

    tenant_id = f"assisted-rep-scope-{uuid.uuid4().hex[:8]}"
    foreign_tenant_id = f"assisted-rep-foreign-{uuid.uuid4().hex[:8]}"
    representative_id = f"rep-{uuid.uuid4().hex[:12]}"
    replacement_id = f"rep-next-{uuid.uuid4().hex[:12]}"
    manager_id = f"manager-{uuid.uuid4().hex[:12]}"
    assigned_case_id = f"assigned-{uuid.uuid4().hex[:12]}"
    unassigned_case_id = f"unassigned-{uuid.uuid4().hex[:12]}"
    foreign_case_id = f"foreign-{uuid.uuid4().hex[:12]}"
    now = datetime.now(UTC)
    with SessionLocal() as session:
        session.add_all([
            UserAccount(
                id=representative_id,
                tenant_id=tenant_id,
                username="Assigned representative",
                roles=["super-admin"],
                status="active",
            ),
            UserAccount(
                id=replacement_id,
                tenant_id=tenant_id,
                username="Replacement representative",
                roles=["super-admin"],
                status="active",
            ),
            AssistedOnboardingCase(
                id=assigned_case_id,
                tenant_id=tenant_id,
                assigned_to_user_id=representative_id,
                created_by_user_id=manager_id,
                status="in_progress",
                encrypted_details=encrypt_value(json.dumps({
                    "organization_name": "Assigned Organization",
                })),
                created_at=now,
                updated_at=now,
            ),
            AssistedOnboardingCase(
                id=unassigned_case_id,
                tenant_id=tenant_id,
                created_by_user_id=manager_id,
                status="open",
                encrypted_details=encrypt_value(json.dumps({
                    "organization_name": "Unassigned Organization",
                })),
                created_at=now,
                updated_at=now,
            ),
            AssistedOnboardingCase(
                id=foreign_case_id,
                tenant_id=foreign_tenant_id,
                assigned_to_user_id=representative_id,
                created_by_user_id=manager_id,
                status="in_progress",
                encrypted_details=encrypt_value(json.dumps({
                    "organization_name": "Foreign Organization",
                })),
                created_at=now,
                updated_at=now,
            ),
        ])
        session.commit()

    representative = User(
        user_id=representative_id,
        username="assigned-representative",
        tenant_id=tenant_id,
        roles=["super-admin"],
        permissions=[],
    )
    list_cases = onboarding_workflow_routes.list_assigned_assisted_onboarding_cases.__wrapped__
    with app.test_request_context("/auth/onboarding/representative/assisted-cases"):
        g.user = representative
        response, status = list_cases()
    assert status == 200
    result = response.get_json()
    assert result["total"] == 1
    assert {item["id"] for item in result["items"]} == {assigned_case_id}
    assert result["items"][0]["details"]["organization_name"] == "Assigned Organization"

    create_activity = onboarding_workflow_routes.create_assisted_case_activity.__wrapped__
    with app.test_request_context(
        f"/auth/onboarding/admin/assisted-cases/{assigned_case_id}/activities",
        method="POST",
        json={
            "activity_type": "initial_contact",
            "contact_method": "phone",
            "outcome": "interested",
            "summary": "The business confirmed interest in assisted onboarding.",
        },
    ):
        g.user = representative
        response, status = create_activity(assigned_case_id)
    assert status == 201

    list_activities = onboarding_workflow_routes.list_assisted_case_activities.__wrapped__
    for denied_case_id in (unassigned_case_id, foreign_case_id):
        with app.test_request_context(
            f"/auth/onboarding/admin/assisted-cases/{denied_case_id}/activities",
        ):
            g.user = representative
            response, status = list_activities(denied_case_id)
        assert status == 404
        assert response.get_json()["error"] == "case_not_found"

    manager = User(
        user_id=manager_id,
        username="onboarding-manager",
        tenant_id=tenant_id,
        roles=["platform-admin"],
        permissions=["manage:all_tenants"],
    )
    update_case = onboarding_workflow_routes.update_assisted_onboarding_case.__wrapped__
    with app.test_request_context(
        f"/auth/onboarding/admin/assisted-cases/{assigned_case_id}",
        method="PATCH",
        json={"assigned_to_user_id": replacement_id},
    ):
        g.user = manager
        response, status = update_case(assigned_case_id)
    assert status == 200

    with app.test_request_context("/auth/onboarding/representative/assisted-cases"):
        g.user = representative
        response, status = list_cases()
    assert status == 200
    assert response.get_json()["total"] == 0

    with app.test_request_context(
        f"/auth/onboarding/admin/assisted-cases/{assigned_case_id}/activities",
    ):
        g.user = representative
        response, status = list_activities(assigned_case_id)
    assert status == 404

    with SessionLocal() as session:
        session.query(AuditEvent).filter_by(
            tenant_id=tenant_id,
            aggregate_id=assigned_case_id,
        ).delete(synchronize_session=False)
        session.query(AssistedOnboardingContactActivity).filter_by(
            tenant_id=tenant_id,
            case_id=assigned_case_id,
        ).delete(synchronize_session=False)
        session.query(AssistedOnboardingCase).filter(
            AssistedOnboardingCase.id.in_([assigned_case_id, unassigned_case_id]),
            AssistedOnboardingCase.tenant_id == tenant_id,
        ).delete(synchronize_session=False)
        session.query(AssistedOnboardingCase).filter_by(
            tenant_id=foreign_tenant_id,
            id=foreign_case_id,
        ).delete(synchronize_session=False)
        session.query(UserAccount).filter(
            UserAccount.tenant_id == tenant_id,
            UserAccount.id.in_([representative_id, replacement_id]),
        ).delete(synchronize_session=False)
        session.commit()


def test_assisted_review_separation_and_information_requests():
    tenant_id = f"assisted-review-separation-{uuid.uuid4().hex[:8]}"
    organization_id = f"org-{uuid.uuid4().hex[:12]}"
    case_id = f"assist-{uuid.uuid4().hex[:12]}"
    submission_id = f"submission-{uuid.uuid4().hex[:12]}"
    application_reference = f"PG-{uuid.uuid4().hex[:12].upper()}"
    representative_id = f"operator-{uuid.uuid4().hex[:12]}"
    manager_id = f"manager-{uuid.uuid4().hex[:8]}"
    now = datetime.now(UTC)
    with SessionLocal() as session:
        session.add(Organization(
            id=organization_id,
            tenant_id=tenant_id,
            name="Assisted Review Organization",
            slug=f"assisted-review-{uuid.uuid4().hex[:8]}",
            owner_user_id=None,
            onboarding_method="ASSISTED",
            status="draft",
            settings={},
        ))
        session.add(AssistedOnboardingCase(
            id=case_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
            assigned_to_user_id=representative_id,
            created_by_user_id=manager_id,
            status="submitted",
            encrypted_details="encrypted-assisted-case",
            created_at=now,
            updated_at=now,
        ))
        session.add(OnboardingSubmission(
            id=submission_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
            requested_by_user_id=f"applicant-{uuid.uuid4().hex[:8]}",
            application_reference=application_reference,
            onboarding_method="ASSISTED",
            application_status="SUBMITTED",
            current_step="review",
            organization_verification_status="SUBMITTED",
            provisioning_status="NOT_STARTED",
            integration_status="NOT_CONFIGURED",
            review_status="submitted",
            assisted_case_id=case_id,
            activation_workflow_id=f"approval-{uuid.uuid4().hex[:12]}",
            idempotency_key=f"idempotency-{uuid.uuid4().hex}",
            status="submitted",
            submitted_at=now,
            created_at=now,
            updated_at=now,
        ))
        session.commit()


    separation_context = (
        tenant_id,
        organization_id,
        case_id,
        submission_id,
        application_reference,
        representative_id,
        manager_id,
        now,
    )
    tenant_id = f"assisted-info-request-{uuid.uuid4().hex[:8]}"
    organization_id = f"org-{uuid.uuid4().hex[:12]}"
    case_id = f"assist-{uuid.uuid4().hex[:12]}"
    submission_id = f"submission-{uuid.uuid4().hex[:12]}"
    workflow_id = f"approval-{uuid.uuid4().hex[:12]}"
    application_reference = f"PG-{uuid.uuid4().hex[:12].upper()}"
    applicant_id = f"applicant-{uuid.uuid4().hex[:12]}"
    reviewer_id = f"reviewer-{uuid.uuid4().hex[:12]}"
    representative_id = f"operator-{uuid.uuid4().hex[:12]}"
    unassigned_representative_id = f"operator-{uuid.uuid4().hex[:12]}"
    foreign_user_id = f"foreign-{uuid.uuid4().hex[:12]}"
    now = datetime.now(UTC)
    with SessionLocal() as session:
        session.add(Organization(
            id=organization_id,
            tenant_id=tenant_id,
            name="Information Request Organization",
            slug=f"info-request-{uuid.uuid4().hex[:8]}",
            owner_user_id=applicant_id,
            onboarding_method="ASSISTED",
            status="draft",
            settings={},
        ))
        session.add(UserAccount(
            id=applicant_id,
            tenant_id=tenant_id,
            username=applicant_id,
            email=f"{applicant_id}@example.com",
            attributes={"organization_id": organization_id, "email_verified": True},
        ))
        session.add(UserAccount(
            id=foreign_user_id,
            tenant_id=f"foreign-tenant-{uuid.uuid4().hex[:8]}",
            username=foreign_user_id,
            email=f"{foreign_user_id}@example.com",
            attributes={},
        ))
        session.add_all([
            UserAccount(
                id=representative_id,
                tenant_id=tenant_id,
                username=representative_id,
                status="active",
                roles=["super-admin"],
                attributes={},
            ),
            UserAccount(
                id=unassigned_representative_id,
                tenant_id=tenant_id,
                username=unassigned_representative_id,
                status="active",
                roles=["super-admin"],
                attributes={},
            ),
        ])
        session.add(AssistedOnboardingCase(
            id=case_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
            assigned_to_user_id=representative_id,
            created_by_user_id=f"operations-{uuid.uuid4().hex[:8]}",
            status="submitted",
            encrypted_details="encrypted-assisted-case",
            created_at=now,
            updated_at=now,
        ))
        session.add(OrganizationApproval(
            id=workflow_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
            request_type="onboarding_submission",
            requested_by=applicant_id,
            status="pending",
            reason="Awaiting application review.",
            approval_metadata={},
            created_at=now,
        ))
        session.add(OnboardingSubmission(
            id=submission_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
            requested_by_user_id=applicant_id,
            application_reference=application_reference,
            onboarding_method="ASSISTED",
            application_status="SUBMITTED",
            current_step="review",
            organization_verification_status="SUBMITTED",
            provisioning_status="NOT_STARTED",
            integration_status="NOT_CONFIGURED",
            review_status="submitted",
            assisted_case_id=case_id,
            activation_workflow_id=workflow_id,
            idempotency_key=f"idempotency-{uuid.uuid4().hex}",
            status="submitted",
            submitted_at=now,
            created_at=now,
            updated_at=now,
        ))
        session.commit()

    reviewer = User(
        user_id=reviewer_id,
        username=reviewer_id,
        tenant_id="platform-system",
        roles=["platform-admin"],
        permissions=["manage:all_tenants"],
    )
    review_payload = {
        "decision": "request_information",
        "reason": "Please review the requested item and respond.",
        "information_requests": [{
            "section": "ownership_contacts",
            "requested_information": "Confirm the authorized signatory.",
            "responsible_party": "applicant",
            "due_at": (now + timedelta(days=2)).isoformat(),
        }, {
            "section": "security_access",
            "requested_information": "Confirm the assigned representative.",
            "responsible_party": "representative",
            "due_at": (now + timedelta(days=2)).isoformat(),
        }],
    }
    for evidence_required, expected_error in (
        ([], "verification_evidence_required"),
        (["unsupported_document"], "invalid_review"),
    ):
        with app.test_request_context(
            f"/auth/onboarding/admin/applications/{application_reference}/review",
            method="POST",
            json={
                "decision": "request_verification",
                "reason": "Please provide the requested evidence.",
                "evidence_required": evidence_required,
            },
        ):
            g.user = reviewer
            invalid_verification, invalid_verification_status = (
                onboarding_workflow_routes.review_onboarding_application.__wrapped__(
                    application_reference,
                )
            )
        assert invalid_verification_status == 400
        assert invalid_verification.get_json()["error"] == expected_error
    with app.test_request_context(
        f"/auth/onboarding/admin/applications/{application_reference}/review",
        method="POST",
        json={"decision": "request_information", "reason": "Please provide a correction."},
    ):
        g.user = reviewer
        missing_requests, missing_requests_status = (
            onboarding_workflow_routes.review_onboarding_application.__wrapped__(
                application_reference,
            )
        )
    assert missing_requests_status == 400
    assert missing_requests.get_json()["error"] == "information_requests_required"
    with app.test_request_context(
        f"/auth/onboarding/admin/applications/{application_reference}/review",
        method="POST",
        json={
            **review_payload,
            "information_requests": [{
                "section": "unknown",
                "requested_information": "Invalid section.",
            }],
        },
    ):
        g.user = reviewer
        malformed_request, malformed_request_status = (
            onboarding_workflow_routes.review_onboarding_application.__wrapped__(
                application_reference,
            )
        )
    assert malformed_request_status == 400
    assert malformed_request.get_json()["error"] == "invalid_information_requests"

    with app.test_request_context(
        f"/auth/onboarding/admin/applications/{application_reference}/review",
        method="POST",
        json=review_payload,
    ):
        g.user = reviewer
        review_response, review_status = onboarding_workflow_routes.review_onboarding_application.__wrapped__(
            application_reference,
        )
    assert review_status == 200
    with SessionLocal() as session:
        information_requests = session.query(OnboardingInformationRequest).filter_by(
            tenant_id=tenant_id,
            submission_id=submission_id,
        ).all()
        applicant_request = next(item for item in information_requests if item.responsible_party == "applicant")
        representative_request = next(item for item in information_requests if item.responsible_party == "representative")
        information_request_id = applicant_request.id
        representative_request_id = representative_request.id
        assert applicant_request.status == "open"
        assert applicant_request.section == "ownership_contacts"
        assert "Confirm the authorized signatory." not in applicant_request.encrypted_request
        review_email = session.query(CommunicationNotification).filter_by(
            tenant_id=tenant_id,
            template_id="email.catalog.additional_information_required",
        ).one()
        assert review_email.recipient == f"{applicant_id}@example.com"
        assert review_email.metadata_json["event_reference"].startswith("onboard_decision_")
        assert "2 item(s) require attention" in review_email.metadata_json["text"]
        assert "ownership_contacts, security_access" in review_email.metadata_json["text"]
        review_outbox = session.query(CommunicationOutboxEntry).filter_by(
            tenant_id=tenant_id,
            notification_id=review_email.id,
        ).one()
        assert review_outbox.status == "pending"

    foreign = User(
        user_id=foreign_user_id,
        username=foreign_user_id,
        tenant_id=f"foreign-tenant-{uuid.uuid4().hex[:8]}",
        roles=["owner"],
        permissions=[],
    )
    with SessionLocal() as session:
        foreign_account = session.query(UserAccount).filter_by(
            id=foreign_user_id,
        ).one()
        foreign.tenant_id = foreign_account.tenant_id
    with app.test_request_context(
        f"/auth/onboarding/information-requests/{information_request_id}/response",
        method="POST",
        json={"response": "Cross-tenant access must be denied."},
    ):
        g.user = foreign
        foreign_response, foreign_response_status = (
            advanced_features.submit_onboarding_information_request_response.__wrapped__(
                information_request_id,
            )
        )
    assert foreign_response_status == 404
    assert foreign_response.get_json()["error"]["code"] == "information_request_not_found"

    applicant = User(
        user_id=applicant_id,
        username=applicant_id,
        tenant_id=tenant_id,
        roles=["owner"],
        permissions=[],
    )
    with app.test_request_context(
        f"/auth/onboarding/information-requests/{information_request_id}/response",
        method="POST",
        json={"response": "The signatory is listed in the uploaded resolution."},
    ):
        g.user = applicant
        response_payload, response_status = advanced_features.submit_onboarding_information_request_response.__wrapped__(
            information_request_id,
        )
    assert response_status == 200
    assert response_payload.get_json()["information_request"]["status"] == "responded"
    assert response_payload.get_json()["information_request"]["response"] == (
        "The signatory is listed in the uploaded resolution."
    )
    with SessionLocal() as session:
        information_request = session.query(OnboardingInformationRequest).filter_by(
            id=information_request_id,
            tenant_id=tenant_id,
        ).one()
        assert information_request.status == "responded"
        assert "The signatory is listed" not in information_request.encrypted_response

    unassigned_representative = User(
        user_id=unassigned_representative_id,
        username=unassigned_representative_id,
        tenant_id=tenant_id,
        roles=["super-admin"],
        permissions=[],
    )
    with app.test_request_context(
        f"/auth/onboarding/information-requests/{representative_request_id}/response",
        method="POST",
        json={"response": "An unassigned representative must be denied."},
    ):
        g.user = unassigned_representative
        unassigned_response, unassigned_status = (
            advanced_features.submit_onboarding_information_request_response.__wrapped__(
                representative_request_id,
            )
        )
    assert unassigned_status == 404
    assert unassigned_response.get_json()["error"]["code"] == "information_request_not_found"

    assigned_representative = User(
        user_id=representative_id,
        username=representative_id,
        tenant_id=tenant_id,
        roles=["super-admin"],
        permissions=[],
    )
    with app.test_request_context(
        f"/auth/onboarding/information-requests/{representative_request_id}/response",
        method="POST",
        json={"response": "The assigned representative provided the requested detail."},
    ):
        g.user = assigned_representative
        representative_response, representative_status = (
            advanced_features.submit_onboarding_information_request_response.__wrapped__(
                representative_request_id,
            )
        )
    assert representative_status == 200
    assert representative_response.get_json()["information_request"]["status"] == "responded"

    with app.test_request_context(
        f"/auth/onboarding/admin/information-requests/{information_request_id}/resolve",
        method="POST",
        json={"resolution": "resolved"},
    ):
        g.user = reviewer
        resolution, resolution_status = onboarding_workflow_routes.resolve_onboarding_information_request.__wrapped__(
            information_request_id,
        )
    assert resolution_status == 200
    assert resolution.get_json()["information_request"]["status"] == "resolved"

    with app.test_request_context(
        f"/auth/onboarding/information-requests/{information_request_id}/response",
        method="POST",
        json={"response": "A resolved request must not be changed."},
    ):
        g.user = applicant
        closed_response, closed_response_status = (
            advanced_features.submit_onboarding_information_request_response.__wrapped__(
                information_request_id,
            )
        )
    assert closed_response_status == 409
    assert closed_response.get_json()["error"]["code"] == "information_request_not_open"

    with app.test_request_context(
        f"/auth/onboarding/submission/{application_reference}",
        method="GET",
    ):
        g.user = applicant
        applicant_status, applicant_status_code = advanced_features.get_onboarding_submission.__wrapped__(
            application_reference,
        )
    assert applicant_status_code == 200
    assert applicant_status.get_json()["information_requests"][0]["status"] == "resolved"

    with SessionLocal() as session:
        assert session.query(OnboardingTimelineEvent).filter_by(
            tenant_id=tenant_id,
            submission_id=submission_id,
            event_type="application_request_information",
        ).count() == 1
        assert session.query(OnboardingTimelineEvent).filter_by(
            tenant_id=tenant_id,
            submission_id=submission_id,
            event_type="application_information_request_responded",
        ).count() == 2
        assert session.query(OnboardingTimelineEvent).filter_by(
            tenant_id=tenant_id,
            submission_id=submission_id,
            event_type="application_information_request_resolved",
        ).count() == 1
        session.query(OnboardingInformationRequest).filter_by(
            tenant_id=tenant_id,
            submission_id=submission_id,
        ).delete(synchronize_session=False)
        session.query(OnboardingTimelineEvent).filter_by(
            tenant_id=tenant_id,
            submission_id=submission_id,
        ).delete(synchronize_session=False)
        session.query(OnboardingApplicationDecision).filter_by(
            tenant_id=tenant_id,
            submission_id=submission_id,
        ).delete(synchronize_session=False)
        session.query(OnboardingInAppNotification).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
        ).delete(synchronize_session=False)
        session.query(CommunicationOutboxEntry).filter_by(
            tenant_id=tenant_id,
        ).delete(synchronize_session=False)
        session.query(CommunicationNotification).filter_by(
            tenant_id=tenant_id,
        ).delete(synchronize_session=False)
        session.query(OnboardingSubmission).filter_by(
            tenant_id=tenant_id,
            id=submission_id,
        ).delete(synchronize_session=False)
        session.query(AssistedOnboardingCase).filter_by(
            tenant_id=tenant_id,
            id=case_id,
        ).delete(synchronize_session=False)
        session.query(OrganizationApproval).filter_by(
            tenant_id=tenant_id,
            id=workflow_id,
        ).delete(synchronize_session=False)
        session.query(UserAccount).filter_by(
            tenant_id=tenant_id,
            id=applicant_id,
        ).delete(synchronize_session=False)
        session.query(UserAccount).filter_by(
            id=foreign_user_id,
        ).delete(synchronize_session=False)
        session.query(Organization).filter_by(
            tenant_id=tenant_id,
            id=organization_id,
        ).delete(synchronize_session=False)
        session.commit()

    (
        tenant_id,
        organization_id,
        case_id,
        submission_id,
        application_reference,
        representative_id,
        manager_id,
        now,
    ) = separation_context

    with SessionLocal() as session:
        assisted_case = session.query(AssistedOnboardingCase).filter_by(
            tenant_id=tenant_id,
            id=case_id,
        ).one()
        onboarding_workflow_routes._record_assisted_assignment(
            session,
            case=assisted_case,
            actor_user_id=manager_id,
            previous_assignee=representative_id,
            assigned_user_id=None,
            reason="Representative became unavailable.",
            now=now + timedelta(minutes=1),
        )
        assisted_case.assigned_to_user_id = None
        session.commit()

    reviewer = User(
        user_id=representative_id,
        username="assigned-representative",
        tenant_id=tenant_id,
        roles=["operator", "platform-admin"],
        permissions=["manage:all_tenants"],
    )
    with app.test_request_context(
        f"/auth/onboarding/admin/applications/{application_reference}/review",
        method="POST",
        json={"decision": "approve", "reason": "Application reviewed."},
    ):
        g.user = reviewer
        response, status = onboarding_workflow_routes.review_onboarding_application.__wrapped__(
            application_reference,
        )
    assert status == 409
    assert response.get_json()["error"] == "reviewer_separation_of_duties"

    with SessionLocal() as session:
        submission = session.query(OnboardingSubmission).filter_by(
            tenant_id=tenant_id,
            id=submission_id,
        ).one()
        assert submission.application_status == "SUBMITTED"
        assert session.query(OnboardingApplicationDecision).filter_by(
            tenant_id=tenant_id,
            submission_id=submission_id,
        ).count() == 0
        assert session.query(AuditEvent).filter_by(
            tenant_id=tenant_id,
            aggregate_id=case_id,
            event_type="assisted_review_separation_blocked",
        ).count() == 1
        session.query(AuditEvent).filter_by(tenant_id=tenant_id, aggregate_id=case_id).delete(
            synchronize_session=False,
        )
        session.query(OnboardingTimelineEvent).filter_by(
            tenant_id=tenant_id,
            submission_id=submission_id,
        ).delete(synchronize_session=False)
        session.query(OnboardingSubmission).filter_by(tenant_id=tenant_id, id=submission_id).delete(
            synchronize_session=False,
        )
        session.query(AssistedOnboardingCase).filter_by(tenant_id=tenant_id, id=case_id).delete(
            synchronize_session=False,
        )
        session.query(Organization).filter_by(tenant_id=tenant_id, id=organization_id).delete(
            synchronize_session=False,
        )
        session.commit()


def test_application_review_decisions_queue_catalog_emails_transactionally():
    reviewer = User(
        user_id="reviewer-catalog",
        username="reviewer-catalog",
        tenant_id="platform-system",
        roles=["platform-admin"],
        permissions=["manage:all_tenants"],
    )
    decisions = (
        ("start_review", "organization_application_under_review", {}),
        ("approve", "organization_application_approved", {}),
        (
            "reject",
            "organization_application_rejected",
            {
                "reapplication_allowed": True,
                "appeal_allowed": True,
                "appeal_deadline": (datetime.now(UTC) + timedelta(days=7)).isoformat(),
            },
        ),
    )
    for decision, template_key, extra_payload in decisions:
        tenant_id = f"review-email-{uuid.uuid4().hex[:8]}"
        organization_id = f"org-{uuid.uuid4().hex[:12]}"
        owner_id = f"owner-{uuid.uuid4().hex[:12]}"
        submission_id = f"submission-{uuid.uuid4().hex[:12]}"
        application_reference = f"PG-{uuid.uuid4().hex[:12].upper()}"
        workflow_id = f"approval-{uuid.uuid4().hex[:12]}"
        now = datetime.now(UTC)
        with SessionLocal() as session:
            session.add_all([
                Organization(
                    id=organization_id,
                    tenant_id=tenant_id,
                    name="Review Email Organization",
                    slug=f"review-email-{uuid.uuid4().hex[:8]}",
                    owner_user_id=owner_id,
                    status="draft",
                    settings={},
                ),
                UserAccount(
                    id=owner_id,
                    tenant_id=tenant_id,
                    username="Verified Owner",
                    email=f"{owner_id}@example.com",
                    attributes={"email_verified": True},
                ),
                OrganizationApproval(
                    id=workflow_id,
                    tenant_id=tenant_id,
                    organization_id=organization_id,
                    request_type="onboarding_submission",
                    requested_by=owner_id,
                    status="pending",
                    reason="Awaiting application review.",
                    approval_metadata={},
                    created_at=now,
                ),
                OnboardingSubmission(
                    id=submission_id,
                    tenant_id=tenant_id,
                    organization_id=organization_id,
                    requested_by_user_id=owner_id,
                    application_reference=application_reference,
                    onboarding_method="SELF_SERVICE",
                    application_status="SUBMITTED",
                    current_step="review",
                    organization_verification_status="SUBMITTED",
                    provisioning_status="NOT_STARTED",
                    integration_status="NOT_CONFIGURED",
                    review_status="submitted",
                    activation_workflow_id=workflow_id,
                    idempotency_key=f"submission-{uuid.uuid4().hex}",
                    status="submitted",
                    submitted_at=now,
                    created_at=now,
                    updated_at=now,
                ),
            ])
            session.commit()

        payload = {
            "decision": decision,
            "reason": "Please review the organization application.",
            **extra_payload,
        }
        with app.test_request_context(
            f"/auth/onboarding/admin/applications/{application_reference}/review",
            method="POST",
            json=payload,
        ):
            g.user = reviewer
            response, status = onboarding_workflow_routes.review_onboarding_application.__wrapped__(
                application_reference,
            )
        assert status == 200, response.get_data(as_text=True)
        with SessionLocal() as session:
            notification = session.query(CommunicationNotification).filter_by(
                tenant_id=tenant_id,
                template_id=f"email.catalog.{template_key}",
            ).one()
            assert notification.recipient == f"{owner_id}@example.com"
            assert notification.status == "queued"
            assert notification.metadata_json["catalog_key"] == template_key
            outbox_entry = session.query(CommunicationOutboxEntry).filter_by(
                tenant_id=tenant_id,
                notification_id=notification.id,
            ).one()
            assert outbox_entry.status == "pending"
            if decision == "approve":
                assert "workspace provisioning status: not_started" in notification.metadata_json["text"].lower()
                assert "does not confirm that m-pesa is connected or provisioning is complete" in (
                    notification.metadata_json["text"].lower()
                )
            if decision == "reject":
                assert "Appeal deadline" in notification.metadata_json["text"]
            session.query(CommunicationOutboxEntry).filter_by(
                tenant_id=tenant_id,
            ).delete(synchronize_session=False)
            session.query(CommunicationNotification).filter_by(
                tenant_id=tenant_id,
            ).delete(synchronize_session=False)
            session.commit()


def test_assisted_contact_activity_and_follow_up_are_encrypted_and_auditable():
    import json

    from pesaguard_backend_pipeline.data_protection import decrypt_value, encrypt_value

    tenant_id = f"assisted-activity-{uuid.uuid4().hex[:8]}"
    case_id = f"assist-{uuid.uuid4().hex[:12]}"
    representative_id = f"operations-{uuid.uuid4().hex[:12]}"
    manager_id = f"manager-{uuid.uuid4().hex[:12]}"
    now = datetime.now(UTC)
    with SessionLocal() as session:
        session.add_all([
            UserAccount(
                id=representative_id,
                tenant_id=tenant_id,
                username="Operations Representative",
                roles=["operations"],
                status="active",
            ),
            AssistedOnboardingCase(
                id=case_id,
                tenant_id=tenant_id,
                assigned_to_user_id=representative_id,
                created_by_user_id=manager_id,
                status="in_progress",
                encrypted_details=encrypt_value(json.dumps({})),
                created_at=now,
                updated_at=now,
            ),
        ])
        session.commit()

    manager = User(
        user_id=manager_id,
        username="onboarding-manager",
        tenant_id=tenant_id,
        roles=["platform-admin"],
        permissions=["manage:all_tenants"],
    )
    follow_up_at = now + timedelta(days=1)
    create_activity = onboarding_workflow_routes.create_assisted_case_activity.__wrapped__
    with app.test_request_context(
        f"/auth/onboarding/admin/assisted-cases/{case_id}/activities",
        method="POST",
        json={
            "activity_type": "initial_contact",
            "contact_method": "phone",
            "outcome": "callback_requested",
            "summary": "The business requested a call after their board meeting.",
            "next_action": "Call the business contact.",
            "follow_up_at": follow_up_at.isoformat(),
        },
    ):
        g.user = manager
        response, status = create_activity(case_id)
    assert status == 201
    activity_id = response.get_json()["activity"]["id"]
    task_id = response.get_json()["follow_up_task_id"]
    assert task_id

    list_activities = onboarding_workflow_routes.list_assisted_case_activities.__wrapped__
    with app.test_request_context(f"/auth/onboarding/admin/assisted-cases/{case_id}/activities"):
        g.user = manager
        response, status = list_activities(case_id)
    assert status == 200
    assert response.get_json()["items"][0]["summary"] == "The business requested a call after their board meeting."
    assert response.get_json()["items"][0]["follow_up_at"] is not None

    list_follow_ups = onboarding_workflow_routes.list_assisted_case_follow_ups.__wrapped__
    with app.test_request_context(f"/auth/onboarding/admin/assisted-cases/{case_id}/follow-ups"):
        g.user = manager
        response, status = list_follow_ups(case_id)
    assert status == 200
    assert response.get_json()["items"][0]["title"] == "Call the business contact."
    assert response.get_json()["items"][0]["source_activity_id"] == activity_id

    update_follow_up = onboarding_workflow_routes.update_assisted_case_follow_up.__wrapped__
    with app.test_request_context(
        f"/auth/onboarding/admin/assisted-cases/{case_id}/follow-ups/{task_id}",
        method="PATCH",
        json={"status": "completed"},
    ):
        g.user = manager
        response, status = update_follow_up(case_id, task_id)
    assert status == 200
    assert response.get_json()["task"]["status"] == "completed"

    with app.test_request_context(
        f"/auth/onboarding/admin/assisted-cases/{case_id}/activities",
        method="POST",
        json={
            "activity_type": "email",
            "contact_method": "email",
            "outcome": "contact_successful",
            "summary": "The business replied with requested information.",
            "occurred_at": "2026-11-23T12:00:00",
        },
    ):
        g.user = manager
        response, status = create_activity(case_id)
    assert status == 400
    assert response.get_json()["error"] == "invalid_case_activity_time"

    with SessionLocal() as session:
        activity = session.query(AssistedOnboardingContactActivity).filter_by(
            id=activity_id,
            tenant_id=tenant_id,
        ).one()
        task = session.query(AssistedOnboardingFollowUpTask).filter_by(
            id=task_id,
            tenant_id=tenant_id,
        ).one()
        notification = session.query(OnboardingInAppNotification).filter_by(
            tenant_id=tenant_id,
            user_id=representative_id,
            notification_type="assisted_follow_up_due",
        ).one()
        assert "business requested a call" not in activity.encrypted_details.lower()
        assert json.loads(decrypt_value(activity.encrypted_details))["summary"] == "The business requested a call after their board meeting."
        assert task.status == "completed"
        assert task.source_activity_id == activity_id
        assert notification.idempotency_key == f"assisted-follow-up:{task_id}"
        assert session.query(AuditEvent).filter_by(
            tenant_id=tenant_id,
            aggregate_id=case_id,
        ).count() == 3
        session.query(OnboardingInAppNotification).filter_by(tenant_id=tenant_id).delete(
            synchronize_session=False,
        )
        session.query(AuditEvent).filter_by(tenant_id=tenant_id, aggregate_id=case_id).delete(
            synchronize_session=False,
        )
        session.query(AssistedOnboardingFollowUpTask).filter_by(
            tenant_id=tenant_id,
            case_id=case_id,
        ).delete(synchronize_session=False)
        session.query(AssistedOnboardingContactActivity).filter_by(
            tenant_id=tenant_id,
            case_id=case_id,
        ).delete(synchronize_session=False)
        session.query(AssistedOnboardingCase).filter_by(id=case_id, tenant_id=tenant_id).delete(
            synchronize_session=False,
        )
        session.query(UserAccount).filter_by(id=representative_id, tenant_id=tenant_id).delete(
            synchronize_session=False,
        )
        session.commit()


def test_assisted_session_scheduling_detects_conflicts_and_allows_reschedule():
    import json

    from pesaguard_backend_pipeline.data_protection import encrypt_value

    tenant_id = f"assisted-session-{uuid.uuid4().hex[:8]}"
    first_case_id = f"assist-{uuid.uuid4().hex[:12]}"
    second_case_id = f"assist-{uuid.uuid4().hex[:12]}"
    representative_id = f"operations-{uuid.uuid4().hex[:12]}"
    manager_id = f"manager-{uuid.uuid4().hex[:12]}"
    now = datetime.now(UTC)
    with SessionLocal() as session:
        session.add(UserAccount(
            id=representative_id,
            tenant_id=tenant_id,
            username="Operations Representative",
            roles=["super-admin"],
            status="active",
        ))
        for case_id in (first_case_id, second_case_id):
            session.add(AssistedOnboardingCase(
                id=case_id,
                tenant_id=tenant_id,
                assigned_to_user_id=representative_id,
                created_by_user_id=manager_id,
                status="in_progress",
                encrypted_details=encrypt_value(json.dumps({})),
                created_at=now,
                updated_at=now,
            ))
        session.commit()

    manager = User(
        user_id=manager_id,
        username="onboarding-manager",
        tenant_id=tenant_id,
        roles=["platform-admin"],
        permissions=["manage:all_tenants"],
    )
    start = now + timedelta(days=2)
    end = start + timedelta(hours=1)
    first_payload = {
        "starts_at": start.isoformat(),
        "ends_at": end.isoformat(),
        "time_zone": "Africa/Nairobi",
        "session_type": "telephone",
    }
    create_session = onboarding_workflow_routes.create_assisted_case_session.__wrapped__
    with app.test_request_context(
        f"/auth/onboarding/admin/assisted-cases/{first_case_id}/sessions",
        method="POST",
        json=first_payload,
    ):
        g.user = manager
        response, status = create_session(first_case_id)
    assert status == 201
    first_session_id = response.get_json()["session"]["id"]
    assert response.get_json()["business_notification_created"] is False

    with app.test_request_context(
        f"/auth/onboarding/admin/assisted-cases/{second_case_id}/sessions",
        method="POST",
        json=first_payload,
    ):
        g.user = manager
        response, status = create_session(second_case_id)
    assert status == 409
    assert response.get_json()["error"] == "session_schedule_conflict"

    second_start = start + timedelta(hours=2)
    second_payload = {
        **first_payload,
        "starts_at": second_start.isoformat(),
        "ends_at": (second_start + timedelta(hours=1)).isoformat(),
    }
    with app.test_request_context(
        f"/auth/onboarding/admin/assisted-cases/{second_case_id}/sessions",
        method="POST",
        json=second_payload,
    ):
        g.user = manager
        response, status = create_session(second_case_id)
    assert status == 201
    second_session_id = response.get_json()["session"]["id"]

    with SessionLocal() as session:
        first_case = session.query(AssistedOnboardingCase).filter_by(
            id=first_case_id,
            tenant_id=tenant_id,
        ).one()
        first_case.assigned_to_user_id = None
        session.commit()

    update_session = onboarding_workflow_routes.update_assisted_onboarding_session.__wrapped__
    with app.test_request_context(
        f"/auth/onboarding/admin/assisted-sessions/{first_session_id}",
        method="PATCH",
        json={"status": "confirmed"},
    ):
        g.user = manager
        response, status = update_session(first_session_id)
    assert status == 200
    assert response.get_json()["session"]["status"] == "confirmed"

    overlapping_start = second_start + timedelta(minutes=30)
    with app.test_request_context(
        f"/auth/onboarding/admin/assisted-sessions/{first_session_id}",
        method="PATCH",
        json={
            "starts_at": overlapping_start.isoformat(),
            "ends_at": (overlapping_start + timedelta(hours=1)).isoformat(),
            "time_zone": "Africa/Nairobi",
        },
    ):
        g.user = manager
        response, status = update_session(first_session_id)
    assert status == 409
    assert response.get_json()["error"] == "session_schedule_conflict"

    later_start = second_start + timedelta(hours=2)
    with app.test_request_context(
        f"/auth/onboarding/admin/assisted-sessions/{first_session_id}",
        method="PATCH",
        json={
            "starts_at": later_start.isoformat(),
            "ends_at": (later_start + timedelta(hours=1)).isoformat(),
            "time_zone": "Africa/Nairobi",
        },
    ):
        g.user = manager
        response, status = update_session(first_session_id)
    assert status == 200
    assert response.get_json()["session"]["status"] == "rescheduled"

    with app.test_request_context(
        f"/auth/onboarding/admin/assisted-sessions/{first_session_id}",
        method="PATCH",
        json={"status": "cancelled"},
    ):
        g.user = manager
        response, status = update_session(first_session_id)
    assert status == 200
    assert response.get_json()["session"]["status"] == "cancelled"

    list_sessions = onboarding_workflow_routes.list_assisted_case_sessions.__wrapped__
    with app.test_request_context(f"/auth/onboarding/admin/assisted-cases/{second_case_id}/sessions"):
        g.user = manager
        response, status = list_sessions(second_case_id)
    assert status == 200
    assert [item["id"] for item in response.get_json()["items"]] == [second_session_id]

    with app.test_request_context(
        f"/auth/onboarding/admin/assisted-cases/{second_case_id}/sessions",
        method="POST",
        json={**second_payload, "time_zone": "Not/A_Timezone"},
    ):
        g.user = manager
        response, status = create_session(second_case_id)
    assert status == 400
    assert response.get_json()["error"] == "invalid_session_timezone"

    with SessionLocal() as session:
        assert session.query(OnboardingInAppNotification).filter_by(
            tenant_id=tenant_id,
            user_id=representative_id,
            notification_type="assisted_session",
        ).count() == 5
        assert session.query(AuditEvent).filter_by(
            tenant_id=tenant_id,
            aggregate_type="assisted_onboarding_case",
        ).count() == 5
        session.query(OnboardingInAppNotification).filter_by(tenant_id=tenant_id).delete(
            synchronize_session=False,
        )
        session.query(AuditEvent).filter_by(tenant_id=tenant_id).delete(synchronize_session=False)
        session.query(AssistedOnboardingSession).filter_by(tenant_id=tenant_id).delete(
            synchronize_session=False,
        )
        session.query(AssistedOnboardingCase).filter(
            AssistedOnboardingCase.tenant_id == tenant_id,
            AssistedOnboardingCase.id.in_([first_case_id, second_case_id]),
        ).delete(synchronize_session=False)
        session.query(UserAccount).filter_by(
            id=representative_id,
            tenant_id=tenant_id,
        ).delete(synchronize_session=False)
        session.commit()
import importlib


def test_legacy_auth_import_uses_identity_module():
    legacy = importlib.import_module("pesaguard_backend_pipeline.auth_rbac")
    canonical = importlib.import_module("pesaguard.modules.identity.auth_rbac")
    assert legacy.AuthRBAC is canonical.AuthRBAC
    assert legacy._jwt_signing_key is canonical._jwt_signing_key


def test_admin_verification_queue_context_and_satisfaction_require_verified_evidence(client, monkeypatch):
    monkeypatch.setenv("PESAGUARD_ADMIN_APP_URL", "https://admin.pesaguard.co.ke")
    tenant_id = f"verification-queue-{uuid.uuid4().hex[:8]}"
    organization_id = f"org-{uuid.uuid4().hex[:12]}"
    submission_id = f"submission-{uuid.uuid4().hex[:12]}"
    verification_id = f"verification-{uuid.uuid4().hex[:12]}"
    evidence_id = f"evidence-{uuid.uuid4().hex[:12]}"
    application_reference = f"PG-{uuid.uuid4().hex[:12].upper()}"
    now = datetime.now(UTC)
    with SessionLocal() as session:
        session.add(Organization(
            id=organization_id,
            tenant_id=tenant_id,
            name="Verification Queue Cooperative",
            slug=f"verification-{uuid.uuid4().hex[:8]}",
            owner_user_id="verification-applicant",
            onboarding_method="SELF_SERVICE",
            status="draft",
            settings={},
        ))
        session.add(UserAccount(
            id="verification-applicant",
            tenant_id=tenant_id,
            username="Verification applicant",
            email="applicant@example.com",
            roles=["owner"],
            permissions=[],
            attributes={"email_verified": True},
            status="active",
        ))
        session.add(OnboardingSubmission(
            id=submission_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
            requested_by_user_id="verification-applicant",
            application_reference=application_reference,
            onboarding_method="SELF_SERVICE",
            application_status="ACTION_REQUIRED",
            organization_verification_status="ACTION_REQUIRED",
            activation_workflow_id=f"workflow-{uuid.uuid4().hex[:12]}",
            idempotency_key=f"verification-key-{uuid.uuid4().hex[:12]}",
            status="submitted",
            submitted_at=now,
            created_at=now,
            updated_at=now,
        ))
        session.add(OnboardingVerificationRequest(
            id=verification_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
            submission_id=submission_id,
            decision_id=f"decision-{uuid.uuid4().hex[:12]}",
            requester_user_id="verification-applicant",
            status="SUBMITTED",
            requirements=["kra_pin_certificate"],
            customer_message="Please provide a current KRA PIN certificate.",
            requested_at=now,
            submitted_at=now,
        ))
        session.add(OnboardingEvidenceDocument(
            id=evidence_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
            user_id="verification-applicant",
            document_type="kra_pin_certificate",
            version=1,
            is_current=True,
            verification_status="UPLOADED",
            file_name="kra-pin.pdf",
            content_type="application/pdf",
            size_bytes=32,
            content_sha256="a" * 64,
            encrypted_content="encrypted-test-content",
            storage_status="stored",
            uploaded_at=now,
        ))
        session.commit()

    operations_email = f"verification-admin-{uuid.uuid4().hex[:12]}@example.com"
    operations_user = User(
        user_id=f"verification-admin-{uuid.uuid4().hex[:8]}",
        username="verification-admin",
        tenant_id="platform-system",
        roles=["platform-admin"],
        permissions=["manage:all_tenants"],
    )
    with SessionLocal() as session:
        session.add(UserAccount(
            id=operations_user.user_id,
            tenant_id="platform-system",
            username="Verification Operations Admin",
            email=operations_email,
            roles=["platform-admin"],
            permissions=["manage:all_tenants"],
            attributes={"email_verified": True},
            status="active",
        ))
        session.commit()
    headers = {"Authorization": "Bearer verification-review-token"}
    with monkeypatch.context() as operations_auth:
        operations_auth.setattr(
            AuthRBAC,
            "verify_token",
            classmethod(lambda _cls, _token: operations_user),
        )
        operations_auth.setattr(
            AuthRBAC,
            "check_permission",
            classmethod(lambda _cls, principal, permission: permission in principal.permissions),
        )
        queue = client.get(
            "/auth/onboarding/admin/verification-requests?status=SUBMITTED",
            headers=headers,
        )
        assert queue.status_code == 200
        item = next(
            entry for entry in queue.get_json()["items"]
            if entry["id"] == verification_id
        )
        assert item["application_reference"] == application_reference
        assert item["organization_name"] == "Verification Queue Cooperative"
        queued_evidence = item["documents"][0]
        assert {
            key: queued_evidence[key]
            for key in ("id", "document_type", "file_name", "version", "verification_status")
        } == {
            "id": evidence_id,
            "document_type": "kra_pin_certificate",
            "file_name": "kra-pin.pdf",
            "version": 1,
            "verification_status": "UPLOADED",
        }
        assert queued_evidence["uploaded_at"].startswith(now.strftime("%Y-%m-%dT%H:%M:%S"))
        assert client.get(
            "/auth/onboarding/admin/verification-requests?limit=invalid",
            headers=headers,
        ).status_code == 400
        not_verified = client.post(
            f"/auth/onboarding/admin/verification-requests/{verification_id}/review",
            headers=headers,
            json={"decision": "satisfied", "reason": "Evidence still requires review."},
        )
        assert not_verified.status_code == 409
        assert not_verified.get_json()["error"] == "verification_evidence_not_verified"
        reupload = client.post(
            f"/auth/onboarding/admin/documents/{evidence_id}/review",
            headers={**headers, "Idempotency-Key": "verification-reupload-1"},
            json={"decision": "request_reupload", "reason": "Upload a current KRA PIN certificate."},
        )
        assert reupload.status_code == 200
        assert reupload.get_json()["status"] == "REUPLOAD_REQUIRED"
        with SessionLocal() as session:
            request_record = session.query(OnboardingVerificationRequest).filter_by(
                id=verification_id,
            ).one()
            assert request_record.status == "REJECTED"
            assert request_record.customer_message == "Upload a current KRA PIN certificate."
            applicant = User(
                user_id="verification-applicant",
                username="verification-applicant",
                tenant_id=tenant_id,
                roles=["owner"],
                permissions=[],
            )
        submit_verification = onboarding_workflow_routes.submit_application_verification.__wrapped__
        with app.test_request_context(
            f"/auth/onboarding/applications/{application_reference}/verification/submit",
            method="POST",
        ):
            g.user = applicant
            missing_replacement, missing_replacement_status = submit_verification(application_reference)
        assert missing_replacement_status == 400
        assert missing_replacement.get_json()["error"] == "verification_evidence_required"
        replacement_id = f"evidence-{uuid.uuid4().hex[:12]}"
        with SessionLocal() as session:
            rejected_evidence = session.query(OnboardingEvidenceDocument).filter_by(
                id=evidence_id,
            ).one()
            rejected_evidence.is_current = False
            session.add(OnboardingEvidenceDocument(
                id=replacement_id,
                tenant_id=tenant_id,
                organization_id=organization_id,
                user_id="verification-applicant",
                document_type="kra_pin_certificate",
                version=2,
                is_current=True,
                verification_status="UPLOADED",
                file_name="kra-pin-replacement.pdf",
                content_type="application/pdf",
                size_bytes=40,
                content_sha256="b" * 64,
                encrypted_content="encrypted-replacement-content",
                storage_status="stored",
                uploaded_at=datetime.now(UTC),
            ))
            session.commit()
        with app.test_request_context(
            f"/auth/onboarding/applications/{application_reference}/verification/submit",
            method="POST",
        ):
            g.user = applicant
            submitted, submitted_status = submit_verification(application_reference)
        assert submitted_status == 202
        assert submitted.get_json()["status"] == "SUBMITTED"
        with SessionLocal() as session:
            documents_notice = session.query(CommunicationNotification).filter_by(
                template_id="email.catalog.documents_awaiting_review",
                recipient=operations_email,
            ).one()
            assert documents_notice.tenant_id == "platform-system"
            assert documents_notice.recipient == operations_email
            assert application_reference in documents_notice.message
            assert "kra_pin_certificate" in documents_notice.message
            assert "1" in documents_notice.message
            assert "Unassigned; queued for authorized review." in documents_notice.message
            assert (
                "https://admin.pesaguard.co.ke/onboarding/evidence?review=verification"
                in documents_notice.message
            )
            assert session.query(CommunicationOutboxEntry).filter_by(
                notification_id=documents_notice.id,
            ).count() == 1
        with SessionLocal() as session:
            replacement = session.query(OnboardingEvidenceDocument).filter_by(
                id=replacement_id,
            ).one()
            replacement.verification_status = "VERIFIED"
            session.commit()
        satisfied = client.post(
            f"/auth/onboarding/admin/verification-requests/{verification_id}/review",
            headers=headers,
            json={"decision": "satisfied", "reason": "The requested evidence was verified."},
        )
        assert satisfied.status_code == 200
        assert satisfied.get_json()["status"] == "SATISFIED"
        with SessionLocal() as session:
            approval_notice = session.query(CommunicationNotification).filter_by(
                template_id="email.catalog.organization_awaiting_approval",
                recipient=operations_email,
            ).one()
            assert approval_notice.recipient == operations_email
            assert "Verification Queue Cooperative" in approval_notice.message
            assert "Verification applicant (applicant@example.com)" in approval_notice.message
            assert "All required verification checks are satisfied." in approval_notice.message
            assert (
                f"https://admin.pesaguard.co.ke/onboarding?reference={application_reference}"
                in approval_notice.message
            )
            assert session.query(CommunicationOutboxEntry).filter_by(
                notification_id=approval_notice.id,
            ).count() == 1


def test_dashboard_access_requires_active_application_organization_and_membership(client):
    tenant_id = f"dashboard-gate-{uuid.uuid4().hex[:10]}"
    user_id = f"dashboard-user-{uuid.uuid4().hex[:10]}"
    organization_id = f"dashboard-org-{uuid.uuid4().hex[:10]}"
    submission_id = f"dashboard-submission-{uuid.uuid4().hex[:10]}"
    now = datetime.now(UTC)
    with SessionLocal() as session:
        account = UserAccount(
            id=user_id,
            tenant_id=tenant_id,
            username="dashboard-gate-user",
            email="dashboard-gate@example.com",
            attributes={
                "email_verified": True,
                "onboarding_completed": True,
                "organization_id": organization_id,
            },
            roles=["owner"],
            permissions=["read:transactions"],
            status="active",
        )
        organization = Organization(
            id=organization_id,
            tenant_id=tenant_id,
            name="Dashboard Gate Organization",
            slug=f"dashboard-gate-{uuid.uuid4().hex[:8]}",
            owner_user_id=user_id,
            status="pending_verification",
        )
        submission = OnboardingSubmission(
            id=submission_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
            requested_by_user_id=user_id,
            application_reference=f"PG-{uuid.uuid4().hex[:12].upper()}",
            onboarding_method="SELF_SERVICE",
            application_status="APPROVED",
            current_step="review",
            organization_verification_status="VERIFIED",
            provisioning_status="NOT_STARTED",
            integration_status="NOT_CONFIGURED",
            review_status="approved",
            activation_workflow_id=f"approval-{uuid.uuid4().hex[:10]}",
            idempotency_key=f"idempotency-{uuid.uuid4().hex}",
            status="approved",
            submitted_at=now,
            created_at=now,
            updated_at=now,
        )
        session.add_all([account, organization, submission])
        session.commit()

    principal = User(
        user_id=user_id,
        username="dashboard-gate-user",
        tenant_id=tenant_id,
        roles=["owner"],
        permissions=["read:transactions"],
        organization_id=organization_id,
        email_verified=True,
        onboarding_completed=True,
    )

    def resolve_access():
        with app.test_request_context("/auth/onboarding/access-resolution", method="GET"):
            g.user = principal
            response = onboarding_workflow_routes.resolve_onboarding_access()
            return response[0].get_json() if isinstance(response, tuple) else response.get_json()

    def access_dashboard():
        protected = require_auth("read:transactions")(lambda: ("dashboard data", 200))
        with app.test_request_context("/transactions", method="GET"):
            g.user = principal
            response = protected()
            return response[1] if isinstance(response, tuple) else response.status_code

    def access_pending_portal(path):
        protected = require_auth()(lambda: ("portal data", 200))
        with app.test_request_context(path, method="GET"):
            from flask import request

            request.url_rule = SimpleNamespace(rule=path, endpoint=None)
            g.user = principal
            response = protected()
            return response[1] if isinstance(response, tuple) else response.status_code

    def access_mpesa_operation():
        protected = require_auth("write:transactions")(lambda: ("payment operation", 200))
        with app.test_request_context("/api/v1/mpesa/payments", method="POST"):
            g.user = principal
            response = protected()
            return response[1] if isinstance(response, tuple) else response.status_code

    api_key_principal = User(
        user_id="dashboard-test-api-key",
        username="dashboard-test-api-key",
        tenant_id=tenant_id,
        roles=[],
        permissions=[],
        organization_id=organization_id,
        principal_type="api_key",
    )

    def access_api_key(path="/transactions"):
        protected = require_auth("read:transactions")(lambda: ("api data", 200))
        with app.test_request_context(path, method="GET"):
            from flask import request

            request.url_rule = SimpleNamespace(rule=path, endpoint=None)
            g.user = api_key_principal
            response = protected()
            return response[1] if isinstance(response, tuple) else response.status_code

    pending_resolution = resolve_access()
    assert pending_resolution["destination"] == "activation_status"
    with SessionLocal() as session:
        submission = session.query(OnboardingSubmission).filter_by(
            id=submission_id,
            tenant_id=tenant_id,
        ).one()
        submission.application_status = "UNDER_REVIEW"
        session.commit()
    application_resolution = resolve_access()
    assert application_resolution["destination"] == "application_status"
    assert access_dashboard() == 403
    with SessionLocal() as session:
        submission = session.query(OnboardingSubmission).filter_by(
            id=submission_id,
            tenant_id=tenant_id,
        ).one()
        submission.application_status = "APPROVED"
        session.commit()
    assert access_dashboard() == 403
    assert access_api_key() == 403
    assert access_pending_portal("/auth/onboarding/mpesa-status") == 200
    assert access_pending_portal("/auth/onboarding/access-resolution") == 200
    assert access_mpesa_operation() == 403
    assert access_api_key("/auth/onboarding") == 403

    with SessionLocal() as session:
        organization = session.query(Organization).filter_by(
            id=organization_id,
            tenant_id=tenant_id,
        ).one()
        organization.status = "suspended"
        session.commit()

    assert access_pending_portal("/auth/onboarding") == 200
    assert access_pending_portal("/auth/onboarding/access-resolution") == 200
    assert access_dashboard() == 403

    with SessionLocal() as session:
        organization = session.query(Organization).filter_by(
            id=organization_id,
            tenant_id=tenant_id,
        ).one()
        organization.status = "pending_verification"
        session.commit()

    with SessionLocal() as session:
        organization = session.query(Organization).filter_by(id=organization_id, tenant_id=tenant_id).one()
        organization.status = "active"
        session.commit()

    assert resolve_access()["destination"] == "activation_status"
    assert access_dashboard() == 403
    assert access_api_key() == 403

    with SessionLocal() as session:
        submission = session.query(OnboardingSubmission).filter_by(id=submission_id, tenant_id=tenant_id).one()
        submission.application_status = "ACTIVE"
        session.commit()

    assert resolve_access()["destination"] == "membership_revoked"
    assert access_dashboard() == 403

    with SessionLocal() as session:
        session.add(OrganizationMembership(
            id=f"dashboard-member-{uuid.uuid4().hex[:10]}",
            tenant_id=tenant_id,
            organization_id=organization_id,
            user_id=user_id,
            role="owner",
            active=True,
        ))
        session.commit()

    assert resolve_access()["destination"] == "activation_status"
    assert access_dashboard() == 403

    with SessionLocal() as session:
        submission = session.query(OnboardingSubmission).filter_by(
            id=submission_id,
            tenant_id=tenant_id,
        ).one()
        submission.provisioning_status = "ACTIVE"
        session.commit()

    active_resolution = resolve_access()
    assert active_resolution["destination"] == "dashboard"
    assert access_dashboard() == 200
    assert access_api_key() == 403

    with SessionLocal() as session:
        membership = session.query(OrganizationMembership).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
            user_id=user_id,
        ).one()
        membership.active = False
        session.commit()

    assert resolve_access()["destination"] == "membership_revoked"
    assert access_dashboard() == 403


def test_queued_provisioning_worker_claims_once_and_preserves_optional_mpesa(monkeypatch):
    tenant_id = f"provision-worker-{uuid.uuid4().hex[:8]}"
    organization_id = f"org-{uuid.uuid4().hex[:12]}"
    submission_id = f"submission-{uuid.uuid4().hex[:12]}"
    user_id = f"owner-{uuid.uuid4().hex[:12]}"
    now = datetime.now(UTC)
    with SessionLocal() as session:
        session.add_all([
            Organization(
                id=organization_id, tenant_id=tenant_id, name="Worker Test Organization",
                slug=f"worker-test-{uuid.uuid4().hex[:8]}", owner_user_id=user_id,
                status="pending_verification", settings={},
            ),
            UserAccount(
                id=user_id, tenant_id=tenant_id, username="worker-owner",
                email=f"worker-{uuid.uuid4().hex[:8]}@example.com", roles=[], permissions=[],
                attributes={"email_verified": True}, status="active",
            ),
            OnboardingSubmission(
                id=submission_id, tenant_id=tenant_id, organization_id=organization_id,
                requested_by_user_id=user_id, application_reference=f"PG-{uuid.uuid4().hex[:12]}",
                application_status="APPROVED", organization_verification_status="VERIFIED",
                provisioning_status="PROVISIONING", integration_status="NOT_CONFIGURED",
                activation_workflow_id=f"activation-{submission_id}",
                idempotency_key=f"submit-{submission_id}", status="approved",
                submitted_at=now, created_at=now, updated_at=now,
            ),
            OnboardingProvisioningJob(
                id=f"provision-{uuid.uuid4().hex[:12]}", tenant_id=tenant_id,
                organization_id=organization_id, submission_id=submission_id,
                status="queued", attempt_count=0, cycle_number=1,
                idempotency_key=f"onboarding-provision:{submission_id}",
                created_at=now, updated_at=now,
            ),
        ])
        session.commit()

    started_events = []
    import communications.email_catalog as email_catalog
    monkeypatch.setattr(
        email_catalog, "queue_catalog_email_for_account",
        lambda _session, **kwargs: started_events.append(kwargs) or object(),
    )

    def activate(session, submission, _actor_id):
        job = session.query(OnboardingProvisioningJob).filter_by(
            tenant_id=tenant_id, organization_id=organization_id,
        ).one()
        job.status = "completed"
        job.completed_at = now
        submission.application_status = "ACTIVE"
        submission.provisioning_status = "ACTIVE"
        submission.integration_status = "NOT_CONFIGURED"
        return True

    monkeypatch.setattr(onboarding_workflow_routes, "_activate_workspace", activate)
    result = onboarding_workflow_routes.process_queued_onboarding_provisioning(SessionLocal, now=now)
    assert result == {"claimed": 1, "completed": 1, "failed": 0}
    assert len(started_events) == 1
    assert started_events[0]["key"] == "organization_provisioning_started"
    with SessionLocal() as session:
        job = session.query(OnboardingProvisioningJob).filter_by(
            tenant_id=tenant_id, organization_id=organization_id,
        ).one()
        submission = session.query(OnboardingSubmission).filter_by(id=submission_id).one()
        assert job.attempt_count == 1
        assert job.status == "completed"
        assert submission.integration_status == "NOT_CONFIGURED"
        provisioning_notice_count = session.query(OnboardingInAppNotification).filter_by(
            tenant_id=tenant_id,
            user_id=user_id,
            idempotency_key=f"provisioning-start:{job.id}:cycle:1",
        ).count()
        assert provisioning_notice_count == 1
    assert onboarding_workflow_routes.process_queued_onboarding_provisioning(
        SessionLocal, now=now,
    ) == {"claimed": 0, "completed": 0, "failed": 0}
    assert len(started_events) == 1


def test_provisioning_worker_persists_bounded_retry_history(monkeypatch):
    tenant_id = f"provision-retries-{uuid.uuid4().hex[:8]}"
    organization_id = f"org-{uuid.uuid4().hex[:12]}"
    submission_id = f"submission-{uuid.uuid4().hex[:12]}"
    user_id = f"owner-{uuid.uuid4().hex[:12]}"
    now = datetime.now(UTC)
    with SessionLocal() as session:
        session.add_all([
            Organization(
                id=organization_id,
                tenant_id=tenant_id,
                name="Provisioning Retry Organization",
                slug=f"provision-retry-{uuid.uuid4().hex[:8]}",
                owner_user_id=user_id,
                status="pending_verification",
                settings={},
            ),
            UserAccount(
                id=user_id,
                tenant_id=tenant_id,
                username="retry-owner",
                email=f"retry-{uuid.uuid4().hex[:8]}@example.com",
                roles=[],
                permissions=[],
                attributes={"email_verified": True},
                status="active",
            ),
            OnboardingSubmission(
                id=submission_id,
                tenant_id=tenant_id,
                organization_id=organization_id,
                requested_by_user_id=user_id,
                application_reference=f"PG-{uuid.uuid4().hex[:12]}",
                application_status="APPROVED",
                organization_verification_status="VERIFIED",
                provisioning_status="NOT_STARTED",
                integration_status="NOT_CONFIGURED",
                activation_workflow_id=f"activation-{submission_id}",
                idempotency_key=f"submit-{submission_id}",
                status="approved",
                submitted_at=now,
                created_at=now,
                updated_at=now,
            ),
            OnboardingProvisioningJob(
                id=f"provision-{uuid.uuid4().hex[:12]}",
                tenant_id=tenant_id,
                organization_id=organization_id,
                submission_id=submission_id,
                status="queued",
                attempt_count=0,
                cycle_number=1,
                idempotency_key=f"onboarding-provision:{submission_id}",
                created_at=now,
                updated_at=now,
            ),
        ])
        session.commit()

    original_event = onboarding_workflow_routes._event

    def fail_provisioning_start(session, *, event_type, **kwargs):
        if event_type == "provisioning_started":
            raise RuntimeError("sensitive provider detail must not persist")
        return original_event(session, event_type=event_type, **kwargs)

    monkeypatch.setattr(onboarding_workflow_routes, "_event", fail_provisioning_start)
    for attempt in range(1, onboarding_workflow_routes.MAX_PROVISIONING_ATTEMPTS + 1):
        attempt_now = now + timedelta(seconds=attempt)
        result = onboarding_workflow_routes.process_queued_onboarding_provisioning(
            SessionLocal,
            now=attempt_now,
        )
        assert result["claimed"] == 1
        assert result["failed"] == (
            1 if attempt == onboarding_workflow_routes.MAX_PROVISIONING_ATTEMPTS else 0
        )

    with SessionLocal() as session:
        job = session.query(OnboardingProvisioningJob).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
        ).one()
        submission = session.query(OnboardingSubmission).filter_by(
            id=submission_id,
            tenant_id=tenant_id,
        ).one()
        assert job.status == "failed"
        assert job.attempt_count == onboarding_workflow_routes.MAX_PROVISIONING_ATTEMPTS
        assert job.last_error_code == "worker_transaction_failed"
        assert submission.provisioning_status == "PROVISIONING_FAILED"
        steps = session.query(OnboardingProvisioningStep).filter_by(
            tenant_id=tenant_id,
            job_id=job.id,
            step_key="worker_execution",
        ).order_by(OnboardingProvisioningStep.attempt_number).all()
        assert len(steps) == onboarding_workflow_routes.MAX_PROVISIONING_ATTEMPTS
        assert all(step.error_code == "worker_transaction_failed" for step in steps)
        events = session.query(OnboardingTimelineEvent).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
            event_type="provisioning_failed",
        ).all()
        assert all(
            "sensitive provider detail" not in repr(event.details)
            for event in events
        )


def test_provisioning_worker_stops_when_owner_account_is_disabled():
    tenant_id = f"provision-disabled-owner-{uuid.uuid4().hex[:8]}"
    organization_id = f"org-{uuid.uuid4().hex[:12]}"
    submission_id = f"submission-{uuid.uuid4().hex[:12]}"
    user_id = f"owner-{uuid.uuid4().hex[:12]}"
    now = datetime.now(UTC)
    with SessionLocal() as session:
        session.add_all([
            Organization(
                id=organization_id,
                tenant_id=tenant_id,
                name="Disabled Owner Organization",
                slug=f"disabled-owner-{uuid.uuid4().hex[:8]}",
                owner_user_id=user_id,
                status="active",
                settings={},
            ),
            UserAccount(
                id=user_id,
                tenant_id=tenant_id,
                username="disabled-owner",
                email=f"disabled-{uuid.uuid4().hex[:8]}@example.com",
                roles=[],
                permissions=[],
                attributes={"email_verified": True},
                status="disabled",
            ),
            OnboardingSubmission(
                id=submission_id,
                tenant_id=tenant_id,
                organization_id=organization_id,
                requested_by_user_id=user_id,
                application_reference=f"PG-{uuid.uuid4().hex[:12]}",
                application_status="APPROVED",
                organization_verification_status="VERIFIED",
                provisioning_status="NOT_STARTED",
                integration_status="NOT_CONFIGURED",
                activation_workflow_id=f"activation-{submission_id}",
                idempotency_key=f"submit-{submission_id}",
                status="approved",
                submitted_at=now,
                created_at=now,
                updated_at=now,
            ),
            OnboardingProvisioningJob(
                id=f"provision-{uuid.uuid4().hex[:12]}",
                tenant_id=tenant_id,
                organization_id=organization_id,
                submission_id=submission_id,
                status="queued",
                attempt_count=0,
                cycle_number=1,
                idempotency_key=f"onboarding-provision:{submission_id}",
                created_at=now,
                updated_at=now,
            ),
        ])
        session.commit()

    result = onboarding_workflow_routes.process_queued_onboarding_provisioning(
        SessionLocal,
        now=now,
    )
    assert result == {"claimed": 0, "completed": 0, "failed": 1}
    with SessionLocal() as session:
        job = session.query(OnboardingProvisioningJob).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
        ).one()
        submission = session.query(OnboardingSubmission).filter_by(
            id=submission_id,
            tenant_id=tenant_id,
        ).one()
        assert job.status == "failed"
        assert job.last_error_code == "owner_account_not_eligible"
        assert submission.provisioning_status == "PROVISIONING_FAILED"
        assert session.query(OrganizationMembership).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
            user_id=user_id,
            active=True,
        ).count() == 0


def test_workspace_activation_completes_onboarding_for_accepted_members(client, monkeypatch):
    tenant_id = f"activate-team-{uuid.uuid4().hex[:8]}"
    organization_id = f"org-activate-team-{uuid.uuid4().hex[:12]}"
    submission_id = f"submission-activate-team-{uuid.uuid4().hex[:12]}"
    owner_id = f"owner-activate-team-{uuid.uuid4().hex[:12]}"
    analyst_id = f"analyst-activate-team-{uuid.uuid4().hex[:12]}"
    now = datetime.now(UTC)
    with SessionLocal() as session:
        session.add_all([
            Organization(
                id=organization_id,
                tenant_id=tenant_id,
                name="Activation Team Organization",
                slug=f"activation-team-{uuid.uuid4().hex[:8]}",
                owner_user_id=owner_id,
                status="pending_verification",
                settings={},
            ),
            UserAccount(
                id=owner_id,
                tenant_id=tenant_id,
                username="Activation Owner",
                email=f"owner-{uuid.uuid4().hex[:8]}@example.com",
                roles=["owner"],
                attributes={
                    "email_verified": True,
                    "onboarding_completed": True,
                    "organization_verification": {"status": "verified"},
                },
                status="active",
            ),
            UserAccount(
                id=analyst_id,
                tenant_id=tenant_id,
                username="Activation Analyst",
                email=f"analyst-{uuid.uuid4().hex[:8]}@example.com",
                roles=["analyst"],
                attributes={
                    "email_verified": True,
                    "organization_id": organization_id,
                    "onboarding_completed": False,
                },
                status="active",
            ),
            OrganizationMembership(
                id=f"membership-activate-analyst-{uuid.uuid4().hex[:8]}",
                tenant_id=tenant_id,
                user_id=analyst_id,
                organization_id=organization_id,
                role="analyst",
                active=True,
            ),
            OnboardingSubmission(
                id=submission_id,
                tenant_id=tenant_id,
                organization_id=organization_id,
                requested_by_user_id=owner_id,
                application_reference=f"PG-{uuid.uuid4().hex[:12]}",
                application_status="APPROVED",
                organization_verification_status="VERIFIED",
                provisioning_status="PROVISIONING",
                integration_status="NOT_CONFIGURED",
                activation_workflow_id=f"activation-{submission_id}",
                idempotency_key=f"submit-{submission_id}",
                status="approved",
                submitted_at=now,
                created_at=now,
                updated_at=now,
            ),
        ])
        session.commit()

    monkeypatch.setattr(
        onboarding_workflow_routes,
        "_enqueue_workspace_activation_email",
        lambda *_args, **_kwargs: True,
    )
    with SessionLocal() as session:
        submission = session.query(OnboardingSubmission).filter_by(
            id=submission_id,
            tenant_id=tenant_id,
        ).one()
        assert onboarding_workflow_routes._activate_workspace(
            session,
            submission,
            owner_id,
        ) is True
        session.commit()

    with SessionLocal() as session:
        analyst = session.query(UserAccount).filter_by(
            id=analyst_id,
            tenant_id=tenant_id,
        ).one()
        organization = session.query(Organization).filter_by(
            id=organization_id,
            tenant_id=tenant_id,
        ).one()
        assert organization.status == "active"
        assert session.query(onboarding_workflow_routes.TenantLifecycleEvent).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
            submission_id=submission_id,
            event_type="activated",
        ).count() == 1
        assert session.query(onboarding_workflow_routes.TenantLifecycleEvent).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
            submission_id=submission_id,
            event_type="activated",
        ).count() == 1
        assert analyst.attributes["onboarding_completed"] is True
        assert analyst.attributes["onboarding_current_step"] == "complete"
        session.query(OnboardingSubmission).filter_by(
            id=submission_id,
            tenant_id=tenant_id,
        ).delete(synchronize_session=False)
        session.query(OrganizationMembership).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
        ).delete(synchronize_session=False)
        session.query(UserAccount).filter(
            UserAccount.id.in_([owner_id, analyst_id]),
            UserAccount.tenant_id == tenant_id,
        ).delete(synchronize_session=False)
        session.query(Organization).filter_by(
            id=organization_id,
            tenant_id=tenant_id,
        ).delete(synchronize_session=False)
        session.commit()


def test_provisioning_retry_does_not_downgrade_an_already_active_workspace():
    tenant_id = f"provision-active-{uuid.uuid4().hex[:8]}"
    organization_id = f"org-{uuid.uuid4().hex[:12]}"
    submission_id = f"submission-{uuid.uuid4().hex[:12]}"
    now = datetime.now(UTC)
    with SessionLocal() as session:
        session.add_all([
            Organization(
                id=organization_id,
                tenant_id=tenant_id,
                name="Already Active Organization",
                slug=f"active-{uuid.uuid4().hex[:8]}",
                status="active",
                settings={"activation": {"status": "ACTIVE"}},
            ),
            OnboardingSubmission(
                id=submission_id,
                tenant_id=tenant_id,
                organization_id=organization_id,
                requested_by_user_id=f"owner-{uuid.uuid4().hex[:8]}",
                application_reference=f"PG-{uuid.uuid4().hex[:12]}",
                application_status="ACTIVE",
                provisioning_status="ACTIVE",
                activation_workflow_id=f"activation-{uuid.uuid4().hex[:8]}",
                idempotency_key=f"active-submit-{uuid.uuid4().hex}",
                status="approved",
                submitted_at=now,
                created_at=now,
                updated_at=now,
            ),
            OnboardingProvisioningJob(
                id=f"provision-{uuid.uuid4().hex[:12]}",
                tenant_id=tenant_id,
                organization_id=organization_id,
                submission_id=submission_id,
                status="queued",
                attempt_count=1,
                cycle_number=1,
                idempotency_key=f"active-provision-{submission_id}",
                created_at=now,
                updated_at=now,
            ),
        ])
        session.commit()

    result = onboarding_workflow_routes.process_queued_onboarding_provisioning(SessionLocal, now=now)
    assert result == {"claimed": 0, "completed": 1, "failed": 0}
    with SessionLocal() as session:
        submission = session.query(OnboardingSubmission).filter_by(id=submission_id).one()
        job = session.query(OnboardingProvisioningJob).filter_by(submission_id=submission_id).one()
        assert submission.application_status == "ACTIVE"
        assert submission.provisioning_status == "ACTIVE"
        assert job.status == "completed"


def test_read_onboarding_notifications_stay_in_history_without_losing_idempotency_records():
    suffix = uuid.uuid4().hex
    tenant_id = f"notification-tenant-{suffix}"
    user_id = f"notification-user-{suffix}"
    other_user_id = f"other-notification-user-{suffix}"
    notification_ids = {
        "unread": f"notification-unread-{suffix}",
        "read": f"notification-read-{suffix}",
        "other_user": f"notification-other-user-{suffix}",
        "other_tenant": f"notification-other-tenant-{suffix}",
        "read_all_unread": f"notification-read-all-unread-{suffix}",
        "read_all_read": f"notification-read-all-read-{suffix}",
    }
    now = datetime.now(UTC)

    def make_notification(notification_id, *, owner_id=user_id, owner_tenant=tenant_id, read_at=None):
        return OnboardingInAppNotification(
            id=notification_id,
            tenant_id=owner_tenant,
            user_id=owner_id,
            organization_id=None,
            notification_type="application_update",
            title="Application updated",
            message="Your application status changed.",
            href="/onboarding",
            idempotency_key=f"test:{notification_id}",
            created_at=now,
            read_at=read_at,
        )

    with SessionLocal() as session:
        session.add_all([
            make_notification(notification_ids["unread"]),
            make_notification(notification_ids["read"], read_at=now),
            make_notification(notification_ids["other_user"], owner_id=other_user_id),
            make_notification(notification_ids["other_tenant"], owner_tenant=f"other-{tenant_id}"),
        ])
        session.commit()

    principal = User(user_id, user_id, tenant_id, ["owner"], [])

    def call_route(path, method, route, *args):
        with app.test_request_context(path, method=method):
            g.user = principal
            return route.__wrapped__(*args)

    try:
        response, status_code = call_route(
            "/auth/onboarding/notifications",
            "GET",
            onboarding_workflow_routes.list_onboarding_notifications,
        )
        assert status_code == 200
        items = {item["id"]: item for item in response.get_json()["items"]}
        assert set(items) == {notification_ids["unread"], notification_ids["read"]}
        assert items[notification_ids["unread"]]["read_at"] is None
        assert items[notification_ids["read"]]["read_at"] is not None
        with SessionLocal() as session:
            read_notification = session.query(OnboardingInAppNotification).filter_by(id=notification_ids["read"]).one()
            assert read_notification.read_at is not None

        response, status_code = call_route(
            f"/auth/onboarding/notifications/{notification_ids['unread']}/read",
            "POST",
            onboarding_workflow_routes.mark_onboarding_notification_read,
            notification_ids["unread"],
        )
        assert status_code == 200
        assert response.get_json()["id"] == notification_ids["unread"]
        assert response.get_json()["read_at"]

        with SessionLocal() as session:
            read_notification = session.query(OnboardingInAppNotification).filter_by(id=notification_ids["unread"]).one()
            assert read_notification.read_at is not None

        with SessionLocal() as session:
            session.add_all([
                make_notification(notification_ids["read_all_unread"]),
                make_notification(notification_ids["read_all_read"], read_at=now),
            ])
            session.commit()

        response, status_code = call_route(
            "/auth/onboarding/notifications/read-all",
            "POST",
            onboarding_workflow_routes.read_all_onboarding_notifications,
        )
        assert status_code == 200
        assert response.get_json()["updated"] == 1

        with SessionLocal() as session:
            actor_notifications = session.query(OnboardingInAppNotification).filter_by(
                tenant_id=tenant_id,
                user_id=user_id,
            )
            assert actor_notifications.count() == 4
            assert actor_notifications.filter(OnboardingInAppNotification.read_at.is_(None)).count() == 0
            assert session.query(OnboardingInAppNotification).filter_by(
                id=notification_ids["other_user"],
            ).count() == 1
            assert session.query(OnboardingInAppNotification).filter_by(
                id=notification_ids["other_tenant"],
            ).count() == 1

        response, status_code = call_route(
            "/auth/onboarding/notifications",
            "GET",
            onboarding_workflow_routes.list_onboarding_notifications,
        )
        assert status_code == 200
        history = {item["id"]: item for item in response.get_json()["items"]}
        assert set(history) == {
            notification_ids[key] for key in ("unread", "read", "read_all_unread", "read_all_read")
        }
        assert all(item["read_at"] is not None for item in history.values())
    finally:
        with SessionLocal() as session:
            session.query(OnboardingInAppNotification).filter(
                OnboardingInAppNotification.id.in_(notification_ids.values()),
            ).delete(synchronize_session=False)
            session.commit()
