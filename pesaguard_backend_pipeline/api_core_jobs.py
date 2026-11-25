"""RQ task entry points for the versioned core API."""

from __future__ import annotations

import os
from typing import Any


def process_reconciliation_request(tenant_id: str, transaction_id: str) -> dict[str, Any]:
    """Process a stored tenant transaction through the canonical reconciliation worker."""
    import reconciliation_job
    from base_connector import ConnectorRegistry
    from models import Transaction

    session = reconciliation_job.AuditSession()
    try:
        transaction = session.query(Transaction).filter(
            Transaction.id == transaction_id,
            Transaction.tenant_id == tenant_id,
        ).one_or_none()
        if transaction is None:
            return {"status": "not_found", "transaction_id": transaction_id}

        payload = dict(transaction.raw_payload or {})
        payload.update({
            "TransID": transaction.trans_id,
            "TransAmount": str(transaction.trans_amount),
            "Currency": transaction.currency,
            "MSISDN": transaction.msisdn,
            "BusinessShortCode": transaction.business_short_code,
            "TransTime": transaction.trans_time,
            "provider": transaction.provider,
            "provider_account_id": transaction.provider_account_id,
            "tenant_id": tenant_id,
        })
    finally:
        session.close()

    processed = reconciliation_job._process_message_unbounded(
        payload,
        consumer=None,
        producer=None,
        connector_registry=ConnectorRegistry.from_env(
            session_factory=reconciliation_job.AuditSession
        ),
    )
    return {
        "status": "completed" if processed else "retryable_failure",
        "transaction_id": transaction_id,
    }


def verify_mpesa_integration(
    tenant_id: str,
    integration_id: str,
    verification_id: str,
) -> dict[str, str]:
    """Verify one tenant's saved M-Pesa credentials and C2B callback registration."""
    import reconciliation_job
    from mpesa_configuration import MpesaConfigurationService
    from mpesa_integration_service import MpesaIntegrationService

    configuration = MpesaConfigurationService(reconciliation_job.AuditSession)
    integration = MpesaIntegrationService(
        reconciliation_job.AuditSession,
        configuration,
    )
    return integration.run_verification_job(
        tenant_id,
        integration_id,
        verification_id,
    )


def process_onboarding_submission(
    tenant_id: str,
    organization_id: str,
    submission_id: str,
) -> dict[str, str]:
    """Mark a persisted application submitted and enqueue its confirmation email."""
    import reconciliation_job
    from datetime import datetime, timezone
    import hashlib
    from models import (
        OnboardingAgreementAcceptance,
        OnboardingSubmission,
        Organization,
        OrganizationApproval,
        UserAccount,
        UserIdentity,
    )

    session = reconciliation_job.AuditSession()
    try:
        with session.begin():
            submission = session.query(OnboardingSubmission).filter_by(
                id=submission_id,
                tenant_id=tenant_id,
                organization_id=organization_id,
            ).with_for_update().one_or_none()
            if submission is None:
                return {"status": "not_found"}
            workflow = session.query(OrganizationApproval).filter_by(
                id=submission.activation_workflow_id,
                tenant_id=tenant_id,
                organization_id=organization_id,
                request_type="onboarding_submission",
            ).with_for_update().one_or_none()
            if workflow is None:
                raise RuntimeError("The onboarding activation workflow is unavailable.")
            if submission.status == "queued":
                submitted_at = datetime.now(timezone.utc)
                submission.status = "submitted"
                submission.submitted_at = submitted_at
                submission.updated_at = submitted_at
            elif submission.status != "submitted":
                return {
                    "status": submission.status,
                    "application_reference": submission.application_reference,
                }
            application_reference = submission.application_reference

        with session.begin():
            submission = session.query(OnboardingSubmission).filter_by(
                id=submission_id,
                tenant_id=tenant_id,
                organization_id=organization_id,
            ).with_for_update().one_or_none()
            if submission is None or submission.status != "submitted":
                return {"status": submission.status if submission else "not_found"}
            organization = session.query(Organization).filter_by(
                id=organization_id,
                tenant_id=tenant_id,
            ).one_or_none()
            if organization is None:
                raise RuntimeError("The onboarding organization is unavailable.")
            if organization.status == "active":
                return {
                    "status": "submitted",
                    "application_reference": application_reference,
                }
            account = session.query(UserAccount).filter_by(
                id=submission.requested_by_user_id,
                tenant_id=tenant_id,
            ).one_or_none()
            if account is None:
                raise RuntimeError("The onboarding submitter is unavailable.")
            from data_protection import decrypt_value

            onboarding_data = dict(account.attributes or {}).get("onboarding_data", {})
            if isinstance(onboarding_data, str):
                onboarding_data = decrypt_value(onboarding_data)
            if not isinstance(onboarding_data, dict):
                raise RuntimeError("The submitted organization profile is unavailable.")
            organization_name = str(onboarding_data.get("organization_name") or "").strip()
            if not organization_name:
                raise RuntimeError("The submitted organization name is unavailable.")
            identity = session.get(UserIdentity, account.id)
            user_name = (
                (identity.display_name if identity else None)
                or " ".join(filter(None, (
                    identity.first_name if identity else None,
                    identity.last_name if identity else None,
                )))
                or account.username
            )
            accepted_documents = session.query(OnboardingAgreementAcceptance).filter_by(
                tenant_id=tenant_id,
                organization_id=organization_id,
                submission_id=submission.id,
            ).all()
            agreement_urls = {
                item.agreement_id: item.document_url
                for item in accepted_documents
            }
            privacy_url = agreement_urls.get("privacy_policy")
            terms_url = agreement_urls.get("terms_of_service")
            if not privacy_url or not terms_url:
                raise RuntimeError("Required onboarding agreement links are unavailable.")

            settings = organization.settings if isinstance(organization.settings, dict) else {}
            dashboard_state = settings.get("dashboard_state")
            dashboard_state = dashboard_state if isinstance(dashboard_state, dict) else {}
            mpesa_state = dashboard_state.get("mpesa")
            mpesa_state = mpesa_state if isinstance(mpesa_state, dict) else {}
            raw_accounts = mpesa_state.get("accounts")
            mpesa_accounts = [
                account_data for account_data in raw_accounts
                if isinstance(account_data, dict)
            ] if isinstance(raw_accounts, list) else []

            from communications.mailer import (
                EmailEvent,
                render_application_submission_confirmation,
            )
            from communications.application.notification_service import NotificationService
            from communications.core.enums import CommunicationChannel, CommunicationPriority
            from communications.core.interfaces import NotificationRequest
            from communications.models import CommunicationNotification
            from communications.providers.email import CentralizedTransactionalEmailProvider

            template_id = "onboarding.application_submission_confirmation"
            previous_confirmation = session.query(CommunicationNotification.id).filter_by(
                tenant_id=tenant_id,
                correlation_id=submission.id,
                template_id=template_id,
            ).first()
            app_url = os.getenv("PESAGUARD_APP_URL", "https://app.pesaguard.co.ke").rstrip("/")
            rendered_email = render_application_submission_confirmation(
                user_name=user_name,
                organization_name=organization_name,
                application_reference=submission.application_reference,
                submitted_at=submission.submitted_at or submission.created_at,
                application_status=submission.status,
                mpesa_accounts=mpesa_accounts,
                tracking_url=f"{app_url}/onboarding/status",
                privacy_url=privacy_url,
                terms_url=terms_url,
                is_resubmission=previous_confirmation is not None,
            )
            cycle_key = hashlib.sha256(
                f"{submission.id}\0{submission.idempotency_key}".encode("utf-8"),
            ).hexdigest()
            notification_request = NotificationRequest(
                tenant_id=tenant_id,
                recipient=str(account.email or "").strip().lower(),
                message=rendered_email.text,
                channel=CommunicationChannel.EMAIL,
                priority=CommunicationPriority.NORMAL,
                notification_id=f"onboarding_email_{cycle_key[:32]}",
                idempotency_key=f"onboarding-application-submitted:{cycle_key}",
                template_id=template_id,
                variables={
                    "purpose": EmailEvent.ONBOARDING_APPLICATION_SUBMITTED.value,
                    "subject": rendered_email.subject,
                    "text": rendered_email.text,
                    "html": rendered_email.html,
                },
                correlation_id=submission.id,
            )
            NotificationService(
                session,
                CentralizedTransactionalEmailProvider(),
            ).enqueue(notification_request)
            return {
                "status": "submitted",
                "application_reference": application_reference,
            }
    finally:
        session.close()
