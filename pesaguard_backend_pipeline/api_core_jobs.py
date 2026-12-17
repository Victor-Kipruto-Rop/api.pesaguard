"""RQ task entry points for the versioned core API."""

from __future__ import annotations

from typing import Any
from communications.urls import app_url


def process_reconciliation_request(
    tenant_id: str,
    transaction_id: str,
    reconciliation_run_id: str | None = None,
) -> dict[str, Any]:
    """Process a stored tenant transaction through the canonical reconciliation worker."""
    import reconciliation_job
    from base_connector import ConnectorRegistry
    from models import Organization, Transaction, UserAccount
    from workflow_models import TenantWorkflowRecord

    session = reconciliation_job.AuditSession()
    try:
        transaction = session.query(Transaction).filter(
            Transaction.id == transaction_id,
            Transaction.tenant_id == tenant_id,
        ).one_or_none()
        if transaction is None:
            return {"status": "not_found", "transaction_id": transaction_id}
        organization = session.query(Organization.id).filter_by(
            id=transaction.organization_id,
            tenant_id=tenant_id,
            status="active",
        ).one_or_none()
        if organization is None:
            return {"status": "not_eligible", "transaction_id": transaction_id}
        if reconciliation_run_id is not None:
            from workflow_models import ReconciliationBatchRunItem

            run = session.query(TenantWorkflowRecord).filter_by(
                id=reconciliation_run_id,
                tenant_id=tenant_id,
                domain="reconciliation_run",
            ).one_or_none()
            if run is None or run.status != "running" or run.organization_id != transaction.organization_id:
                return {"status": "not_eligible", "transaction_id": transaction_id}
            if session.query(ReconciliationBatchRunItem.id).filter_by(
                tenant_id=tenant_id, run_id=reconciliation_run_id, transaction_id=transaction_id,
            ).first() is None:
                return {"status": "not_eligible", "transaction_id": transaction_id}
            if run.owner_user_id:
                owner = session.query(UserAccount.id).filter_by(
                    id=run.owner_user_id,
                    tenant_id=tenant_id,
                    status="active",
                ).one_or_none()
                if owner is None:
                    return {"status": "not_eligible", "transaction_id": transaction_id}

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
        reconciliation_run_id=reconciliation_run_id,
        transaction_record_id=transaction_id,
    )
    return {
        "status": "completed" if processed else "retryable_failure",
        "transaction_id": transaction_id,
    }


def process_reconciliation_batch_run(tenant_id: str, run_id: str) -> dict[str, Any]:
    """Execute persisted batch members through the canonical per-transaction engine."""
    from datetime import datetime, timezone

    import reconciliation_job
    from sqlalchemy import func
    from models import Organization, ReconciliationMatch, Transaction, UserAccount, reconciliation_match_source
    from workflow_models import ReconciliationBatchRunItem, TenantWorkflowRecord

    def utc_now():
        return datetime.now(timezone.utc)

    session = reconciliation_job.AuditSession()
    try:
        with session.begin():
            run = session.query(TenantWorkflowRecord).filter_by(
                id=run_id,
                tenant_id=tenant_id,
                domain="reconciliation_run",
            ).with_for_update().one_or_none()
            if run is None:
                return {"status": "not_found", "run_id": run_id}
            if run.status == "completed":
                return {"status": "completed", "run_id": run_id}
            if run.status not in {"queued", "running", "failed", "requested"}:
                return {"status": "not_executable", "run_id": run_id}
            organization = session.query(Organization.id).filter_by(
                id=run.organization_id,
                tenant_id=tenant_id,
                status="active",
            ).one_or_none()
            owner = None
            if run.owner_user_id:
                owner = session.query(UserAccount.id).filter_by(
                    id=run.owner_user_id,
                    tenant_id=tenant_id,
                    status="active",
                ).one_or_none()
            if organization is None or (run.owner_user_id and owner is None):
                failure_code = (
                    "organization_not_eligible"
                    if organization is None
                    else "owner_account_not_eligible"
                )
                payload = dict(run.payload or {})
                payload.update({
                    "execution_status": "cancelled",
                    "failure_code": failure_code,
                    "completed_at": utc_now().isoformat(),
                })
                run.payload = payload
                run.status = "cancelled"
                run.updated_at = utc_now()
                session.query(ReconciliationBatchRunItem).filter(
                    ReconciliationBatchRunItem.tenant_id == tenant_id,
                    ReconciliationBatchRunItem.run_id == run_id,
                    ReconciliationBatchRunItem.status.in_({"queued", "running", "failed"}),
                ).update(
                    {
                        ReconciliationBatchRunItem.status: "skipped",
                        ReconciliationBatchRunItem.error_code: failure_code,
                        ReconciliationBatchRunItem.completed_at: utc_now(),
                    },
                    synchronize_session=False,
                )
                return {
                    "status": "not_eligible",
                    "run_id": run_id,
                    "failure_code": failure_code,
                }
            payload = dict(run.payload or {})
            payload.update({
                "execution_status": "running",
                "started_at": payload.get("started_at") or utc_now().isoformat(),
                "failure_code": None,
            })
            run.payload = payload
            run.status = "running"
            run.updated_at = utc_now()
        session.commit()
    except Exception:
        session.rollback()
        session.close()
        raise
    finally:
        if session.is_active:
            session.close()

    failed_items = 0
    try:
        with reconciliation_job.AuditSession() as item_session:
            item_ids = [row.id for row in item_session.query(
                ReconciliationBatchRunItem.id
            ).filter(
                ReconciliationBatchRunItem.tenant_id == tenant_id,
                ReconciliationBatchRunItem.run_id == run_id,
                ReconciliationBatchRunItem.status.in_({"queued", "failed"}),
            ).order_by(ReconciliationBatchRunItem.created_at.asc()).all()]

        total = len(item_ids)
        for index, item_id in enumerate(item_ids, start=1):
            with reconciliation_job.AuditSession() as item_session:
                with item_session.begin():
                    item = item_session.query(ReconciliationBatchRunItem).filter_by(
                        id=item_id,
                        tenant_id=tenant_id,
                        run_id=run_id,
                    ).with_for_update().one_or_none()
                    if item is None or item.status == "completed":
                        continue
                    item.status = "running"
                    item.error_code = None
                    item.started_at = item.started_at or utc_now()
                    item_session.query(TenantWorkflowRecord).filter_by(
                        id=run_id,
                        tenant_id=tenant_id,
                        domain="reconciliation_run",
                    ).update({TenantWorkflowRecord.updated_at: utc_now()})
                    transaction_id = item.transaction_id

            result = process_reconciliation_request(
                tenant_id,
                transaction_id,
                reconciliation_run_id=run_id,
            )
            with reconciliation_job.AuditSession() as item_session:
                with item_session.begin():
                    item = item_session.query(ReconciliationBatchRunItem).filter_by(
                        id=item_id,
                        tenant_id=tenant_id,
                        run_id=run_id,
                    ).with_for_update().one_or_none()
                    if item is None:
                        raise RuntimeError("reconciliation_run_item_missing")
                    if result.get("status") != "completed":
                        item.status = "failed"
                        item.error_code = "RECONCILIATION_PROCESSING_FAILED"
                        failed_items += 1
                    else:
                        item.status = "completed"
                        item.error_code = None
                    item.completed_at = utc_now()
                    run = item_session.query(TenantWorkflowRecord).filter_by(
                        id=run_id,
                        tenant_id=tenant_id,
                        domain="reconciliation_run",
                    ).with_for_update().one()
                    payload = dict(run.payload or {})
                    payload["progress"] = {
                        "completed": index if result.get("status") == "completed" else max(0, index - failed_items),
                        "total": total,
                        "failed": failed_items,
                    }
                    run.payload = payload
                    run.updated_at = utc_now()
                item_session.commit()
            if result.get("status") != "completed":
                raise RuntimeError("reconciliation_transaction_processing_failed")

        with reconciliation_job.AuditSession() as final_session:
            with final_session.begin():
                run = final_session.query(TenantWorkflowRecord).filter_by(
                    id=run_id,
                    tenant_id=tenant_id,
                    domain="reconciliation_run",
                ).with_for_update().one()
                counts = dict(final_session.query(
                    ReconciliationMatch.status,
                    func.count(ReconciliationMatch.id),
                ).join(
                    Transaction,
                    reconciliation_match_source(),
                ).join(
                    ReconciliationBatchRunItem,
                    (ReconciliationBatchRunItem.tenant_id == Transaction.tenant_id)
                    & (ReconciliationBatchRunItem.transaction_id == Transaction.id),
                ).filter(
                    ReconciliationBatchRunItem.tenant_id == tenant_id,
                    ReconciliationBatchRunItem.run_id == run_id,
                    ReconciliationBatchRunItem.status == "completed",
                    ReconciliationMatch.reconciliation_run_id == run_id,
                ).group_by(ReconciliationMatch.status).all())
                matched = int(counts.get("MATCHED", 0))
                partial = int(counts.get("PARTIAL", 0))
                unmatched = int(counts.get("UNMATCHED", 0))
                discrepancy = sum(int(counts.get(status, 0)) for status in ("MISMATCH", "DUPLICATE", "EXCEPTION", "AMBIGUOUS"))
                pending = int(counts.get("PENDING", 0))
                considered = matched + partial + unmatched + discrepancy
                payload = dict(run.payload or {})
                payload.update({
                    "execution_status": "completed_with_exceptions" if discrepancy else "completed",
                    "completed_at": utc_now().isoformat(),
                    "progress": {"completed": total, "total": total, "failed": 0},
                    "results": {
                        "source_records": total,
                        "internal_records": payload.get("internal_records", 0),
                        "matched": matched,
                        "unmatched": unmatched,
                        "discrepancies": discrepancy,
                        "partial_matches": partial,
                        "pending": pending,
                        "considered": considered,
                        "excluded": max(0, total - considered),
                        "match_rate": round(matched * 100 / considered, 2) if considered else None,
                    },
                })
                run.payload = payload
                run.status = "completed"
                run.updated_at = utc_now()
            final_session.commit()
        return {"status": "completed", "run_id": run_id}
    except Exception:
        with reconciliation_job.AuditSession() as failed_session:
            with failed_session.begin():
                run = failed_session.query(TenantWorkflowRecord).filter_by(
                    id=run_id,
                    tenant_id=tenant_id,
                    domain="reconciliation_run",
                ).with_for_update().one_or_none()
                if run is not None:
                    payload = dict(run.payload or {})
                    payload.update({
                        "execution_status": "failed",
                        "failure_code": "RECONCILIATION_RUN_INCOMPLETE",
                        "failure_reason": "The reconciliation run could not be completed. Retry the run or contact support.",
                    })
                    run.payload = payload
                    run.status = "failed"
                    run.updated_at = utc_now()
        raise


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


def drain_mpesa_callback_inbox(limit: int = 50) -> dict[str, int | str]:
    """Process a bounded batch of durable Daraja callbacks."""
    import reconciliation_job
    from pesaguard.workers.status_webhook_evidence import record_webhook_outcome
    from pesaguard.modules.transactions.application.ingestion import IngestionService
    from pesaguard.modules.transactions.application.mpesa_callback_inbox import (
        MpesaCallbackInbox,
    )
    from pesaguard.workers.transactions.outbox_queue import (
        enqueue_transaction_outbox_drain,
    )

    inbox = MpesaCallbackInbox(
        reconciliation_job.AuditSession,
        IngestionService(reconciliation_job.event_store),
    )
    result = inbox.drain(limit=limit)
    if result["processed"]:
        enqueue_transaction_outbox_drain()
    outcome = (
        "failure" if result["retrying"] or result["dead_letter"]
        else "success" if result["processed"]
        else "unknown"
    )
    record_webhook_outcome(
        "mpesa", outcome,
        saturated=int(result["claimed"]) >= max(1, min(100, int(limit))),
    )
    return result



def queue_accepted_onboarding_receipt(session, submission, revision, account):
    """Create one outbox receipt for an accepted revision, independent of later decisions."""
    from datetime import timezone
    import hashlib
    from zoneinfo import ZoneInfo

    from communications.email_catalog import queue_catalog_email_for_account
    from data_protection import decrypt_value
    from models import UserIdentity

    if not revision.queued_at or revision.status == "QUEUE_FAILED":
        raise RuntimeError("The onboarding revision has not been accepted.")
    if (
        revision.submission_id != submission.id
        or revision.tenant_id != submission.tenant_id
        or revision.organization_id != submission.organization_id
        or revision.submitted_by_user_id != account.id
        or account.tenant_id != submission.tenant_id
    ):
        raise ValueError("The applicant receipt scope did not match the accepted revision.")
    snapshot = decrypt_value(revision.encrypted_snapshot)
    data = snapshot.get("onboarding_data") if isinstance(snapshot, dict) else None
    name = str(data.get("organization_name") or "").strip() if isinstance(data, dict) else ""
    if not name:
        raise RuntimeError("The accepted revision has no organization name.")
    identity = session.query(UserIdentity).filter_by(
        tenant_id=submission.tenant_id, user_id=account.id,
    ).one_or_none()
    display_name = (identity.first_name or identity.display_name if identity else None) or account.username
    timestamp = revision.queued_at
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    cycle_key = hashlib.sha256(f"{submission.id}\0{revision.id}".encode("utf-8")).hexdigest()
    notification = queue_catalog_email_for_account(
        session,
        key="organization_application_submitted",
        tenant_id=submission.tenant_id,
        account=account,
        event_id=submission.application_reference,
        recipient_name=display_name.strip().split(maxsplit=1)[0] if display_name.strip() else None,
        onboarding_submission_confirmation=True,
        event_timestamp=timestamp,
        action_url=app_url("/applications/submitted"),
        idempotency_key=f"onboarding-application-submitted:{cycle_key}",
        organization_id=submission.organization_id,
        template_variables={"event_timezone": "Africa/Nairobi"},
        details={
            "organization_name": name,
            "application_id": submission.application_reference,
            "submission_date": timestamp.astimezone(ZoneInfo("Africa/Nairobi")).strftime("%B %d, %Y"),
            "current_application_status": "Submission received",
        },
    )
    if notification is None:
        raise RuntimeError("The accepted revision receipt could not be queued.")
    return notification


def _retry_accepted_onboarding_receipt(
    tenant_id: str, organization_id: str, submission_id: str, revision_id: str,
) -> dict[str, str]:
    import reconciliation_job
    from models import OnboardingSubmission, OnboardingSubmissionRevision, UserAccount

    # Match the HTTP acceptance transaction's lock order so a job that starts
    # early sees either the already accepted revision or a retryable wait.
    with reconciliation_job.AuditSession() as session, session.begin():
        submission = session.query(OnboardingSubmission).filter_by(
            id=submission_id, tenant_id=tenant_id, organization_id=organization_id,
        ).with_for_update().one_or_none()
        revision = session.query(OnboardingSubmissionRevision).filter_by(
            id=revision_id, submission_id=submission_id,
            tenant_id=tenant_id, organization_id=organization_id,
        ).with_for_update().one_or_none()
        if submission is None or revision is None:
            return {"status": "not_found"}
        if revision.status == "QUEUE_FAILED":
            return {"status": "queue_failed"}
        if revision.queued_at is None:
            raise RuntimeError("Waiting for durable onboarding submission acceptance.")
        account = session.query(UserAccount).filter_by(
            id=revision.submitted_by_user_id, tenant_id=tenant_id,
        ).one_or_none()
        if account is None:
            raise RuntimeError("The onboarding receipt recipient is unavailable.")
        queue_accepted_onboarding_receipt(session, submission, revision, account)
        return {"status": "receipt_queued", "application_reference": submission.application_reference}


def process_onboarding_submission(
    tenant_id: str,
    organization_id: str,
    submission_id: str,
    revision_id: str | None = None,
) -> dict[str, str]:
    """Send a durable per-revision receipt, or drain a legacy submission job."""
    if revision_id is not None:
        return _retry_accepted_onboarding_receipt(tenant_id, organization_id, submission_id, revision_id)
    import reconciliation_job
    from datetime import datetime, timezone
    import hashlib
    from zoneinfo import ZoneInfo
    from models import (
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
            if (submission.metadata_json or {}).get("applicant_receipt_revision_id"):
                return {"status": "revision_managed", "application_reference": submission.application_reference}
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
            if (submission.metadata_json or {}).get("applicant_receipt_revision_id"):
                return {"status": "revision_managed", "application_reference": submission.application_reference}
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
            identity = session.query(UserIdentity).filter_by(
                tenant_id=tenant_id,
                user_id=account.id,
            ).one_or_none()
            recipient_display_name = (
                identity.first_name if identity is not None else None
            ) or (
                identity.display_name if identity is not None else None
            ) or account.username
            recipient_name_parts = recipient_display_name.strip().split()
            if not recipient_name_parts:
                raise RuntimeError("The onboarding submitter's first name is unavailable.")
            recipient_name = recipient_name_parts[0]

            tracking_url = app_url("/applications/submitted")
            submission_timestamp = submission.submitted_at or submission.created_at
            if submission_timestamp.tzinfo is None:
                submission_timestamp = submission_timestamp.replace(tzinfo=timezone.utc)
            submission_date = submission_timestamp.astimezone(
                ZoneInfo("Africa/Nairobi"),
            ).strftime("%B %d, %Y")
            cycle_key = hashlib.sha256(
                f"{submission.id}\0{submission.idempotency_key}".encode("utf-8"),
            ).hexdigest()
            from communications.email_catalog import queue_catalog_email_for_account

            notification = queue_catalog_email_for_account(
                session,
                key="organization_application_submitted",
                tenant_id=tenant_id,
                account=account,
                event_id=submission.application_reference,
                recipient_name=recipient_name,
                onboarding_submission_confirmation=True,
                event_timestamp=submission_timestamp,
                action_url=tracking_url,
                idempotency_key=f"onboarding-application-submitted:{cycle_key}",
                template_variables={"event_timezone": "Africa/Nairobi"},
                details={
                    "organization_name": organization_name,
                    "application_id": submission.application_reference,
                    "submission_date": submission_date,
                    "current_application_status": "Submission received",
                },
            )
            if notification is None:
                raise RuntimeError("The application submission email could not be queued.")
            return {
                "status": "submitted",
                "application_reference": application_reference,
            }
    finally:
        session.close()
