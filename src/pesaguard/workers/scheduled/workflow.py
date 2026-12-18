"""Durable dispatcher for scheduled workflows and contact response SLA alerts.

The dispatcher is intentionally conservative: scheduled reconciliation creates a
queued workflow request for the reconciliation worker; it does not claim a run
has completed. Scheduled report summaries read persisted, tenant-scoped records
and store the bounded result in a report-run record. Contact alerts are queued
transactionally through the communications outbox.
"""
from __future__ import annotations

import hashlib
import html
import json
import logging
import os
import secrets
import time
import requests
from calendar import monthrange
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import quote
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlalchemy import and_, func, or_

from pesaguard_backend_pipeline.environment import required_env
from communications.urls import app_url
from pesaguard.modules.identity.auth_rbac import AuthRBAC
from pesaguard_backend_pipeline.models import (
    Base,
    Discrepancy,
    EmailNotification,
    ExpectedLedgerEntry,
    ImportJob,
    MpesaCallbackInboxEvent,
    Organization,
    OrganizationInvitation,
    ProcessedTransaction,
    ReconciliationMatch,
    PublicContactEnquiry,
    Transaction,
    TransactionOutbox,
    UserAccount,
)
from reconciliation_sources import (
    expected_ledger_snapshot_digest,
    select_reconciliation_transaction_ids,
    validate_reconciliation_selection,
)
from pesaguard_backend_pipeline.communications.models import (
    CommunicationEmailDeliveryCapability,
    CommunicationOtpChallenge,
)
from pesaguard.modules.identity.otp import OtpRateLimited, issue_otp
from public_contact import (
    EMAIL_PATTERN,
    configured_contact_recipient,
    contact_admin_url,
)
from sqlalchemy.exc import SQLAlchemyError
from pesaguard_backend_pipeline.workflow_models import ReconciliationBatchRunItem, TenantWorkflowRecord
from pesaguard_backend_pipeline.models import reconciliation_match_source
from pesaguard.infrastructure.database import create_database_engine, create_session_factory
from pesaguard.workers.mpesa.callback_queue import enqueue_mpesa_callback_drain
from pesaguard.workers.transactions.outbox_queue import enqueue_transaction_outbox_drain
from pesaguard.workers.scheduled.recurrence import next_schedule_run

from pesaguard_backend_pipeline.action_audit import (
    ActionAuditRecord,
    persist_audit_event,
)
from pesaguard_backend_pipeline.communications.application.email_service import (
    EmailService,
)
from pesaguard_backend_pipeline.communications.core.enums import (
    CommunicationChannel,
    CommunicationPriority,
)
from pesaguard_backend_pipeline.communications.core.exceptions import CommunicationError
from pesaguard_backend_pipeline.communications.core.interfaces import (
    NotificationRequest,
)
from pesaguard.modules.notifications.models import CommunicationNotification
from pesaguard_backend_pipeline.communications.providers.factory import (
    build_default_provider_for_channel,
)

logger = logging.getLogger("pesaguard.workflow_scheduler")
CADENCES = {"hourly", "daily", "weekly", "monthly"}
RECONCILIATION_CADENCES = CADENCES | {"once"}
MAX_BATCH = max(1, min(500, int(os.getenv("PESAGUARD_WORKFLOW_SCHEDULER_BATCH", "100"))))
EMAIL_VERIFICATION_REMINDER_HOURS = max(
    1,
    min(720, int(os.getenv("PESAGUARD_EMAIL_VERIFICATION_REMINDER_HOURS", "24"))),
)
INVITATION_EXPIRING_REMINDER_DAYS = max(
    1,
    min(30, int(os.getenv("PESAGUARD_INVITATION_EXPIRING_REMINDER_DAYS", "3"))),
)


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _parse_datetime(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        return _as_utc(datetime.fromisoformat(value.replace("Z", "+00:00")))
    except (TypeError, ValueError):
        return None


def _next_run(now: datetime, cadence: str, timezone_name: str) -> datetime:
    if cadence not in CADENCES:
        raise ValueError("Unsupported schedule cadence.")
    try:
        local = _as_utc(now).astimezone(ZoneInfo(timezone_name))
    except (ZoneInfoNotFoundError, ValueError, TypeError) as exc:
        raise ValueError("Invalid schedule timezone.") from exc
    if cadence == "hourly":
        following = local + timedelta(hours=1)
    elif cadence == "daily":
        following = local + timedelta(days=1)
    elif cadence == "weekly":
        following = local + timedelta(days=7)
    else:
        year = local.year + (1 if local.month == 12 else 0)
        month = 1 if local.month == 12 else local.month + 1
        day = min(local.day, monthrange(year, month)[1])
        following = local.replace(year=year, month=month, day=day)
    return following.astimezone(timezone.utc)


def _schedule_for(record: TenantWorkflowRecord) -> tuple[dict[str, Any], str] | None:
    payload = record.payload if isinstance(record.payload, dict) else {}
    if record.domain == "scheduled_reconciliation":
        config = payload
    elif record.domain == "report_definition":
        config = payload.get("schedule")
        if not isinstance(config, dict):
            return None
    else:
        return None
    if config.get("enabled", True) is not True:
        return None
    cadence = config.get("cadence")
    supported_cadences = (
        RECONCILIATION_CADENCES
        if record.domain == "scheduled_reconciliation"
        else CADENCES
    )
    if cadence not in supported_cadences:
        return None
    timezone_name = config.get("timezone", "Africa/Nairobi")
    if not isinstance(timezone_name, str):
        return None
    return config, timezone_name


def _report_summary(session, tenant_id: str, report_type: str) -> dict[str, Any]:
    if report_type == "transactions":
        count = session.query(Transaction.id).filter(Transaction.tenant_id == tenant_id).count()
        amounts = session.query(Transaction.currency, func.sum(Transaction.trans_amount)).filter(
            Transaction.tenant_id == tenant_id
        ).group_by(Transaction.currency).all()
        return {
            "report_type": report_type,
            "row_count": int(count),
            "recorded_amount_by_currency": {str(currency): str(amount or 0) for currency, amount in amounts},
        }
    if report_type == "discrepancies":
        count = session.query(Discrepancy.id).filter(Discrepancy.tenant_id == tenant_id).count()
        open_count = session.query(Discrepancy.id).filter(
            Discrepancy.tenant_id == tenant_id, Discrepancy.resolved.is_(False)
        ).count()
        return {"report_type": report_type, "row_count": int(count), "open_count": int(open_count)}
    if report_type == "reconciliation_summary":
        tx_count = session.query(Transaction.id).filter(Transaction.tenant_id == tenant_id).count()
        discrepancy_count = session.query(Discrepancy.id).filter(Discrepancy.tenant_id == tenant_id).count()
        match_rows = session.query(
            ReconciliationMatch.status,
            func.count(ReconciliationMatch.id),
        ).filter(
            ReconciliationMatch.tenant_id == tenant_id,
        ).group_by(ReconciliationMatch.status).all()
        status_counts = {str(status): int(count) for status, count in match_rows}
        return {
            "report_type": report_type,
            "transaction_count": int(tx_count),
            "discrepancy_count": int(discrepancy_count),
            "matched_count": status_counts.get("MATCHED", 0),
            "unmatched_count": status_counts.get("UNMATCHED", 0),
            "exception_count": sum(
                status_counts.get(status, 0)
                for status in ("PARTIAL", "MISMATCH", "DUPLICATE", "EXCEPTION", "AMBIGUOUS")
            ),
        }
    raise ValueError("Unsupported report type.")


def _weekly_reconciliation_digest_details(
    session,
    tenant_id: str,
    organization_name: str,
    due_at: datetime,
    timezone_name: str,
) -> dict[str, Any]:
    local_day = due_at.astimezone(ZoneInfo(timezone_name)).date()
    period_end_day = local_day + timedelta(days=1)
    period_start_day = period_end_day - timedelta(days=7)
    previous_start_day = period_start_day - timedelta(days=7)
    zone = ZoneInfo(timezone_name)

    def day_start(day):
        return datetime.combine(day, datetime.min.time(), tzinfo=zone).astimezone(timezone.utc)

    current_start = day_start(period_start_day)
    current_end = day_start(period_end_day)
    previous_start = day_start(previous_start_day)

    def match_counts(start, end):
        rows = session.query(
            ReconciliationMatch.status,
            func.count(ReconciliationMatch.id),
        ).filter(
            ReconciliationMatch.tenant_id == tenant_id,
            ReconciliationMatch.match_timestamp >= start,
            ReconciliationMatch.match_timestamp < end,
        ).group_by(ReconciliationMatch.status).all()
        return {str(status): int(count) for status, count in rows}

    current_counts = match_counts(current_start, current_end)
    previous_counts = match_counts(previous_start, current_start)
    exception_statuses = ("PARTIAL", "MISMATCH", "DUPLICATE", "EXCEPTION", "AMBIGUOUS")
    evaluated = sum(current_counts.values())
    matched = current_counts.get("MATCHED", 0)
    unmatched = current_counts.get("UNMATCHED", 0)
    exceptions = sum(current_counts.get(status, 0) for status in exception_statuses)
    previous_exceptions = sum(previous_counts.get(status, 0) for status in exception_statuses)
    exception_change = exceptions - previous_exceptions
    exception_trend = (
        f"Up by {exception_change} from the previous week."
        if exception_change > 0
        else f"Down by {abs(exception_change)} from the previous week."
        if exception_change < 0
        else "No change from the previous week."
    )

    active_investigations = session.query(TenantWorkflowRecord.id).filter(
        TenantWorkflowRecord.tenant_id == tenant_id,
        TenantWorkflowRecord.domain == "fraud_investigation",
        TenantWorkflowRecord.status.in_(
            ("open", "triage", "in_progress", "pending_review", "requested", "needs_information")
        ),
    ).count()
    failed_runs = session.query(TenantWorkflowRecord.id).filter(
        TenantWorkflowRecord.tenant_id == tenant_id,
        TenantWorkflowRecord.domain == "reconciliation_run",
        TenantWorkflowRecord.status == "failed",
        TenantWorkflowRecord.updated_at >= current_start,
        TenantWorkflowRecord.updated_at < current_end,
    ).count()
    significant_data_quality_issues = session.query(TenantWorkflowRecord.id).filter(
        TenantWorkflowRecord.tenant_id == tenant_id,
        TenantWorkflowRecord.domain == "data_quality_finding",
        TenantWorkflowRecord.created_at >= current_start,
        TenantWorkflowRecord.created_at < current_end,
        TenantWorkflowRecord.payload["severity"].as_string().in_(("high", "critical")),
    ).count()

    recommendations = []
    if unmatched:
        recommendations.append(f"Review {unmatched} unmatched records.")
    if exceptions:
        recommendations.append(f"Prioritize {exceptions} reconciliation exceptions.")
    if failed_runs:
        recommendations.append(f"Review {failed_runs} failed reconciliation runs.")
    if significant_data_quality_issues:
        recommendations.append(
            f"Resolve {significant_data_quality_issues} high- or critical-severity data quality findings."
        )
    if not recommendations:
        recommendations.append("No significant issues were recorded; continue monitoring.")

    return {
        "organization_name": organization_name,
        "reporting_week": f"{period_start_day.isoformat()} to {local_day.isoformat()}",
        "total_records_evaluated": evaluated,
        "total_matched_records": matched,
        "total_unmatched_records": unmatched,
        "weekly_match_rate": f"{(matched / evaluated * 100):.1f}%" if evaluated else "0%",
        "exception_trend": exception_trend,
        "outstanding_investigations": active_investigations,
        "failed_reconciliation_runs": failed_runs,
        "significant_data_quality_issues": significant_data_quality_issues,
        "recommendations_based_on_actual_system_results": " ".join(recommendations),
        "week_over_week_comparison_if_available": (
            f"Exceptions: {exceptions} this week vs {previous_exceptions} last week; "
            f"matched records: {matched} this week vs {previous_counts.get('MATCHED', 0)} last week."
        ),
    }


def _safe_reconciliation_failure_code(error: Exception) -> str:
    allowed_codes = {
        "ledger_connector_unavailable",
        "max_transactions_reached",
        "pending_transaction_payload_missing",
        "reconciliation_input_snapshot_missing_or_incomplete",
        "reconciliation_configuration_snapshot_invalid",
        "expected_ledger_input_changed",
    }
    if isinstance(error, RuntimeError) and str(error) in allowed_codes:
        return str(error)
    return "processing_error"


def _reconciliation_email_recipient(
    session,
    run: TenantWorkflowRecord,
    payload: dict[str, Any],
) -> tuple[UserAccount, Organization, TenantWorkflowRecord | None] | None:
    schedule_id = payload.get("schedule_id")
    schedule = None
    if isinstance(schedule_id, str) and schedule_id:
        schedule = session.query(TenantWorkflowRecord).filter_by(
            id=schedule_id,
            tenant_id=run.tenant_id,
            domain="scheduled_reconciliation",
        ).one_or_none()
    recipient_id = (
        schedule.created_by
        if schedule is not None
        else run.created_by if run.created_by != "workflow_scheduler" else None
    )
    if not recipient_id:
        return None
    account = session.query(UserAccount).filter_by(
        id=recipient_id,
        tenant_id=run.tenant_id,
    ).first()
    organization = session.query(Organization).filter_by(
        tenant_id=run.tenant_id,
    ).first()
    if (
        account is None
        or organization is None
        or not isinstance(account.attributes, dict)
        or account.attributes.get("email_verified") is not True
    ):
        return None
    return account, organization, schedule


def _queue_reconciliation_started_email(
    session,
    run: TenantWorkflowRecord,
    payload: dict[str, Any],
) -> None:
    recipient_context = _reconciliation_email_recipient(session, run, payload)
    if recipient_context is None:
        return
    account, organization, schedule = recipient_context

    start_timestamp = _parse_datetime(payload.get("started_at")) or _as_utc(run.created_at)
    start_period = _parse_datetime(payload.get("start_at"))
    end_period = _parse_datetime(payload.get("end_at"))
    period = (
        f"{start_period.isoformat()} to {end_period.isoformat()}"
        if start_period and end_period
        else start_period.isoformat()
        if start_period
        else end_period.isoformat()
        if end_period
        else "All pending transactions at run start"
    )
    dashboard_url = app_url("/reconciliation")
    from pesaguard_backend_pipeline.communications.email_catalog import (
        queue_catalog_email_for_account,
    )

    queue_catalog_email_for_account(
        session,
        key="reconciliation_run_started",
        tenant_id=run.tenant_id,
        account=account,
        event_id=run.id,
        action_url=dashboard_url,
        details={
            "organization_name": organization.name,
            "reconciliation_run_id": run.id,
            "run_type": str((schedule.payload or {}).get("cadence") or "on-demand")
            if schedule is not None
            else "on-demand",
            "source_references": "Scheduled reconciliation" if schedule is not None else "Pending transaction queue",
            "reconciliation_period": period,
            "start_timestamp": start_timestamp.isoformat(),
            "initiating_user_or_scheduler": "PesaGuard scheduler" if schedule is not None else account.username,
            "current_run_status": "running",
            "dashboard_link": dashboard_url,
        },
        template_variables={"organization_name": organization.name},
        event_timestamp=start_timestamp,
        idempotency_key=f"email-catalog:reconciliation-run-started:{run.id}",
    )


def _queue_reconciliation_completed_email(
    session,
    run: TenantWorkflowRecord,
    payload: dict[str, Any],
    completion_timestamp: datetime,
) -> None:
    recipient_context = _reconciliation_email_recipient(session, run, payload)
    if recipient_context is None:
        return
    account, organization, _schedule = recipient_context

    progress = payload.get("progress")
    progress = progress if isinstance(progress, dict) else {}
    raw_counts = progress.get("match_status_counts")
    raw_counts = raw_counts if isinstance(raw_counts, dict) else {}
    statuses = ("MATCHED", "UNMATCHED", "PARTIAL", "MISMATCH", "DUPLICATE", "PENDING", "EXCEPTION", "AMBIGUOUS")
    status_counts = {
        status: count
        for status in statuses
        if isinstance((count := raw_counts.get(status)), int) and not isinstance(count, bool) and count >= 0
    }
    evaluated = sum(status_counts.values())
    attempted = progress.get("transactions_attempted", 0)
    if not isinstance(attempted, int) or isinstance(attempted, bool) or attempted != evaluated:
        return

    start_timestamp = _parse_datetime(payload.get("started_at")) or _as_utc(run.created_at)
    start_period = _parse_datetime(payload.get("start_at"))
    end_period = _parse_datetime(payload.get("end_at"))
    period = (
        f"{start_period.isoformat()} to {end_period.isoformat()}"
        if start_period and end_period
        else start_period.isoformat()
        if start_period
        else end_period.isoformat()
        if end_period
        else "All pending transactions at run start"
    )
    matched = status_counts.get("MATCHED", 0)
    unmatched = status_counts.get("UNMATCHED", 0)
    exceptions = sum(status_counts.get(status, 0) for status in ("PARTIAL", "MISMATCH", "DUPLICATE", "EXCEPTION", "AMBIGUOUS"))
    duration = max(0, int((completion_timestamp - start_timestamp).total_seconds()))
    dashboard_url = app_url("/reconciliation")
    from pesaguard_backend_pipeline.communications.email_catalog import (
        queue_catalog_email_for_account,
    )

    queue_catalog_email_for_account(
        session,
        key="reconciliation_completed",
        tenant_id=run.tenant_id,
        account=account,
        event_id=run.id,
        action_url=dashboard_url,
        details={
            "organization_name": organization.name,
            "run_id": run.id,
            "reconciliation_period": period,
            "start_timestamp": start_timestamp.isoformat(),
            "completion_timestamp": completion_timestamp.isoformat(),
            "total_records_evaluated": evaluated,
            "matched_records": matched,
            "unmatched_records": unmatched,
            "exceptions_identified": exceptions,
            "match_rate": f"{(matched / evaluated * 100):.1f}%" if evaluated else "0%",
            "processing_duration": f"{duration} seconds",
            "run_outcome": "Completed successfully",
            "link_to_detailed_results": dashboard_url,
        },
        template_variables={"organization_name": organization.name},
        event_timestamp=completion_timestamp,
        idempotency_key=f"email-catalog:reconciliation-completed:{run.id}",
    )


def _queue_reconciliation_failure_email(
    session,
    run: TenantWorkflowRecord,
    payload: dict[str, Any],
    failure_timestamp: datetime,
) -> None:
    recipient_context = _reconciliation_email_recipient(session, run, payload)
    if recipient_context is None:
        return
    account, organization, _schedule = recipient_context

    start_timestamp = _parse_datetime(payload.get("started_at")) or _as_utc(run.created_at)
    start_period = _parse_datetime(payload.get("start_at"))
    end_period = _parse_datetime(payload.get("end_at"))
    period = (
        f"{start_period.isoformat()} to {end_period.isoformat()}"
        if start_period and end_period
        else start_period.isoformat()
        if start_period
        else end_period.isoformat()
        if end_period
        else "All pending transactions at run start"
    )
    reason = str(payload.get("failure_reason") or "processing_error")
    failure_categories = {
        "reconciliation_input_snapshot_missing_or_incomplete": (
            "Validated reconciliation input scope unavailable",
            "The run did not contain a complete organization-scoped snapshot of provider transactions and ledger entries.",
            "Configure the source account, ledger import, date window, and matching rule, then create a new run.",
        ),
        "reconciliation_configuration_snapshot_invalid": (
            "Reconciliation configuration snapshot invalid",
            "The matching configuration could not be verified against the snapshot recorded for this run.",
            "Review the matching rule and create a new run with a validated configuration.",
        ),
        "expected_ledger_input_changed": (
            "Ledger input changed",
            "The expected-ledger data changed after the run snapshot was recorded.",
            "Refresh the ledger selection and create a new run against the current data.",
        ),
        "scheduled_reconciliation_source_scope_not_configured": (
            "Scheduled reconciliation source scope is not configured",
            "The schedule does not contain a validated organization-scoped provider and ledger selection.",
            "Configure the provider account, ledger import, date window, and matching rule before scheduling.",
        ),
        "scheduled_reconciliation_organization_missing": (
            "Scheduled reconciliation organization is missing",
            "The schedule could not be associated with an organization.",
            "Contact an organization administrator to repair the schedule before creating another run.",
        ),
        "ledger_connector_unavailable": (
            "Ledger connector unavailable",
            "Verify the tenant's ledger connection before retrying.",
            "Check the ledger connector and retry after it is available.",
        ),
        "max_transactions_reached": (
            "Run transaction limit reached",
            "The run stopped at its configured processing limit.",
            "Review the run limit and pending transactions before starting another run.",
        ),
        "pending_transaction_payload_missing": (
            "Pending transaction data unavailable",
            "The worker could not safely locate all pending transaction records.",
            "Review pending transaction records and retry only after the data is consistent.",
        ),
        "transaction_processing_failed": (
            "Transaction processing failed",
            "One or more transactions could not be processed by the reconciliation worker.",
            "Review transaction statuses and integration health before retrying.",
        ),
        "processing_error": (
            "Reconciliation processing error",
            "The reconciliation run could not complete.",
            "Review reconciliation and integration health before retrying.",
        ),
    }
    category, explanation, next_step = failure_categories.get(
        reason,
        failure_categories["processing_error"],
    )
    attempted = int(dict(payload.get("progress") or {}).get("transactions_attempted", 0))
    data_impact = (
        f"{attempted} transaction(s) were processed before failure; review their current statuses."
        if attempted
        else "No transaction was reported as completed by this run before failure."
    )
    from pesaguard_backend_pipeline.communications.email_catalog import (
        queue_catalog_email_for_account,
    )

    event_digest = hashlib.sha256(
        f"{run.tenant_id}:{run.id}".encode("utf-8")
    ).hexdigest()[:32]
    queue_catalog_email_for_account(
        session,
        key="reconciliation_failed",
        tenant_id=run.tenant_id,
        account=account,
        event_id=f"reconciliation_{event_digest}",
        action_url=app_url("/reconciliation"),
        event_timestamp=failure_timestamp,
        idempotency_key=f"email-catalog:reconciliation-failed:{event_digest}",
        details={
            "organization_name": organization.name,
            "run_id": run.id,
            "reconciliation_period": period,
            "start_timestamp": start_timestamp,
            "failure_timestamp": failure_timestamp,
            "failed_processing_stage": "Reconciliation worker",
            "safe_failure_category": category,
            "retry_status": "The run stopped; review the dashboard before retrying.",
            "data_impact": data_impact,
            "recommended_next_step": next_step,
            "support_reference": run.id,
        },
    )


def _audit(session, *, record: TenantWorkflowRecord, action: str, scheduled_for: str, run_id: str) -> None:
    audit = ActionAuditRecord(
        tenant_id=record.tenant_id,
        actor="workflow_scheduler",
        actor_id="workflow_scheduler",
        actor_type="system",
        action=action,
        category="operations",
        outcome="success",
        resource_type=record.domain,
        resource_id=record.id,
        idempotency_key=f"workflow-scheduler:{record.id}:{scheduled_for}",
        details={"schedule_id": record.id, "run_id": run_id, "scheduled_for": scheduled_for, "operation": "scheduled_run_dispatched"},
    )
    persist_audit_event(session, audit, event_type="workflow.scheduled_run_created")


def run_due_workflows(session_factory, *, now: datetime | None = None, limit: int = MAX_BATCH) -> dict[str, int]:
    """Dispatch due schedules atomically; safe to call repeatedly from multiple workers."""
    instant = _as_utc(now or datetime.now(timezone.utc))
    stats = {"scanned": 0, "dispatched": 0, "skipped": 0, "failed": 0}
    session = session_factory()
    try:
        candidates = (
            session.query(TenantWorkflowRecord)
            .filter(
                TenantWorkflowRecord.status == "scheduled",
                TenantWorkflowRecord.domain.in_(["scheduled_reconciliation", "report_definition"]),
            )
            .order_by(TenantWorkflowRecord.updated_at.asc(), TenantWorkflowRecord.id.asc())
            .limit(max(1000, min(10000, max(1, int(limit)) * 10)))
            .with_for_update(skip_locked=True)
            .all()
        )
        stats["scanned"] = len(candidates)
        for schedule in candidates:
            if stats["dispatched"] >= max(1, min(500, int(limit))):
                break
            try:
                selected = _schedule_for(schedule)
                if selected is None:
                    stats["skipped"] += 1
                    continue
                config, timezone_name = selected
                cadence = str(config["cadence"])
                payload = dict(schedule.payload or {})
                stored_next = config.get("next_run_at")
                due_at = _parse_datetime(stored_next)
                if due_at is None:
                    if (
                        schedule.domain == "scheduled_reconciliation"
                        and (
                            "schedule_time" in config
                            or "schedule_minute" in config
                            or cadence == "once"
                        )
                    ):
                        due_at = next_schedule_run(schedule.created_at, config, timezone_name)
                    elif cadence in CADENCES:
                        due_at = _next_run(schedule.created_at, cadence, timezone_name)
                if due_at is None:
                    stats["skipped"] += 1
                    continue
                if due_at > instant:
                    stats["skipped"] += 1
                    continue
                scheduled_for = due_at.isoformat()
                digest = hashlib.sha256(f"{schedule.tenant_id}:{schedule.id}:{scheduled_for}".encode("utf-8")).hexdigest()[:32]
                run_id = "wfr_" + digest
                existing = session.get(TenantWorkflowRecord, run_id)
                audit_action = "configuration.updated"
                if existing is None and schedule.domain == "scheduled_reconciliation":
                    schedule_configuration = dict(payload)
                    end_at = _as_utc(due_at)
                    lookback_days = schedule_configuration.get("lookback_days")
                    scope_status = "validated"
                    scope_error = None
                    transaction_ids: list[str] = []
                    expected_count = 0
                    expected_hash = ""
                    selection_payload = {
                        **schedule_configuration,
                        "start_at": (
                            end_at - timedelta(days=lookback_days)
                        ).isoformat() if isinstance(lookback_days, int) and not isinstance(lookback_days, bool) else "",
                        "end_at": end_at.isoformat(),
                    }
                    if not schedule.organization_id:
                        scope_status = "failed"
                        scope_error = "scheduled_reconciliation_organization_missing"
                        validation = {
                            "ready": False,
                            "errors": [{"code": scope_error, "message": "The schedule has no organization scope."}],
                        }
                    else:
                        session.query(Organization.id).filter_by(
                            id=schedule.organization_id,
                            tenant_id=schedule.tenant_id,
                        ).with_for_update().one_or_none()
                        validation = validate_reconciliation_selection(
                            session,
                            schedule.tenant_id,
                            selection_payload,
                            organization_id=schedule.organization_id,
                            now=end_at,
                        )
                    if schedule.organization_id and not validation["ready"]:
                        scope_status = "failed"
                        scope_error = "scheduled_reconciliation_selection_invalid"
                    elif validation["ready"]:
                        selection = validation["selection"]
                        active_runs = session.query(TenantWorkflowRecord).filter(
                            TenantWorkflowRecord.tenant_id == schedule.tenant_id,
                            TenantWorkflowRecord.organization_id == schedule.organization_id,
                            TenantWorkflowRecord.domain == "reconciliation_run",
                            TenantWorkflowRecord.status.in_(("requested", "queued", "running")),
                        ).with_for_update().limit(100).all()
                        overlapping_run_id = None
                        for active_run in active_runs:
                            active_payload = active_run.payload if isinstance(active_run.payload, dict) else {}
                            if (
                                active_payload.get("provider_account_id") != selection["provider_account_id"]
                                or active_payload.get("expected_ledger_import_id") != selection["expected_ledger_import_id"]
                            ):
                                continue
                            active_start = _parse_datetime(active_payload.get("start_at"))
                            active_end = _parse_datetime(active_payload.get("end_at"))
                            if (
                                active_start is not None and active_end is not None
                                and active_start <= selection["end_at"]
                                and active_end >= selection["start_at"]
                            ):
                                overlapping_run_id = active_run.id
                                break
                        if overlapping_run_id:
                            scope_status = "failed"
                            scope_error = "overlapping_active_reconciliation_run"
                            validation = {
                                **validation,
                                "ready": False,
                                "errors": [{
                                    "code": scope_error,
                                    "message": "Another active reconciliation run already owns an overlapping source period.",
                                }],
                            }
                        else:
                            transaction_ids = select_reconciliation_transaction_ids(
                                session,
                                schedule.tenant_id,
                                schedule.organization_id,
                                selection,
                            )
                            expected_count, expected_hash = expected_ledger_snapshot_digest(
                                session,
                                schedule.tenant_id,
                                schedule.organization_id,
                                selection["expected_ledger_import_id"],
                            )
                        if validation["ready"] and (not transaction_ids or not expected_count):
                            scope_status = "failed"
                            scope_error = "scheduled_reconciliation_selection_invalid"
                    matching_snapshot = (
                        validation.get("selection", {}).get("matching_configuration")
                        if validation.get("ready") else schedule_configuration.get("matching_configuration", {})
                    )
                    configuration_hash = hashlib.sha256(json.dumps(
                        matching_snapshot, sort_keys=True, separators=(",", ":"),
                    ).encode("utf-8")).hexdigest()
                    input_scope = {
                        "organization_id": schedule.organization_id,
                        "scope_status": scope_status,
                        "provider": "mpesa",
                        "provider_account_id": schedule_configuration.get("provider_account_id"),
                        "expected_ledger_import_id": schedule_configuration.get("expected_ledger_import_id"),
                        "start_at": selection_payload["start_at"],
                        "end_at": selection_payload["end_at"],
                        "transaction_count": len(transaction_ids),
                        "transaction_ids_sha256": hashlib.sha256("\n".join(sorted(transaction_ids)).encode("utf-8")).hexdigest(),
                        "expected_ledger_entry_count": expected_count,
                        "expected_ledger_sha256": expected_hash,
                    }
                    is_ready = scope_status == "validated"
                    audit_action = (
                        "reconciliation_run.queued"
                        if is_ready
                        else "reconciliation_run.failed_validation"
                    )
                    session.add(TenantWorkflowRecord(
                        id=run_id,
                        tenant_id=schedule.tenant_id,
                        organization_id=schedule.organization_id,
                        domain="reconciliation_run",
                        status="queued" if is_ready else "failed",
                        title=(schedule.title + " — scheduled run")[:200],
                        description=(
                            "Queued with a validated source and matching-rule snapshot."
                            if is_ready else "This scheduled run failed source validation before execution."
                        ),
                        payload={
                            "schedule_id": schedule.id,
                            "scheduled_for": scheduled_for,
                            "cadence": cadence,
                            "start_at": selection_payload["start_at"],
                            "end_at": selection_payload["end_at"],
                            "provider_account_id": schedule_configuration.get("provider_account_id"),
                            "expected_ledger_import_id": schedule_configuration.get("expected_ledger_import_id"),
                            "max_transactions": 5000,
                            "execution_status": "queued_for_reconciliation_worker" if is_ready else "failed",
                            "failure_code": scope_error,
                            "failure_reason": None if is_ready else "The source selection is unavailable or has no eligible records for this scheduled period.",
                            "validation_errors": [] if is_ready else validation.get("errors", []),
                            "input_scope": input_scope,
                            "matching_rule_snapshot": matching_snapshot,
                            "matching_configuration_sha256": configuration_hash,
                            "snapshot_created_at": instant.isoformat(),
                            **({} if is_ready else {"failed_at": instant.isoformat()}),
                        },
                        created_by="workflow_scheduler",
                        updated_by="workflow_scheduler",
                    ))
                    if is_ready:
                        session.flush()
                        session.add_all([
                            ReconciliationBatchRunItem(
                                id="rr_item_" + hashlib.sha256(f"{run_id}:{transaction_id}".encode("utf-8")).hexdigest()[:48],
                                tenant_id=schedule.tenant_id,
                                run_id=run_id,
                                transaction_id=transaction_id,
                                status="queued",
                            )
                            for transaction_id in transaction_ids
                        ])
                elif existing is None and schedule.domain == "report_definition":
                    report_type = payload.get("report_type")
                    result = _report_summary(session, schedule.tenant_id, str(report_type or ""))
                    report_run_payload = {
                        "report_type": report_type,
                        "result": result,
                        "definition_id": schedule.id,
                        "scheduled_for": scheduled_for,
                        "executed_at": instant.isoformat(),
                        "execution_mode": "scheduled_persisted_summary",
                    }
                    schedule_config = payload.get("schedule")
                    digest_key = (
                        "weekly_reconciliation_summary"
                        if cadence == "weekly"
                        else "daily_reconciliation_summary"
                        if cadence == "daily"
                        else None
                    )
                    digest_opted_in = (
                        isinstance(schedule_config, dict)
                        and schedule_config.get("email_digest") is True
                        and report_type == "reconciliation_summary"
                        and digest_key is not None
                    )
                    if digest_key == "daily_reconciliation_summary" and report_type == "reconciliation_summary":
                        from pesaguard_backend_pipeline.communications.whatsapp_alerts import _scope, queue_alert

                        pilot = _scope()
                        if pilot and pilot[0] == schedule.tenant_id:
                            # Report generation predates per-workspace scoping. Do
                            # not route it if the tenant contains multiple workspaces.
                            organizations = session.query(Organization.id).filter_by(tenant_id=schedule.tenant_id).limit(2).all()
                            if organizations == [(pilot[1],)]:
                                queue_alert(
                                    session, tenant_id=schedule.tenant_id, organization_id=pilot[1],
                                    user_id=schedule.created_by,
                                    event_id=due_at.astimezone(ZoneInfo(timezone_name)).date().isoformat(),
                                    kind="daily_digest",
                                )
                    if digest_opted_in:
                        assert digest_key is not None
                        recipient_account = session.query(UserAccount).filter_by(
                            id=schedule.created_by,
                            tenant_id=schedule.tenant_id,
                        ).first()
                        recipient_attributes = (
                            dict(recipient_account.attributes or {}) if recipient_account else {}
                        )
                        organization = session.query(Organization).filter_by(
                            tenant_id=schedule.tenant_id,
                        ).first()
                        if (
                            recipient_account
                            and recipient_account.email
                            and recipient_attributes.get("email_verified", False)
                            and organization is not None
                        ):
                            from pesaguard_backend_pipeline.communications.email_catalog import (
                                queue_catalog_email_for_account,
                            )

                            dashboard_url = app_url("/reconciliation")
                            if cadence == "weekly":
                                digest_details = _weekly_reconciliation_digest_details(
                                    session,
                                    schedule.tenant_id,
                                    organization.name,
                                    due_at,
                                    timezone_name,
                                )
                                template_variables = {
                                    "week_range": digest_details["reporting_week"],
                                }
                            else:
                                local_day = due_at.astimezone(ZoneInfo("Africa/Nairobi")).date()
                                day_start = datetime.combine(
                                    local_day,
                                    datetime.min.time(),
                                    tzinfo=ZoneInfo("Africa/Nairobi"),
                                ).astimezone(timezone.utc)
                                day_end = datetime.combine(
                                    local_day + timedelta(days=1),
                                    datetime.min.time(),
                                    tzinfo=ZoneInfo("Africa/Nairobi"),
                                ).astimezone(timezone.utc)
                                daily_matches = session.query(
                                    ReconciliationMatch.status,
                                    func.count(ReconciliationMatch.id),
                                ).filter(
                                    ReconciliationMatch.tenant_id == schedule.tenant_id,
                                    ReconciliationMatch.match_timestamp >= day_start,
                                    ReconciliationMatch.match_timestamp < day_end,
                                ).group_by(ReconciliationMatch.status).all()
                                daily_status_counts = {
                                    str(status): int(count) for status, count in daily_matches
                                }
                                daily_run_query = session.query(TenantWorkflowRecord.id).filter(
                                    TenantWorkflowRecord.tenant_id == schedule.tenant_id,
                                    TenantWorkflowRecord.domain == "reconciliation_run",
                                    TenantWorkflowRecord.created_at >= day_start,
                                    TenantWorkflowRecord.created_at < day_end,
                                )
                                total_runs = daily_run_query.count()
                                failed_runs = daily_run_query.filter(
                                    TenantWorkflowRecord.status == "failed"
                                ).count()
                                matched = daily_status_counts.get("MATCHED", 0)
                                unmatched = daily_status_counts.get("UNMATCHED", 0)
                                exceptions = sum(
                                    daily_status_counts.get(status, 0)
                                    for status in ("PARTIAL", "MISMATCH", "DUPLICATE", "EXCEPTION", "AMBIGUOUS")
                                )
                                evaluated = sum(daily_status_counts.values())
                                unresolved = session.query(Discrepancy.id).filter(
                                    Discrepancy.tenant_id == schedule.tenant_id,
                                    Discrepancy.resolved.is_(False),
                                ).count()
                                digest_details = {
                                    "organization_name": organization.name,
                                    "reporting_date": local_day.isoformat(),
                                    "total_reconciliation_runs": total_runs,
                                    "records_evaluated": evaluated,
                                    "matched_records": matched,
                                    "unmatched_records": unmatched,
                                    "exceptions_identified": exceptions,
                                    "current_unresolved_exceptions": unresolved,
                                    "match_rate": f"{(matched / evaluated * 100):.1f}%" if evaluated else "0%",
                                    "failed_runs": failed_runs,
                                    "notable_changes": "See the detailed dashboard for reconciliation updates.",
                                    "link_to_detailed_dashboard": dashboard_url,
                                }
                                template_variables = {"date": local_day.isoformat()}
                            notification = queue_catalog_email_for_account(
                                session,
                                key=digest_key,
                                tenant_id=schedule.tenant_id,
                                account=recipient_account,
                                event_id=run_id,
                                action_url=dashboard_url,
                                details=digest_details,
                                template_variables=template_variables,
                                event_timestamp=instant,
                                idempotency_key=f"email-catalog:{digest_key}:{run_id}",
                            )
                            report_run_payload["email_digest"] = {
                                "status": "queued" if notification is not None else "suppressed",
                                "updated_at": instant.isoformat(),
                            }
                        else:
                            report_run_payload["email_digest"] = {
                                "status": "skipped",
                                "reason": "verified_recipient_unavailable",
                            }
                    session.add(TenantWorkflowRecord(
                        id=run_id,
                        tenant_id=schedule.tenant_id,
                        domain="report_run",
                        status="completed",
                        title=(schedule.title + " — scheduled report")[:200],
                        description="Scheduled persisted-data summary; no downloadable artifact is implied.",
                        payload=report_run_payload,
                        created_by="workflow_scheduler",
                        updated_by="workflow_scheduler",
                    ))
                payload["last_run_at"] = instant.isoformat()
                next_occurrence = (
                    None
                    if cadence == "once"
                    else (
                        next_schedule_run(instant, config, timezone_name)
                        if schedule.domain == "scheduled_reconciliation"
                        and (
                            "schedule_time" in config
                            or "schedule_minute" in config
                        )
                        else _next_run(instant, cadence, timezone_name)
                    )
                )
                next_run_at = next_occurrence.isoformat() if next_occurrence else None
                if schedule.domain == "scheduled_reconciliation":
                    payload["next_run_at"] = next_run_at
                else:
                    config = dict(payload.get("schedule") or {})
                    config["next_run_at"] = next_run_at
                    payload["schedule"] = config
                schedule.payload = payload
                if cadence == "once":
                    schedule.status = "disabled"
                    payload["enabled"] = False
                    schedule.payload = payload
                schedule.version += 1
                schedule.updated_at = instant
                schedule.updated_by = "workflow_scheduler"
                _audit(
                    session,
                    record=schedule,
                    action=audit_action,
                    scheduled_for=scheduled_for,
                    run_id=run_id,
                )
                session.commit()
                stats["dispatched"] += 1
            except Exception:
                session.rollback()
                stats["failed"] += 1
                logger.exception("Scheduled workflow dispatch failed; schedule will be retried.")
        return stats
    finally:
        session.close()


def queue_pending_mpesa_callback_drain(
        session_factory,
        *,
        now: datetime | None = None,
        limit: int = MAX_BATCH,
) -> dict[str, int | str]:
        """Re-wake the RQ worker for due callbacks, including callbacks orphaned by a lost job."""
        instant = _as_utc(now or datetime.now(timezone.utc))
        session = session_factory()
        try:
            eligible = or_(
                and_(
                    MpesaCallbackInboxEvent.status.in_(("pending", "retrying")),
                    MpesaCallbackInboxEvent.available_at <= instant,
                ),
                and_(
                    MpesaCallbackInboxEvent.status == "processing",
                    MpesaCallbackInboxEvent.lease_expires_at <= instant,
                ),
            )
            count = (
                session.query(MpesaCallbackInboxEvent.id)
                .filter(eligible)
                .limit(max(1, min(500, int(limit))))
                .count()
            )
        finally:
            session.close()

        if count == 0:
            return {"status": "idle", "eligible": 0}
        scheduled = enqueue_mpesa_callback_drain(limit=min(100, max(1, int(limit))))
        return {"status": str(scheduled.get("status", "deferred")), "eligible": int(count)}


def queue_pending_transaction_outbox_drain(
    session_factory,
    *,
    now: datetime | None = None,
    limit: int = MAX_BATCH,
) -> dict[str, int | str]:
    """Re-wake transaction publication for pending rows and expired worker leases."""
    instant = _as_utc(now or datetime.now(timezone.utc))
    session = session_factory()
    try:
        eligible = or_(
            and_(
                TransactionOutbox.status.in_(("pending", "failed")),
                TransactionOutbox.available_at <= instant,
                or_(
                    TransactionOutbox.locked_until.is_(None),
                    TransactionOutbox.locked_until <= instant,
                ),
            ),
            and_(
                TransactionOutbox.status == "processing",
                or_(
                    TransactionOutbox.locked_until.is_(None),
                    TransactionOutbox.locked_until <= instant,
                ),
            ),
        )
        count = (
            session.query(TransactionOutbox.id)
            .filter(eligible)
            .limit(max(1, min(500, int(limit))))
            .count()
        )
    finally:
        session.close()

    if count == 0:
        return {"status": "idle", "eligible": 0}
    scheduled = enqueue_transaction_outbox_drain()
    return {"status": str(scheduled.get("status", "deferred")), "eligible": int(count)}


def _audit_run_transition(session, run: TenantWorkflowRecord, action: str, now: datetime, progress: dict[str, Any]) -> None:
    audit = ActionAuditRecord(
        tenant_id=run.tenant_id,
        actor="workflow_scheduler",
        actor_id="workflow_scheduler",
        actor_type="system",
        action="configuration.updated",
        category="operations",
        outcome="success",
        resource_type="reconciliation_run",
        resource_id=run.id,
        idempotency_key=f"workflow-run:{run.id}:{run.version}:{action}",
        details={"run_id": run.id, "status": run.status, "progress": progress, "worker_action": action},
    )
    persist_audit_event(session, audit, event_type="workflow.reconciliation_run")


def _pending_run_items_query(session, tenant_id: str, run_id: str):
    return session.query(ReconciliationBatchRunItem).filter(
        ReconciliationBatchRunItem.tenant_id == tenant_id,
        ReconciliationBatchRunItem.run_id == run_id,
        ReconciliationBatchRunItem.status.in_(("queued", "failed", "running")),
    )


def process_queued_reconciliation_runs(
    session_factory,
    *,
    now: datetime | None = None,
    max_runs: int = 5,
    batch_size: int = 100,
) -> dict[str, int]:
    """Execute queued runs over pending tenant transactions through the established reconciliation path."""
    instant = _as_utc(now or datetime.now(timezone.utc))
    max_runs = max(1, min(50, int(max_runs)))
    batch_size = max(1, min(500, int(batch_size)))
    stats = {"claimed": 0, "completed": 0, "continued": 0, "failed": 0, "skipped": 0, "transactions_attempted": 0}
    session = session_factory()
    try:
        candidate_ids = [
            item[0] for item in (
                session.query(TenantWorkflowRecord.id)
                .filter(
                    TenantWorkflowRecord.domain == "reconciliation_run",
                    TenantWorkflowRecord.status.in_(["requested", "queued", "running"]),
                )
                .order_by(TenantWorkflowRecord.created_at.asc(), TenantWorkflowRecord.id.asc())
                .limit(max_runs * 20)
                .all()
            )
        ]
        for run_id in candidate_ids:
            if stats["claimed"] >= max_runs:
                break
            run = (
                session.query(TenantWorkflowRecord)
                .filter_by(id=run_id, domain="reconciliation_run")
                .with_for_update(skip_locked=True)
                .first()
            )
            if run is None:
                continue
            payload = dict(run.payload or {})
            execution_status = payload.get("execution_status")
            if execution_status not in (None, "queued_for_reconciliation_worker", "running"):
                stats["skipped"] += 1
                session.rollback()
                continue
            lease_expiry = _parse_datetime(payload.get("lease_expires_at"))
            if run.status == "running" and lease_expiry is not None and lease_expiry > instant:
                stats["skipped"] += 1
                session.rollback()
                continue
            if run.status not in {"requested", "queued", "running"}:
                stats["skipped"] += 1
                session.rollback()
                continue

            started_at = _parse_datetime(payload.get("started_at"))
            first_start = started_at is None
            if first_start:
                payload.pop("progress", None)
            payload["execution_status"] = "running"
            payload["started_at"] = (started_at or instant).isoformat()
            payload["lease_expires_at"] = (instant + timedelta(minutes=5)).isoformat()
            run.status = "running"
            run.payload = payload
            run.updated_at = instant
            run.updated_by = "workflow_scheduler"
            run.version += 1
            _audit_run_transition(session, run, "reconciliation_run.started", instant, dict(payload.get("progress") or {}))
            if first_start:
                _queue_reconciliation_started_email(session, run, payload)
            session.commit()
            stats["claimed"] += 1

            tenant_id = run.tenant_id
            run_payload = dict(payload)
            try:
                input_scope = run_payload.get("input_scope")
                matching_snapshot = run_payload.get("matching_rule_snapshot")
                if (
                    not isinstance(input_scope, dict)
                    or input_scope.get("organization_id") != run.organization_id
                    or not isinstance(matching_snapshot, dict)
                ):
                    raise RuntimeError("reconciliation_input_snapshot_missing_or_incomplete")
                if (
                    hashlib.sha256(json.dumps(
                        matching_snapshot, sort_keys=True, separators=(",", ":"),
                    ).encode("utf-8")).hexdigest()
                    != run_payload.get("matching_configuration_sha256")
                ):
                    raise RuntimeError("reconciliation_configuration_snapshot_invalid")
                item_count = session.query(ReconciliationBatchRunItem.id).filter_by(
                    tenant_id=tenant_id, run_id=run.id
                ).count()
                input_transaction_ids = [row[0] for row in session.query(
                    ReconciliationBatchRunItem.transaction_id,
                ).filter_by(
                    tenant_id=tenant_id, run_id=run.id,
                ).order_by(ReconciliationBatchRunItem.transaction_id.asc()).all()]
                input_transaction_digest = hashlib.sha256(
                    "\n".join(input_transaction_ids).encode("utf-8")
                ).hexdigest()
                legacy_ordered_input_ids = [row[0] for row in session.query(
                    ReconciliationBatchRunItem.transaction_id,
                ).join(
                    Transaction,
                    and_(
                        Transaction.tenant_id == ReconciliationBatchRunItem.tenant_id,
                        Transaction.id == ReconciliationBatchRunItem.transaction_id,
                    ),
                ).join(
                    ProcessedTransaction,
                    and_(
                        ProcessedTransaction.tenant_id == Transaction.tenant_id,
                        ProcessedTransaction.provider_account_id == Transaction.provider_account_id,
                        ProcessedTransaction.daraja_trans_id == Transaction.trans_id,
                    ),
                ).filter(
                    ReconciliationBatchRunItem.tenant_id == tenant_id,
                    ReconciliationBatchRunItem.run_id == run.id,
                ).order_by(
                    ProcessedTransaction.received_at.asc(), Transaction.id.asc(),
                ).all()]
                legacy_ordered_input_digest = hashlib.sha256(
                    "\n".join(legacy_ordered_input_ids).encode("utf-8")
                ).hexdigest()
                if (
                    item_count != input_scope.get("transaction_count")
                    or item_count <= 0
                    or input_scope.get("transaction_ids_sha256") not in {
                        input_transaction_digest,
                        legacy_ordered_input_digest,
                    }
                ):
                    raise RuntimeError("reconciliation_input_snapshot_missing_or_incomplete")
                from reconciliation_sources import expected_ledger_snapshot_digest
                expected_count, expected_hash = expected_ledger_snapshot_digest(
                    session,
                    tenant_id,
                    run.organization_id,
                    str(input_scope.get("expected_ledger_import_id") or ""),
                )
                if (
                    expected_count != input_scope.get("expected_ledger_entry_count")
                    or expected_hash != input_scope.get("expected_ledger_sha256")
                ):
                    raise RuntimeError("expected_ledger_input_changed")
                pending_query = _pending_run_items_query(session, tenant_id, run.id)
                pending_count = pending_query.count()
                if pending_count == 0:
                    total_input_count = session.query(ReconciliationBatchRunItem.id).filter_by(
                        tenant_id=tenant_id, run_id=run.id
                    ).count()
                    completed_input_count = session.query(ReconciliationBatchRunItem.id).filter_by(
                        tenant_id=tenant_id, run_id=run.id, status="completed"
                    ).count()
                    if total_input_count == 0 or completed_input_count != total_input_count:
                        raise RuntimeError("reconciliation_input_snapshot_missing_or_incomplete")
                    final_payload = dict(run_payload)
                    final_payload.update({
                        "execution_status": "completed",
                        "completed_at": instant.isoformat(),
                        "lease_expires_at": None,
                        "progress": {
                            **dict(final_payload.get("progress") or {}),
                            "transactions_attempted": completed_input_count,
                            "total": total_input_count,
                            "pending_remaining": 0,
                            "last_batch_attempted": 0,
                        },
                    })
                    run.status = "completed"
                    run.payload = final_payload
                    run.updated_at = instant
                    run.updated_by = "workflow_scheduler"
                    run.version += 1
                    _queue_reconciliation_completed_email(session, run, final_payload, instant)
                    _audit_run_transition(session, run, "reconciliation_run.completed", instant, final_payload["progress"])
                    session.commit()
                    stats["completed"] += 1
                    continue

                joined_query = session.query(ProcessedTransaction, Transaction, ReconciliationBatchRunItem).join(
                    Transaction,
                    and_(
                        Transaction.tenant_id == ProcessedTransaction.tenant_id,
                        Transaction.provider_account_id == ProcessedTransaction.provider_account_id,
                        Transaction.trans_id == ProcessedTransaction.daraja_trans_id,
                    ),
                ).join(
                    ReconciliationBatchRunItem,
                    and_(
                        ReconciliationBatchRunItem.tenant_id == Transaction.tenant_id,
                        ReconciliationBatchRunItem.transaction_id == Transaction.id,
                    ),
                ).filter(
                    ReconciliationBatchRunItem.tenant_id == tenant_id,
                    ReconciliationBatchRunItem.run_id == run.id,
                    ReconciliationBatchRunItem.status.in_(("queued", "failed", "running")),
                    Transaction.organization_id == run.organization_id,
                )
                join_count = joined_query.count()
                if join_count < pending_count:
                    raise RuntimeError("pending_transaction_payload_missing")

                import reconciliation_job

                registry = reconciliation_job.ConnectorRegistry.from_env(
                    session_factory=reconciliation_job.AuditSession
                )
                connector = registry.get_connector(tenant_id)
                if connector is None:
                    raise RuntimeError("ledger_connector_unavailable")

                previous_progress = dict(run_payload.get("progress") or {})
                attempted_before = int(previous_progress.get("transactions_attempted", 0))
                previous_status_counts = previous_progress.get("match_status_counts")
                match_status_counts = {}
                if isinstance(previous_status_counts, dict):
                    for status in (
                        "MATCHED",
                        "UNMATCHED",
                        "PARTIAL",
                        "MISMATCH",
                        "DUPLICATE",
                        "PENDING",
                        "EXCEPTION",
                        "AMBIGUOUS",
                    ):
                        count = previous_status_counts.get(status)
                        if isinstance(count, int) and not isinstance(count, bool) and count >= 0:
                            match_status_counts[status] = count
                max_transactions = max(1, min(5000, int(run_payload.get("max_transactions", 5000))))
                remaining_cap = max_transactions - attempted_before
                if remaining_cap <= 0:
                    raise RuntimeError("max_transactions_reached")
                rows = joined_query.order_by(
                    ProcessedTransaction.received_at.asc(),
                    ProcessedTransaction.id.asc(),
                ).limit(min(batch_size, remaining_cap)).all()
                attempted_this_batch = 0
                processed_transaction_ids = []
                transaction_failed = False
                for processed_record, transaction, run_item in rows:
                    run_item.status = "running"
                    run_item.started_at = run_item.started_at or datetime.now(timezone.utc)
                    session.commit()
                    event = dict(transaction.raw_payload or {})
                    if not event.get("TransID") and not event.get("trans_id"):
                        event["TransID"] = processed_record.daraja_trans_id
                    event["tenant_id"] = tenant_id
                    event["TransID"] = transaction.trans_id
                    event["provider_account_id"] = transaction.provider_account_id
                    if not reconciliation_job._process_message_unbounded(
                        event,
                        consumer=None,
                        producer=None,
                        connector_registry=registry,
                        reconciliation_run_id=run.id,
                        transaction_record_id=transaction.id,
                        reconciliation_run_options=(
                            run_payload
                            if run_payload.get("expected_ledger_import_id")
                            else None
                        ),
                    ):
                        run_item.status = "failed"
                        run_item.error_code = "RECONCILIATION_PROCESSING_FAILED"
                        session.commit()
                        transaction_failed = True
                        break
                    run_item.status = "completed"
                    run_item.error_code = None
                    run_item.completed_at = datetime.now(timezone.utc)
                    session.commit()
                    attempted_this_batch += 1
                    processed_transaction_ids.append(transaction.id)
                    stats["transactions_attempted"] += 1

                if processed_transaction_ids:
                    match_status_rows = session.query(
                        Transaction.id,
                        ReconciliationMatch.status,
                    ).select_from(ReconciliationMatch).join(Transaction, reconciliation_match_source()).filter(
                        ReconciliationMatch.tenant_id == tenant_id,
                        Transaction.id.in_(processed_transaction_ids),
                        ReconciliationMatch.reconciliation_run_id == run.id,
                    ).all()
                    for _transaction_id, match_status in match_status_rows:
                        if isinstance(match_status, str):
                            match_status_counts[match_status] = int(
                                match_status_counts.get(match_status, 0)
                            ) + 1
                session.expire_all()
                run = session.get(TenantWorkflowRecord, run_id)
                if run is None:
                    stats["failed"] += 1
                    continue
                current_payload = dict(run.payload or {})
                progress = dict(current_payload.get("progress") or {})
                attempted_total = int(progress.get("transactions_attempted", 0)) + attempted_this_batch
                pending_after = _pending_run_items_query(session, tenant_id, run.id).count()
                progress.update({
                    "transactions_attempted": attempted_total,
                    "last_batch_attempted": attempted_this_batch,
                    "pending_remaining": pending_after,
                    "last_batch_at": instant.isoformat(),
                    "match_status_counts": match_status_counts,
                })
                current_payload["progress"] = progress
                current_payload["lease_expires_at"] = None
                run.updated_at = instant
                run.updated_by = "workflow_scheduler"
                run.version += 1
                if transaction_failed:
                    run.status = "failed"
                    current_payload["execution_status"] = "failed"
                    current_payload["failure_reason"] = "transaction_processing_failed"
                    current_payload["completed_at"] = instant.isoformat()
                    stats["failed"] += 1
                    action = "reconciliation_run.failed"
                elif pending_after > 0 and attempted_total >= max_transactions:
                    run.status = "failed"
                    current_payload["execution_status"] = "failed"
                    current_payload["failure_reason"] = "max_transactions_reached"
                    current_payload["completed_at"] = instant.isoformat()
                    stats["failed"] += 1
                    action = "reconciliation_run.failed"
                elif pending_after > 0:
                    run.status = "queued"
                    current_payload["execution_status"] = "queued_for_reconciliation_worker"
                    stats["continued"] += 1
                    action = "reconciliation_run.continued"
                else:
                    run.status = "completed"
                    current_payload["execution_status"] = "completed"
                    current_payload["completed_at"] = instant.isoformat()
                    stats["completed"] += 1
                    action = "reconciliation_run.completed"
                run.payload = current_payload
                if run.status == "failed":
                    _queue_reconciliation_failure_email(
                        session,
                        run,
                        current_payload,
                        instant,
                    )
                elif run.status == "completed":
                    _queue_reconciliation_completed_email(
                        session,
                        run,
                        current_payload,
                        instant,
                    )
                _audit_run_transition(session, run, action, instant, progress)
                session.commit()
            except Exception as exc:
                session.rollback()
                stats["failed"] += 1
                logger.error(
                    "Scheduled reconciliation run failed (run_id=%s, error_type=%s).",
                    run_id,
                    type(exc).__name__,
                )
                failed_run = session.query(TenantWorkflowRecord).filter_by(
                    id=run_id, domain="reconciliation_run"
                ).with_for_update(skip_locked=True).first()
                if failed_run is not None:
                    failed_payload = dict(failed_run.payload or {})
                    failure_code = _safe_reconciliation_failure_code(exc)
                    failed_payload.update({
                        "execution_status": "failed",
                        "failure_reason": failure_code,
                        "completed_at": instant.isoformat(),
                        "lease_expires_at": None,
                    })
                    failed_run.status = "failed"
                    failed_run.payload = failed_payload
                    failed_run.updated_at = instant
                    failed_run.updated_by = "workflow_scheduler"
                    failed_run.version += 1
                    _queue_reconciliation_failure_email(
                        session,
                        failed_run,
                        failed_payload,
                        instant,
                    )
                    _audit_run_transition(session, failed_run, "reconciliation_run.failed", instant, dict(failed_payload.get("progress") or {}))
                    session.commit()
        return stats
    finally:
        session.close()


def queue_contact_sla_breach_notifications(
    session_factory,
    *,
    now: datetime | None = None,
    limit: int = MAX_BATCH,
) -> dict[str, int]:
    """Queue one durable notification for each overdue, unanswered enquiry."""
    instant = _as_utc(now or datetime.now(timezone.utc))
    stats = {
        "scanned": 0,
        "queued": 0,
        "already_queued": 0,
        "unconfigured": 0,
        "failed": 0,
    }
    session = session_factory()
    try:
        enquiries = (
            session.query(PublicContactEnquiry)
            .filter(
                PublicContactEnquiry.sla_due_at.is_not(None),
                PublicContactEnquiry.sla_due_at <= instant,
                PublicContactEnquiry.first_response_at.is_(None),
                PublicContactEnquiry.status.notin_(("resolved", "closed")),
            )
            .order_by(PublicContactEnquiry.sla_due_at.asc(), PublicContactEnquiry.id.asc())
            .with_for_update(skip_locked=True)
            .limit(max(1, min(500, int(limit))))
            .all()
        )
        provider = build_default_provider_for_channel(CommunicationChannel.EMAIL)
        for enquiry in enquiries:
            stats["scanned"] += 1
            due_at = _as_utc(enquiry.sla_due_at)
            idempotency_key = f"contact-sla-breach:{enquiry.id}:{due_at.isoformat()}"
            existing = session.query(CommunicationNotification).filter_by(
                tenant_id="pesaguard-public-contact",
                idempotency_key=idempotency_key,
            ).one_or_none()
            if existing is not None:
                stats["already_queued"] += 1
                continue

            recipient = configured_contact_recipient(
                enquiry.enquiry_type,
                subject=enquiry.subject,
            )
            if enquiry.assigned_to:
                assigned = session.query(UserAccount).filter_by(
                    id=enquiry.assigned_to,
                    status="active",
                ).one_or_none()
                if (
                    assigned is not None
                    and AuthRBAC.has_role(assigned, "super-admin")
                    and AuthRBAC.has_permission_for_roles(assigned.roles, "manage:all_tenants")
                    and isinstance(assigned.email, str)
                    and EMAIL_PATTERN.fullmatch(assigned.email)
                ):
                    recipient = assigned.email
            if not recipient or not EMAIL_PATTERN.fullmatch(recipient):
                stats["unconfigured"] += 1
                continue

            contact_url = contact_admin_url()
            dashboard_url = html.escape(contact_url, quote=True)
            reference = html.escape(enquiry.reference_number)
            enquiry_label = html.escape(enquiry.enquiry_type.title())
            priority = html.escape(enquiry.priority)
            due_label = html.escape(due_at.isoformat())
            subject = f"PesaGuard response SLA exceeded: {enquiry.reference_number}"
            message = (
                f"The first-response target has been exceeded for {enquiry.enquiry_type} "
                f"enquiry {enquiry.reference_number}.\n"
                f"Priority: {enquiry.priority}\nDue: {due_at.isoformat()}\n"
                f"Open the contact inbox: {contact_url}"
            )
            notification_id = "contact-sla-" + hashlib.sha256(
                idempotency_key.encode("utf-8"),
            ).hexdigest()[:32]
            try:
                EmailService(session, provider=provider).enqueue(NotificationRequest(
                    tenant_id="pesaguard-public-contact",
                    recipient=recipient,
                    message=message,
                    channel=CommunicationChannel.EMAIL,
                    priority=(
                        CommunicationPriority.CRITICAL
                        if enquiry.enquiry_type == "support" and enquiry.priority == "critical"
                        else CommunicationPriority.HIGH
                    ),
                    notification_id=notification_id,
                    idempotency_key=idempotency_key,
                    variables={
                        "subject": subject,
                        "html": (
                            "<p>The first-response target has been exceeded for "
                            f"{enquiry_label} enquiry <strong>{reference}</strong>.</p>"
                            f"<p><strong>Priority:</strong> {priority}<br>"
                            f"<strong>Due:</strong> {due_label}</p>"
                            f'<p><a href="{dashboard_url}">Open the contact inbox</a></p>'
                        ),
                        "purpose": "public_contact_sla_breach",
                        "contact_enquiry_id": enquiry.id,
                    },
                ))
                audit = ActionAuditRecord(
                    tenant_id="pesaguard-public-contact",
                    actor="workflow_scheduler",
                    actor_id="workflow_scheduler",
                    actor_type="system",
                    action="contact.sla_breach_notification_queued",
                    category="operations",
                    outcome="success",
                    resource_type="public_contact_enquiry",
                    resource_id=enquiry.id,
                    idempotency_key=f"contact-sla-audit:{idempotency_key}",
                    details={
                        "enquiry_type": enquiry.enquiry_type,
                        "priority": enquiry.priority,
                        "sla_due_at": due_at.isoformat(),
                        "notification_id": notification_id,
                    },
                )
                persist_audit_event(session, audit, event_type=audit.action)
                session.commit()
                stats["queued"] += 1
            except (CommunicationError, SQLAlchemyError, ValueError) as error:
                session.rollback()
                stats["failed"] += 1
                logger.error(
                    "Contact SLA notification could not be queued (%s).",
                    type(error).__name__,
                )
        return stats
    finally:
        session.close()


def run_public_status_monitor() -> bool:
    """Collect a central status sample and deliver incident/maintenance change notifications."""
    token = os.getenv("PESAGUARD_STATUS_MONITOR_TOKEN", "")
    if len(token) < 32:
        logger.warning("Public status monitoring is not configured: monitor token is missing.")
        return False
    api_url = os.getenv("PESAGUARD_API_URL", "https://api.pesaguard.co.ke").rstrip("/")
    try:
        response = requests.post(
            f"{api_url}/public/status/monitor",
            headers={"Authorization": f"Bearer {token}"},
            timeout=(3, 20),
        )
        response.raise_for_status()
        logger.info("Public status monitor completed: http_status=%s", response.status_code)
        return True
    except requests.RequestException as exc:
        logger.warning("Public status monitor failed: error_type=%s", type(exc).__name__)
        return False


def expire_pending_invitations(
    session_factory,
    *,
    now: datetime | None = None,
    limit: int = MAX_BATCH,
) -> dict[str, int]:
    """Atomically expire due invitations and queue one notice to each invitee."""
    instant = _as_utc(now or datetime.now(timezone.utc))
    stats = {"expired": 0, "emails_queued": 0, "failed": 0}
    from pesaguard_backend_pipeline.communications.email_catalog import (
        queue_invitation_expired_email,
    )

    with session_factory() as session:
        invitations = (
            session.query(OrganizationInvitation)
            .filter(
                OrganizationInvitation.status == "pending",
                OrganizationInvitation.expires_at <= instant,
            )
            .order_by(OrganizationInvitation.expires_at.asc(), OrganizationInvitation.id.asc())
            .limit(max(1, min(500, limit)))
            .with_for_update(skip_locked=True)
            .all()
        )
        for invitation in invitations:
            expires_at = _as_utc(invitation.expires_at)
            if invitation.status != "pending" or expires_at > instant:
                continue
            try:
                organization = session.query(Organization).filter_by(
                    id=invitation.organization_id,
                    tenant_id=invitation.tenant_id,
                ).one_or_none()
                inviter = session.query(UserAccount).filter_by(
                    id=invitation.invited_by_user_id,
                    tenant_id=invitation.tenant_id,
                ).one_or_none()
                invitation.status = "expired"
                if organization is not None:
                    notification = queue_invitation_expired_email(
                        session,
                        tenant_id=invitation.tenant_id,
                        recipient=invitation.email,
                        recipient_name=invitation.intended_administrator_name or "Invited user",
                        organization_id=invitation.organization_id,
                        organization_name=organization.name,
                        inviter_name=(
                            inviter.username if inviter is not None else "Workspace administrator"
                        ),
                        invitation_id=invitation.id,
                        expires_at=expires_at,
                    )
                    stats["emails_queued"] += int(notification is not None)
                event_digest = hashlib.sha256(
                    f"{invitation.tenant_id}:{invitation.id}:{expires_at.isoformat()}".encode("utf-8")
                ).hexdigest()
                audit = ActionAuditRecord(
                    tenant_id=invitation.tenant_id,
                    actor="workflow_scheduler",
                    actor_id="workflow_scheduler",
                    actor_type="system",
                    action="organization.invitation_expired",
                    category="authentication",
                    outcome="success",
                    resource_type="organization_invitation",
                    resource_id=invitation.id,
                    idempotency_key=f"invitation.expired:{event_digest}",
                    details={
                        "organization_id": invitation.organization_id,
                        "expiration_timestamp": expires_at.isoformat(),
                        "notification_id": (
                            notification.id if organization is not None and notification is not None else None
                        ),
                    },
                )
                persist_audit_event(session, audit, event_type=audit.action)
                session.commit()
                stats["expired"] += 1
            except (SQLAlchemyError, ValueError) as error:
                session.rollback()
                stats["failed"] += 1
                logger.error(
                    "Invitation expiry transition failed (invitation_id=%s, error_type=%s).",
                    invitation.id,
                    type(error).__name__,
                )
    return stats


def queue_account_email_reminders(
    session_factory,
    *,
    now: datetime | None = None,
    limit: int = MAX_BATCH,
) -> dict[str, int]:
    """Atomically queue secure reminders and their encrypted delivery capabilities."""
    instant = _as_utc(now or datetime.now(timezone.utc))
    stats = {"verification_attempted": 0, "invitation_attempted": 0, "failed": 0}
    from communications.application.notification_service import NotificationService
    from communications.providers.email import CentralizedTransactionalEmailProvider
    from pesaguard.workers.notifications.delivery_capabilities import (
        create_delivery_capability,
        invitation_expiring_event_id,
    )
    from pesaguard.workers.notifications.secure_reminders import (
        cleanup_expired_delivery_capabilities,
    )

    def enqueue_reminder(
        *,
        tenant_id: str,
        recipient: str,
        template_id: str,
        purpose: str,
        subject: str,
        message: str,
        event_id: str,
        idempotency_key: str,
        metadata: dict[str, str],
        expires_at: datetime,
        related_token_id: str | None,
        related_invitation_id: str | None,
        secret_values: dict[str, str] | None,
        email_notification_id: str,
    ) -> CommunicationNotification:
        existing = session.query(CommunicationNotification).filter_by(
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
        ).one_or_none()
        if existing is not None:
            return existing
        correlation_id = hashlib.sha256(event_id.encode("utf-8")).hexdigest()[:32]
        request = NotificationRequest(
            tenant_id=tenant_id,
            recipient=recipient,
            message=message,
            channel=CommunicationChannel.EMAIL,
            priority=CommunicationPriority.HIGH,
            template_id=template_id,
            idempotency_key=idempotency_key,
            variables={
                "purpose": "transactional",
                "event_id": event_id,
                "notification_type": purpose,
                "email_notification_id": email_notification_id,
                "resend_idempotency_replay_safe": (
                    os.getenv("PESAGUARD_EMAIL_DIAGNOSTIC_PROVIDER", "").strip().lower()
                    != "smtp"
                ),
                **metadata,
            },
            correlation_id=correlation_id,
        )
        notification = NotificationService(
            session,
            CentralizedTransactionalEmailProvider(),
        ).enqueue(request)
        try:
            from pesaguard.infrastructure.observability.metrics import (
                record_notification_reminder_metric,
            )
            record_notification_reminder_metric(
                "verification" if purpose == "email_verification_reminder"
                else "invitation",
                "scheduled",
            )
        except Exception:
            pass
        if purpose == "invitation_expiring":
            capability = session.query(CommunicationEmailDeliveryCapability).filter_by(
                tenant_id=tenant_id,
                related_invitation_id=related_invitation_id,
                event_id=event_id,
            ).with_for_update().one_or_none()
            if capability is not None:
                capability.notification_id = notification.id
        elif secret_values is not None:
            capability = create_delivery_capability(
                capability_id=f"email_cap_{secrets.token_hex(16)}",
                notification_id=notification.id,
                event_id=event_id,
                tenant_id=tenant_id,
                recipient=recipient,
                purpose=purpose,
                related_token_id=related_token_id,
                related_invitation_id=related_invitation_id,
                expires_at=expires_at,
                secret_values=secret_values,
            )
            session.add(capability)
        session.flush()
        return notification

    with session_factory() as session:
        if cleanup_expired_delivery_capabilities(session, now=instant):
            session.commit()
        accounts = (
            session.query(UserAccount)
            .filter(
                UserAccount.status.in_(("pending_verification", "active")),
                UserAccount.created_at <= instant - timedelta(hours=EMAIL_VERIFICATION_REMINDER_HOURS),
            )
            .order_by(UserAccount.created_at.asc(), UserAccount.id.asc())
            .limit(max(1, min(500, limit)))
            .with_for_update(skip_locked=True)
            .all()
        )
        for account in accounts:
            attributes = dict(account.attributes or {})
            if (
                attributes.get("email_verified") is True
                or attributes.get("email_verification_reminder_attempted_at")
                or not isinstance(account.email, str)
                or not account.email.strip()
            ):
                continue
            reminder_due = _as_utc(account.created_at) + timedelta(
                hours=EMAIL_VERIFICATION_REMINDER_HOURS
            )
            latest = (
                session.query(CommunicationOtpChallenge)
                .filter_by(
                    tenant_id=account.tenant_id,
                    recipient=account.email.strip().lower(),
                    purpose="email_verification",
                )
                .order_by(CommunicationOtpChallenge.created_at.desc())
                .first()
            )
            if latest is not None and _as_utc(latest.created_at) >= reminder_due:
                attributes["email_verification_reminder_attempted_at"] = instant.isoformat()
                account.attributes = attributes
                session.commit()
                continue
            try:
                challenge, code = issue_otp(
                    session,
                    tenant_id=account.tenant_id,
                    recipient=account.email.strip().lower(),
                    purpose="email_verification",
                    ttl_seconds=300,
                    context={"user_id": account.id, "source": "scheduled_verification_reminder"},
                    now=instant,
                )
            except OtpRateLimited:
                session.rollback()
                continue
            event_id = (
                f"user.email_verification_reminder:{account.tenant_id}:"
                f"{account.id}:{challenge.id}"
            )
            event_digest = hashlib.sha256(event_id.encode("utf-8")).hexdigest()
            idempotency_key = f"email-verification-reminder/{event_digest}"
            existing = session.query(CommunicationNotification).filter_by(
                tenant_id=account.tenant_id,
                idempotency_key=idempotency_key,
            ).one_or_none()
            if existing is None:
                audit_id = f"email_{secrets.token_hex(16)}"
                session.add(EmailNotification(
                    id=audit_id,
                    tenant_id=account.tenant_id,
                    recipient_email=account.email.strip().lower(),
                    report_type="email_verification_reminder",
                    subject="Complete your PesaGuard email verification",
                    status="pending",
                    content_hash=event_digest,
                    delivery_status="pending",
                    correlation_id=event_digest[:32],
                    created_at=instant,
                ))
                enqueue_reminder(
                    tenant_id=account.tenant_id,
                    recipient=account.email.strip().lower(),
                    template_id="email.secure.verification_reminder",
                    purpose="email_verification_reminder",
                    subject="Complete your PesaGuard email verification",
                    message="Your PesaGuard account is still waiting for email verification.",
                    event_id=event_id,
                    idempotency_key=idempotency_key,
                    metadata={"user_id": account.id, "challenge_id": challenge.id},
                    expires_at=challenge.expires_at,
                    related_token_id=challenge.id,
                    related_invitation_id=None,
                    secret_values={"code": code},
                    email_notification_id=audit_id,
                )
            attributes["email_verification_reminder_attempted_at"] = instant.isoformat()
            attributes["email_verification_reminder_event_id"] = event_id
            account.attributes = attributes
            session.commit()
            stats["verification_attempted"] += int(existing is None)

        expiring_invitations = (
            session.query(OrganizationInvitation)
            .filter(
                OrganizationInvitation.status == "pending",
                OrganizationInvitation.expires_at > instant,
                OrganizationInvitation.expires_at
                <= instant + timedelta(days=INVITATION_EXPIRING_REMINDER_DAYS),
            )
            .order_by(OrganizationInvitation.expires_at.asc(), OrganizationInvitation.id.asc())
            .limit(max(1, min(500, limit)))
            .with_for_update(skip_locked=True)
            .all()
        )
        for invitation in expiring_invitations:
            if invitation.expires_at is None or _as_utc(invitation.expires_at) <= instant:
                continue
            organization = session.query(Organization).filter_by(
                id=invitation.organization_id,
                tenant_id=invitation.tenant_id,
            ).one_or_none()
            if organization is None:
                continue
            inviter = session.query(UserAccount).filter_by(
                id=invitation.invited_by_user_id,
                tenant_id=invitation.tenant_id,
                status="active",
            ).one_or_none()
            inviter_attributes = inviter.attributes if inviter and isinstance(inviter.attributes, dict) else {}
            inviter_name = (
                str(inviter_attributes.get("display_name") or "").strip()
                or (inviter.username if inviter is not None else "Your workspace administrator")
            )
            invitee_email = str(invitation.email or "").strip().lower()
            if not invitee_email:
                continue

            expiry = _as_utc(invitation.expires_at)
            event_id = invitation_expiring_event_id(invitation)
            event_digest = hashlib.sha256(event_id.encode("utf-8")).hexdigest()
            legacy_event = hashlib.sha256(
                f"invitation-expiring:{invitation.tenant_id}:"
                f"{invitation.id}:{expiry.isoformat()}".encode("utf-8")
            ).hexdigest()
            legacy_content_hash = hashlib.sha256(
                f"{legacy_event}:{invitee_email}".encode("utf-8")
            ).hexdigest()
            existing_marker = session.query(EmailNotification.id).filter(
                EmailNotification.tenant_id == invitation.tenant_id,
                EmailNotification.report_type == "invitation_expiring",
                EmailNotification.content_hash.in_((event_digest, legacy_content_hash)),
            ).first()
            idempotency_key = f"invitation-expiring/{event_digest}"
            existing_notification = session.query(CommunicationNotification).filter_by(
                tenant_id=invitation.tenant_id,
                idempotency_key=idempotency_key,
            ).one_or_none()
            if existing_marker is not None or existing_notification is not None:
                session.rollback()
                continue

            invitation.last_sent_at = instant
            audit_id = f"email_{secrets.token_hex(16)}"
            session.add(EmailNotification(
                id=audit_id,
                tenant_id=invitation.tenant_id,
                recipient_email=invitee_email,
                report_type="invitation_expiring",
                subject=f"Reminder: your invitation to {organization.name} is expiring",
                status="pending",
                content_hash=event_digest,
                delivery_status="pending",
                correlation_id=event_digest[:32],
                created_at=instant,
            ))
            enqueue_reminder(
                tenant_id=invitation.tenant_id,
                recipient=invitee_email,
                template_id="email.secure.invitation_expiring",
                purpose="invitation_expiring",
                subject=f"Reminder: your invitation to {organization.name} is expiring",
                message=(
                    f"Your invitation to {organization.name} is expiring at "
                    f"{expiry.strftime('%Y-%m-%d %H:%M UTC')}."
                ),
                event_id=event_id,
                idempotency_key=idempotency_key,
                metadata={
                    "invitation_id": invitation.id,
                    "organization_id": invitation.organization_id,
                    "expires_at": expiry.isoformat(),
                    "organization_name": organization.name,
                    "inviter_name": inviter_name,
                    "role": invitation.role,
                },
                expires_at=expiry,
                related_token_id=None,
                related_invitation_id=invitation.id,
                secret_values=None,
                email_notification_id=audit_id,
            )
            session.commit()
            stats["invitation_attempted"] += 1
    return stats


def main() -> None:
    import logging as _logging
    from pesaguard.workers.reporting.reports import wake_report_artifact_worker
    from pesaguard.workers.scheduled.status_evidence import cycle_state, record_cycle

    _logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO").upper())
    database_url = required_env("DATABASE_URL")
    engine = create_database_engine(
        database_url,
        pool_size=3,
        max_overflow=3,
        connect_timeout=None,
        sqlite_pool_mode="sqlalchemy_default",
    )
    Base.metadata  # ensure model metadata is loaded before the worker starts
    session_factory = create_session_factory(engine)
    interval = max(5, int(os.getenv("PESAGUARD_WORKFLOW_SCHEDULER_INTERVAL_SECONDS", "30")))
    status_interval = max(30, int(os.getenv("PESAGUARD_STATUS_MONITOR_INTERVAL_SECONDS", "60")))
    last_status_check = 0.0
    logger.info("Workflow scheduler started; interval=%s seconds; status_monitor_interval=%s seconds", interval, status_interval)
    try:
        while True:
            due_stats = run_due_workflows(session_factory)
            run_stats = process_queued_reconciliation_runs(session_factory)
            report_stats = wake_report_artifact_worker(session_factory)
            sla_stats = queue_contact_sla_breach_notifications(session_factory)
            email_stats = queue_account_email_reminders(session_factory)
            invitation_expiry_stats = expire_pending_invitations(session_factory)
            mpesa_callback_stats = queue_pending_mpesa_callback_drain(session_factory)
            transaction_outbox_stats = queue_pending_transaction_outbox_drain(session_factory)
            now = time.monotonic()
            if now - last_status_check >= status_interval:
                run_public_status_monitor()
                last_status_check = time.monotonic()
            record_cycle(cycle_state(
                due_stats, run_stats, report_stats, sla_stats, email_stats,
                invitation_expiry_stats, mpesa_callback_stats, transaction_outbox_stats,
            ))
            logger.info(
                "Workflow scheduler cycle: schedules=%s reconciliation_runs=%s report_runs=%s contact_sla=%s account_emails=%s invitation_expiry=%s mpesa_callback_recovery=%s transaction_outbox_recovery=%s",
                due_stats,
                run_stats,
                report_stats,
                sla_stats,
                email_stats,
                invitation_expiry_stats,
                mpesa_callback_stats,
                transaction_outbox_stats,
            )
            time.sleep(interval)
    except KeyboardInterrupt:
        logger.info("Workflow scheduler stopping.")
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
