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
import logging
import os
import time
import requests
from calendar import monthrange
from datetime import datetime, timedelta, timezone
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlalchemy import and_, create_engine, func
from sqlalchemy.orm import sessionmaker

from environment import required_env
from models import (
    Base,
    Discrepancy,
    Organization,
    ProcessedTransaction,
    ReconciliationMatch,
    PublicContactEnquiry,
    Transaction,
    UserAccount,
)
from pesaguard_backend_pipeline.communications.mailer import (
    ReconciliationDigestEmail,
    dispatch_email_template,
)
from public_contact import (
    CONTACT_ADMIN_URL,
    EMAIL_PATTERN,
    configured_contact_recipient,
)
from sqlalchemy import and_, create_engine, func
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import sessionmaker
from workflow_models import TenantWorkflowRecord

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
from pesaguard_backend_pipeline.communications.models import CommunicationNotification
from pesaguard_backend_pipeline.communications.providers.factory import (
    build_default_provider_for_channel,
)

logger = logging.getLogger("pesaguard.workflow_scheduler")
CADENCES = {"hourly", "daily", "weekly", "monthly"}
MAX_BATCH = max(1, min(500, int(os.getenv("PESAGUARD_WORKFLOW_SCHEDULER_BATCH", "100"))))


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
    if cadence not in CADENCES:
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
                for status in ("PARTIAL", "MISMATCH", "DUPLICATE", "EXCEPTION")
            ),
        }
    raise ValueError("Unsupported report type.")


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
            digest_email: ReconciliationDigestEmail | None = None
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
                    due_at = _next_run(schedule.created_at, cadence, timezone_name)
                if due_at > instant:
                    stats["skipped"] += 1
                    continue
                scheduled_for = due_at.isoformat()
                digest = hashlib.sha256(f"{schedule.tenant_id}:{schedule.id}:{scheduled_for}".encode("utf-8")).hexdigest()[:32]
                run_id = "wfr_" + digest
                existing = session.get(TenantWorkflowRecord, run_id)
                if existing is None and schedule.domain == "scheduled_reconciliation":
                    session.add(TenantWorkflowRecord(
                        id=run_id,
                        tenant_id=schedule.tenant_id,
                        domain="reconciliation_run",
                        status="queued",
                        title=(schedule.title + " — scheduled run")[:200],
                        description="Queued by the scheduler; completion requires the reconciliation worker.",
                        payload={
                            "schedule_id": schedule.id,
                            "scheduled_for": scheduled_for,
                            "cadence": cadence,
                            "execution_status": "queued_for_reconciliation_worker",
                        },
                        created_by="workflow_scheduler",
                        updated_by="workflow_scheduler",
                    ))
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
                    digest_opted_in = (
                        isinstance(schedule_config, dict)
                        and schedule_config.get("email_digest") is True
                        and report_type == "reconciliation_summary"
                    )
                    if digest_opted_in:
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
                        recipient = (
                            str(recipient_account.email or "").strip().lower()
                            if recipient_account else ""
                        )
                        if (
                            recipient
                            and recipient_attributes.get("email_verified", False)
                            and organization is not None
                        ):
                            local_period = due_at.astimezone(ZoneInfo("Africa/Nairobi")).date().isoformat()
                            digest_email = {
                                "template": "reconciliation_digest",
                                "to": recipient,
                                "tenant_id": schedule.tenant_id,
                                "event_id": run_id,
                                "workspace_name": organization.name,
                                "period_label": local_period,
                                "matched_count": result["matched_count"],
                                "unmatched_count": result["unmatched_count"],
                                "exception_count": result["exception_count"],
                                "dashboard_url": "https://app.pesaguard.co.ke/workspace",
                            }
                            report_run_payload["email_digest"] = {"status": "pending"}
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
                next_run_at = _next_run(instant, cadence, timezone_name).isoformat()
                if schedule.domain == "scheduled_reconciliation":
                    payload["next_run_at"] = next_run_at
                else:
                    config = dict(payload.get("schedule") or {})
                    config["next_run_at"] = next_run_at
                    payload["schedule"] = config
                schedule.payload = payload
                schedule.version += 1
                schedule.updated_at = instant
                schedule.updated_by = "workflow_scheduler"
                _audit(session, record=schedule, action="configuration.updated", scheduled_for=scheduled_for, run_id=run_id)
                session.commit()
                if digest_email is not None:
                    email_result = dispatch_email_template(digest_email)
                    report_run = session.query(TenantWorkflowRecord).filter_by(
                        id=run_id,
                        tenant_id=schedule.tenant_id,
                        domain="report_run",
                    ).with_for_update().first()
                    if report_run is not None:
                        report_payload = dict(report_run.payload or {})
                        email_state = dict(report_payload.get("email_digest") or {})
                        email_state.update({
                            "status": "accepted" if email_result.ok else "failed",
                            "updated_at": instant.isoformat(),
                            "error_code": None if email_result.ok else (
                                email_result.error_code or "EMAIL_DELIVERY_FAILED"
                            ),
                        })
                        report_payload["email_digest"] = email_state
                        report_run.payload = report_payload
                        session.commit()
                    if not email_result.ok:
                        logger.warning(
                            "Reconciliation digest email was not accepted (run_id=%s, error_code=%s).",
                            run_id,
                            email_result.error_code or "EMAIL_DELIVERY_FAILED",
                        )
                stats["dispatched"] += 1
            except Exception:
                session.rollback()
                stats["failed"] += 1
                logger.exception("Scheduled workflow dispatch failed; schedule will be retried.")
        return stats
    finally:
        session.close()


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


def _pending_processed_query(session, tenant_id: str, payload: dict[str, Any]):
    query = session.query(ProcessedTransaction).filter(
        ProcessedTransaction.tenant_id == tenant_id,
        ProcessedTransaction.reconciliation_status == "pending",
        ProcessedTransaction.status.in_(["received", "validated", "stored"]),
    )
    provider_account_id = payload.get("provider_account_id")
    if provider_account_id:
        query = query.filter(ProcessedTransaction.provider_account_id == provider_account_id)
    for field_name, operator in (("start_at", ">="), ("end_at", "<=")):
        raw_value = payload.get(field_name)
        if raw_value is None:
            continue
        parsed = _parse_datetime(raw_value)
        if parsed is None:
            raise ValueError(f"{field_name} is not a valid timezone-aware timestamp")
        if operator == ">=":
            query = query.filter(ProcessedTransaction.received_at >= parsed)
        else:
            query = query.filter(ProcessedTransaction.received_at <= parsed)
    return query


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

            payload["execution_status"] = "running"
            payload["started_at"] = payload.get("started_at") or instant.isoformat()
            payload["lease_expires_at"] = (instant + timedelta(minutes=5)).isoformat()
            run.status = "running"
            run.payload = payload
            run.updated_at = instant
            run.updated_by = "workflow_scheduler"
            run.version += 1
            _audit_run_transition(session, run, "reconciliation_run.started", instant, dict(payload.get("progress") or {}))
            session.commit()
            stats["claimed"] += 1

            tenant_id = run.tenant_id
            run_payload = dict(payload)
            try:
                pending_query = _pending_processed_query(session, tenant_id, run_payload)
                pending_count = pending_query.count()
                if pending_count == 0:
                    final_payload = dict(run_payload)
                    final_payload.update({
                        "execution_status": "completed",
                        "completed_at": instant.isoformat(),
                        "lease_expires_at": None,
                        "progress": {
                            **dict(final_payload.get("progress") or {}),
                            "pending_remaining": 0,
                            "last_batch_attempted": 0,
                        },
                    })
                    run.status = "completed"
                    run.payload = final_payload
                    run.updated_at = instant
                    run.updated_by = "workflow_scheduler"
                    run.version += 1
                    _audit_run_transition(session, run, "reconciliation_run.completed", instant, final_payload["progress"])
                    session.commit()
                    stats["completed"] += 1
                    continue

                joined_query = session.query(ProcessedTransaction, Transaction).join(
                    Transaction,
                    and_(
                        Transaction.tenant_id == ProcessedTransaction.tenant_id,
                        Transaction.provider_account_id == ProcessedTransaction.provider_account_id,
                        Transaction.trans_id == ProcessedTransaction.daraja_trans_id,
                    ),
                ).filter(
                    ProcessedTransaction.tenant_id == tenant_id,
                    ProcessedTransaction.reconciliation_status == "pending",
                    ProcessedTransaction.status.in_(["received", "validated", "stored"]),
                )
                if run_payload.get("provider_account_id"):
                    joined_query = joined_query.filter(
                        ProcessedTransaction.provider_account_id == run_payload["provider_account_id"]
                    )
                start_at = _parse_datetime(run_payload.get("start_at")) if run_payload.get("start_at") else None
                end_at = _parse_datetime(run_payload.get("end_at")) if run_payload.get("end_at") else None
                if start_at:
                    joined_query = joined_query.filter(ProcessedTransaction.received_at >= start_at)
                if end_at:
                    joined_query = joined_query.filter(ProcessedTransaction.received_at <= end_at)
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
                max_transactions = max(1, min(5000, int(run_payload.get("max_transactions", 5000))))
                remaining_cap = max_transactions - attempted_before
                if remaining_cap <= 0:
                    raise RuntimeError("max_transactions_reached")
                rows = joined_query.order_by(
                    ProcessedTransaction.received_at.asc(),
                    ProcessedTransaction.id.asc(),
                ).limit(min(batch_size, remaining_cap)).all()
                attempted_this_batch = 0
                transaction_failed = False
                for processed_record, transaction in rows:
                    event = dict(transaction.raw_payload or {})
                    if not event.get("TransID") and not event.get("trans_id"):
                        event["TransID"] = processed_record.daraja_trans_id
                    event["tenant_id"] = tenant_id
                    if not event.get("provider_account_id"):
                        event["provider_account_id"] = processed_record.provider_account_id
                    if not reconciliation_job._process_message_unbounded(
                        event,
                        consumer=None,
                        producer=None,
                        connector_registry=registry,
                        reconciliation_run_id=run.id,
                    ):
                        transaction_failed = True
                        break
                    attempted_this_batch += 1
                    stats["transactions_attempted"] += 1

                session.expire_all()
                run = session.get(TenantWorkflowRecord, run_id)
                if run is None:
                    stats["failed"] += 1
                    continue
                current_payload = dict(run.payload or {})
                progress = dict(current_payload.get("progress") or {})
                attempted_total = int(progress.get("transactions_attempted", 0)) + attempted_this_batch
                pending_after = _pending_processed_query(session, tenant_id, run_payload).count()
                progress.update({
                    "transactions_attempted": attempted_total,
                    "last_batch_attempted": attempted_this_batch,
                    "pending_remaining": pending_after,
                    "last_batch_at": instant.isoformat(),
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
                _audit_run_transition(session, run, action, instant, progress)
                session.commit()
            except Exception as exc:
                session.rollback()
                stats["failed"] += 1
                logger.exception("Scheduled reconciliation run failed run_id=%s error_type=%s", run_id, type(exc).__name__)
                failed_run = session.query(TenantWorkflowRecord).filter_by(
                    id=run_id, domain="reconciliation_run"
                ).with_for_update(skip_locked=True).first()
                if failed_run is not None:
                    failed_payload = dict(failed_run.payload or {})
                    failed_payload.update({
                        "execution_status": "failed",
                        "failure_reason": str(exc)[:100],
                        "completed_at": instant.isoformat(),
                        "lease_expires_at": None,
                    })
                    failed_run.status = "failed"
                    failed_run.payload = failed_payload
                    failed_run.updated_at = instant
                    failed_run.updated_by = "workflow_scheduler"
                    failed_run.version += 1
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
                    and "platform-admin" in set(assigned.roles or [])
                    and "manage:all_tenants" in set(assigned.permissions or [])
                    and isinstance(assigned.email, str)
                    and EMAIL_PATTERN.fullmatch(assigned.email)
                ):
                    recipient = assigned.email
            if not recipient or not EMAIL_PATTERN.fullmatch(recipient):
                stats["unconfigured"] += 1
                continue

            dashboard_url = html.escape(CONTACT_ADMIN_URL, quote=True)
            reference = html.escape(enquiry.reference_number)
            enquiry_label = html.escape(enquiry.enquiry_type.title())
            priority = html.escape(enquiry.priority)
            due_label = html.escape(due_at.isoformat())
            subject = f"PesaGuard response SLA exceeded: {enquiry.reference_number}"
            message = (
                f"The first-response target has been exceeded for {enquiry.enquiry_type} "
                f"enquiry {enquiry.reference_number}.\n"
                f"Priority: {enquiry.priority}\nDue: {due_at.isoformat()}\n"
                f"Open the contact inbox: {CONTACT_ADMIN_URL}"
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


def main() -> None:
    import logging as _logging

    _logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO").upper())
    database_url = required_env("DATABASE_URL")
    engine = create_engine(database_url, pool_pre_ping=True, pool_size=3, max_overflow=3)
    Base.metadata  # ensure model metadata is loaded before the worker starts
    session_factory = sessionmaker(bind=engine, expire_on_commit=False)
    interval = max(5, int(os.getenv("PESAGUARD_WORKFLOW_SCHEDULER_INTERVAL_SECONDS", "30")))
    status_interval = max(30, int(os.getenv("PESAGUARD_STATUS_MONITOR_INTERVAL_SECONDS", "60")))
    last_status_check = 0.0
    logger.info("Workflow scheduler started; interval=%s seconds; status_monitor_interval=%s seconds", interval, status_interval)
    try:
        while True:
            due_stats = run_due_workflows(session_factory)
            run_stats = process_queued_reconciliation_runs(session_factory)
            sla_stats = queue_contact_sla_breach_notifications(session_factory)
            from status_progress import report_progress
            report_progress("workflow-scheduler", "degraded" if any(s.get("failed", 0) for s in (due_stats, run_stats, sla_stats)) else "operational")
            now = time.monotonic()
            if now - last_status_check >= status_interval:
                run_public_status_monitor()
                last_status_check = time.monotonic()
            logger.info(
                "Workflow scheduler cycle: schedules=%s reconciliation_runs=%s contact_sla=%s",
                due_stats,
                run_stats,
                sla_stats,
            )
            time.sleep(interval)
    except KeyboardInterrupt:
        logger.info("Workflow scheduler stopping.")
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
