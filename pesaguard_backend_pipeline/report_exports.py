"""Private report artifact generation and short-lived download links."""

from __future__ import annotations

import csv
import re
import tempfile
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Any, Iterable, Sequence

from export_routes import sanitize_csv_cell
from r2_storage import R2ObjectStore

MAX_REPORT_EXPORT_ROWS = 5000
MAX_REPORT_EXPORT_BYTES = 20 * 1024 * 1024
REPORT_ARTIFACT_TTL = timedelta(days=7)
DOWNLOAD_URL_TTL_SECONDS = 300


class ReportExportError(RuntimeError):
    """Raised when a complete private report artifact cannot be generated."""


class ReportRowLimitError(ReportExportError):
    """The requested dataset exceeds the bounded export size."""


def _safe_key_segment(value: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", value.strip())[:128]
    if not safe:
        raise ReportExportError("Report storage scope is invalid.")
    return safe


def report_artifact_key(tenant_id: str, organization_id: str | None, run_id: str) -> str:
    scope = [_safe_key_segment(tenant_id)]
    if organization_id:
        scope.append(_safe_key_segment(organization_id))
    return f"reports/{'/'.join(scope)}/{_safe_key_segment(run_id)}.csv"


def create_report_artifact(
    *,
    tenant_id: str,
    organization_id: str | None,
    run_id: str,
    fieldnames: Sequence[str],
    rows: Iterable[dict[str, Any]],
    now: datetime | None = None,
) -> dict[str, Any]:
    """Store a bounded, formula-safe CSV artifact in private R2 storage."""
    row_list = list(rows)
    if len(row_list) > MAX_REPORT_EXPORT_ROWS:
        raise ReportRowLimitError("The report exceeds the maximum export row limit.")

    timestamp = now or datetime.now(timezone.utc)
    expires_at = timestamp + REPORT_ARTIFACT_TTL
    object_key = report_artifact_key(tenant_id, organization_id, run_id)

    try:
        with tempfile.SpooledTemporaryFile(
            max_size=1024 * 1024, mode="w+b"
        ) as content:
            import io

            text = io.TextIOWrapper(content, encoding="utf-8", newline="")
            writer = csv.DictWriter(text, fieldnames=fieldnames, extrasaction="ignore")
            writer.writeheader()
            for row in row_list:
                writer.writerow({
                    key: sanitize_csv_cell(row.get(key))
                    for key in fieldnames
                })
                text.flush()
                if content.tell() > MAX_REPORT_EXPORT_BYTES:
                    raise ReportRowLimitError("The report exceeds the maximum export size.")
            text.flush()
            content.seek(0)
            R2ObjectStore().put_stream(object_key, content, "text/csv; charset=utf-8")
    except ReportExportError:
        raise
    except Exception as exc:
        raise ReportExportError("Private report storage is unavailable.") from exc

    return {
        "object_key": object_key,
        "expires_at": expires_at.isoformat(),
        "generated_at": timestamp.isoformat(),
        "row_count": len(row_list),
        "format": "csv",
    }


def create_download_url(object_key: str, *, expires_in: int = DOWNLOAD_URL_TTL_SECONDS) -> str:
    """Issue a short-lived URL for an authenticated report-run artifact."""
    try:
        return R2ObjectStore().presign_get(
            object_key,
            expires_in=expires_in,
        )
    except Exception as exc:
        raise ReportExportError("The report download is temporarily unavailable.") from exc


def expire_report_artifacts(session_factory, *, now: datetime | None = None) -> dict[str, int]:
    """Disable expired report links and retry deleting their private objects."""
    from action_audit import ActionAuditRecord, persist_audit_event
    from workflow_models import TenantWorkflowRecord

    timestamp = now or datetime.now(timezone.utc)
    stats = {"expired": 0, "deleted": 0, "delete_failed": 0}
    last_id = ""
    while True:
        with session_factory() as session:
            records = (
                session.query(TenantWorkflowRecord)
                .filter(
                    TenantWorkflowRecord.domain == "report_run",
                    TenantWorkflowRecord.status.in_(("completed", "expired", "failed")),
                    TenantWorkflowRecord.id > last_id,
                )
                .order_by(TenantWorkflowRecord.id.asc())
                .limit(250)
                .with_for_update(skip_locked=True)
                .all()
            )
            if not records:
                break
            last_id = records[-1].id
            for record in records:
                payload = dict(record.payload or {})
                artifact = payload.get("artifact")
                if not isinstance(artifact, dict):
                    continue
                try:
                    expires_at = datetime.fromisoformat(
                        artifact["expires_at"].replace("Z", "+00:00")
                    )
                except (KeyError, AttributeError, ValueError):
                    continue
                if expires_at > timestamp:
                    continue
                if record.status == "completed":
                    record.status = "expired"
                    artifact["status"] = "expired"
                    payload["artifact"] = artifact
                    record.payload = payload
                    record.updated_at = timestamp
                    record.updated_by = "system:report-expiry"
                    audit = ActionAuditRecord(
                        tenant_id=record.tenant_id,
                        actor="system:report-expiry",
                        actor_id="system:report-expiry",
                        actor_type="system",
                        action="report.expired",
                        category="operations",
                        outcome="success",
                        resource_type="report_run",
                        resource_id=record.id,
                        idempotency_key=f"report-expired:{record.id}",
                        details={
                            "previous_status": "completed",
                            "new_status": "expired",
                            "artifact_expires_at": expires_at.isoformat(),
                        },
                    )
                    persist_audit_event(session, audit, event_type="workflow.report.expired")
                    stats["expired"] += 1
                object_key = payload.get("artifact_object_key")
                if object_key:
                    try:
                        R2ObjectStore().delete(object_key)
                        payload.pop("artifact_object_key", None)
                        payload["artifact"] = {
                            **artifact,
                            "deleted_at": timestamp.isoformat(),
                        }
                        record.payload = payload
                        stats["deleted"] += 1
                    except Exception:
                        stats["delete_failed"] += 1
            session.commit()
    return stats


def _report_rows(session, record):
    from models import Discrepancy, Transaction

    payload = record.payload
    report_type = payload["report_type"]
    filters = payload["filters"]
    period_start = datetime.fromisoformat(payload["period_start"])
    period_end = datetime.fromisoformat(payload["period_end"])

    transactions = []
    if report_type in {"transactions", "reconciliation_summary"}:
        query = session.query(Transaction).filter(
            Transaction.tenant_id == record.tenant_id,
            Transaction.created_at >= period_start,
            Transaction.created_at < period_end,
        )
        if record.organization_id:
            query = query.filter(Transaction.organization_id == record.organization_id)
        if filters.get("status"):
            query = query.filter(Transaction.status == filters["status"])
        transactions = query.order_by(Transaction.created_at, Transaction.id).limit(MAX_REPORT_EXPORT_ROWS + 1).all()

    discrepancies = []
    if report_type in {"discrepancies", "reconciliation_summary"}:
        query = session.query(Discrepancy).filter(
            Discrepancy.tenant_id == record.tenant_id,
            Discrepancy.detected_at >= period_start,
            Discrepancy.detected_at < period_end,
        )
        if record.organization_id:
            transaction_ids = session.query(Transaction.id).filter_by(
                tenant_id=record.tenant_id, organization_id=record.organization_id,
            )
            query = query.filter(Discrepancy.source_transaction_id.in_(transaction_ids))
        if filters.get("status"):
            query = query.filter(Discrepancy.status == filters["status"])
        if filters.get("severity"):
            query = query.filter(Discrepancy.severity == filters["severity"])
        if "resolved" in filters:
            query = query.filter(Discrepancy.resolved.is_(filters["resolved"]))
        discrepancies = query.order_by(Discrepancy.detected_at, Discrepancy.id).limit(MAX_REPORT_EXPORT_ROWS + 1).all()

    if len(transactions) > MAX_REPORT_EXPORT_ROWS or len(discrepancies) > MAX_REPORT_EXPORT_ROWS:
        raise ReportRowLimitError("The requested report exceeds the maximum row limit.")
    if report_type == "transactions":
        totals: dict[str, Decimal] = {}
        for transaction in transactions:
            totals[transaction.currency] = (
                totals.get(transaction.currency, Decimal("0"))
                + Decimal(transaction.trans_amount)
            )
        result = {
            "report_type": report_type,
            "row_count": len(transactions),
            "recorded_amount_by_currency": {
                currency: str(amount) for currency, amount in sorted(totals.items())
            },
        }
        fieldnames = [
            "transaction_id", "provider_transaction_id", "trans_id",
            "trans_time", "amount", "currency", "status",
            "organization_id", "created_at",
        ]
        rows = [{
            "transaction_id": item.id,
            "provider_transaction_id": item.provider_transaction_id,
            "trans_id": item.trans_id,
            "trans_time": item.trans_time,
            "amount": str(item.trans_amount),
            "currency": item.currency,
            "status": item.status,
            "organization_id": item.organization_id,
            "created_at": item.created_at.isoformat() if item.created_at else "",
        } for item in transactions]
    elif report_type == "discrepancies":
        result = {
            "report_type": report_type,
            "row_count": len(discrepancies),
            "open_count": sum(not item.resolved for item in discrepancies),
        }
        fieldnames = [
            "id", "trans_id", "anomaly_type", "status",
            "severity", "resolved", "detected_at",
        ]
        rows = [{
            "id": item.id,
            "trans_id": item.trans_id,
            "anomaly_type": item.anomaly_type,
            "status": item.status,
            "severity": item.severity,
            "resolved": str(bool(item.resolved)).lower(),
            "detected_at": item.detected_at.isoformat() if item.detected_at else "",
        } for item in discrepancies]
    else:
        result = {
            "report_type": report_type,
            "transaction_count": len(transactions),
            "discrepancy_count": len(discrepancies),
        }
        fieldnames = ["metric", "value", "period_start", "period_end"]
        rows = [
            {
                "metric": "transaction_count",
                "value": len(transactions),
                "period_start": period_start.isoformat(),
                "period_end": period_end.isoformat(),
            },
            {
                "metric": "discrepancy_count",
                "value": len(discrepancies),
                "period_start": period_start.isoformat(),
                "period_end": period_end.isoformat(),
            },
        ]

    return result, fieldnames, rows


def process_queued_report_runs(session_factory, *, limit: int = 2) -> dict[str, int]:
    """Generate private artifacts from the durable queue under a per-run lock."""
    from action_audit import ActionAuditRecord, persist_audit_event
    from models import Organization
    from workflow_models import TenantWorkflowRecord

    stats = {"completed": 0, "retried": 0, "failed": 0}
    attempted = set()
    for _ in range(max(1, min(limit, 10))):
        with session_factory() as session:
            record = session.query(TenantWorkflowRecord).filter_by(
                domain="report_run", status="queued",
            ).filter(
                TenantWorkflowRecord.payload["execution_mode"].as_string() == "queued_csv",
                TenantWorkflowRecord.id.not_in(attempted),
            ).order_by(
                TenantWorkflowRecord.updated_at, TenantWorkflowRecord.id,
            ).with_for_update(skip_locked=True).first()
            if record is None:
                break
            attempted.add(record.id)

            payload = dict(record.payload)
            now = datetime.now(timezone.utc)
            report_status = "completed"
            failure_code = None
            try:
                organization = session.query(Organization.id).filter_by(
                    tenant_id=record.tenant_id, id=record.organization_id, status="active",
                ).first()
                if organization is None:
                    raise ValueError("report_organization_inactive")
                result, fields, rows = _report_rows(session, record)
                artifact = create_report_artifact(
                    tenant_id=record.tenant_id, organization_id=record.organization_id,
                    run_id=record.id, fieldnames=fields, rows=rows,
                )
                payload["artifact_object_key"] = artifact.pop("object_key")
                payload["artifact"] = {**artifact, "status": "available"}
                payload["result"] = result
                payload["executed_at"] = artifact["generated_at"]
                payload.pop("failure_code", None)
            except ReportRowLimitError:
                report_status, failure_code = "failed", "report_row_limit_exceeded"
            except ValueError:
                report_status, failure_code = "failed", "invalid_report_scope_or_parameters"
            except ReportExportError:
                attempts = int(payload.get("attempts", 0)) + 1
                payload["attempts"] = attempts
                report_status = "failed" if attempts >= 3 else "queued"
                failure_code = "report_storage_unavailable"

            if failure_code:
                payload["failure_code"] = failure_code
            if report_status == "failed":
                # The store can accept an upload before returning an error.
                # The expiry worker retries deletion using the persisted key.
                payload["artifact"] = {"status": "failed", "expires_at": now.isoformat()}
            record.payload = payload
            record.status = report_status
            record.updated_at = now
            record.updated_by = "system:report-worker"
            record.version += 1
            if report_status != "queued":
                action = "report.generated" if report_status == "completed" else "report.failed"
                audit = ActionAuditRecord(
                    tenant_id=record.tenant_id, actor="report-worker", actor_id="report-worker",
                    actor_type="system", action=action, category="operations",
                    outcome="success" if report_status == "completed" else "failure",
                    resource_type="report_run", resource_id=record.id,
                    idempotency_key=f"{action}:{record.id}",
                    details={
                        "report_type": payload["report_type"],
                        "period_start": payload["period_start"],
                        "period_end": payload["period_end"],
                        "filters": payload["filters"],
                        **({"failure_code": failure_code} if failure_code else {
                            "row_count": payload["artifact"]["row_count"],
                            "artifact_expires_at": payload["artifact"]["expires_at"],
                        }),
                    },
                )
                persist_audit_event(session, audit, event_type=f"workflow.{action}")
            session.commit()
            stats["retried" if report_status == "queued" else report_status] += 1
    return stats
