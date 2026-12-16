"""Tenant-isolated report generation worker."""

from __future__ import annotations

import logging
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List

logger = logging.getLogger("pesaguard.reporting.worker")


def _list_tenant_ids(store: Any) -> List[str]:
    """Safely discover active tenant IDs from the tenant settings store."""
    if hasattr(store, "list_tenant_ids") and callable(store.list_tenant_ids):
        return list(store.list_tenant_ids())
    if hasattr(store, "get_all_tenants") and callable(store.get_all_tenants):
        return list(store.get_all_tenants().keys())
    if hasattr(store, "_data") and isinstance(store._data, dict):
        logger.warning(
            "TenantSettingsStore lacks list_tenant_ids(); "
            "falling back to internal _data structure."
        )
        return list(store._data.keys())
    raise RuntimeError("tenant_scope_unavailable")


def generate_reports(
    report_type: str = "daily",
    tenant_id: str | None = None,
) -> Dict[str, Any]:
    """Generate tenant-isolated daily or weekly reconciliation reports."""
    try:
        from pesaguard_backend_pipeline.models import Discrepancy, Report
        from tenant_settings import TenantSettingsStore
    except Exception as exc:
        logger.error(
            "Failed to load report generation dependencies (error_type=%s).",
            type(exc).__name__,
        )
        return {"status": "failed", "error": "report_dependencies_unavailable"}

    now = datetime.now(timezone.utc)
    if report_type == "daily":
        period_end = now.replace(hour=0, minute=0, second=0, microsecond=0)
        period_start = period_end - timedelta(days=1)
    elif report_type == "weekly":
        period_end = now.replace(hour=0, minute=0, second=0, microsecond=0)
        period_start = period_end - timedelta(days=7)
    else:
        return {"status": "failed", "error": "invalid_report_type"}

    store = TenantSettingsStore()
    if tenant_id:
        tenants = [tenant_id]
    else:
        try:
            tenants = _list_tenant_ids(store)
        except Exception as exc:
            logger.error(
                "Failed determining report tenant scope (error_type=%s).",
                type(exc).__name__,
            )
            return {"status": "failed", "error": "could_not_determine_tenant_list"}

    from pesaguard.workers.rq_tasks import TaskSessionLocal

    created_count = 0
    failed_tenants: List[str] = []
    for tenant in tenants:
        session = TaskSessionLocal()
        try:
            discrepancy_count = (
                session.query(Discrepancy)
                .filter(Discrepancy.tenant_id == tenant)
                .filter(Discrepancy.detected_at >= period_start)
                .filter(Discrepancy.detected_at < period_end)
                .count()
            )
            report = Report(
                id=f"rpt_{int(datetime.now(timezone.utc).timestamp())}_{uuid.uuid4().hex[:6]}",
                tenant_id=tenant,
                report_type=report_type,
                period_start=period_start,
                period_end=period_end,
                content={
                    "discrepancy_count": discrepancy_count,
                    "generated_at": now.isoformat(),
                    "period_days": 1 if report_type == "daily" else 7,
                },
                status="generated",
                created_at=now,
            )
            session.add(report)
            session.commit()
            created_count += 1
            logger.info(
                "Successfully generated %s report for tenant_id=%s",
                report_type,
                tenant,
            )
        except Exception as exc:
            logger.error(
                "Failed generating report (report_type=%s, tenant_id=%s, error_type=%s).",
                report_type,
                tenant,
                type(exc).__name__,
            )
            session.rollback()
            failed_tenants.append(tenant)
        finally:
            session.close()

    return {
        "status": "ok" if not failed_tenants else "partial_failure",
        "report_type": report_type,
        "created_reports": created_count,
        "failed_tenants": failed_tenants,
        "period_start": period_start.isoformat(),
        "period_end": period_end.isoformat(),
    }


def drain_report_artifacts() -> dict[str, dict[str, int]]:
    """Process durable requests and retention work on the R2-enabled RQ worker."""
    from pesaguard_backend_pipeline.report_exports import (
        expire_report_artifacts,
        process_queued_report_runs,
    )
    from pesaguard.workers.rq_tasks import TaskSessionLocal

    return {
        "reports": process_queued_report_runs(TaskSessionLocal),
        "retention": expire_report_artifacts(TaskSessionLocal),
    }


def wake_report_artifact_worker(session_factory, *, now=None) -> dict[str, str]:
    """Requeue due report work when delivery to Redis was interrupted."""
    from sqlalchemy import and_, or_

    from pesaguard_backend_pipeline.workflow_models import TenantWorkflowRecord

    instant = now or datetime.now(timezone.utc)
    payload = TenantWorkflowRecord.payload
    with session_factory() as session:
        eligible = session.query(TenantWorkflowRecord.id).filter(
            TenantWorkflowRecord.domain == "report_run",
            or_(
                and_(
                    TenantWorkflowRecord.status == "queued",
                    payload["execution_mode"].as_string() == "queued_csv",
                ),
                and_(
                    TenantWorkflowRecord.status.in_(("completed", "expired", "failed")),
                    payload["artifact_object_key"].as_string().is_not(None),
                    payload["artifact"]["expires_at"].as_string() <= instant.isoformat(),
                ),
            ),
        ).first()
    if eligible is None:
        return {"status": "idle"}

    try:
        from rq import Queue

        from pesaguard.infrastructure.cache.redis import create_redis_client
        from pesaguard.workers.rq_tasks import REDIS_URL, RQ_QUEUE_NAME

        job_id = "report-artifact-drain"
        queue = Queue(name=RQ_QUEUE_NAME, connection=create_redis_client(REDIS_URL))
        existing = queue.fetch_job(job_id)
        if existing is not None:
            status = existing.get_status(refresh=True)
            if getattr(status, "value", status) in {"queued", "started", "deferred", "scheduled"}:
                return {"status": "queued"}
            existing.delete(remove_from_queue=True)
        queue.enqueue(
            drain_report_artifacts,
            job_id=job_id, job_timeout=180, result_ttl=0, failure_ttl=60,
        )
        return {"status": "queued"}
    except Exception as exc:
        logger.warning("Report artifact work could not be queued (error_type=%s).", type(exc).__name__)
        return {"status": "deferred"}
