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
    logger.warning(
        "Unable to dynamically inspect tenants from store. "
        "Defaulting to ['default']."
    )
    return ["default"]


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
            "Failed to load required dependencies for report generation: %s",
            exc,
        )
        return {"status": "failed", "error": str(exc)}

    now = datetime.now(timezone.utc)
    if report_type == "daily":
        period_end = now.replace(hour=0, minute=0, second=0, microsecond=0)
        period_start = period_end - timedelta(days=1)
    elif report_type == "weekly":
        period_end = now.replace(hour=0, minute=0, second=0, microsecond=0)
        period_start = period_end - timedelta(days=7)
    else:
        return {"status": "failed", "error": f"invalid_report_type: {report_type}"}

    store = TenantSettingsStore()
    if tenant_id:
        tenants = [tenant_id]
    else:
        try:
            tenants = _list_tenant_ids(store)
        except Exception:
            logger.exception("Failed determining tenant list for report generation.")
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
        except Exception:
            logger.exception(
                "Failed generating %s report for tenant_id=%s",
                report_type,
                tenant,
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
