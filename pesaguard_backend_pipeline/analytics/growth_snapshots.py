"""Tenant-scoped growth inputs built from authoritative operational records."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import func
from sqlalchemy.orm import Session

from ..models import ReconciliationMatch, TenantRecord, Transaction, UserIdentity

_RESOLVED_MATCH_STATUSES = (
    "MATCHED",
    "UNMATCHED",
    "PARTIAL",
    "MISMATCH",
    "DUPLICATE",
    "EXCEPTION",
)


def _as_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None or value.utcoffset() is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def build_tenant_growth_snapshot(
    session: Session,
    *,
    tenant_id: str,
    as_of: datetime,
) -> tuple[dict[str, Any], str | None]:
    """Build a workspace-level snapshot without inferring unavailable features.

    The tenant is the workspace boundary because the operational transaction
    and reconciliation records are tenant-scoped rather than organization-
    scoped. Only a verified, active owner identity is eligible as a recipient.
    """
    if not isinstance(tenant_id, str) or not tenant_id.strip():
        raise ValueError("tenant_id is required")
    if as_of.tzinfo is None or as_of.utcoffset() is None:
        raise ValueError("as_of must be timezone-aware")
    current = as_of.astimezone(timezone.utc)
    tenant = session.query(TenantRecord).filter_by(
        tenant_id=tenant_id,
        status="active",
    ).one_or_none()
    if tenant is None:
        raise LookupError("active tenant record was not found")

    snapshot: dict[str, Any] = {
        "tenant_id": tenant_id,
        "workspace_id": tenant_id,
        "workspace_created_at": _as_utc(tenant.created_at),
        "events": [],
    }
    owner = None
    if tenant.owner_user_id:
        owner = session.query(UserIdentity).filter_by(
            tenant_id=tenant_id,
            user_id=tenant.owner_user_id,
            status="ACTIVE",
            email_verified=True,
        ).one_or_none()
    recipient = (
        owner.email.strip()
        if owner is not None and isinstance(owner.email, str) and owner.email.strip()
        else None
    )
    if owner is not None and _as_utc(owner.created_at) <= current:
        snapshot["events"].append({
            "type": "USER_REGISTERED",
            "id": owner.user_id,
            "occurred_at": _as_utc(owner.created_at),
        })

    latest_activity = session.query(func.max(UserIdentity.last_activity_at)).filter(
        UserIdentity.tenant_id == tenant_id,
        UserIdentity.status == "ACTIVE",
        UserIdentity.last_activity_at <= current,
    ).scalar()
    latest_activity = _as_utc(latest_activity)
    if latest_activity is not None:
        snapshot["last_active_at"] = latest_activity

    latest_ingestion = session.query(func.max(Transaction.created_at)).filter(
        Transaction.tenant_id == tenant_id,
        Transaction.created_at <= current,
    ).scalar()
    latest_ingestion = _as_utc(latest_ingestion)
    if latest_ingestion is not None:
        snapshot["last_ingestion_at"] = latest_ingestion

    match_base = session.query(ReconciliationMatch).filter(
        ReconciliationMatch.tenant_id == tenant_id,
        ReconciliationMatch.status == "MATCHED",
        ReconciliationMatch.created_at <= current,
    )
    reconciled_count = match_base.count()
    snapshot["reconciled_transaction_count"] = reconciled_count
    snapshot["previous_reconciled_transaction_count"] = match_base.filter(
        ReconciliationMatch.created_at < current - timedelta(days=1),
    ).count()
    first_match = match_base.order_by(
        ReconciliationMatch.match_timestamp.asc(),
        ReconciliationMatch.id.asc(),
    ).first()
    if first_match is not None:
        snapshot["first_reconciliation_at"] = _as_utc(first_match.match_timestamp)

    week_start = current - timedelta(days=7)
    recent_matches = session.query(
        ReconciliationMatch.status,
        func.count(ReconciliationMatch.id),
    ).filter(
        ReconciliationMatch.tenant_id == tenant_id,
        ReconciliationMatch.status.in_(_RESOLVED_MATCH_STATUSES),
        ReconciliationMatch.created_at >= week_start,
        ReconciliationMatch.created_at <= current,
    ).group_by(ReconciliationMatch.status).all()
    resolved_count = sum(count for _, count in recent_matches)
    if resolved_count:
        matched_count = sum(count for status, count in recent_matches if status == "MATCHED")
        snapshot["weekly_match_rate"] = matched_count / resolved_count

    return snapshot, recipient
