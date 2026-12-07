"""Tenant-scoped discrepancy query routes for the dashboard host."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta
from decimal import Decimal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
import json
import re
from typing import Any
import uuid

from flask import Flask, jsonify, request
from sqlalchemy import and_, case, func, or_

from pesaguard.modules.audit.action_audit import ActionAuditRecord, persist_audit_event
from pesaguard.modules.identity.auth_rbac import AuthRBAC, require_auth
from pesaguard_backend_pipeline.models import (
    Discrepancy,
    DiscrepancyEvent,
    DiscrepancyFilterPreset,
    ReconciliationMatch,
    Transaction,
)
from pesaguard_backend_pipeline.workflow_models import TenantWorkflowRecord


def organization_scoped_discrepancy_query(
    session: Any,
    tenant_id: str,
    organization_id: str,
) -> Any:
    """Return only exceptions backed by a transaction or run in the active organization."""
    organization_transaction_ids = session.query(Transaction.id).filter(
        Transaction.tenant_id == tenant_id,
        Transaction.organization_id == organization_id,
    )
    organization_run_ids = session.query(TenantWorkflowRecord.id).filter(
        TenantWorkflowRecord.tenant_id == tenant_id,
        TenantWorkflowRecord.organization_id == organization_id,
        TenantWorkflowRecord.domain == "reconciliation_run",
    )
    return session.query(Discrepancy).outerjoin(
        Transaction,
        and_(
            Transaction.id == Discrepancy.source_transaction_id,
            Transaction.tenant_id == Discrepancy.tenant_id,
            Transaction.organization_id == organization_id,
        ),
    ).filter(
        Discrepancy.tenant_id == tenant_id,
        or_(
            and_(
                Discrepancy.source_type == "transaction",
                Discrepancy.source_transaction_id.in_(organization_transaction_ids),
            ),
            and_(
                Discrepancy.source_type == "reconciliation",
                Discrepancy.source_reconciliation_run_id.in_(organization_run_ids),
            ),
        ),
    )


def discrepancy_belongs_to_organization(
    session: Any,
    discrepancy: Discrepancy,
    tenant_id: str,
    organization_id: str,
) -> bool:
    if discrepancy.tenant_id != tenant_id:
        return False
    if discrepancy.source_type == "transaction" and discrepancy.source_transaction_id:
        return session.query(Transaction.id).filter(
            Transaction.id == discrepancy.source_transaction_id,
            Transaction.tenant_id == tenant_id,
            Transaction.organization_id == organization_id,
        ).first() is not None
    if discrepancy.source_type == "reconciliation" and discrepancy.source_reconciliation_run_id:
        return session.query(TenantWorkflowRecord.id).filter(
            TenantWorkflowRecord.id == discrepancy.source_reconciliation_run_id,
            TenantWorkflowRecord.tenant_id == tenant_id,
            TenantWorkflowRecord.organization_id == organization_id,
            TenantWorkflowRecord.domain == "reconciliation_run",
        ).first() is not None
    return False


def _safe_exception_details(value: str | None) -> str | None:
    if not value:
        return None
    try:
        parsed = json.loads(value)
    except (TypeError, ValueError):
        parsed = None
    if isinstance(parsed, dict):
        for key in ("reason", "message", "description"):
            candidate = parsed.get(key)
            if isinstance(candidate, str) and candidate.strip():
                return candidate.strip()[:1000]
        for key in ("observed_anomalies", "anomalies", "reason_codes", "matching_rules"):
            candidate = parsed.get(key)
            if isinstance(candidate, list):
                labels = [
                    item.strip()[:120]
                    for item in candidate
                    if isinstance(item, str) and item.strip()
                ]
                if labels:
                    return ", ".join(labels)[:1000]
        return "Reconciliation flagged this record for investigation."
    return re.sub(r"(?<!\w)\+?\d[\d\s().-]{7,}\d(?!\w)", "[redacted number]", value).strip()[:1000]


def iso_day_boundary(value: str, *, end: bool) -> datetime | None:
    if not value:
        return None
    try:
        parsed = date.fromisoformat(value)
    except ValueError:
        return None
    boundary = parsed + timedelta(days=1) if end else parsed
    return datetime.combine(boundary, time.min, tzinfo=UTC)


def _transaction_payload(item: Transaction | None) -> dict[str, Any] | None:
    if item is None:
        return None
    payload = item.raw_payload if isinstance(item.raw_payload, dict) else {}
    phone = re.sub(r"\D", "", str(item.msisdn or ""))
    return {
        "id": item.id,
        "transaction_id": item.trans_id,
        "receipt": item.provider_transaction_id or item.trans_id,
        "reference": item.external_reference or payload.get("BillRefNumber") or item.trans_id,
        "amount": format(item.trans_amount, "f") if item.trans_amount is not None else None,
        "currency": item.currency,
        "transaction_at": item.created_at.isoformat() if item.created_at else None,
        "provider": item.provider,
        "provider_account_id": item.provider_account_id,
        "status": item.status,
        "phone_masked": f"***{phone[-4:]}" if len(phone) >= 4 else None,
    }


def _organization_exception_payloads(
    session: Any,
    items: list[Discrepancy],
    tenant_id: str,
    organization_id: str,
    dependencies: "DiscrepancyRouteDependencies",
) -> list[dict[str, Any]]:
    transaction_ids = {
        item.source_transaction_id
        for item in items
        if item.source_type == "transaction" and item.source_transaction_id
    }
    transactions = session.query(Transaction).filter(
        Transaction.tenant_id == tenant_id,
        Transaction.organization_id == organization_id,
        Transaction.id.in_(transaction_ids or {""}),
    ).all()
    transactions_by_id = {item.id: item for item in transactions}

    match_rows = session.query(ReconciliationMatch).filter(
        ReconciliationMatch.tenant_id == tenant_id,
        ReconciliationMatch.transaction_id.in_(transaction_ids or {""}),
    ).order_by(
        ReconciliationMatch.created_at.desc(),
        ReconciliationMatch.id.desc(),
    ).all()
    matches_by_transaction: dict[str, ReconciliationMatch] = {}
    for match in match_rows:
        matches_by_transaction.setdefault(match.transaction_id, match)

    run_ids = {
        item.source_reconciliation_run_id
        for item in items
        if item.source_reconciliation_run_id
    }
    run_ids.update(
        match.reconciliation_run_id
        for match in match_rows
        if match.reconciliation_run_id
    )
    runs = session.query(TenantWorkflowRecord).filter(
        TenantWorkflowRecord.tenant_id == tenant_id,
        TenantWorkflowRecord.organization_id == organization_id,
        TenantWorkflowRecord.domain == "reconciliation_run",
        TenantWorkflowRecord.id.in_(run_ids or {""}),
    ).all()
    runs_by_id = {item.id: item for item in runs}

    result: list[dict[str, Any]] = []
    for item in items:
        transaction = transactions_by_id.get(item.source_transaction_id or "")
        match = matches_by_transaction.get(item.source_transaction_id or "")
        run_id = item.source_reconciliation_run_id or (
            match.reconciliation_run_id if match else None
        )
        run = runs_by_id.get(run_id or "")
        match_record = match.matched_record if match and isinstance(match.matched_record, dict) else {}
        candidate_amount = match_record.get("amount", match_record.get("TransAmount"))
        candidate_reference = next(
            (
                match_record.get(key)
                for key in ("reference", "merchant_ref", "internal_ref", "record_id")
                if isinstance(match_record.get(key), (str, int))
            ),
            None,
        )
        result.append({
            "id": item.id,
            "trans_id": item.trans_id,
            "anomaly_type": item.anomaly_type,
            "status": item.status,
            "severity": item.severity,
            "resolved": bool(item.resolved),
            "details": _safe_exception_details(item.details),
            "assignee": item.assignee,
            "notes": item.notes,
            "detected_at": item.detected_at.isoformat() if item.detected_at else None,
            "resolved_at": item.resolved_at.isoformat() if item.resolved_at else None,
            "resolution_note": item.resolution_note,
            "source_type": item.source_type,
            "transaction": _transaction_payload(transaction),
            "reconciliation_run": ({
                "id": run.id,
                "title": run.title,
                "status": run.status,
                "created_at": run.created_at.isoformat() if run.created_at else None,
            } if run else None),
            "match_evidence": ({
                "id": match.id,
                "status": match.status,
                "matching_rules": [
                    rule for rule in (match.matching_rules or []) if isinstance(rule, str)
                ],
                "candidate_reference": (
                    str(candidate_reference)[:255] if candidate_reference is not None else None
                ),
                "candidate_amount": (
                    str(candidate_amount)[:32]
                    if isinstance(candidate_amount, (str, int, float, Decimal))
                    else None
                ),
            } if match else None),
            **dependencies.build_sla_context(item),
        })
    return result


def _organization_exception_page(
    session: Any,
    tenant_id: str,
    organization_id: str,
    dependencies: "DiscrepancyRouteDependencies",
    page: int,
    per_page: int,
):
    status = request.args.get("status", "").strip()
    severity = request.args.get("severity", "").strip()
    resolved = request.args.get("resolved", "").strip()
    anomaly_type = request.args.get("anomaly_type", "").strip()
    query_text = request.args.get("q", "").strip()
    assignee = request.args.get("assignee", "").strip()
    run_id = request.args.get("run_id", "").strip()
    start_text = request.args.get("start_date", "").strip()
    end_text = request.args.get("end_date", "").strip()
    sort_by = request.args.get("sort", "detected_at").strip() or "detected_at"
    sort_order = request.args.get("order", "desc").strip().lower() or "desc"

    error = dependencies.validate_filter(
        "status",
        status,
        {"needs_review", "reviewed", "escalated", "resolved", "open", "assigned", "unassigned"},
    )
    if error:
        return error
    error = dependencies.validate_filter("severity", severity, {"critical", "warning", "info"})
    if error:
        return error
    error = dependencies.validate_filter("resolved", resolved, {"open", "resolved"})
    if error:
        return error
    if len(query_text) > 200 or len(anomaly_type) > 100 or len(assignee) > 128 or len(run_id) > 128:
        return jsonify({
            "error": "invalid_parameter",
            "message": "Exception filters exceed their permitted length.",
        }), 400
    start_at = iso_day_boundary(start_text, end=False)
    end_before = iso_day_boundary(end_text, end=True)
    if (start_text and start_at is None) or (end_text and end_before is None):
        return jsonify({
            "error": "invalid_parameter",
            "message": "Dates must use the YYYY-MM-DD format.",
        }), 400
    if start_at and end_before and start_at >= end_before:
        return jsonify({
            "error": "invalid_parameter",
            "message": "start_date must be on or before end_date.",
        }), 400
    if sort_by not in {"detected_at", "severity", "status", "amount", "anomaly_type"}:
        return jsonify({
            "error": "invalid_parameter",
            "message": "Unsupported exception sort field.",
        }), 400
    if sort_order not in {"asc", "desc"}:
        return jsonify({
            "error": "invalid_parameter",
            "message": "order must be asc or desc.",
        }), 400

    base = organization_scoped_discrepancy_query(session, tenant_id, organization_id)
    rows = base
    if status == "assigned":
        rows = rows.filter(Discrepancy.assignee.isnot(None), Discrepancy.assignee != "")
    elif status == "unassigned":
        rows = rows.filter(or_(Discrepancy.assignee.is_(None), Discrepancy.assignee == ""))
    elif status == "unassigned":
        rows = rows.filter(or_(Discrepancy.assignee.is_(None), Discrepancy.assignee == ""))
    elif status == "open":
        rows = rows.filter(Discrepancy.resolved.is_(False))
    elif status == "resolved":
        rows = rows.filter(Discrepancy.resolved.is_(True))
    elif status:
        rows = rows.filter(Discrepancy.status == status)
    if severity:
        rows = rows.filter(Discrepancy.severity == severity)
    if resolved == "open":
        rows = rows.filter(Discrepancy.resolved.is_(False))
    elif resolved == "resolved":
        rows = rows.filter(Discrepancy.resolved.is_(True))
    if anomaly_type:
        rows = rows.filter(Discrepancy.anomaly_type == anomaly_type)
    if assignee:
        rows = rows.filter(Discrepancy.assignee == assignee)
    if run_id:
        matching_transaction_ids = session.query(ReconciliationMatch.transaction_id).join(
            Transaction,
            and_(
                Transaction.id == ReconciliationMatch.transaction_id,
                Transaction.tenant_id == ReconciliationMatch.tenant_id,
                Transaction.organization_id == organization_id,
            ),
        ).filter(
            ReconciliationMatch.tenant_id == tenant_id,
            ReconciliationMatch.reconciliation_run_id == run_id,
        )
        rows = rows.filter(
            or_(
                Discrepancy.source_reconciliation_run_id == run_id,
                and_(
                    Discrepancy.source_type == "transaction",
                    Discrepancy.source_transaction_id.in_(matching_transaction_ids),
                ),
            )
        )
    if start_at:
        rows = rows.filter(Discrepancy.detected_at >= start_at)
    if end_before:
        rows = rows.filter(Discrepancy.detected_at < end_before)
    if query_text:
        escaped = query_text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        pattern = f"%{escaped}%"
        rows = rows.filter(
            or_(
                Discrepancy.id.ilike(pattern, escape="\\"),
                Discrepancy.trans_id.ilike(pattern, escape="\\"),
                Transaction.provider_transaction_id.ilike(pattern, escape="\\"),
                Transaction.external_reference.ilike(pattern, escape="\\"),
                Transaction.trans_id.ilike(pattern, escape="\\"),
            )
        )

    sort_fields = {
        "detected_at": Discrepancy.detected_at,
        "severity": case(
            (Discrepancy.severity == "critical", 0),
            (Discrepancy.severity == "warning", 1),
            else_=2,
        ),
        "status": Discrepancy.status,
        "amount": Transaction.trans_amount,
        "anomaly_type": Discrepancy.anomaly_type,
    }
    sort_column = sort_fields[sort_by]
    sort_expression = sort_column.asc() if sort_order == "asc" else sort_column.desc()
    ordered = rows.order_by(sort_expression, Discrepancy.detected_at.desc(), Discrepancy.id.asc())
    total = rows.count()
    items = ordered.offset((page - 1) * per_page).limit(per_page).all()

    by_status = dict(rows.with_entities(
        Discrepancy.status, func.count(Discrepancy.id)
    ).group_by(Discrepancy.status).all())
    by_severity = dict(rows.with_entities(
        Discrepancy.severity, func.count(Discrepancy.id)
    ).group_by(Discrepancy.severity).all())
    by_category = dict(rows.with_entities(
        Discrepancy.anomaly_type, func.count(Discrepancy.id)
    ).group_by(Discrepancy.anomaly_type).all())
    oldest_open = rows.filter(
        Discrepancy.resolved.is_(False)
    ).with_entities(func.min(Discrepancy.detected_at)).scalar()
    affected_rows = rows.with_entities(
        Discrepancy.source_transaction_id,
        Transaction.currency,
        Transaction.trans_amount,
    ).filter(
        Discrepancy.source_transaction_id.isnot(None),
        Transaction.id.isnot(None),
    ).distinct().all()
    affected_totals: dict[str, Decimal] = {}
    for _discrepancy_transaction_id, currency, amount in affected_rows:
        if currency and amount is not None:
            affected_totals[currency] = (
                affected_totals.get(currency, Decimal("0")) + Decimal(str(amount))
            )
    run_options = session.query(TenantWorkflowRecord).filter(
        TenantWorkflowRecord.tenant_id == tenant_id,
        TenantWorkflowRecord.organization_id == organization_id,
        TenantWorkflowRecord.domain == "reconciliation_run",
    ).order_by(
        TenantWorkflowRecord.created_at.desc(),
        TenantWorkflowRecord.id.desc(),
    ).limit(200).all()
    assignee_options = base.with_entities(Discrepancy.assignee).filter(
        Discrepancy.assignee.isnot(None),
        Discrepancy.assignee != "",
    ).distinct().order_by(Discrepancy.assignee.asc()).all()
    category_options = base.with_entities(Discrepancy.anomaly_type).distinct().order_by(
        Discrepancy.anomaly_type.asc()
    ).all()

    return jsonify({
        "page": page,
        "per_page": per_page,
        "total": total,
        "items": _organization_exception_payloads(
            session, items, tenant_id, organization_id, dependencies
        ),
        "summary": {
            "total": total,
            "open": rows.filter(Discrepancy.resolved.is_(False)).count(),
            "resolved": by_status.get("resolved", 0),
            "under_investigation": by_status.get("escalated", 0),
            "awaiting_review": by_status.get("needs_review", 0),
            "critical": by_severity.get("critical", 0),
            "unassigned": rows.filter(
                or_(Discrepancy.assignee.is_(None), Discrepancy.assignee == "")
            ).count(),
            "escalated": by_status.get("escalated", 0),
            "by_status": by_status,
            "by_severity": by_severity,
            "by_category": by_category,
            "affected_value": [
                {"currency": currency, "amount": format(amount, "f")}
                for currency, amount in sorted(affected_totals.items())
            ],
            "oldest_open": oldest_open.isoformat() if oldest_open else None,
        },
        "filter_options": {
            "assignees": [value for (value,) in assignee_options],
            "categories": [value for (value,) in category_options],
            "runs": [{
                "id": run.id,
                "title": run.title,
                "status": run.status,
                "created_at": run.created_at.isoformat() if run.created_at else None,
            } for run in run_options],
        },
    }), 200


@dataclass(frozen=True)
class DiscrepancyRouteDependencies:
    session_factory: Callable[[], Any]
    current_tenant_id: Callable[[], str | None]
    organization_scope: Callable[[Any, str], tuple[str | None, Any]]
    query_int: Callable[[str, int, int, int], tuple[Any, Any]]
    validate_filter: Callable[[str, str, set[str]], Any]
    tenant_scoped_get: Callable[[Any, Any, str, str | None], Any]
    build_sla_context: Callable[[Discrepancy], dict[str, Any]]
    json_object: Callable[[], tuple[Any, Any]]
    validate_fields: Callable[[dict[str, Any], dict[str, tuple[type, bool]]], Any]
    current_user: Callable[[], Any]
    api_auth_required: Callable[[], bool]


def register_discrepancy_query_routes(
    app: Flask,
    dependencies: DiscrepancyRouteDependencies,
) -> None:
    """Register discrepancy read endpoints without changing their Flask names."""

    @app.route("/discrepancies", methods=["GET"])
    @require_auth("read:discrepancies")
    def discrepancies():
        scope = request.args.get("scope", "operational").strip()
        status = request.args.get("status", "").strip()
        requested_tenant = request.args.get("tenant", "").strip()
        severity = request.args.get("severity", "").strip()
        resolved = request.args.get("resolved", "").strip()
        anomaly_type = request.args.get("anomaly_type", "").strip()
        query_text = request.args.get("q", "").strip()
        page, error = dependencies.query_int("page", 1, 1, 1000000)
        if error:
            return error
        per_page, error = dependencies.query_int("per_page", 10, 1, 100)
        if error:
            return error

        tenant = dependencies.current_tenant_id()
        if not tenant:
            return jsonify({
                "error": "tenant_context_required",
                "message": "Authenticated tenant context is required.",
            }), 403
        if scope not in {"operational", "organization"}:
            return jsonify({
                "error": "invalid_parameter",
                "message": "scope must be operational or organization.",
            }), 400
        if requested_tenant and requested_tenant != tenant:
            return jsonify({
                "error": "tenant_access_denied",
                "message": "Forbidden tenant scope.",
            }), 403
        error = dependencies.validate_filter(
            "status",
            status,
            {
                "needs_review", "assigned", "resolved", "open", "closed", "pending",
                "reviewed", "escalated", "missing_payment", "missing_transaction",
                "amount_mismatch", "duplicate", "unassigned",
            },
        )
        if error:
            return error
        error = dependencies.validate_filter(
            "severity", severity, {"critical", "warning", "info"}
        )
        if error:
            return error
        error = dependencies.validate_filter(
            "resolved", resolved, {"open", "resolved"}
        )
        if error:
            return error
        if len(query_text) > 200:
            return jsonify({
                "error": "invalid_parameter",
                "message": "q must be 200 characters or fewer.",
            }), 400
        if len(anomaly_type) > 100:
            return jsonify({
                "error": "invalid_parameter",
                "message": "anomaly_type must be 100 characters or fewer.",
            }), 400

        session = dependencies.session_factory()
        try:
            if scope == "organization":
                organization_id, scope_error = dependencies.organization_scope(session, tenant)
                if scope_error:
                    return scope_error
                if not organization_id:
                    return jsonify({
                        "error": "organization_scope_required",
                        "message": "An active organization scope is required.",
                    }), 403
                return _organization_exception_page(
                    session,
                    tenant,
                    organization_id,
                    dependencies,
                    page,
                    per_page,
                )
            rows = session.query(Discrepancy)
            if status == "assigned":
                rows = rows.filter(
                    Discrepancy.assignee.isnot(None),
                    Discrepancy.assignee != "",
                )
            elif status == "unassigned":
                rows = rows.filter(
                    or_(Discrepancy.assignee.is_(None), Discrepancy.assignee == "")
                )
            elif status:
                rows = rows.filter(
                    (Discrepancy.anomaly_type == status)
                    | (Discrepancy.status == status)
                )
            if severity:
                rows = rows.filter(Discrepancy.severity == severity)
            if anomaly_type:
                rows = rows.filter(Discrepancy.anomaly_type == anomaly_type)
            rows = rows.filter(Discrepancy.tenant_id == tenant)
            if resolved == "open":
                rows = rows.filter(Discrepancy.resolved.is_(False))
            elif resolved == "resolved":
                rows = rows.filter(Discrepancy.resolved.is_(True))
            if query_text:
                escaped_query = (
                    query_text.replace("\\", "\\\\")
                    .replace("%", "\\%")
                    .replace("_", "\\_")
                )
                like_term = f"%{escaped_query}%"
                rows = rows.filter(
                    (Discrepancy.id.ilike(like_term, escape="\\"))
                    | (Discrepancy.trans_id.ilike(like_term, escape="\\"))
                    | (Discrepancy.anomaly_type.ilike(like_term, escape="\\"))
                )

            total = rows.count()
            items = rows.order_by(
                Discrepancy.detected_at.desc()
            ).offset((page - 1) * per_page).limit(per_page).all()

            return jsonify({
                "page": page,
                "per_page": per_page,
                "total": total,
                "items": [{
                    "id": item.id,
                    "trans_id": item.trans_id,
                    "anomaly_type": item.anomaly_type,
                    "status": item.status,
                    "severity": item.severity,
                    "resolved": item.resolved,
                    "tenant_id": item.tenant_id,
                    "details": item.details,
                    "assignee": item.assignee,
                    "notes": item.notes,
                    "timeline": item.timeline or [],
                    "detected_at": (
                        item.detected_at.isoformat() if item.detected_at else None
                    ),
                    **dependencies.build_sla_context(item),
                } for item in items],
            }), 200
        finally:
            session.close()

    @app.route("/discrepancies/activity", methods=["GET"])
    @require_auth("read:discrepancies")
    def discrepancy_activity():
        tenant_id = dependencies.current_tenant_id()
        if not tenant_id:
            return jsonify({
                "error": "tenant_context_required",
                "message": "Authenticated tenant context is required.",
            }), 403

        time_zone = request.args.get("timezone", "Africa/Nairobi").strip() or "Africa/Nairobi"
        try:
            zone = ZoneInfo(time_zone)
        except (ZoneInfoNotFoundError, ValueError):
            return jsonify({
                "error": "invalid_timezone",
                "message": "Provide a valid IANA timezone.",
            }), 400

        interval = request.args.get("interval", "day").strip().lower()
        if interval not in {"day", "week", "month"}:
            return jsonify({
                "error": "invalid_interval",
                "message": "interval must be day, week, or month.",
            }), 400

        raw_from = request.args.get("from", "").strip()
        raw_to = request.args.get("to", "").strip()
        try:
            period_to = datetime.now(UTC)
            period_from = period_to - timedelta(days=30)
            if raw_from:
                period_from = iso_day_boundary(raw_from, end=False)
                if period_from is None:
                    raise ValueError
            if raw_to:
                parsed_to = iso_day_boundary(raw_to, end=True)
                if parsed_to is None:
                    raise ValueError
                period_to = parsed_to
        except ValueError:
            return jsonify({
                "error": "invalid_date_range",
                "message": "Dates must use the YYYY-MM-DD format.",
            }), 400
        if period_from > period_to or period_to - period_from > timedelta(days=366):
            return jsonify({
                "error": "invalid_date_range",
                "message": "Reporting ranges must be ordered and at most 366 days.",
            }), 400

        session = dependencies.session_factory()
        try:
            organization_id, scope_error = dependencies.organization_scope(session, tenant_id)
            if scope_error:
                return scope_error
            if not organization_id:
                return jsonify({
                    "error": "organization_scope_required",
                    "message": "An active organization scope is required.",
                }), 403

            rows = organization_scoped_discrepancy_query(
                session, tenant_id, organization_id
            ).filter(
                Discrepancy.detected_at >= period_from,
                Discrepancy.detected_at < period_to,
            )

            severity = request.args.get("severity", "").strip()
            status = request.args.get("status", "").strip()
            anomaly_type = request.args.get("anomaly_type", "").strip()
            query_text = request.args.get("q", "").strip()
            assignee = request.args.get("assignee", "").strip()
            run_id = request.args.get("run_id", "").strip()
            resolved = request.args.get("resolved", "").strip()

            if severity:
                rows = rows.filter(Discrepancy.severity == severity)
            if status == "assigned":
                rows = rows.filter(Discrepancy.assignee.isnot(None), Discrepancy.assignee != "")
            elif status == "open":
                rows = rows.filter(Discrepancy.resolved.is_(False))
            elif status == "resolved":
                rows = rows.filter(Discrepancy.resolved.is_(True))
            elif status:
                rows = rows.filter(Discrepancy.status == status)
            if resolved == "open":
                rows = rows.filter(Discrepancy.resolved.is_(False))
            elif resolved == "resolved":
                rows = rows.filter(Discrepancy.resolved.is_(True))
            if anomaly_type:
                rows = rows.filter(Discrepancy.anomaly_type == anomaly_type)
            if assignee:
                rows = rows.filter(Discrepancy.assignee == assignee)
            if query_text:
                escaped = query_text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
                pattern = f"%{escaped}%"
                rows = rows.filter(or_(
                    Discrepancy.id.ilike(pattern, escape="\\"),
                    Discrepancy.trans_id.ilike(pattern, escape="\\"),
                    Transaction.provider_transaction_id.ilike(pattern, escape="\\"),
                    Transaction.external_reference.ilike(pattern, escape="\\"),
                ))
            if run_id:
                matching_transaction_ids = session.query(ReconciliationMatch.transaction_id).join(
                    Transaction,
                    and_(
                        Transaction.id == ReconciliationMatch.transaction_id,
                        Transaction.tenant_id == ReconciliationMatch.tenant_id,
                        Transaction.organization_id == organization_id,
                    ),
                ).filter(
                    ReconciliationMatch.tenant_id == tenant_id,
                    ReconciliationMatch.reconciliation_run_id == run_id,
                )
                rows = rows.filter(or_(
                    Discrepancy.source_reconciliation_run_id == run_id,
                    and_(
                        Discrepancy.source_type == "transaction",
                        Discrepancy.source_transaction_id.in_(matching_transaction_ids),
                    ),
                ))

            buckets: dict[str, dict[str, Any]] = {}
            for item in rows.order_by(Discrepancy.detected_at.asc(), Discrepancy.id.asc()).all():
                if item.detected_at is None:
                    continue
                detected = item.detected_at
                if detected.tzinfo is None:
                    detected = detected.replace(tzinfo=UTC)
                local = detected.astimezone(zone)
                if interval == "month":
                    key = local.strftime("%Y-%m")
                elif interval == "week":
                    monday = (local.date() - timedelta(days=local.weekday()))
                    key = monday.isoformat()
                else:
                    key = local.date().isoformat()
                bucket = buckets.setdefault(key, {
                    "period": key,
                    "detected": 0,
                    "resolved": 0,
                    "unresolved": 0,
                    "by_severity": {"critical": 0, "warning": 0, "info": 0},
                })
                bucket["detected"] += 1
                bucket["resolved" if item.resolved else "unresolved"] += 1
                if item.severity in bucket["by_severity"]:
                    bucket["by_severity"][item.severity] += 1

            return jsonify({
                "timezone": time_zone,
                "interval": interval,
                "items": [buckets[key] for key in sorted(buckets)],
            }), 200
        finally:
            session.close()

    @app.route("/discrepancies/<discrepancy_id>", methods=["GET"])
    @require_auth("read:discrepancies")
    def get_discrepancy(discrepancy_id: str):
        tenant_id = dependencies.current_tenant_id()
        if not tenant_id:
            return jsonify({
                "error": "tenant_context_required",
                "message": "Authenticated tenant context is required.",
            }), 403
        session = dependencies.session_factory()
        try:
            item = dependencies.tenant_scoped_get(
                session, Discrepancy, discrepancy_id, tenant_id
            )
            if item is None:
                return jsonify({
                    "error": "not_found",
                    "message": "Discrepancy record not found.",
                }), 404
            if item.source_type in {"transaction", "reconciliation"}:
                organization_id, scope_error = dependencies.organization_scope(session, tenant_id)
                if scope_error:
                    return scope_error
                if not organization_id or not discrepancy_belongs_to_organization(
                    session, item, tenant_id, organization_id
                ):
                    return jsonify({
                        "error": "not_found",
                        "message": "Discrepancy record not found.",
                    }), 404
                payload = _organization_exception_payloads(
                    session, [item], tenant_id, organization_id, dependencies
                )[0]
                payload["timeline"] = item.timeline or []
                return jsonify(payload), 200
            return jsonify({
                "id": item.id,
                "trans_id": item.trans_id,
                "anomaly_type": item.anomaly_type,
                "status": item.status,
                "severity": item.severity,
                "resolved": item.resolved,
                "tenant_id": item.tenant_id,
                "details": item.details,
                "assignee": item.assignee,
                "notes": item.notes,
                "timeline": item.timeline or [],
                "detected_at": (
                    item.detected_at.isoformat() if item.detected_at else None
                ),
                **dependencies.build_sla_context(item),
            }), 200
        finally:
            session.close()

    @app.route("/activity-feed", methods=["GET"])
    @require_auth("read:discrepancies")
    def activity_feed():
        limit, error = dependencies.query_int("limit", 5, 1, 100)
        if error:
            return error
        tenant_id = dependencies.current_tenant_id()
        session = dependencies.session_factory()
        try:
            query = session.query(Discrepancy)
            if tenant_id is not None:
                query = query.filter(Discrepancy.tenant_id == tenant_id)
            items = query.order_by(
                Discrepancy.detected_at.desc()
            ).limit(limit).all()

            activity_items = []
            for item in items:
                timeline = item.timeline or []
                if timeline:
                    latest = timeline[-1]
                    activity_items.append({
                        "id": item.id,
                        "event": latest.get("event", "activity"),
                        "message": latest.get(
                            "message", str(item.details or "No details")
                        ),
                        "severity": item.severity,
                        "timestamp": latest.get(
                            "ts",
                            item.detected_at.isoformat() if item.detected_at else None,
                        ),
                        "trans_id": item.trans_id,
                    })
                else:
                    activity_items.append({
                        "id": item.id,
                        "event": "created",
                        "message": str(item.details or "Incident created"),
                        "severity": item.severity,
                        "timestamp": (
                            item.detected_at.isoformat() if item.detected_at else None
                        ),
                        "trans_id": item.trans_id,
                    })
            return jsonify({"items": activity_items}), 200
        finally:
            session.close()

    @app.route("/assignment-queue", methods=["GET"])
    @require_auth("read:discrepancies")
    def assignment_queue():
        tenant_id = dependencies.current_tenant_id()
        session = dependencies.session_factory()
        try:
            query = session.query(Discrepancy).filter(
                Discrepancy.resolved.is_(False)
            )
            if tenant_id is not None:
                query = query.filter(Discrepancy.tenant_id == tenant_id)
            items = query.order_by(Discrepancy.detected_at.desc()).all()

            return jsonify({
                "items": [{
                    "id": item.id,
                    "trans_id": item.trans_id,
                    "severity": item.severity,
                    "assignee": item.assignee or "Unassigned",
                    "queue_status": (
                        "assigned" if item.assignee else "needs_assignment"
                    ),
                    "anomaly_type": item.anomaly_type,
                    "detected_at": (
                        item.detected_at.isoformat() if item.detected_at else None
                    ),
                } for item in items],
            }), 200
        finally:
            session.close()

    @app.route("/discrepancies/<discrepancy_id>/events", methods=["GET"])
    @require_auth("read:discrepancies")
    def discrepancy_event_history(discrepancy_id: str):
        tenant_id = dependencies.current_tenant_id()
        if not tenant_id:
            return jsonify({
                "error": "tenant_context_required",
                "message": "Authenticated tenant context is required.",
            }), 403
        page, error = dependencies.query_int("page", 1, 1, 1000000)
        if error:
            return error
        per_page, error = dependencies.query_int("per_page", 50, 1, 100)
        if error:
            return error

        session = dependencies.session_factory()
        try:
            discrepancy = dependencies.tenant_scoped_get(
                session, Discrepancy, discrepancy_id, tenant_id
            )
            if discrepancy is None:
                return jsonify({
                    "error": "not_found",
                    "message": "Discrepancy record not found.",
                }), 404
            if discrepancy.source_type in {"transaction", "reconciliation"}:
                organization_id, scope_error = dependencies.organization_scope(session, tenant_id)
                if scope_error:
                    return scope_error
                if not organization_id or not discrepancy_belongs_to_organization(
                    session, discrepancy, tenant_id, organization_id
                ):
                    return jsonify({
                        "error": "not_found",
                        "message": "Discrepancy record not found.",
                    }), 404
            events = session.query(DiscrepancyEvent).filter(
                DiscrepancyEvent.tenant_id == tenant_id,
                DiscrepancyEvent.discrepancy_id == discrepancy.id,
            )
            total = events.count()
            items = events.order_by(
                DiscrepancyEvent.created_at.desc(),
                DiscrepancyEvent.id.desc(),
            ).offset((page - 1) * per_page).limit(per_page).all()
            return jsonify({
                "page": page,
                "per_page": per_page,
                "total": total,
                "items": [{
                    "id": event.id,
                    "from_state": event.from_state,
                    "to_state": event.to_state,
                    "actor": event.actor,
                    "reason": event.reason,
                    "correlation_id": event.correlation_id,
                    "details": event.details or {},
                    "created_at": (
                        event.created_at.isoformat() if event.created_at else None
                    ),
                } for event in items],
            }), 200
        finally:
            session.close()

    @app.route("/incidents/bulk-assign", methods=["POST"])
    @require_auth("bulk:operations")
    def bulk_assign_incidents():
        tenant_id = dependencies.current_tenant_id()
        session = dependencies.session_factory()
        try:
            payload, error = dependencies.json_object()
            if error:
                return error
            error = dependencies.validate_fields(
                payload,
                {"ids": (list, True), "assignee": (str, True), "note": (str, False)},
            )
            if error:
                return error
            ids = payload.get("ids", [])
            assignee = payload.get("assignee", "").strip()
            note = payload.get("note", "Bulk assigned")
            current_user = dependencies.current_user()
            actor = (
                getattr(current_user, "user_id", None)
                or getattr(current_user, "username", None)
                or "system"
            )

            updated = 0
            skipped_ids = []
            assigned_ids = []
            for incident_id in ids:
                incident = dependencies.tenant_scoped_get(
                    session, Discrepancy, incident_id, tenant_id
                )
                if not incident:
                    skipped_ids.append(incident_id)
                    continue
                incident.assignee = assignee
                incident.timeline = incident.timeline or []
                incident.timeline.append({
                    "ts": datetime.now(UTC).isoformat(),
                    "event": "bulk_assigned",
                    "message": f"Bulk assigned to {assignee}: {note}",
                })
                updated += 1
                assigned_ids.append(incident.id)

            if assigned_ids:
                persist_audit_event(session, ActionAuditRecord(
                    tenant_id=tenant_id or "default",
                    actor=actor,
                    action="bulk_assign_incidents",
                    details={
                        "discrepancy_ids": assigned_ids,
                        "assignee": assignee,
                        "note": note,
                        "skipped_ids": skipped_ids,
                    },
                ))
            session.commit()
            return jsonify({
                "status": "assigned",
                "updated": updated,
                "skipped_ids": skipped_ids,
            }), 200
        finally:
            session.close()

    @app.route("/incidents/search", methods=["GET"])
    @require_auth("read:discrepancies")
    def search_incidents():
        query_text = request.args.get("q", "").strip()
        severity = request.args.get("severity", "").strip()
        assignee = request.args.get("assignee", "").strip()
        page, error = dependencies.query_int("page", 1, 1, 1000000)
        if error:
            return error
        per_page, error = dependencies.query_int("per_page", 20, 1, 100)
        if error:
            return error
        tenant_id = dependencies.current_tenant_id()
        if not tenant_id:
            return jsonify({
                "error": "tenant_context_required",
                "message": "Authenticated tenant context is required.",
            }), 403
        error = dependencies.validate_filter(
            "severity", severity, {"critical", "warning", "info"}
        )
        if error:
            return error
        if len(query_text) > 200 or len(assignee) > 200:
            return jsonify({
                "error": "invalid_parameter",
                "message": "Search filters must be 200 characters or fewer.",
            }), 400

        session = dependencies.session_factory()
        try:
            rows = session.query(Discrepancy).filter(
                Discrepancy.tenant_id == tenant_id
            )
            if query_text:
                like_term = f"%{query_text}%"
                rows = rows.filter(
                    (Discrepancy.trans_id.like(like_term))
                    | (Discrepancy.anomaly_type.like(like_term))
                    | (Discrepancy.notes.like(like_term))
                )
            if severity:
                rows = rows.filter(Discrepancy.severity == severity)
            if assignee:
                rows = rows.filter(Discrepancy.assignee == assignee)

            total = rows.count()
            items = rows.order_by(
                Discrepancy.detected_at.desc()
            ).offset((page - 1) * per_page).limit(per_page).all()

            return jsonify({
                "query": query_text,
                "page": page,
                "per_page": per_page,
                "total": total,
                "items": [{
                    "id": item.id,
                    "trans_id": item.trans_id,
                    "anomaly_type": item.anomaly_type,
                    "severity": item.severity,
                    "assignee": item.assignee,
                    "detected_at": (
                        item.detected_at.isoformat() if item.detected_at else None
                    ),
                } for item in items],
            }), 200
        finally:
            session.close()

    @app.route("/incidents/filters/presets", methods=["GET", "POST"])
    @require_auth("read:discrepancies")
    def incident_filter_presets():
        default_presets = {
            "critical_open": {"severity": "critical", "resolved": "open"},
            "needs_review": {"status": "needs_review"},
            "all": {},
        }
        tenant_id = dependencies.current_tenant_id() or "default"
        session = dependencies.session_factory()
        try:
            if request.method == "POST":
                current_user = dependencies.current_user()
                if dependencies.api_auth_required() and (
                    current_user is None
                    or not AuthRBAC.check_permission(
                        current_user, "write:discrepancies"
                    )
                ):
                    return jsonify({
                        "error": "insufficient_permissions",
                        "message": "Write permission required.",
                    }), 403
                payload, error = dependencies.json_object()
                if error:
                    return error
                error = dependencies.validate_fields(
                    payload, {"name": (str, False), "filters": (dict, False)}
                )
                if error:
                    return error
                name = str(payload.get("name") or "custom_preset").strip()
                if not name:
                    return jsonify({
                        "error": "missing_name",
                        "message": "Preset name is required.",
                    }), 400
                filters = payload.get("filters") or {}
                actor = (
                    getattr(current_user, "user_id", None)
                    or getattr(current_user, "username", None)
                )
                existing = (
                    session.query(DiscrepancyFilterPreset)
                    .filter(
                        DiscrepancyFilterPreset.tenant_id == tenant_id,
                        DiscrepancyFilterPreset.name == name,
                    )
                    .one_or_none()
                )
                if existing:
                    existing.filters = filters
                    existing.owner_user_id = actor
                else:
                    session.add(DiscrepancyFilterPreset(
                        id=str(uuid.uuid4()),
                        tenant_id=tenant_id,
                        owner_user_id=actor,
                        name=name,
                        filters=filters,
                    ))
                session.commit()
                presets = dict(default_presets)
                for preset in session.query(DiscrepancyFilterPreset).filter(
                    DiscrepancyFilterPreset.tenant_id == tenant_id
                ):
                    presets[preset.name] = preset.filters
                return jsonify({"status": "saved", "presets": presets}), 201

            presets = dict(default_presets)
            for preset in session.query(DiscrepancyFilterPreset).filter(
                DiscrepancyFilterPreset.tenant_id == tenant_id
            ):
                presets[preset.name] = preset.filters
            return jsonify({"presets": presets}), 200
        finally:
            session.close()


__all__ = [
    "DiscrepancyRouteDependencies",
    "register_discrepancy_query_routes",
]
