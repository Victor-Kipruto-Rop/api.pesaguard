"""
Dashboard CSV Export REST API Blueprint for PesaGuard.

Provides secure, tenant-scoped streaming CSV exports for transaction discrepancies,
audit records, and reconciliation audit trails with RBAC enforcement.
"""

from __future__ import annotations

import csv
import io
import logging
import re
import uuid
from datetime import datetime, timezone
from typing import Any, Optional

from flask import Blueprint, Response, g, jsonify, request

from pesaguard.modules.audit.action_audit import ActionAuditRecord, persist_audit_event
from pesaguard.modules.identity.auth_rbac import AuthRBAC, AuthenticationUnavailable
from pesaguard_backend_pipeline.models import Discrepancy
from pesaguard_backend_pipeline.app_2 import SessionLocal

logger = logging.getLogger("pesaguard.dashboard_export")

bp = Blueprint("dashboard_export", __name__, url_prefix="/v1")
MAX_EXPORT_ROWS = 5000


def _sanitize_csv_cell(value: Any) -> str:
    """Sanitize cell values to prevent CSV formula injection (CSV Injection / DDE)."""
    if value is None:
        return ""
    val_str = str(value)
    # Check past leading whitespace because spreadsheet applications may trim it.
    first_content = val_str.lstrip(" \t\r\n")[:1]
    return f"'{val_str}" if first_content in {"=", "+", "-", "@"} else val_str


def _parse_iso_datetime(date_str: Optional[str]) -> Optional[datetime]:
    """Parse ISO date string into a timezone-aware UTC datetime object."""
    if not date_str:
        return None
    try:
        # Handle 'YYYY-MM-DD' or full ISO format
        cleaned = date_str.strip()
        if len(cleaned) == 10:
            cleaned += "T00:00:00Z"
        dt = datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


@bp.route("/export/csv", methods=["GET"])
def export_csv():
    """Stream CSV export of discrepancy records for an authorized tenant."""
    # 1. Extract context & authorization
    user = getattr(g, "user", None)
    if user is None:
        return jsonify({"error": "unauthorized", "message": "Authentication is required."}), 401

    try:
        has_export_permission = AuthRBAC.check_permission(user, "generate:reports")
        can_access_all_tenants = (
            AuthRBAC.has_role(user, "super-admin")
            and AuthRBAC.check_permission(user, "manage:all_tenants")
        )
    except AuthenticationUnavailable:
        return jsonify({"error": "authorization_unavailable", "message": "Authorization is temporarily unavailable."}), 503
    if not has_export_permission:
        return jsonify({"error": "forbidden", "message": "Insufficient permissions to generate report exports."}), 403

    user_tenant_id = getattr(user, "tenant_id", None)
    if not isinstance(user_tenant_id, str) or not user_tenant_id.strip():
        return jsonify({"error": "unauthorized", "message": "Authenticated tenant context is required."}), 401
    requested_tenant_id = (request.args.get("tenant_id") or "").strip()
    tenant_id = requested_tenant_id or user_tenant_id
    if tenant_id != user_tenant_id and not can_access_all_tenants:
        return jsonify({"error": "forbidden", "message": "Access to this tenant is not permitted."}), 403

    # 2. Parse date filters
    from_value = request.args.get("from")
    to_value = request.args.get("to")
    dt_from = _parse_iso_datetime(from_value)
    dt_to = _parse_iso_datetime(to_value)
    if from_value and dt_from is None:
        return jsonify({"error": "bad_request", "message": "Invalid 'from' ISO date format."}), 400
    if to_value and dt_to is None:
        return jsonify({"error": "bad_request", "message": "Invalid 'to' ISO date format."}), 400
    if dt_from and dt_to and dt_from > dt_to:
        return jsonify({"error": "bad_request", "message": "'from' must be earlier than or equal to 'to'."}), 400
    anomaly_type = (request.args.get("anomaly_type") or "").strip()[:100]
    search = (request.args.get("q") or "").strip()[:200]

    audit_session = SessionLocal()
    try:
        audit_query = audit_session.query(Discrepancy).filter(
            Discrepancy.tenant_id == tenant_id
        )
        if dt_from:
            audit_query = audit_query.filter(Discrepancy.detected_at >= dt_from)
        if dt_to:
            audit_query = audit_query.filter(Discrepancy.detected_at <= dt_to)
        if anomaly_type:
            audit_query = audit_query.filter(Discrepancy.anomaly_type == anomaly_type)
        if search:
            audit_query = audit_query.filter(Discrepancy.trans_id.ilike(f"%{search}%"))
        items = audit_query.order_by(
            Discrepancy.detected_at.desc(),
            Discrepancy.id.desc(),
        ).limit(MAX_EXPORT_ROWS + 1).all()
        row_count = len(items)
        if row_count > MAX_EXPORT_ROWS:
            return jsonify({
                "error": "export_row_limit_exceeded",
                "message": f"Narrow the filters to export at most {MAX_EXPORT_ROWS} discrepancy records.",
            }), 413
        output = io.StringIO(newline="")
        fieldnames = [
            "id", "trans_id", "anomaly_type", "status", "severity",
            "resolved", "tenant_id", "detected_at",
        ]
        writer = csv.DictWriter(output, fieldnames=fieldnames)
        writer.writeheader()
        for item in items:
            detected_at = getattr(item, "detected_at", None)
            writer.writerow({
                "id": _sanitize_csv_cell(getattr(item, "id", "")),
                "trans_id": _sanitize_csv_cell(getattr(item, "trans_id", "")),
                "anomaly_type": _sanitize_csv_cell(getattr(item, "anomaly_type", "")),
                "status": _sanitize_csv_cell(getattr(item, "status", "")),
                "severity": _sanitize_csv_cell(getattr(item, "severity", "")),
                "resolved": "true" if getattr(item, "resolved", False) else "false",
                "tenant_id": _sanitize_csv_cell(getattr(item, "tenant_id", "")),
                "detected_at": _sanitize_csv_cell(detected_at.isoformat() if detected_at else ""),
            })
        if len(output.getvalue().encode("utf-8")) > 20 * 1024 * 1024:
            return jsonify({
                "error": "export_size_limit_exceeded",
                "message": "The generated CSV exceeds the maximum permitted size.",
            }), 413
        generated_at = datetime.now(timezone.utc)
        user_id = str(getattr(user, "user_id", None) or getattr(user, "id", None) or "unknown")
        persist_audit_event(
            audit_session,
            ActionAuditRecord(
                tenant_id=tenant_id,
                actor=user_id,
                actor_id=user_id,
                actor_type="user",
                action="report.export_generated",
                category="operations",
                outcome="success",
                resource_type="discrepancy_export",
                resource_id=f"export_{uuid.uuid4().hex}",
                idempotency_key=f"discrepancy-export:{uuid.uuid4().hex}",
                details={
                    "filters": {
                        "from": dt_from.isoformat() if dt_from else None,
                        "to": dt_to.isoformat() if dt_to else None,
                        "anomaly_type": anomaly_type or None,
                        "query_present": bool(search),
                    },
                    "period_start": dt_from.isoformat() if dt_from else None,
                    "period_end": dt_to.isoformat() if dt_to else None,
                    "generated_at": generated_at.isoformat(),
                    "row_count": row_count,
                    "format": "csv",
                },
            ),
            event_type="report.export_generated",
        )
        audit_session.commit()
    except Exception as exc:
        audit_session.rollback()
        logger.error(
            "CSV export audit preparation failed (error_type=%s).",
            type(exc).__name__,
        )
        return jsonify({"error": "export_audit_failed", "message": "Export could not be audited."}), 503
    finally:
        audit_session.close()

    safe_tenant_id = re.sub(r"[^A-Za-z0-9_.-]", "_", tenant_id)[:64] or "tenant"
    filename = f"pesaguard-discrepancies-{safe_tenant_id}-{generated_at.strftime('%Y%m%d')}.csv"
    logger.info("Streaming discrepancy CSV export (row_count=%s).", row_count)
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={
            "Content-Disposition": f"attachment; filename={filename}",
            "Cache-Control": "private, no-store",
            "Pragma": "no-cache",
        },
    )
