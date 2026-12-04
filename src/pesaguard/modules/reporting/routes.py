"""Tenant-scoped reporting and analytics routes for the dashboard host."""

from __future__ import annotations

import csv
import io
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from flask import Flask, jsonify, request, send_file

from pesaguard.modules.identity.auth_rbac import require_auth
from pesaguard_backend_pipeline.models import Discrepancy


@dataclass(frozen=True)
class ReportingRouteDependencies:
    session_factory: Callable[[], Any]
    current_tenant_id: Callable[[], str | None]
    build_sla_context: Callable[[Discrepancy], dict[str, Any]]
    normalize_datetime: Callable[[Any], datetime | None]
    query_int: Callable[[str, int, int, int], tuple[Any, Any]]
    validate_filter: Callable[[str, str, set[str]], Any]
    sanitize_csv_cell: Callable[[Any], str]


def register_reporting_routes(
    app: Flask,
    dependencies: ReportingRouteDependencies,
) -> None:
    """Register dashboard reporting endpoints while preserving their route names."""

    @app.route("/analytics/sla-metrics", methods=["GET"])
    @require_auth("read:discrepancies")
    def analytics_sla_metrics():
        tenant_id = dependencies.current_tenant_id()
        session = dependencies.session_factory()
        try:
            query = session.query(Discrepancy).filter(Discrepancy.severity == "critical")
            if tenant_id is not None:
                query = query.filter(Discrepancy.tenant_id == tenant_id)
            discrepancies = query.all()

            on_track = warning = breaching = 0
            for item in discrepancies:
                sla_status = dependencies.build_sla_context(item).get(
                    "sla_status", "on_track"
                )
                if sla_status == "on_track":
                    on_track += 1
                elif sla_status == "warning":
                    warning += 1
                elif sla_status == "breaching":
                    breaching += 1

            return jsonify({
                "on_track": on_track,
                "warning": warning,
                "breaching": breaching,
                "total": len(discrepancies),
            }), 200
        finally:
            session.close()

    @app.route("/analytics/resolution-times", methods=["GET"])
    @require_auth("read:discrepancies")
    def analytics_resolution_times():
        tenant_id = dependencies.current_tenant_id()
        session = dependencies.session_factory()
        try:
            query = session.query(Discrepancy).filter(
                Discrepancy.resolved.is_(True),
                Discrepancy.resolved_at.isnot(None),
                Discrepancy.detected_at.isnot(None),
            )
            if tenant_id is not None:
                query = query.filter(Discrepancy.tenant_id == tenant_id)
            resolved_items = query.all()

            if not resolved_items:
                return jsonify({
                    "average_resolution_time": 0,
                    "median_resolution_time": 0,
                    "p95_resolution_time": 0,
                }), 200

            resolution_times = []
            for item in resolved_items:
                detected = dependencies.normalize_datetime(item.detected_at)
                resolved = dependencies.normalize_datetime(item.resolved_at)
                if detected and resolved:
                    resolution_times.append(
                        max(0, int((resolved - detected).total_seconds() // 60))
                    )

            if not resolution_times:
                return jsonify({
                    "average_resolution_time": 0,
                    "median_resolution_time": 0,
                    "p95_resolution_time": 0,
                }), 200

            resolution_times.sort()
            average = sum(resolution_times) // len(resolution_times)
            median = resolution_times[len(resolution_times) // 2]
            p95_index = max(0, int(len(resolution_times) * 0.95) - 1)
            p95 = resolution_times[p95_index]

            return jsonify({
                "average_resolution_time": average,
                "median_resolution_time": median,
                "p95_resolution_time": p95,
            }), 200
        finally:
            session.close()

    @app.route("/analytics/operator-stats", methods=["GET"])
    @require_auth("read:discrepancies")
    def analytics_operator_stats():
        tenant_id = dependencies.current_tenant_id()
        session = dependencies.session_factory()
        try:
            query = session.query(Discrepancy)
            if tenant_id is not None:
                query = query.filter(Discrepancy.tenant_id == tenant_id)
            discrepancies = query.all()

            operator_data: dict[str, dict[str, Any]] = {}
            for item in discrepancies:
                assignee = item.assignee or "Unassigned"
                data = operator_data.setdefault(assignee, {
                    "assigned_count": 0,
                    "resolved_count": 0,
                    "total_resolution_time": 0,
                    "resolution_samples": 0,
                })
                data["assigned_count"] += 1
                if item.resolved:
                    data["resolved_count"] += 1
                    detected = dependencies.normalize_datetime(item.detected_at)
                    resolved = dependencies.normalize_datetime(item.resolved_at)
                    if detected and resolved:
                        minutes = max(
                            0,
                            int((resolved - detected).total_seconds() // 60),
                        )
                        data["total_resolution_time"] += minutes
                        data["resolution_samples"] += 1

            stats = []
            for operator, data in operator_data.items():
                avg_time = (
                    data["total_resolution_time"] // data["resolution_samples"]
                    if data["resolution_samples"]
                    else 0
                )
                stats.append({
                    "operator": operator,
                    "assigned_count": data["assigned_count"],
                    "resolved_count": data["resolved_count"],
                    "average_resolution_time": avg_time,
                })

            stats.sort(key=lambda item: item["resolved_count"], reverse=True)
            return jsonify(stats), 200
        finally:
            session.close()

    @app.route("/discrepancies/export/csv", methods=["GET"])
    @require_auth("read:discrepancies")
    def export_discrepancies_csv():
        status = request.args.get("status", "").strip()
        severity = request.args.get("severity", "").strip()
        resolved = request.args.get("resolved", "").strip()
        anomaly_type = request.args.get("anomaly_type", "").strip()
        query_text = request.args.get("q", "").strip()
        tenant_id = dependencies.current_tenant_id()
        if not tenant_id:
            return jsonify({
                "error": "tenant_context_required",
                "message": "Authenticated tenant context is required.",
            }), 403
        error = dependencies.validate_filter(
            "status",
            status,
            {
                "needs_review", "assigned", "resolved", "open", "closed", "pending",
                "reviewed", "escalated", "missing_payment", "missing_transaction",
                "amount_mismatch", "duplicate",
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
        if len(anomaly_type) > 100:
            return jsonify({
                "error": "invalid_parameter",
                "message": "anomaly_type must be 100 characters or fewer.",
            }), 400
        if len(query_text) > 200:
            return jsonify({
                "error": "invalid_parameter",
                "message": "q must be 200 characters or fewer.",
            }), 400

        session = dependencies.session_factory()
        try:
            rows = session.query(Discrepancy).filter(
                Discrepancy.tenant_id == tenant_id
            )
            if status:
                rows = rows.filter(
                    (Discrepancy.anomaly_type == status)
                    | (Discrepancy.status == status)
                )
            if severity:
                rows = rows.filter(Discrepancy.severity == severity)
            if anomaly_type:
                rows = rows.filter(Discrepancy.anomaly_type == anomaly_type)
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

            items = rows.order_by(Discrepancy.detected_at.desc()).all()

            text_buffer = io.StringIO()
            writer = csv.DictWriter(text_buffer, fieldnames=[
                "id", "trans_id", "anomaly_type", "severity", "status", "resolved",
                "tenant_id", "assignee", "detected_at", "resolved_at", "notes",
            ])
            writer.writeheader()
            for item in items:
                writer.writerow({
                    "id": dependencies.sanitize_csv_cell(item.id),
                    "trans_id": dependencies.sanitize_csv_cell(item.trans_id),
                    "anomaly_type": dependencies.sanitize_csv_cell(item.anomaly_type),
                    "severity": dependencies.sanitize_csv_cell(item.severity),
                    "status": dependencies.sanitize_csv_cell(item.status),
                    "resolved": "Yes" if item.resolved else "No",
                    "tenant_id": dependencies.sanitize_csv_cell(item.tenant_id or "N/A"),
                    "assignee": dependencies.sanitize_csv_cell(item.assignee or "Unassigned"),
                    "detected_at": dependencies.sanitize_csv_cell(
                        item.detected_at.isoformat() if item.detected_at else ""
                    ),
                    "resolved_at": dependencies.sanitize_csv_cell(
                        item.resolved_at.isoformat() if item.resolved_at else ""
                    ),
                    "notes": dependencies.sanitize_csv_cell(item.notes or ""),
                })

            buffer = io.BytesIO(text_buffer.getvalue().encode("utf-8"))
            buffer.seek(0)
            return send_file(
                buffer,
                mimetype="text/csv",
                as_attachment=True,
                download_name=(
                    "pesaguard_incidents_"
                    f"{datetime.now(UTC).strftime('%Y%m%d_%H%M%S')}.csv"
                ),
            )
        finally:
            session.close()

    @app.route("/analytics/incident-trends", methods=["GET"])
    @require_auth("read:discrepancies")
    def analytics_incident_trends():
        tenant_id = dependencies.current_tenant_id()
        session = dependencies.session_factory()
        try:
            now = datetime.now(UTC)

            def scoped(query):
                return (
                    query.filter(Discrepancy.tenant_id == tenant_id)
                    if tenant_id is not None
                    else query
                )

            weekly_data = []
            for week_offset in range(3, -1, -1):
                week_start = now - timedelta(days=7 * (week_offset + 1))
                week_end = now - timedelta(days=7 * week_offset)
                count = scoped(session.query(Discrepancy).filter(
                    Discrepancy.detected_at >= week_start,
                    Discrepancy.detected_at < week_end,
                )).count()
                resolved = scoped(session.query(Discrepancy).filter(
                    Discrepancy.detected_at >= week_start,
                    Discrepancy.detected_at < week_end,
                    Discrepancy.resolved.is_(True),
                )).count()
                weekly_data.append({
                    "week": f"W{4-week_offset}",
                    "incidents": count,
                    "resolved": resolved,
                    "open": count - resolved,
                })

            monthly_data = []
            for month_offset in range(11, -1, -1):
                month_start = (
                    now.replace(day=1) - timedelta(days=month_offset * 30)
                ).replace(day=1)
                month_end = (month_start + timedelta(days=32)).replace(day=1)
                count = scoped(session.query(Discrepancy).filter(
                    Discrepancy.detected_at >= month_start,
                    Discrepancy.detected_at < month_end,
                )).count()
                resolved = scoped(session.query(Discrepancy).filter(
                    Discrepancy.detected_at >= month_start,
                    Discrepancy.detected_at < month_end,
                    Discrepancy.resolved.is_(True),
                )).count()
                monthly_data.append({
                    "month": month_start.strftime("%b"),
                    "incidents": count,
                    "resolved": resolved,
                    "open": count - resolved,
                })

            return jsonify({"weekly": weekly_data, "monthly": monthly_data}), 200
        finally:
            session.close()

    @app.route("/analytics/reconciliation-report", methods=["GET"])
    @require_auth("read:discrepancies")
    def reconciliation_report():
        days, error = dependencies.query_int("days", 7, 1, 3650)
        if error:
            return error
        tenant_id = dependencies.current_tenant_id()
        session = dependencies.session_factory()
        try:
            cutoff = datetime.now(UTC) - timedelta(days=days)
            query = session.query(Discrepancy).filter(
                Discrepancy.detected_at >= cutoff
            )
            if tenant_id is not None:
                query = query.filter(Discrepancy.tenant_id == tenant_id)
            all_items = query.all()

            total = len(all_items)
            resolved = sum(1 for item in all_items if item.resolved)
            open_count = total - resolved

            by_severity: dict[str, int] = {}
            by_status: dict[str, int] = {}
            for item in all_items:
                severity = item.severity or "unknown"
                by_severity[severity] = by_severity.get(severity, 0) + 1
                status = item.status or "unknown"
                by_status[status] = by_status.get(status, 0) + 1

            resolution_times = [
                int((item.resolved_at - item.detected_at).total_seconds() // 60)
                for item in all_items
                if item.resolved and item.detected_at and item.resolved_at
            ]
            average_resolution_time = (
                sum(resolution_times) // len(resolution_times)
                if resolution_times
                else 0
            )

            return jsonify({
                "report_period_days": days,
                "generated_at": datetime.now(UTC).isoformat(),
                "summary": {
                    "total_incidents": total,
                    "resolved": resolved,
                    "open": open_count,
                    "resolution_rate": round(resolved / max(total, 1), 3),
                    "average_resolution_minutes": average_resolution_time,
                },
                "by_severity": by_severity,
                "by_status": by_status,
                "critical_count": by_severity.get("critical", 0),
                "sla_compliant_percentage": round(
                    (resolved / max(total, 1)) * 100, 1
                ),
            }), 200
        finally:
            session.close()


__all__ = ["ReportingRouteDependencies", "register_reporting_routes"]
