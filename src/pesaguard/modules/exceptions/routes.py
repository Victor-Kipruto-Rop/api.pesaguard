"""Tenant-scoped discrepancy query routes for the dashboard host."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
import uuid

from flask import Flask, jsonify, request

from pesaguard.modules.audit.action_audit import ActionAuditRecord, persist_audit_event
from pesaguard.modules.identity.auth_rbac import AuthRBAC, require_auth
from pesaguard_backend_pipeline.models import (
    Discrepancy,
    DiscrepancyEvent,
    DiscrepancyFilterPreset,
)


@dataclass(frozen=True)
class DiscrepancyRouteDependencies:
    session_factory: Callable[[], Any]
    current_tenant_id: Callable[[], str | None]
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
            rows = session.query(Discrepancy)
            if status == "assigned":
                rows = rows.filter(
                    Discrepancy.assignee.isnot(None),
                    Discrepancy.assignee != "",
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
