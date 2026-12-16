"""Centralized PesaGuard request-management operations."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
import hashlib
from typing import Any, Callable

from flask import Blueprint, jsonify, request
from sqlalchemy.exc import SQLAlchemyError

from pesaguard_backend_pipeline.action_audit import ActionAuditRecord, persist_audit_event
from pesaguard.modules.support.models import (
    PublicContactActivity,
    PublicContactEnquiry,
    PublicContactStatusHistory,
    RequestApproval,
    RequestAssignment,
    RequestCategory,
    RequestEscalation,
    RequestResolutionRecord,
    RequestSlaEvent,
    RequestType,
)
from pesaguard.modules.support.lifecycle import (
    StatusTransitionError,
    record_status_transition,
)


def _error(code: str, message: str, status: int):
    return jsonify({"error": code, "message": message}), status


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat()


def _record_admin_action(
    session: Any,
    user: Any,
    action: str,
    resource_type: str,
    resource_id: str,
    tenant_id: str,
    *,
    details: dict[str, Any] | None = None,
    reason: str | None = None,
) -> None:
    actor_id = str(getattr(user, "user_id", None) or getattr(user, "id", None) or "").strip()
    if not actor_id:
        raise ValueError("An authenticated administrator identity is required for audit logging.")
    audit_details = dict(details or {})
    audit_details["reason"] = (
        "Administrator decision recorded; rationale is retained with the linked request."
        if reason
        else "Administrator action recorded."
    )
    if reason:
        reason_bytes = reason.strip().encode("utf-8")
        audit_details["reason_sha256"] = hashlib.sha256(reason_bytes).hexdigest()
        audit_details["reason_length"] = len(reason_bytes)
    persist_audit_event(
        session,
        ActionAuditRecord(
            tenant_id=tenant_id or "pesaguard-public-contact",
            actor=actor_id,
            actor_id=actor_id,
            actor_type="user",
            action=action,
            category="configuration" if resource_type == "request_category" else "operations",
            resource_type=resource_type,
            resource_id=resource_id,
            request_id=(request.headers.get("X-Request-ID") or "").strip()[:128] or None,
            correlation_id=(request.headers.get("X-Correlation-ID") or "").strip()[:128] or None,
            idempotency_key=f"request-management:{resource_id}:{action}:{uuid.uuid4().hex}",
            details=audit_details,
        ),
        event_type=action,
    )


def create_request_management_blueprint(
    session_factory: Callable[[], Any],
    require_auth_fn: Callable[..., Any],
    current_user_fn: Callable[[], Any],
) -> Blueprint:
    blueprint = Blueprint(
        "request_management",
        __name__,
        url_prefix="/api/v1/admin/requests",
    )

    def denied():
        return _error("forbidden", "You do not have permission to manage requests.", 403)

    @blueprint.get("/categories")
    @require_auth_fn("manage:all_tenants")
    def list_categories():
        session = session_factory()
        try:
            rows = session.query(RequestCategory).order_by(RequestCategory.name.asc()).all()
            return jsonify([
                {
                    "id": row.id,
                    "name": row.name,
                    "slug": row.slug,
                    "description": row.description,
                    "defaultPriority": row.default_priority,
                    "approvalRequired": row.approval_required,
                    "active": row.active,
                }
                for row in rows
            ])
        finally:
            session.close()

    @blueprint.post("/categories")
    @require_auth_fn("manage:all_tenants")
    def create_category():
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return _error("invalid_request", "Provide valid category details.", 400)
        name = str(payload.get("name", "")).strip()
        slug = str(payload.get("slug", "")).strip().lower()
        description = str(payload.get("description", "")).strip()
        default_priority = str(payload.get("defaultPriority", "normal")).strip()
        if not name or len(name) > 120 or not slug or len(slug) > 120:
            return _error("invalid_category", "Provide a valid name and slug.", 400)
        if default_priority not in {"low", "normal", "high", "urgent", "critical"}:
            return _error("invalid_priority", "Choose a valid default priority.", 400)
        if not isinstance(payload.get("approvalRequired", False), bool):
            return _error("invalid_category", "Choose a valid approval setting.", 400)
        session = session_factory()
        try:
            existing = session.query(RequestCategory).filter_by(slug=slug).one_or_none()
            if existing is not None:
                return _error("category_conflict", "A category with this slug already exists.", 409)
            row = RequestCategory(
                id=f"cat_{uuid.uuid4().hex}",
                name=name,
                slug=slug,
                description=description,
                default_priority=default_priority,
                approval_required=payload.get("approvalRequired", False),
                active=True,
            )
            session.add(row)
            _record_admin_action(
                session,
                current_user_fn(),
                "support.request_category.created",
                "request_category",
                row.id,
                "pesaguard-public-contact",
                details={
                    "slug": row.slug,
                    "default_priority": row.default_priority,
                    "approval_required": row.approval_required,
                },
            )
            session.commit()
            return jsonify({"id": row.id, "name": row.name, "slug": row.slug}), 201
        except SQLAlchemyError:
            session.rollback()
            return _error("service_unavailable", "The category could not be saved.", 503)
        finally:
            session.close()

    @blueprint.get("/queue")
    @require_auth_fn("manage:all_tenants")
    def queue():
        session = session_factory()
        try:
            status = str(request.args.get("status", "")).strip()
            priority = str(request.args.get("priority", "")).strip()
            query = session.query(PublicContactEnquiry)
            if status:
                query = query.filter(PublicContactEnquiry.status == status)
            if priority:
                query = query.filter(PublicContactEnquiry.priority == priority)
            rows = query.order_by(PublicContactEnquiry.created_at.desc()).limit(200).all()
            return jsonify({
                "items": [
                    {
                        "id": row.id,
                        "reference": row.reference_number,
                        "title": row.subject,
                        "organization": row.organization,
                        "priority": row.priority,
                        "status": row.status,
                        "assignedTo": row.assigned_to,
                        "submittedAt": _iso(row.created_at),
                        "slaDueAt": _iso(row.sla_due_at),
                    }
                    for row in rows
                ]
            })
        finally:
            session.close()

    @blueprint.post("/<request_id>/accept")
    @require_auth_fn("manage:all_tenants")
    def accept_request(request_id: str):
        session = session_factory()
        try:
            row = session.query(PublicContactEnquiry).filter_by(id=request_id).with_for_update().one_or_none()
            if row is None:
                return _error("not_found", "Request not found.", 404)
            user = current_user_fn()
            if row.status not in {"new", "open"}:
                return _error("invalid_transition", "This request cannot be accepted from its current status.", 409)
            record_status_transition(
                session,
                row,
                "under_review",
                actor_type="administrator",
                actor_id=str(user.user_id),
            )
            session.add(PublicContactActivity(
                id=str(uuid.uuid4()),
                enquiry_id=row.id,
                administrator_id=str(user.user_id),
                activity_type="note",
                summary="Administrator accepted the request for review.",
            ))
            _record_admin_action(
                session,
                user,
                "support.request.accepted",
                "public_contact_request",
                row.id,
                row.tenant_id,
                details={"status": row.status},
            )
            session.commit()
            return jsonify({"id": row.id, "status": row.status})
        except StatusTransitionError:
            session.rollback()
            return _error("invalid_transition", "This request cannot be accepted.", 409)
        except SQLAlchemyError:
            session.rollback()
            return _error("service_unavailable", "The request could not be accepted.", 503)
        finally:
            session.close()

    @blueprint.post("/<request_id>/assign")
    @require_auth_fn("manage:all_tenants")
    def assign_request(request_id: str):
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return _error("invalid_request", "Provide a staff assignee and optional reason.", 400)
        assigned_to = str(payload.get("assignedTo", "")).strip()
        reason = str(payload.get("reason", "")).strip()
        if not assigned_to:
            return _error("invalid_assignment", "Choose an active staff member.", 400)
        session = session_factory()
        try:
            row = session.query(PublicContactEnquiry).filter_by(id=request_id).with_for_update().one_or_none()
            if row is None:
                return _error("not_found", "Request not found.", 404)
            user = current_user_fn()
            session.query(RequestAssignment).filter_by(request_id=row.id, released_at=None).update({
                "released_at": datetime.now(UTC),
            })
            assignment = RequestAssignment(
                id=f"asg_{uuid.uuid4().hex}",
                request_id=row.id,
                tenant_id=row.tenant_id,
                assigned_to=assigned_to,
                assigned_by=str(user.user_id),
                reason=reason or None,
            )
            session.add(assignment)
            row.assigned_to = assigned_to
            record_status_transition(
                session,
                row,
                "assigned",
                actor_type="administrator",
                actor_id=str(user.user_id),
            )
            _record_admin_action(
                session,
                user,
                "support.request.assigned",
                "public_contact_request",
                row.id,
                row.tenant_id,
                details={"assigned_to": assigned_to, "status": row.status},
                reason=reason or None,
            )
            session.commit()
            return jsonify({"id": assignment.id, "assignedTo": assigned_to, "status": row.status})
        except StatusTransitionError:
            session.rollback()
            return _error("invalid_transition", "This request cannot be assigned from its current status.", 409)
        except SQLAlchemyError:
            session.rollback()
            return _error("service_unavailable", "The request could not be assigned.", 503)
        finally:
            session.close()

    @blueprint.post("/<request_id>/resolve")
    @require_auth_fn("manage:all_tenants")
    def resolve_request(request_id: str):
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return _error("invalid_request", "Provide a resolution summary.", 400)
        summary = str(payload.get("summary", "")).strip()
        if len(summary) < 10 or len(summary) > 10_000:
            return _error("invalid_resolution", "Use a resolution summary between 10 and 10,000 characters.", 400)
        session = session_factory()
        try:
            row = session.query(PublicContactEnquiry).filter_by(id=request_id).with_for_update().one_or_none()
            if row is None:
                return _error("not_found", "Request not found.", 404)
            user = current_user_fn()
            record_status_transition(
                session,
                row,
                "resolved",
                actor_type="administrator",
                actor_id=str(user.user_id),
            )
            existing = session.query(RequestResolutionRecord).filter_by(request_id=row.id).one_or_none()
            if existing is None:
                session.add(RequestResolutionRecord(
                    request_id=row.id,
                    tenant_id=row.tenant_id,
                    resolved_by=str(user.user_id),
                    summary=summary,
                ))
            else:
                existing.resolved_by = str(user.user_id)
                existing.summary = summary
            session.add(RequestSlaEvent(
                id=f"sla_{uuid.uuid4().hex}",
                request_id=row.id,
                tenant_id=row.tenant_id,
                event_type="closed",
                details={"action": "resolution_recorded"},
            ))
            _record_admin_action(
                session,
                user,
                "support.request.resolved",
                "public_contact_request",
                row.id,
                row.tenant_id,
                details={"status": row.status},
                reason=summary,
            )
            session.commit()
            return jsonify({"id": row.id, "status": row.status})
        except StatusTransitionError:
            session.rollback()
            return _error("invalid_transition", "This request cannot be resolved from its current status.", 409)
        except SQLAlchemyError:
            session.rollback()
            return _error("service_unavailable", "The request could not be resolved.", 503)
        finally:
            session.close()

    @blueprint.post("/<request_id>/request-information")
    @require_auth_fn("manage:all_tenants")
    def request_information(request_id: str):
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return _error("invalid_request", "Provide the information required.", 400)
        information = str(payload.get("information", "")).strip()
        if len(information) < 10 or len(information) > 10_000:
            return _error("invalid_information", "Provide at least 10 characters and no more than 10,000.", 400)
        session = session_factory()
        try:
            row = session.query(PublicContactEnquiry).filter_by(id=request_id).with_for_update().one_or_none()
            if row is None:
                return _error("not_found", "Request not found.", 404)
            user = current_user_fn()
            record_status_transition(
                session,
                row,
                "waiting_for_customer",
                actor_type="administrator",
                actor_id=str(user.user_id),
            )
            session.add(RequestSlaEvent(
                id=f"sla_{uuid.uuid4().hex}",
                request_id=row.id,
                tenant_id=row.tenant_id,
                event_type="paused",
                paused=True,
                details={"reason": information},
            ))
            _record_admin_action(
                session,
                user,
                "support.request.information_requested",
                "public_contact_request",
                row.id,
                row.tenant_id,
                details={"status": row.status},
                reason=information,
            )
            session.commit()
            return jsonify({"id": row.id, "status": row.status})
        except StatusTransitionError:
            session.rollback()
            return _error("invalid_transition", "This request cannot await additional information.", 409)
        except SQLAlchemyError:
            session.rollback()
            return _error("service_unavailable", "The information request could not be recorded.", 503)
        finally:
            session.close()

    @blueprint.post("/<request_id>/hold")
    @require_auth_fn("manage:all_tenants")
    def hold_request(request_id: str):
        payload = request.get_json(silent=True)
        reason = str(payload.get("reason", "")).strip() if isinstance(payload, dict) else ""
        if len(reason) < 3 or len(reason) > 2_000:
            return _error("invalid_hold", "Provide a hold reason.", 400)
        session = session_factory()
        try:
            row = session.query(PublicContactEnquiry).filter_by(id=request_id).with_for_update().one_or_none()
            if row is None:
                return _error("not_found", "Request not found.", 404)
            user = current_user_fn()
            record_status_transition(
                session,
                row,
                "on_hold",
                actor_type="administrator",
                actor_id=str(user.user_id),
            )
            session.add(RequestSlaEvent(
                id=f"sla_{uuid.uuid4().hex}",
                request_id=row.id,
                tenant_id=row.tenant_id,
                event_type="paused",
                paused=True,
                details={"reason": reason},
            ))
            _record_admin_action(
                session,
                user,
                "support.request.held",
                "public_contact_request",
                row.id,
                row.tenant_id,
                details={"status": row.status},
                reason=reason,
            )
            session.commit()
            return jsonify({"id": row.id, "status": row.status})
        except StatusTransitionError:
            session.rollback()
            return _error("invalid_transition", "This request cannot be placed on hold.", 409)
        except SQLAlchemyError:
            session.rollback()
            return _error("service_unavailable", "The request could not be held.", 503)
        finally:
            session.close()

    @blueprint.post("/<request_id>/resume")
    @require_auth_fn("manage:all_tenants")
    def resume_request(request_id: str):
        session = session_factory()
        try:
            row = session.query(PublicContactEnquiry).filter_by(id=request_id).with_for_update().one_or_none()
            if row is None:
                return _error("not_found", "Request not found.", 404)
            user = current_user_fn()
            record_status_transition(
                session,
                row,
                "in_progress",
                actor_type="administrator",
                actor_id=str(user.user_id),
            )
            session.add(RequestSlaEvent(
                id=f"sla_{uuid.uuid4().hex}",
                request_id=row.id,
                tenant_id=row.tenant_id,
                event_type="resumed",
                paused=False,
                details={"action": "processing_resumed"},
            ))
            _record_admin_action(
                session,
                user,
                "support.request.resumed",
                "public_contact_request",
                row.id,
                row.tenant_id,
                details={"status": row.status},
            )
            session.commit()
            return jsonify({"id": row.id, "status": row.status})
        except StatusTransitionError:
            session.rollback()
            return _error("invalid_transition", "This request cannot be resumed.", 409)
        except SQLAlchemyError:
            session.rollback()
            return _error("service_unavailable", "The request could not be resumed.", 503)
        finally:
            session.close()

    @blueprint.post("/<request_id>/approve")
    @require_auth_fn("manage:all_tenants")
    def approve_request(request_id: str):
        payload = request.get_json(silent=True)
        note = str(payload.get("decisionNote", "")).strip() if isinstance(payload, dict) else ""
        session = session_factory()
        try:
            row = session.query(PublicContactEnquiry).filter_by(id=request_id).with_for_update().one_or_none()
            if row is None:
                return _error("not_found", "Request not found.", 404)
            user = current_user_fn()
            approval = RequestApproval(
                id=f"apr_{uuid.uuid4().hex}",
                request_id=row.id,
                tenant_id=row.tenant_id,
                approval_level=1,
                approver_id=str(user.user_id),
                status="approved",
                decision_note=note or None,
                decided_at=datetime.now(UTC),
            )
            session.add(approval)
            record_status_transition(
                session,
                row,
                "approved",
                actor_type="administrator",
                actor_id=str(user.user_id),
            )
            _record_admin_action(
                session,
                user,
                "support.request.approved",
                "public_contact_request",
                row.id,
                row.tenant_id,
                details={"status": row.status},
                reason=note or None,
            )
            session.commit()
            return jsonify({"id": row.id, "status": row.status, "approval": "approved"})
        except StatusTransitionError:
            session.rollback()
            return _error("invalid_transition", "This request cannot be approved.", 409)
        except SQLAlchemyError:
            session.rollback()
            return _error("service_unavailable", "The approval could not be recorded.", 503)
        finally:
            session.close()

    @blueprint.post("/<request_id>/reject")
    @require_auth_fn("manage:all_tenants")
    def reject_request(request_id: str):
        payload = request.get_json(silent=True)
        reason = str(payload.get("reason", "")).strip() if isinstance(payload, dict) else ""
        if len(reason) < 3 or len(reason) > 2_000:
            return _error("invalid_rejection", "Provide a rejection reason.", 400)
        session = session_factory()
        try:
            row = session.query(PublicContactEnquiry).filter_by(id=request_id).with_for_update().one_or_none()
            if row is None:
                return _error("not_found", "Request not found.", 404)
            user = current_user_fn()
            approval = RequestApproval(
                id=f"apr_{uuid.uuid4().hex}",
                request_id=row.id,
                tenant_id=row.tenant_id,
                approval_level=1,
                approver_id=str(user.user_id),
                status="rejected",
                decision_note=reason,
                decided_at=datetime.now(UTC),
            )
            session.add(approval)
            record_status_transition(
                session,
                row,
                "rejected",
                actor_type="administrator",
                actor_id=str(user.user_id),
            )
            _record_admin_action(
                session,
                user,
                "support.request.rejected",
                "public_contact_request",
                row.id,
                row.tenant_id,
                details={"status": row.status},
                reason=reason,
            )
            session.commit()
            return jsonify({"id": row.id, "status": row.status, "approval": "rejected"})
        except StatusTransitionError:
            session.rollback()
            return _error("invalid_transition", "This request cannot be rejected.", 409)
        except SQLAlchemyError:
            session.rollback()
            return _error("service_unavailable", "The rejection could not be recorded.", 503)
        finally:
            session.close()

    @blueprint.post("/<request_id>/escalate")
    @require_auth_fn("manage:all_tenants")
    def escalate_request(request_id: str):
        payload = request.get_json(silent=True)
        reason = str(payload.get("reason", "")).strip() if isinstance(payload, dict) else ""
        if len(reason) < 3 or len(reason) > 2_000:
            return _error("invalid_escalation", "Provide an escalation reason.", 400)
        session = session_factory()
        try:
            row = session.query(PublicContactEnquiry).filter_by(id=request_id).with_for_update().one_or_none()
            if row is None:
                return _error("not_found", "Request not found.", 404)
            user = current_user_fn()
            record_status_transition(
                session,
                row,
                "escalated",
                actor_type="administrator",
                actor_id=str(user.user_id),
            )
            session.query(RequestEscalation).filter_by(request_id=row.id, status="open").update({
                "status": "resolved",
                "resolved_at": datetime.now(UTC),
            })
            level = session.query(RequestEscalation).filter_by(request_id=row.id).count() + 1
            session.add(RequestEscalation(
                id=f"esc_{uuid.uuid4().hex}",
                request_id=row.id,
                tenant_id=row.tenant_id,
                level=level,
                reason=reason,
                responsible_id=str(user.user_id),
                status="open",
            ))
            _record_admin_action(
                session,
                user,
                "support.request.escalated",
                "public_contact_request",
                row.id,
                row.tenant_id,
                details={"status": row.status, "level": level},
                reason=reason,
            )
            session.commit()
            return jsonify({"id": row.id, "status": row.status, "level": level})
        except StatusTransitionError:
            session.rollback()
            return _error("invalid_transition", "This request cannot be escalated.", 409)
        except SQLAlchemyError:
            session.rollback()
            return _error("service_unavailable", "The escalation could not be recorded.", 503)
        finally:
            session.close()

    @blueprint.post("/<request_id>/close")
    @require_auth_fn("manage:all_tenants")
    def close_request(request_id: str):
        session = session_factory()
        try:
            row = session.query(PublicContactEnquiry).filter_by(id=request_id).with_for_update().one_or_none()
            if row is None:
                return _error("not_found", "Request not found.", 404)
            user = current_user_fn()
            record_status_transition(
                session,
                row,
                "closed",
                actor_type="administrator",
                actor_id=str(user.user_id),
            )
            _record_admin_action(
                session,
                user,
                "support.request.closed",
                "public_contact_request",
                row.id,
                row.tenant_id,
                details={"status": row.status},
            )
            session.commit()
            return jsonify({"id": row.id, "status": row.status})
        except StatusTransitionError:
            session.rollback()
            return _error("invalid_transition", "This request cannot be closed.", 409)
        except SQLAlchemyError:
            session.rollback()
            return _error("service_unavailable", "The request could not be closed.", 503)
        finally:
            session.close()

    return blueprint
