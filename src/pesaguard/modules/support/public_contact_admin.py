"""Administrator API for public contact enquiries."""

from __future__ import annotations

import html
import uuid
from datetime import UTC, date, datetime, time, timedelta
from typing import Any
from urllib.parse import quote

from pesaguard_backend_pipeline.action_audit import ActionAuditRecord, persist_audit_event
from pesaguard_backend_pipeline.communications.application.email_service import EmailService
from pesaguard_backend_pipeline.communications.urls import public_url
from pesaguard_backend_pipeline.communications.core.enums import (
    CommunicationChannel,
    CommunicationPriority,
)
from pesaguard_backend_pipeline.communications.core.interfaces import NotificationRequest
from pesaguard.modules.notifications.models import (
    CommunicationNotification,
    CommunicationOutboxEntry,
)
from pesaguard_backend_pipeline.communications.outbox import replay_dead_letter
from flask import Blueprint, current_app, jsonify, request, send_file
from pesaguard_backend_pipeline.models import UserAccount
from pesaguard.modules.identity.auth_rbac import AuthRBAC
from pesaguard.modules.support.models import (
    PublicContactActivity,
    PublicContactEmailEvent,
    PublicContactEnquiry,
    PublicContactInternalNote,
    PublicContactMessage,
    PublicContactStatusHistory,
    RequestAttachment,
    RequestDocumentRequirement,
)
from pesaguard.modules.support.public_contact import (
    EMAIL_PATTERN,
    configured_contact_recipient,
    contact_admin_url,
    contact_reply_address,
)
from pesaguard.modules.support.lifecycle import (
    REQUEST_STATUSES,
    PUBLIC_STATUS_NAMES,
    StatusTransitionError,
    record_status_transition,
)
from sqlalchemy import func, or_
from sqlalchemy.exc import SQLAlchemyError
from pesaguard.modules.support.sla import enquiry_sla_deadline, support_sla_deadline
from pesaguard.infrastructure.storage.r2 import (
    R2ConfigurationError,
    R2ObjectStore,
    R2StorageError,
)
from werkzeug.utils import secure_filename

CONTACT_TENANT_ID = "pesaguard-public-contact"
ENQUIRY_STATUSES = REQUEST_STATUSES
ENQUIRY_PRIORITIES = frozenset({"low", "normal", "high", "urgent", "critical"})
ENQUIRY_TYPES = frozenset({"contact", "sales", "support", "security"})
SALES_STAGES = frozenset({
    "new_lead",
    "qualified",
    "demo_scheduled",
    "proposal_sent",
    "negotiation",
    "won",
    "lost",
})
MAX_MESSAGE_LENGTH = 10_000
EMAIL_STATUS_EVENT_TYPES = {
    "accepted": "email.sent",
    "delivered": "email.delivered",
    "deferred": "email.delivery_delayed",
    "bounced": "email.bounced",
    "complained": "email.complained",
    "failed": "email.failed",
}
ENQUIRY_SORT_FIELDS = {
    "created_at": PublicContactEnquiry.created_at,
    "updated_at": PublicContactEnquiry.updated_at,
    "priority": PublicContactEnquiry.priority,
    "status": PublicContactEnquiry.status,
    "reference": PublicContactEnquiry.reference_number,
}


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def _message_payload(message: PublicContactMessage) -> dict[str, Any]:
    return {
        "id": message.id,
        "sender_type": message.sender_type,
        "sender_id": message.sender_id,
        "message": message.message,
        "direction": message.direction,
        "message_type": message.message_type,
        "email_delivery_status": message.email_delivery_status,
        "email_provider": message.email_provider,
        "email_message_id": message.email_message_id,
        "created_at": _iso(message.created_at),
    }


def _document_requirement_payload(requirement: RequestDocumentRequirement) -> dict[str, Any]:
    return {
        "id": requirement.id,
        "title": requirement.title,
        "description": requirement.description,
        "required": requirement.required,
        "status": requirement.status,
        "due_at": _iso(requirement.due_at),
        "created_at": _iso(requirement.created_at),
        "updated_at": _iso(requirement.updated_at),
    }


def _admin_attachment_payload(attachment: RequestAttachment) -> dict[str, Any]:
    return {
        "id": attachment.id,
        "requirement_id": attachment.requirement_id,
        "file_name": attachment.file_name,
        "content_type": attachment.content_type,
        "size_bytes": attachment.size_bytes,
        "review_status": attachment.review_status,
        "review_message": attachment.review_message,
        "created_at": _iso(attachment.created_at),
        "reviewed_at": _iso(attachment.reviewed_at),
    }


def _customer_tracking_link(reference: str, page: str) -> str:
    return public_url(
        f"/track-request/{quote(reference, safe='')}/{quote(page, safe='')}"
    )


def _enquiry_payload(enquiry: PublicContactEnquiry) -> dict[str, Any]:
    return {
        "id": enquiry.id,
        "reference": enquiry.reference_number,
        "type": enquiry.enquiry_type,
        "source": enquiry.source,
        "full_name": enquiry.full_name,
        "email": enquiry.work_email,
        "organization": enquiry.organization,
        "subject": enquiry.subject,
        "initial_message": enquiry.message,
        "status": enquiry.status,
        "priority": enquiry.priority,
        "sales_stage": enquiry.sales_stage,
        "details": enquiry.details_json or {},
        "privacy_consent": enquiry.privacy_consent,
        "privacy_consent_at": _iso(enquiry.privacy_consent_at),
        "privacy_consent_version": enquiry.privacy_consent_version,
        "assigned_to": enquiry.assigned_to,
        "is_read": bool(enquiry.is_read),
        "notification_sent": bool(enquiry.notification_sent),
        "acknowledgement_sent": bool(enquiry.acknowledgement_sent),
        "first_response_at": _iso(enquiry.first_response_at),
        "resolved_at": _iso(enquiry.resolved_at),
        "closed_at": _iso(enquiry.closed_at),
        "sla_due_at": _iso(enquiry.sla_due_at),
        "escalation_level": enquiry.escalation_level,
        "next_follow_up_at": _iso(enquiry.next_follow_up_at),
        "demo_scheduled_at": _iso(enquiry.demo_scheduled_at),
        "created_at": _iso(enquiry.created_at),
        "updated_at": _iso(enquiry.updated_at),
    }


def _activity_payload(activity: PublicContactActivity) -> dict[str, Any]:
    return {
        "id": activity.id,
        "administrator_id": activity.administrator_id,
        "activity_type": activity.activity_type,
        "summary": activity.summary,
        "scheduled_at": _iso(activity.scheduled_at),
        "created_at": _iso(activity.created_at),
    }


def _parse_scheduled_at(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        scheduled_at = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if scheduled_at.tzinfo is None or scheduled_at.utcoffset() is None:
        return None
    return scheduled_at.astimezone(UTC)


def _support_sla_deadline(enquiry: PublicContactEnquiry, priority: str) -> datetime:
    created_at = enquiry.created_at
    if created_at.tzinfo is None or created_at.utcoffset() is None:
        created_at = created_at.replace(tzinfo=UTC)
    if enquiry.enquiry_type == "security":
        return enquiry_sla_deadline("security", priority, now=created_at)
    return support_sla_deadline(priority, now=created_at)


def create_public_contact_admin_blueprint(
    session_factory,
    require_auth_fn,
    current_user_fn,
) -> Blueprint:
    blueprint = Blueprint("public_contact_admin", __name__, url_prefix="/api/v1/admin/contact")

    def authorized_user():
        user = current_user_fn()
        if (
            user is None
            or getattr(user, "principal_type", "user") != "user"
            or not AuthRBAC.has_role(user, "super-admin")
            or not AuthRBAC.check_permission(user, "manage:all_tenants")
        ):
            return None
        return user

    def authorized_response():
        if authorized_user() is None:
            return jsonify({"error": "forbidden", "message": "Access is not permitted."}), 403
        return None

    def record_admin_action(session, user, action: str, resource_id: str, details: dict[str, Any]) -> None:
        user_id = str(user.user_id)
        request_id = (request.headers.get("X-Request-ID") or "").strip()[:128] or None
        correlation_id = (request.headers.get("X-Correlation-ID") or "").strip()[:128] or None
        operation_key = request.headers.get("Idempotency-Key") or request_id or uuid.uuid4().hex
        audit = ActionAuditRecord(
            tenant_id=CONTACT_TENANT_ID,
            actor=user_id,
            actor_id=user_id,
            actor_type="user",
            action=action,
            category="operations",
            resource_type="public_contact_enquiry",
            resource_id=resource_id,
            request_id=request_id,
            correlation_id=correlation_id,
            idempotency_key=f"contact:{resource_id}:{action}:{operation_key}",
            details=details,
        )
        persist_audit_event(session, audit, event_type=action)

    @blueprint.get("/administrators")
    @require_auth_fn("manage:all_tenants")
    def list_administrators():
        if denied := authorized_response():
            return denied
        session = session_factory()
        try:
            administrators = (
                session.query(UserAccount)
                .filter_by(status="active")
                .order_by(UserAccount.username.asc())
                .all()
            )
            return jsonify({
                "items": [
                    {"id": administrator.id, "username": administrator.username}
                    for administrator in administrators
                    if AuthRBAC.has_role(administrator, "super-admin")
                    and AuthRBAC.has_permission_for_roles(administrator.roles, "manage:all_tenants")
                ],
            })
        finally:
            session.close()

    @blueprint.get("/statistics")
    @require_auth_fn("manage:all_tenants")
    def statistics():
        if denied := authorized_response():
            return denied
        session = session_factory()
        try:
            total = session.query(PublicContactEnquiry).count()
            status_counts = {
                status: session.query(PublicContactEnquiry).filter_by(status=status).count()
                    for status in sorted(ENQUIRY_STATUSES)
            }
            unread = session.query(PublicContactEnquiry).filter_by(is_read=False).count()
            overdue_counts = {
                enquiry_type: count
                for enquiry_type, count in session.query(
                    PublicContactEnquiry.enquiry_type,
                    func.count(PublicContactEnquiry.id),
                )
                .filter(
                    PublicContactEnquiry.sla_due_at < datetime.now(UTC),
                    PublicContactEnquiry.first_response_at.is_(None),
                    PublicContactEnquiry.status.notin_(("resolved", "closed")),
                )
                .group_by(PublicContactEnquiry.enquiry_type)
                .all()
            }
            failed_notifications = (
                session.query(CommunicationOutboxEntry)
                .filter_by(tenant_id=CONTACT_TENANT_ID, status="dead_letter")
                .count()
            )
            awaiting_assignment = (
                session.query(PublicContactEnquiry)
                .filter(
                    PublicContactEnquiry.assigned_to.is_(None),
                    PublicContactEnquiry.status.notin_((
                        "resolved", "closed", "rejected", "cancelled",
                    )),
                )
                .count()
            )
            by_priority = {
                priority: session.query(PublicContactEnquiry)
                .filter_by(priority=priority)
                .count()
                for priority in sorted(ENQUIRY_PRIORITIES)
            }
            workload_rows = (
                session.query(
                    PublicContactEnquiry.assigned_to,
                    func.count(PublicContactEnquiry.id),
                )
                .filter(
                    PublicContactEnquiry.assigned_to.is_not(None),
                    PublicContactEnquiry.status.notin_((
                        "resolved", "closed", "rejected", "cancelled",
                    )),
                )
                .group_by(PublicContactEnquiry.assigned_to)
                .all()
            )
            workload = {
                administrator_id: count
                for administrator_id, count in workload_rows
                if administrator_id
            }
            responded = (
                session.query(PublicContactEnquiry.created_at, PublicContactEnquiry.first_response_at)
                .filter(PublicContactEnquiry.first_response_at.is_not(None))
                .all()
            )
            response_durations = [
                (responded_at - created_at).total_seconds()
                for created_at, responded_at in responded
                if created_at and responded_at
                and (responded_at - created_at).total_seconds() >= 0
            ]
            resolved = (
                session.query(PublicContactEnquiry.created_at, PublicContactEnquiry.resolved_at)
                .filter(PublicContactEnquiry.resolved_at.is_not(None))
                .all()
            )
            resolution_durations = [
                (resolved_at - created_at).total_seconds()
                for created_at, resolved_at in resolved
                if created_at and resolved_at
                and (resolved_at - created_at).total_seconds() >= 0
            ]
            average_response_seconds = (
                round(sum(response_durations) / len(response_durations), 2)
                if response_durations
                else None
            )
            average_resolution_seconds = (
                round(sum(resolution_durations) / len(resolution_durations), 2)
                if resolution_durations
                else None
            )
            return jsonify({
                "total": total,
                "new": status_counts["new"],
                "unread": unread,
                "awaiting_assignment": awaiting_assignment,
                "assigned": sum(workload.values()),
                "in_progress": status_counts["in_progress"],
                "waiting_for_customer": status_counts["waiting_for_customer"],
                "resolved": status_counts["resolved"],
                "closed": status_counts["closed"],
                "failed_notifications": failed_notifications,
                "by_priority": by_priority,
                "workload_by_assignee": workload,
                "average_response_seconds": average_response_seconds,
                "average_resolution_seconds": average_resolution_seconds,
                "contact_overdue": overdue_counts.get("contact", 0),
                "sales_overdue": overdue_counts.get("sales", 0),
                "support_overdue": overdue_counts.get("support", 0),
                "security_overdue": overdue_counts.get("security", 0),
                "by_type": {
                    enquiry_type: session.query(PublicContactEnquiry)
                    .filter_by(enquiry_type=enquiry_type)
                    .count()
                    for enquiry_type in sorted(ENQUIRY_TYPES)
                },
                "sales_stages": {
                    stage: session.query(PublicContactEnquiry)
                    .filter_by(enquiry_type="sales", sales_stage=stage)
                    .count()
                    for stage in sorted(SALES_STAGES)
                },
            })
        finally:
            session.close()

    @blueprint.get("/enquiries")
    @require_auth_fn("manage:all_tenants")
    def list_enquiries():
        if denied := authorized_response():
            return denied
        page = _positive_int(request.args.get("page"), default=1, maximum=1_000_000)
        page_size = _positive_int(request.args.get("page_size"), default=25, maximum=100)
        session = session_factory()
        try:
            query = session.query(PublicContactEnquiry)
            status = request.args.get("status", "").strip()
            priority = request.args.get("priority", "").strip()
            enquiry_type = request.args.get("type", "").strip()
            assigned_to = request.args.get("assigned_to", "").strip()
            search = request.args.get("search", "").strip()[:254]
            unread = request.args.get("unread", "").strip().lower()
            date_from = _query_date(request.args.get("date_from"))
            date_to = _query_date(request.args.get("date_to"))
            sort_name = request.args.get("sort", "created_at").strip()
            sort_order = request.args.get("order", "desc").strip().lower()
            email_status = request.args.get("email_status", "").strip().lower()
            if request.args.get("date_from") and date_from is None:
                return _error("invalid_date_filter", "Use YYYY-MM-DD for date filters.", 400)
            if request.args.get("date_to") and date_to is None:
                return _error("invalid_date_filter", "Use YYYY-MM-DD for date filters.", 400)
            if date_to == date.max:
                return _error("invalid_date_filter", "End date is outside the supported range.", 400)
            if date_from and date_to and date_from > date_to:
                return _error("invalid_date_filter", "Start date must not follow end date.", 400)
            if sort_name not in ENQUIRY_SORT_FIELDS:
                return _error("invalid_sort", "Choose a supported sort field.", 400)
            if sort_order not in {"asc", "desc"}:
                return _error("invalid_sort", "Sort order must be asc or desc.", 400)
            if email_status and email_status not in {
                *EMAIL_STATUS_EVENT_TYPES,
                "queued",
                "dead_letter",
            }:
                return _error("invalid_email_status", "Choose a valid email delivery status.", 400)
            if status:
                if status not in ENQUIRY_STATUSES:
                    return _error("invalid_status", "Choose a valid enquiry status.", 400)
                query = query.filter_by(status=status)
            if priority:
                if priority not in ENQUIRY_PRIORITIES:
                    return _error("invalid_priority", "Choose a valid enquiry priority.", 400)
                query = query.filter_by(priority=priority)
            if enquiry_type:
                if enquiry_type not in ENQUIRY_TYPES:
                    return _error("invalid_type", "Choose a valid enquiry type.", 400)
                query = query.filter_by(enquiry_type=enquiry_type)
            if assigned_to:
                query = query.filter(
                    PublicContactEnquiry.assigned_to.is_(None)
                    if assigned_to == "unassigned"
                    else PublicContactEnquiry.assigned_to == assigned_to
                )
            if unread in {"true", "false"}:
                query = query.filter_by(is_read=unread == "false")
            if date_from:
                query = query.filter(
                    PublicContactEnquiry.created_at
                    >= datetime.combine(date_from, time.min, tzinfo=UTC)
                )
            if date_to:
                query = query.filter(
                    PublicContactEnquiry.created_at
                    < datetime.combine(date_to + timedelta(days=1), time.min, tzinfo=UTC)
                )
            if email_status in EMAIL_STATUS_EVENT_TYPES:
                matching_event = (
                    session.query(PublicContactEmailEvent.id)
                    .filter(
                        PublicContactEmailEvent.enquiry_id == PublicContactEnquiry.id,
                        PublicContactEmailEvent.event_type
                        == EMAIL_STATUS_EVENT_TYPES[email_status],
                    )
                    .exists()
                )
                query = query.filter(matching_event)
            elif email_status in {"queued", "dead_letter"}:
                matching_notifications = (
                    session.query(CommunicationNotification.id)
                    .filter(
                        CommunicationNotification.tenant_id == CONTACT_TENANT_ID,
                        CommunicationNotification.metadata_json["contact_enquiry_id"].as_string()
                        == PublicContactEnquiry.id,
                    )
                )
                matching_outbox = (
                    session.query(CommunicationOutboxEntry.id)
                    .filter(
                        CommunicationOutboxEntry.notification_id.in_(matching_notifications),
                        CommunicationOutboxEntry.status.in_(
                            ("pending", "retrying", "leased")
                            if email_status == "queued"
                            else ("dead_letter",)
                        ),
                    )
                    .exists()
                )
                query = query.filter(matching_outbox)
            if search:
                pattern = f"%{_escape_like(search)}%"
                query = query.filter(
                    PublicContactEnquiry.reference_number.ilike(pattern, escape="\\")
                    | PublicContactEnquiry.full_name.ilike(pattern, escape="\\")
                    | PublicContactEnquiry.work_email.ilike(pattern, escape="\\")
                    | PublicContactEnquiry.subject.ilike(pattern, escape="\\")
                )
            total = query.count()
            sort_field = ENQUIRY_SORT_FIELDS[sort_name]
            ordering = sort_field.asc() if sort_order == "asc" else sort_field.desc()
            rows = (
                query.order_by(ordering, PublicContactEnquiry.id.asc())
                .offset((page - 1) * page_size)
                .limit(page_size)
                .all()
            )
            return jsonify({
                "items": [_enquiry_payload(row) for row in rows],
                "page": page,
                "page_size": page_size,
                "total": total,
                "sort": sort_name,
                "order": sort_order,
            })
        finally:
            session.close()

    @blueprint.get("/enquiries/<enquiry_id>")
    @require_auth_fn("manage:all_tenants")
    def get_enquiry(enquiry_id: str):
        if denied := authorized_response():
            return denied
        session = session_factory()
        try:
            enquiry = session.query(PublicContactEnquiry).filter_by(id=enquiry_id).one_or_none()
            if enquiry is None:
                return _error("not_found", "Enquiry not found.", 404)
            messages = (
                session.query(PublicContactMessage)
                .filter_by(enquiry_id=enquiry.id)
                .order_by(PublicContactMessage.created_at.asc())
                .all()
            )
            notes = (
                session.query(PublicContactInternalNote)
                .filter_by(enquiry_id=enquiry.id)
                .order_by(PublicContactInternalNote.created_at.asc())
                .all()
            )
            activities = (
                session.query(PublicContactActivity)
                .filter_by(enquiry_id=enquiry.id)
                .order_by(PublicContactActivity.created_at.asc())
                .all()
            )
            status_history = (
                session.query(PublicContactStatusHistory)
                .filter_by(enquiry_id=enquiry.id)
                .order_by(
                    PublicContactStatusHistory.created_at.asc(),
                    PublicContactStatusHistory.id.asc(),
                )
                .all()
            )
            email_events = (
                session.query(PublicContactEmailEvent)
                .filter_by(enquiry_id=enquiry.id)
                .order_by(PublicContactEmailEvent.event_timestamp.asc())
                .all()
            )
            notifications = (
                session.query(CommunicationNotification)
                .filter_by(tenant_id=CONTACT_TENANT_ID)
                .filter(
                    or_(
                        CommunicationNotification.metadata_json["contact_enquiry_id"].as_string()
                        == enquiry.id,
                        CommunicationNotification.idempotency_key.in_(
                            [
                                f"{enquiry.idempotency_key}:team",
                                f"{enquiry.idempotency_key}:ack",
                            ]
                        ),
                        CommunicationNotification.idempotency_key.like(
                            f"contact-reply:{enquiry.id}:%"
                        ),
                        CommunicationNotification.idempotency_key.like(
                            f"contact-support-escalation:{enquiry.id}:%"
                        ),
                        CommunicationNotification.idempotency_key.like(
                            f"contact-demo:{enquiry.id}:%"
                        ),
                        CommunicationNotification.idempotency_key.like(
                            f"contact-sla-breach:{enquiry.id}:%"
                        ),
                    )
                )
                .order_by(CommunicationNotification.created_at.asc())
                .all()
            )
            outbox_entries = (
                session.query(CommunicationOutboxEntry)
                .filter(
                    CommunicationOutboxEntry.notification_id.in_(
                        [notification.id for notification in notifications]
                    )
                )
                .all()
                if notifications
                else []
            )
            outbox_statuses = {
                entry.notification_id: entry.status for entry in outbox_entries
            }
            session.commit()
            return jsonify({
                "enquiry": _enquiry_payload(enquiry),
                "messages": [_message_payload(message) for message in messages],
                "status_history": [
                    {
                        "from_status": PUBLIC_STATUS_NAMES.get(item.from_status)
                        if item.from_status
                        else None,
                        "to_status": PUBLIC_STATUS_NAMES.get(
                            item.to_status,
                            item.to_status,
                        ),
                        "actor_type": item.actor_type,
                        "created_at": _iso(item.created_at),
                    }
                    for item in status_history
                ],
                "notifications": [
                    {
                        "id": notification.id,
                        "purpose": (notification.metadata_json or {}).get("purpose", "reply"),
                        "status": notification.status,
                        "outbox_status": outbox_statuses.get(notification.id, "unknown"),
                    }
                    for notification in notifications
                ],
                "email_events": [
                    {
                        "id": event.id,
                        "message_id": event.message_id,
                        "provider": event.provider,
                        "event_type": event.event_type,
                        "event_timestamp": _iso(event.event_timestamp),
                    }
                    for event in email_events
                ],
                "internal_notes": [
                    {
                        "id": note.id,
                        "administrator_id": note.administrator_id,
                        "note": note.note,
                        "created_at": _iso(note.created_at),
                    }
                    for note in notes
                ],
                "activities": [_activity_payload(activity) for activity in activities],
            })
        except SQLAlchemyError as error:
            session.rollback()
            current_app.logger.error("Contact enquiry lookup failed (%s).", type(error).__name__)
            return _error("service_unavailable", "The enquiry is temporarily unavailable.", 503)
        finally:
            session.close()

    @blueprint.get("/enquiries/<enquiry_id>/messages")
    @require_auth_fn("manage:all_tenants")
    def list_messages(enquiry_id: str):
        if denied := authorized_response():
            return denied
        session = session_factory()
        try:
            if session.query(PublicContactEnquiry).filter_by(id=enquiry_id).one_or_none() is None:
                return _error("not_found", "Enquiry not found.", 404)
            messages = (
                session.query(PublicContactMessage)
                .filter_by(enquiry_id=enquiry_id)
                .order_by(PublicContactMessage.created_at.asc())
                .all()
            )
            return jsonify([_message_payload(message) for message in messages])
        finally:
            session.close()

    @blueprint.patch("/enquiries/<enquiry_id>")
    @require_auth_fn("manage:all_tenants")
    def update_enquiry(enquiry_id: str):
        if denied := authorized_response():
            return denied
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict) or not payload:
            return _error("invalid_request", "Provide at least one valid field.", 400)
        unknown = set(payload) - {
            "status",
            "priority",
            "is_read",
            "sales_stage",
            "sales_stage_reason",
        }
        if unknown:
            return _error("invalid_request", "One or more fields cannot be updated.", 400)
        if "status" in payload and payload["status"] not in ENQUIRY_STATUSES:
            return _error("invalid_status", "Choose a valid enquiry status.", 400)
        if "priority" in payload and payload["priority"] not in ENQUIRY_PRIORITIES:
            return _error("invalid_priority", "Choose a valid enquiry priority.", 400)
        if "sales_stage" in payload and payload["sales_stage"] not in SALES_STAGES:
            return _error("invalid_sales_stage", "Choose a valid sales stage.", 400)
        sales_stage_reason = payload.get("sales_stage_reason")
        if sales_stage_reason is not None and (
            not isinstance(sales_stage_reason, str)
            or len(sales_stage_reason.strip()) > 2000
        ):
            return _error("invalid_sales_stage_reason", "Use 2,000 characters or fewer.", 400)
        if sales_stage_reason is not None and payload.get("sales_stage") not in {"won", "lost"}:
            return _error("invalid_sales_stage_reason", "A reason is only valid for a won or lost outcome.", 400)
        if payload.get("sales_stage") == "lost" and not (
            isinstance(sales_stage_reason, str) and sales_stage_reason.strip()
        ):
            return _error("sales_loss_reason_required", "Enter a reason before marking the lead lost.", 400)
        if "is_read" in payload and not isinstance(payload["is_read"], bool):
            return _error("invalid_read_state", "Read state must be true or false.", 400)
        session = session_factory()
        try:
            enquiry = (
                session.query(PublicContactEnquiry)
                .filter_by(id=enquiry_id)
                .with_for_update()
                .one_or_none()
            )
            if enquiry is None:
                return _error("not_found", "Enquiry not found.", 404)
            if (
                "status" in payload
                and payload["status"] == "resolved"
                and enquiry.enquiry_type in {"support", "security"}
                and enquiry.status != "resolved"
            ):
                return _error(
                    "support_resolution_required",
                    "Use the Support resolution action to resolve this ticket.",
                    409,
                )
            if "sales_stage" in payload and enquiry.enquiry_type != "sales":
                return _error("invalid_sales_stage", "Only sales enquiries have a lead stage.", 400)
            if (
                payload.get("sales_stage") == "demo_scheduled"
                and enquiry.demo_scheduled_at is None
            ):
                return _error(
                    "demo_schedule_required",
                    "Schedule a demo before moving this lead to that stage.",
                    409,
                )
            updated_sla_due_at = None
            if (
                "priority" in payload
                and enquiry.enquiry_type in {"support", "security"}
                and payload["priority"] != enquiry.priority
            ):
                try:
                    updated_sla_due_at = _support_sla_deadline(enquiry, payload["priority"])
                except ValueError as error:
                    current_app.logger.error(
                        "Support SLA configuration is invalid (%s).",
                        type(error).__name__,
                    )
                    return _error("service_unavailable", "The ticket could not be updated.", 503)
            changed_fields = {
                field: payload[field]
                for field in ("status", "priority", "is_read", "sales_stage")
                if field in payload
            }
            previous_values = {
                field: getattr(enquiry, field)
                for field in changed_fields
            }
            if (
                "status" in changed_fields
                and previous_values["status"] != changed_fields["status"]
            ):
                try:
                    record_status_transition(
                        session,
                        enquiry,
                        changed_fields["status"],
                        actor_type="administrator",
                        actor_id=str(authorized_user().user_id),
                    )
                except StatusTransitionError:
                    return _error(
                        "invalid_transition",
                        "The request cannot move to that status.",
                        409,
                    )
            for field in changed_fields:
                if field in payload and field != "status":
                    setattr(enquiry, field, payload[field])
            if updated_sla_due_at is not None:
                enquiry.sla_due_at = updated_sla_due_at
            if (
                "sales_stage" in changed_fields
                and previous_values["sales_stage"] != payload["sales_stage"]
            ):
                stage_reason = (
                    sales_stage_reason.strip()
                    if isinstance(sales_stage_reason, str)
                    else ""
                )
                stage_summary = (
                    f"Sales stage changed from {previous_values['sales_stage'] or 'new lead'} "
                    f"to {payload['sales_stage'].replace('_', ' ')}."
                )
                if stage_reason:
                    stage_summary = f"{stage_summary} Reason: {stage_reason}"
                session.add(PublicContactActivity(
                    id=str(uuid.uuid4()),
                    enquiry_id=enquiry.id,
                    administrator_id=str(authorized_user().user_id),
                    activity_type="note",
                    summary=stage_summary,
                ))
            record_admin_action(
                session,
                authorized_user(),
                (
                    "contact.enquiry_read"
                    if changed_fields == {"is_read": True}
                    else "contact.enquiry_marked_unread"
                    if changed_fields == {"is_read": False}
                    else "contact.enquiry_updated"
                ),
                enquiry.id,
                {
                    "changes": {
                        field: {"from": previous_values[field], "to": value}
                        for field, value in changed_fields.items()
                    },
                },
            )
            session.commit()
            return jsonify(_enquiry_payload(enquiry))
        except SQLAlchemyError as error:
            session.rollback()
            current_app.logger.error("Contact enquiry update failed (%s).", type(error).__name__)
            return _error("service_unavailable", "The enquiry could not be updated.", 503)
        finally:
            session.close()

    @blueprint.post("/enquiries/<enquiry_id>/schedule-demo")
    @require_auth_fn("manage:all_tenants")
    def schedule_demo(enquiry_id: str):
        if denied := authorized_response():
            return denied
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict) or set(payload) != {"scheduled_at"}:
            return _error("invalid_request", "Provide a demo date and time.", 400)
        scheduled_at = _parse_scheduled_at(payload.get("scheduled_at"))
        if scheduled_at is None or scheduled_at <= datetime.now(UTC):
            return _error("invalid_schedule", "Choose a future date and time with a timezone.", 400)
        session = session_factory()
        try:
            enquiry = (
                session.query(PublicContactEnquiry)
                .filter_by(id=enquiry_id)
                .with_for_update()
                .one_or_none()
            )
            if enquiry is None:
                return _error("not_found", "Enquiry not found.", 404)
            if enquiry.enquiry_type != "sales":
                return _error("invalid_enquiry_type", "Only Sales leads can have demos scheduled.", 400)
            if enquiry.sales_stage in {"won", "lost"}:
                return _error("closed_sales_lead", "A closed Sales lead cannot be scheduled.", 409)
            previous_schedule = enquiry.demo_scheduled_at
            if (
                previous_schedule is not None
                and (previous_schedule.tzinfo is None or previous_schedule.utcoffset() is None)
            ):
                previous_schedule = previous_schedule.replace(tzinfo=UTC)
            if previous_schedule == scheduled_at:
                return jsonify({
                    "enquiry": _enquiry_payload(enquiry),
                    "already_scheduled": True,
                })

            administrator = authorized_user()
            sales_recipient = configured_contact_recipient("sales")
            assigned_administrator = None
            if enquiry.assigned_to:
                candidate = session.query(UserAccount).filter_by(
                    id=enquiry.assigned_to,
                    status="active",
                ).one_or_none()
                if (
                    candidate is not None
                    and AuthRBAC.has_role(candidate, "super-admin")
                    and AuthRBAC.has_permission_for_roles(candidate.roles, "manage:all_tenants")
                    and isinstance(candidate.email, str)
                    and EMAIL_PATTERN.fullmatch(candidate.email)
                ):
                    assigned_administrator = candidate
                    sales_recipient = candidate.email
            if not sales_recipient or not EMAIL_PATTERN.fullmatch(sales_recipient):
                current_app.logger.error("Sales demo notification recipient is missing or invalid.")
                return _error("service_unavailable", "The demo could not be scheduled.", 503)

            activity_id = str(uuid.uuid4())
            when = scheduled_at.isoformat(timespec="minutes")
            action = "rescheduled" if previous_schedule is not None else "scheduled"
            escaped_name = html.escape(enquiry.full_name)
            escaped_reference = html.escape(enquiry.reference_number)
            escaped_when = html.escape(when)
            customer_subject = (
                "Your PesaGuard demo has been rescheduled"
                if previous_schedule is not None
                else "Your PesaGuard demo is scheduled"
            )
            customer_message = (
                f"Hello {enquiry.full_name},\n\n"
                f"Your PesaGuard product demonstration is {action} for {when} (UTC).\n"
                f"Reference: {enquiry.reference_number}\n\nPesaGuard"
            )
            customer_html = (
                f"<p>Hello {escaped_name},</p>"
                f"<p>Your PesaGuard product demonstration is {action} for "
                f"{escaped_when} (UTC).</p>"
                f"<p>Reference: <strong>{escaped_reference}</strong></p><p>PesaGuard</p>"
            )
            sales_message = (
                f"PesaGuard demo {action}\n\nReference: {enquiry.reference_number}\n"
                f"Customer: {enquiry.full_name} <{enquiry.work_email}>\n"
                f"Organization: {enquiry.organization or 'Not provided'}\n"
                f"Scheduled for: {when} (UTC)\n"
                f"Open the contact inbox: {contact_admin_url()}"
            )
            sales_html = (
                f"<p>PesaGuard demo {action}</p>"
                f"<p><strong>Reference:</strong> {escaped_reference}</p>"
                f"<p><strong>Customer:</strong> {escaped_name} "
                f"&lt;{html.escape(enquiry.work_email)}&gt;</p>"
                f"<p><strong>Organization:</strong> {html.escape(enquiry.organization or 'Not provided')}</p>"
                f"<p><strong>Scheduled for:</strong> {escaped_when} (UTC)</p>"
                f'<p><a href="{html.escape(contact_admin_url(), quote=True)}">Open the contact inbox</a></p>'
            )
            service = EmailService(session)
            service.enqueue(NotificationRequest(
                tenant_id=CONTACT_TENANT_ID,
                recipient=enquiry.work_email,
                message=customer_message,
                channel=CommunicationChannel.EMAIL,
                priority=CommunicationPriority.HIGH,
                idempotency_key=f"contact-demo:{enquiry.id}:{activity_id}:customer",
                variables={
                    "subject": customer_subject,
                    "html": customer_html,
                    "purpose": "public_contact_demo_customer",
                    "contact_enquiry_id": enquiry.id,
                },
            ))
            service.enqueue(NotificationRequest(
                tenant_id=CONTACT_TENANT_ID,
                recipient=sales_recipient,
                message=sales_message,
                channel=CommunicationChannel.EMAIL,
                priority=CommunicationPriority.HIGH,
                idempotency_key=f"contact-demo:{enquiry.id}:{activity_id}:sales",
                variables={
                    "subject": f"PesaGuard demo {action}: {enquiry.reference_number}",
                    "html": sales_html,
                    "purpose": "public_contact_demo_sales",
                    "contact_enquiry_id": enquiry.id,
                    "assigned_administrator_id": (
                        str(assigned_administrator.id) if assigned_administrator else None
                    ),
                },
            ))
            activity = PublicContactActivity(
                id=activity_id,
                enquiry_id=enquiry.id,
                administrator_id=str(administrator.user_id),
                activity_type="demo_scheduled",
                summary=f"Product demonstration {action}.",
                scheduled_at=scheduled_at,
            )
            enquiry.demo_scheduled_at = scheduled_at
            enquiry.sales_stage = "demo_scheduled"
            session.add(activity)
            record_admin_action(
                session,
                administrator,
                "contact.sales_demo_scheduled",
                enquiry.id,
                {
                    "scheduled_at": scheduled_at.isoformat(),
                    "previous_scheduled_at": (
                        previous_schedule.isoformat() if previous_schedule else None
                    ),
                },
            )
            session.commit()
            return jsonify({
                "enquiry": _enquiry_payload(enquiry),
                "activity": _activity_payload(activity),
                "notifications_queued": 2,
            }), 201
        except SQLAlchemyError as error:
            session.rollback()
            current_app.logger.error("Sales demo scheduling failed (%s).", type(error).__name__)
            return _error("service_unavailable", "The demo could not be scheduled.", 503)
        finally:
            session.close()

    @blueprint.post("/enquiries/<enquiry_id>/sales-activities")
    @require_auth_fn("manage:all_tenants")
    def record_sales_activity(enquiry_id: str):
        if denied := authorized_response():
            return denied
        payload = request.get_json(silent=True)
        allowed_types = {"call", "email", "meeting", "note", "follow_up"}
        if (
            not isinstance(payload, dict)
            or set(payload) - {"activity_type", "summary", "scheduled_at"}
            or payload.get("activity_type") not in allowed_types
        ):
            return _error("invalid_request", "Provide a valid Sales activity.", 400)
        summary = payload.get("summary")
        if not isinstance(summary, str) or not summary.strip() or len(summary.strip()) > 2000:
            return _error("invalid_summary", "Enter an activity summary of up to 2,000 characters.", 400)
        scheduled_at = None
        if payload.get("scheduled_at") is not None:
            scheduled_at = _parse_scheduled_at(payload.get("scheduled_at"))
            if scheduled_at is None or scheduled_at <= datetime.now(UTC):
                return _error("invalid_schedule", "Choose a future date and time with a timezone.", 400)
        if payload["activity_type"] == "follow_up" and scheduled_at is None:
            return _error("follow_up_schedule_required", "Choose a follow-up date and time.", 400)

        session = session_factory()
        try:
            enquiry = (
                session.query(PublicContactEnquiry)
                .filter_by(id=enquiry_id)
                .with_for_update()
                .one_or_none()
            )
            if enquiry is None:
                return _error("not_found", "Enquiry not found.", 404)
            if enquiry.enquiry_type != "sales":
                return _error("invalid_enquiry_type", "Only Sales leads can have Sales activities.", 400)
            administrator = authorized_user()
            activity = PublicContactActivity(
                id=str(uuid.uuid4()),
                enquiry_id=enquiry.id,
                administrator_id=str(administrator.user_id),
                activity_type=payload["activity_type"],
                summary=summary.strip(),
                scheduled_at=scheduled_at,
            )
            if payload["activity_type"] == "follow_up":
                enquiry.next_follow_up_at = scheduled_at
            session.add(activity)
            record_admin_action(
                session,
                administrator,
                "contact.sales_activity_recorded",
                enquiry.id,
                {
                    "activity_type": activity.activity_type,
                    "has_schedule": scheduled_at is not None,
                },
            )
            session.commit()
            return jsonify(_activity_payload(activity)), 201
        except SQLAlchemyError as error:
            session.rollback()
            current_app.logger.error("Sales activity recording failed (%s).", type(error).__name__)
            return _error("service_unavailable", "The activity could not be saved.", 503)
        finally:
            session.close()

    @blueprint.post("/enquiries/<enquiry_id>/escalate")
    @require_auth_fn("manage:all_tenants")
    def escalate_support_ticket(enquiry_id: str):
        if denied := authorized_response():
            return denied
        payload = request.get_json(silent=True)
        reason = payload.get("reason") if isinstance(payload, dict) else None
        if (
            not isinstance(payload, dict)
            or set(payload) != {"reason"}
            or not isinstance(reason, str)
            or len(reason.strip()) < 3
            or len(reason.strip()) > 2000
        ):
            return _error("invalid_request", "Provide an escalation reason of up to 2,000 characters.", 400)
        session = session_factory()
        try:
            enquiry = (
                session.query(PublicContactEnquiry)
                .filter_by(id=enquiry_id)
                .with_for_update()
                .one_or_none()
            )
            if enquiry is None:
                return _error("not_found", "Enquiry not found.", 404)
            if enquiry.enquiry_type not in {"support", "security"}:
                return _error("invalid_enquiry_type", "Only Support tickets and security reports can be escalated.", 400)
            if enquiry.status in {"resolved", "closed", "rejected", "cancelled"}:
                return _error("closed_support_ticket", "A resolved ticket cannot be escalated.", 409)
            recipient = configured_contact_recipient(enquiry.enquiry_type)
            if not recipient or not EMAIL_PATTERN.fullmatch(recipient):
                current_app.logger.error("Contact escalation recipient is missing or invalid.")
                return _error("service_unavailable", "The request could not be escalated.", 503)

            administrator = authorized_user()
            try:
                record_status_transition(
                    session,
                    enquiry,
                    "escalated",
                    actor_type="administrator",
                    actor_id=str(administrator.user_id),
                )
            except StatusTransitionError:
                return _error(
                    "invalid_transition",
                    "The ticket cannot be escalated from its current status.",
                    409,
                )
            enquiry.escalation_level += 1
            if enquiry.priority == "low":
                enquiry.priority = "normal"
            elif enquiry.priority == "normal":
                enquiry.priority = "high"
            elif enquiry.priority == "high":
                enquiry.priority = "critical"
            try:
                enquiry.sla_due_at = _support_sla_deadline(enquiry, enquiry.priority)
            except ValueError as error:
                session.rollback()
                current_app.logger.error(
                    "Support SLA configuration is invalid (%s).",
                    type(error).__name__,
                )
                return _error("service_unavailable", "The ticket could not be escalated.", 503)

            escalation_key = (
                f"contact-security-escalation:{enquiry.id}:{enquiry.escalation_level}"
                if enquiry.enquiry_type == "security"
                else f"contact-support-escalation:{enquiry.id}:{enquiry.escalation_level}"
            )
            summary = reason.strip()
            session.add(PublicContactActivity(
                id=str(uuid.uuid4()),
                enquiry_id=enquiry.id,
                administrator_id=str(administrator.user_id),
                activity_type=(
                    "security_escalated"
                    if enquiry.enquiry_type == "security"
                    else "support_escalated"
                ),
                summary=summary,
            ))
            escaped_reason = html.escape(summary).replace("\n", "<br>")
            escaped_reference = html.escape(enquiry.reference_number)
            contact_url = contact_admin_url()
            escaped_url = html.escape(contact_url, quote=True)
            notification_request = NotificationRequest(
                tenant_id=CONTACT_TENANT_ID,
                recipient=recipient,
                message=(
                    f"{'Security report' if enquiry.enquiry_type == 'security' else 'Support ticket'} "
                    f"{enquiry.reference_number} was escalated to "
                    f"level {enquiry.escalation_level}.\n\nReason: {summary}\n\n"
                    f"Open the contact inbox: {contact_url}"
                ),
                channel=CommunicationChannel.EMAIL,
                priority=(
                    CommunicationPriority.CRITICAL
                    if enquiry.priority == "critical"
                    else CommunicationPriority.HIGH
                ),
                notification_id=f"contact-escalation-{enquiry.id}-{enquiry.escalation_level}",
                idempotency_key=escalation_key,
                template_id="public-contact-support-escalation",
                variables={
                    "purpose": (
                        "public_contact_security_escalation"
                        if enquiry.enquiry_type == "security"
                        else "public_contact_support_escalation"
                    ),
                    "contact_enquiry_id": enquiry.id,
                    "subject": (
                        f"Security escalation: {enquiry.reference_number}"
                        if enquiry.enquiry_type == "security"
                        else f"Support escalation: {enquiry.reference_number}"
                    ),
                    "html": (
                        f"<p>{'Security report' if enquiry.enquiry_type == 'security' else 'Support ticket'} "
                        f"<strong>{escaped_reference}</strong> was escalated "
                        f"to level {enquiry.escalation_level}.</p>"
                        f"<p><strong>Reason:</strong><br>{escaped_reason}</p>"
                        f'<p><a href="{escaped_url}">Open the contact inbox</a></p>'
                    ),
                },
            )
            EmailService(session).enqueue(notification_request)
            record_admin_action(
                session,
                administrator,
                (
                    "contact.security_escalated"
                    if enquiry.enquiry_type == "security"
                    else "contact.support_escalated"
                ),
                enquiry.id,
                {
                    "escalation_level": enquiry.escalation_level,
                    "priority": enquiry.priority,
                },
            )
            session.commit()
            return jsonify({
                "enquiry": _enquiry_payload(enquiry),
                "escalation_level": enquiry.escalation_level,
            }), 201
        except SQLAlchemyError as error:
            session.rollback()
            current_app.logger.error("Support escalation failed (%s).", type(error).__name__)
            return _error("service_unavailable", "The ticket could not be escalated.", 503)
        finally:
            session.close()

    @blueprint.post("/enquiries/<enquiry_id>/resolve")
    @require_auth_fn("manage:all_tenants")
    def resolve_support_ticket(enquiry_id: str):
        if denied := authorized_response():
            return denied
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict) or set(payload) - {"resolution_note"}:
            return _error("invalid_request", "Provide an optional resolution note.", 400)
        resolution_note = payload.get("resolution_note", "")
        if not isinstance(resolution_note, str) or len(resolution_note.strip()) > 2000:
            return _error("invalid_resolution_note", "Use 2,000 characters or fewer.", 400)

        session = session_factory()
        try:
            enquiry = (
                session.query(PublicContactEnquiry)
                .filter_by(id=enquiry_id)
                .with_for_update()
                .one_or_none()
            )
            if enquiry is None:
                return _error("not_found", "Enquiry not found.", 404)
            if enquiry.enquiry_type not in {"support", "security"}:
                return _error("invalid_enquiry_type", "Only Support tickets and security reports can be resolved here.", 400)
            if enquiry.status in {"resolved", "closed"}:
                return jsonify(_enquiry_payload(enquiry))

            administrator = authorized_user()
            try:
                record_status_transition(
                    session,
                    enquiry,
                    "resolved",
                    actor_type="administrator",
                    actor_id=str(administrator.user_id),
                )
            except StatusTransitionError:
                return _error(
                    "invalid_transition",
                    "The ticket cannot be resolved from its current status.",
                    409,
                )
            session.add(PublicContactActivity(
                id=str(uuid.uuid4()),
                enquiry_id=enquiry.id,
                administrator_id=str(administrator.user_id),
                activity_type=(
                    "security_resolved"
                    if enquiry.enquiry_type == "security"
                    else "support_resolved"
                ),
                summary=resolution_note.strip() or (
                    "Security report resolved."
                    if enquiry.enquiry_type == "security"
                    else "Support ticket resolved."
                ),
            ))
            record_admin_action(
                session,
                administrator,
                (
                    "contact.security_resolved"
                    if enquiry.enquiry_type == "security"
                    else "contact.support_resolved"
                ),
                enquiry.id,
                {"has_resolution_note": bool(resolution_note.strip())},
            )
            session.commit()
            return jsonify(_enquiry_payload(enquiry))
        except SQLAlchemyError as error:
            session.rollback()
            current_app.logger.error("Support resolution failed (%s).", type(error).__name__)
            return _error("service_unavailable", "The ticket could not be resolved.", 503)
        finally:
            session.close()

    @blueprint.post("/enquiries/<enquiry_id>/assign")
    @require_auth_fn("manage:all_tenants")
    def assign_enquiry(enquiry_id: str):
        if denied := authorized_response():
            return denied
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict) or set(payload) != {"assigned_to"}:
            return _error("invalid_request", "Provide an assignee ID or null.", 400)
        assignee = payload["assigned_to"]
        if assignee is not None and (
            not isinstance(assignee, str) or not assignee.strip() or len(assignee) > 128
        ):
            return _error("invalid_assignee", "Provide a valid assignee ID.", 400)
        session = session_factory()
        try:
            enquiry = (
                session.query(PublicContactEnquiry)
                .filter_by(id=enquiry_id)
                .with_for_update()
                .one_or_none()
            )
            if enquiry is None:
                return _error("not_found", "Enquiry not found.", 404)
            normalized_assignee = assignee.strip() if isinstance(assignee, str) else None
            previous_assignee = enquiry.assigned_to
            if normalized_assignee is not None:
                account = session.query(UserAccount).filter_by(
                    id=normalized_assignee,
                    status="active",
                ).one_or_none()
                if (
                    account is None
                    or not AuthRBAC.has_role(account, "super-admin")
                    or not AuthRBAC.has_permission_for_roles(account.roles, "manage:all_tenants")
                ):
                    return _error("invalid_assignee", "Choose an active platform administrator.", 400)
            target_status = (
                "assigned"
                if normalized_assignee is not None
                else "open"
                if enquiry.status == "assigned"
                else None
            )
            if target_status is not None:
                administrator = authorized_user()
                try:
                    record_status_transition(
                        session,
                        enquiry,
                        target_status,
                        actor_type="administrator",
                        actor_id=str(administrator.user_id),
                    )
                except StatusTransitionError:
                    return _error(
                        "invalid_transition",
                        "The request cannot change assignment from its current status.",
                        409,
                    )
            enquiry.assigned_to = normalized_assignee
            if (
                normalized_assignee is not None
                and normalized_assignee != previous_assignee
                and account is not None
                and isinstance(account.attributes, dict)
                and account.attributes.get("email_verified") is True
                and isinstance(account.email, str)
                and EMAIL_PATTERN.fullmatch(account.email.strip())
                and isinstance(account.username, str)
                and account.username.strip()
            ):
                from pesaguard_backend_pipeline.communications.email_catalog import (
                    queue_catalog_email_for_account,
                )

                assignment_event_id = str(uuid.uuid4())
                assignment_timestamp = datetime.now(UTC)
                queue_catalog_email_for_account(
                    session,
                    key="support_request_assigned",
                    tenant_id=account.tenant_id,
                    account=account,
                    event_id=assignment_event_id,
                    action_url=contact_admin_url(),
                    event_timestamp=assignment_timestamp,
                    details={
                        "ticket_id": enquiry.reference_number,
                        "requester_name": enquiry.full_name,
                        "organization_name": enquiry.organization or "Not provided",
                        "support_category": f"{enquiry.enquiry_type}: {enquiry.subject}",
                        "assigned_support_agent_or_team": account.username,
                        "assignment_timestamp": assignment_timestamp,
                        "current_ticket_status": enquiry.status,
                    },
                    idempotency_key=(
                        f"contact-enquiry-assigned:{enquiry.id}:{assignment_event_id}"
                    ),
                )
            record_admin_action(
                session,
                authorized_user(),
                "contact.enquiry_assigned",
                enquiry.id,
                {"assigned_to": normalized_assignee},
            )
            session.commit()
            return jsonify(_enquiry_payload(enquiry))
        except SQLAlchemyError as error:
            session.rollback()
            current_app.logger.error("Contact assignment failed (%s).", type(error).__name__)
            return _error("service_unavailable", "The enquiry could not be assigned.", 503)
        finally:
            session.close()

    @blueprint.post("/enquiries/<enquiry_id>/notes")
    @require_auth_fn("manage:all_tenants")
    def add_note(enquiry_id: str):
        user = authorized_user()
        if user is None:
            return _error("forbidden", "Access is not permitted.", 403)
        payload = request.get_json(silent=True)
        note_text = payload.get("note") if isinstance(payload, dict) else None
        if not isinstance(note_text, str) or not note_text.strip() or len(note_text.strip()) > MAX_MESSAGE_LENGTH:
            return _error("invalid_note", "Enter a note of 1–10,000 characters.", 400)
        session = session_factory()
        try:
            if session.query(PublicContactEnquiry).filter_by(id=enquiry_id).one_or_none() is None:
                return _error("not_found", "Enquiry not found.", 404)
            note = PublicContactInternalNote(
                id=str(uuid.uuid4()),
                enquiry_id=enquiry_id,
                administrator_id=str(user.user_id),
                note=note_text.strip(),
            )
            session.add(note)
            record_admin_action(
                session,
                user,
                "contact.internal_note_added",
                enquiry_id,
                {"note_id": note.id},
            )
            session.commit()
            return jsonify({
                "id": note.id,
                "administrator_id": note.administrator_id,
                "note": note.note,
                "created_at": _iso(note.created_at),
            }), 201
        except SQLAlchemyError as error:
            session.rollback()
            current_app.logger.error("Contact note creation failed (%s).", type(error).__name__)
            return _error("service_unavailable", "The note could not be saved.", 503)
        finally:
            session.close()

    @blueprint.post("/enquiries/<enquiry_id>/reply")
    @require_auth_fn("manage:all_tenants")
    def reply_to_enquiry(enquiry_id: str):
        user = authorized_user()
        if user is None:
            return _error("forbidden", "Access is not permitted.", 403)
        payload = request.get_json(silent=True)
        message_text = payload.get("message") if isinstance(payload, dict) else None
        if (
            not isinstance(message_text, str)
            or len(message_text.strip()) < 1
            or len(message_text.strip()) > MAX_MESSAGE_LENGTH
        ):
            return _error("invalid_message", "Enter a reply of 1–10,000 characters.", 400)
        try:
            request_key = str(uuid.UUID(request.headers.get("Idempotency-Key", "")))
        except (ValueError, AttributeError):
            return _error("invalid_idempotency_key", "Refresh and try again.", 400)

        message_text = message_text.strip()
        session = session_factory()
        try:
            enquiry = (
                session.query(PublicContactEnquiry)
                .filter_by(id=enquiry_id)
                .with_for_update()
                .one_or_none()
            )
            if enquiry is None:
                return _error("not_found", "Enquiry not found.", 404)
            message_idempotency_key = f"admin-reply:{request_key}"
            existing = session.query(PublicContactMessage).filter_by(
                enquiry_id=enquiry.id,
                idempotency_key=message_idempotency_key,
            ).one_or_none()
            if existing is not None:
                if existing.message != message_text:
                    return _error("idempotency_key_conflict", "Refresh and try again.", 409)
                return jsonify(_message_payload(existing)), 200
            if enquiry.status in {"rejected", "cancelled"}:
                return _error(
                    "request_not_replyable",
                    "This request is not open for staff replies.",
                    409,
                )
            if enquiry.status in {"resolved", "closed"}:
                record_status_transition(
                    session,
                    enquiry,
                    "reopened",
                    actor_type="administrator",
                    actor_id=str(user.user_id),
                )
            record_status_transition(
                session,
                enquiry,
                "in_progress",
                actor_type="administrator",
                actor_id=str(user.user_id),
            )

            message = PublicContactMessage(
                id=str(uuid.uuid4()),
                enquiry_id=enquiry.id,
                idempotency_key=message_idempotency_key,
                sender_type="administrator",
                sender_id=str(user.user_id),
                message=message_text,
                direction="outbound",
                message_type="reply",
                email_delivery_status="queued",
            )
            session.add(message)
            notification_request = NotificationRequest(
                tenant_id=CONTACT_TENANT_ID,
                recipient=enquiry.work_email,
                message=message_text,
                channel=CommunicationChannel.EMAIL,
                priority=CommunicationPriority.HIGH,
                idempotency_key=f"contact-reply:{enquiry.id}:{request_key}",
                variables={
                    "subject": f"Re: PesaGuard enquiry {enquiry.reference_number}",
                    "html": (
                        f"<p>Hello {html.escape(enquiry.full_name)},</p>"
                        f"<p>{html.escape(message_text).replace(chr(10), '<br>')}</p>"
                        f"<p>Reference: {html.escape(enquiry.reference_number)}</p>"
                    ),
                    "purpose": "public_contact_reply",
                    "contact_enquiry_id": enquiry.id,
                    "contact_message_id": message.id,
                    "reply_to": contact_reply_address(enquiry.reference_number),
                },
            )
            EmailService(session).enqueue(notification_request)
            record_admin_action(
                session,
                user,
                "contact.reply_queued",
                enquiry.id,
                {"message_id": message.id},
            )
            session.commit()
            return jsonify(_message_payload(message)), 201
        except StatusTransitionError:
            session.rollback()
            return _error(
                "invalid_transition",
                "The request cannot be replied to from its current status.",
                409,
            )
        except SQLAlchemyError as error:
            session.rollback()
            current_app.logger.error("Contact reply could not be queued (%s).", type(error).__name__)
            return _error("service_unavailable", "The reply could not be saved.", 503)
        finally:
            session.close()

    @blueprint.get("/enquiries/<enquiry_id>/documents")
    @require_auth_fn("manage:all_tenants")
    def list_request_documents(enquiry_id: str):
        if denied := authorized_response():
            return denied
        session = session_factory()
        try:
            if session.query(PublicContactEnquiry.id).filter_by(id=enquiry_id).one_or_none() is None:
                return _error("not_found", "Enquiry not found.", 404)
            requirements = (
                session.query(RequestDocumentRequirement)
                .filter_by(request_id=enquiry_id)
                .order_by(RequestDocumentRequirement.created_at.desc())
                .limit(100)
                .all()
            )
            attachments = (
                session.query(RequestAttachment)
                .filter_by(request_id=enquiry_id, visibility="customer", storage_status="stored")
                .order_by(RequestAttachment.created_at.desc())
                .limit(100)
                .all()
            )
            return jsonify({
                "requirements": [_document_requirement_payload(item) for item in requirements],
                "items": [_admin_attachment_payload(item) for item in attachments],
            })
        except SQLAlchemyError as error:
            current_app.logger.error("Request documents could not be loaded (%s).", type(error).__name__)
            return _error("service_unavailable", "Request documents are temporarily unavailable.", 503)
        finally:
            session.close()

    @blueprint.get("/enquiries/<enquiry_id>/documents/<attachment_id>/download")
    @require_auth_fn("manage:all_tenants")
    def download_request_document(enquiry_id: str, attachment_id: str):
        if denied := authorized_response():
            return denied
        session = session_factory()
        try:
            attachment = session.query(RequestAttachment).filter_by(
                id=attachment_id,
                request_id=enquiry_id,
                visibility="customer",
                storage_status="stored",
            ).one_or_none()
            if attachment is None:
                return _error("not_found", "Document not found.", 404)
            stream = R2ObjectStore().open_stream(attachment.object_key)
            response = send_file(
                stream,
                mimetype=attachment.content_type,
                as_attachment=True,
                download_name=secure_filename(attachment.file_name) or "request-document",
                max_age=0,
            )
            response.headers["Cache-Control"] = "private, no-store"
            response.headers["X-Content-Type-Options"] = "nosniff"
            return response
        except (R2ConfigurationError, R2StorageError) as error:
            current_app.logger.error(
                "Request document download failed (error_type=%s).",
                type(error).__name__,
            )
            return _error("document_unavailable", "The document is temporarily unavailable.", 503)
        finally:
            session.close()

    @blueprint.post("/enquiries/<enquiry_id>/document-requirements")
    @require_auth_fn("manage:all_tenants")
    def create_document_requirement(enquiry_id: str):
        user = authorized_user()
        if user is None:
            return _error("forbidden", "Access is not permitted.", 403)
        payload = request.get_json(silent=True)
        if (
            not isinstance(payload, dict)
            or set(payload) - {"title", "description", "required", "due_at"}
            or not isinstance(payload.get("title"), str)
            or not payload["title"].strip()
            or len(payload["title"].strip()) > 200
            or not isinstance(payload.get("description"), str)
            or not payload["description"].strip()
            or len(payload["description"].strip()) > 1000
            or ("required" in payload and type(payload["required"]) is not bool)
        ):
            return _error("invalid_requirement", "Provide a title, description, and valid required flag.", 400)
        due_at = None
        if payload.get("due_at") is not None:
            due_at = _parse_scheduled_at(payload["due_at"])
            if due_at is None or due_at <= datetime.now(UTC):
                return _error("invalid_due_date", "Choose a future due date with a timezone.", 400)
        try:
            idempotency_key = str(uuid.UUID(request.headers.get("Idempotency-Key", "")))
        except (ValueError, AttributeError):
            return _error("invalid_idempotency_key", "Refresh and try again.", 400)

        title = payload["title"].strip()
        description = payload["description"].strip()
        required = payload.get("required", True)
        session = session_factory()
        try:
            enquiry = (
                session.query(PublicContactEnquiry)
                .filter_by(id=enquiry_id)
                .with_for_update()
                .one_or_none()
            )
            if enquiry is None:
                return _error("not_found", "Enquiry not found.", 404)
            existing = session.query(RequestDocumentRequirement).filter_by(
                request_id=enquiry.id,
                idempotency_key=idempotency_key,
            ).one_or_none()
            if existing is not None:
                if (
                    existing.title != title
                    or existing.description != description
                    or existing.required != required
                    or existing.due_at != due_at
                ):
                    return _error("idempotency_key_conflict", "Refresh and try again.", 409)
                return jsonify(_document_requirement_payload(existing)), 200
            if enquiry.status in {"resolved", "closed", "rejected", "cancelled"}:
                return _error("request_not_open", "This request is not open for document requests.", 409)

            now = datetime.now(UTC)
            requirement = RequestDocumentRequirement(
                id=str(uuid.uuid4()),
                request_id=enquiry.id,
                idempotency_key=idempotency_key,
                tenant_id=enquiry.tenant_id or CONTACT_TENANT_ID,
                title=title,
                description=description,
                required=required,
                status="requested",
                requested_by=str(user.user_id),
                due_at=due_at,
                created_at=now,
                updated_at=now,
            )
            message_text = f"Document requested: {title}. {description}"
            if due_at is not None:
                message_text += f" Please provide it by {due_at.strftime('%Y-%m-%d %H:%M UTC')}."
            message = PublicContactMessage(
                id=str(uuid.uuid4()),
                enquiry_id=enquiry.id,
                idempotency_key=f"document-requirement:{idempotency_key}",
                sender_type="administrator",
                sender_id=str(user.user_id),
                message=message_text,
                direction="outbound",
                message_type="information_request",
                email_delivery_status="queued",
            )
            session.add(requirement)
            session.add(message)
            link = _customer_tracking_link(enquiry.reference_number, "documents")
            link_html = (
                f'<p><a href="{html.escape(link, quote=True)}">Review document requests</a></p>'
            )
            EmailService(session).enqueue(NotificationRequest(
                tenant_id=CONTACT_TENANT_ID,
                recipient=enquiry.work_email,
                message=message_text,
                channel=CommunicationChannel.EMAIL,
                priority=CommunicationPriority.HIGH,
                idempotency_key=f"customer-document-requirement:{enquiry.id}:{idempotency_key}",
                variables={
                    "subject": f"Documents requested for PesaGuard request {enquiry.reference_number}",
                    "html": (
                        f"<p>Hello {html.escape(enquiry.full_name)},</p>"
                        f"<p>{html.escape(message_text)}</p>"
                        f"<p>Request reference: {html.escape(enquiry.reference_number)}</p>"
                        f"{link_html}"
                    ),
                    "purpose": "public_request_document_requested",
                    "contact_enquiry_id": enquiry.id,
                    "contact_message_id": message.id,
                },
            ))
            record_admin_action(
                session,
                user,
                "contact.document_requirement_created",
                enquiry.id,
                {"requirement_id": requirement.id},
            )
            session.commit()
            return jsonify(_document_requirement_payload(requirement)), 201
        except SQLAlchemyError as error:
            session.rollback()
            current_app.logger.error("Document request could not be saved (%s).", type(error).__name__)
            return _error("service_unavailable", "The document request could not be saved.", 503)
        finally:
            session.close()

    @blueprint.post("/enquiries/<enquiry_id>/documents/<attachment_id>/review")
    @require_auth_fn("manage:all_tenants")
    def review_request_document(enquiry_id: str, attachment_id: str):
        user = authorized_user()
        if user is None:
            return _error("forbidden", "Access is not permitted.", 403)
        payload = request.get_json(silent=True)
        review_status = payload.get("status") if isinstance(payload, dict) else None
        review_message = payload.get("message", "") if isinstance(payload, dict) else None
        if (
            not isinstance(payload, dict)
            or set(payload) - {"status", "message"}
            or review_status not in {"accepted", "rejected", "replacement_required"}
            or not isinstance(review_message, str)
            or len(review_message.strip()) > 1000
            or (review_status in {"rejected", "replacement_required"} and not review_message.strip())
        ):
            return _error("invalid_review", "Provide a valid document decision and explanation.", 400)
        try:
            idempotency_key = str(uuid.UUID(request.headers.get("Idempotency-Key", "")))
        except (ValueError, AttributeError):
            return _error("invalid_idempotency_key", "Refresh and try again.", 400)
        review_message = review_message.strip()
        message_text = (
            "Your document was accepted."
            if review_status == "accepted"
            else (
                "A replacement document is required. "
                if review_status == "replacement_required"
                else "Your document was not accepted. "
            ) + review_message
        )
        session = session_factory()
        try:
            enquiry = (
                session.query(PublicContactEnquiry)
                .filter_by(id=enquiry_id)
                .with_for_update()
                .one_or_none()
            )
            if enquiry is None:
                return _error("not_found", "Enquiry not found.", 404)
            key = f"document-review:{attachment_id}:{idempotency_key}"
            existing_message = session.query(PublicContactMessage).filter_by(
                enquiry_id=enquiry.id,
                idempotency_key=key,
            ).one_or_none()
            attachment = session.query(RequestAttachment).filter_by(
                id=attachment_id,
                request_id=enquiry.id,
                visibility="customer",
                storage_status="stored",
            ).with_for_update().one_or_none()
            if attachment is None:
                return _error("not_found", "Document not found.", 404)
            if existing_message is not None:
                if existing_message.message != message_text:
                    return _error("idempotency_key_conflict", "Refresh and try again.", 409)
                return jsonify({
                    "attachment": _admin_attachment_payload(attachment),
                    "message": _message_payload(existing_message),
                }), 200
            if attachment.review_status != "pending_review":
                return _error("document_already_reviewed", "This document has already been reviewed.", 409)
            if enquiry.status in {"rejected", "cancelled"}:
                return _error("request_not_open", "This request is not open for document review.", 409)

            now = datetime.now(UTC)
            attachment.review_status = review_status
            attachment.review_message = review_message or None
            attachment.reviewed_at = now
            requirement = None
            if attachment.requirement_id:
                requirement = session.query(RequestDocumentRequirement).filter_by(
                    id=attachment.requirement_id,
                    request_id=enquiry.id,
                ).with_for_update().one_or_none()
                if requirement is not None:
                    requirement.status = (
                        "fulfilled" if requirement.required and review_status == "accepted"
                        else review_status
                    )
                    requirement.updated_at = now
            message = PublicContactMessage(
                id=str(uuid.uuid4()),
                enquiry_id=enquiry.id,
                idempotency_key=key,
                sender_type="administrator",
                sender_id=str(user.user_id),
                message=message_text,
                direction="outbound",
                message_type="document_event",
                email_delivery_status="queued",
            )
            session.add(message)
            link = _customer_tracking_link(enquiry.reference_number, "documents")
            link_html = f'<p><a href="{html.escape(link, quote=True)}">View your documents</a></p>'
            EmailService(session).enqueue(NotificationRequest(
                tenant_id=CONTACT_TENANT_ID,
                recipient=enquiry.work_email,
                message=message_text,
                channel=CommunicationChannel.EMAIL,
                priority=CommunicationPriority.HIGH,
                idempotency_key=f"customer-document-review:{enquiry.id}:{attachment.id}:{idempotency_key}",
                variables={
                    "subject": f"Document update for PesaGuard request {enquiry.reference_number}",
                    "html": (
                        f"<p>Hello {html.escape(enquiry.full_name)},</p>"
                        f"<p>{html.escape(message_text)}</p>"
                        f"<p>Request reference: {html.escape(enquiry.reference_number)}</p>"
                        f"{link_html}"
                    ),
                    "purpose": "public_request_document_review",
                    "contact_enquiry_id": enquiry.id,
                    "contact_message_id": message.id,
                },
            ))
            record_admin_action(
                session,
                user,
                "contact.document_reviewed",
                enquiry.id,
                {"attachment_id": attachment.id, "status": review_status},
            )
            session.commit()
            return jsonify({
                "attachment": _admin_attachment_payload(attachment),
                "message": _message_payload(message),
            }), 201
        except SQLAlchemyError as error:
            session.rollback()
            current_app.logger.error("Document review could not be saved (%s).", type(error).__name__)
            return _error("service_unavailable", "The document review could not be saved.", 503)
        finally:
            session.close()

    @blueprint.get("/email-events")
    @require_auth_fn("manage:all_tenants")
    def list_email_events():
        if denied := authorized_response():
            return denied
        page = _positive_int(request.args.get("page"), default=1, maximum=1_000_000)
        page_size = _positive_int(request.args.get("page_size"), default=25, maximum=100)
        session = session_factory()
        try:
            query = session.query(PublicContactEmailEvent)
            total = query.count()
            rows = (
                query.order_by(PublicContactEmailEvent.event_timestamp.desc())
                .offset((page - 1) * page_size)
                .limit(page_size)
                .all()
            )
            return jsonify({
                "items": [
                    {
                        "id": row.id,
                        "enquiry_id": row.enquiry_id,
                        "message_id": row.message_id,
                        "provider": row.provider,
                        "provider_event_id": row.provider_event_id,
                        "event_type": row.event_type,
                        "event_timestamp": _iso(row.event_timestamp),
                        "event_metadata": row.event_metadata,
                    }
                    for row in rows
                ],
                "page": page,
                "page_size": page_size,
                "total": total,
            })
        finally:
            session.close()

    @blueprint.post("/enquiries/<enquiry_id>/retry-notification")
    @require_auth_fn("manage:all_tenants")
    def retry_notification(enquiry_id: str):
        if denied := authorized_response():
            return denied
        payload = request.get_json(silent=True)
        notification_id = payload.get("notification_id") if isinstance(payload, dict) else None
        if not isinstance(notification_id, str) or not notification_id:
            return _error("invalid_request", "Provide a notification ID.", 400)
        session = session_factory()
        try:
            enquiry = session.query(PublicContactEnquiry).filter_by(id=enquiry_id).one_or_none()
            if enquiry is None:
                return _error("not_found", "Enquiry not found.", 404)
            notification = (
                session.query(CommunicationNotification)
                .filter_by(id=notification_id, tenant_id=CONTACT_TENANT_ID)
                .one_or_none()
            )
            if (
                notification is None
                or (notification.metadata_json or {}).get("contact_enquiry_id") != enquiry.id
            ):
                return _error("not_found", "Notification not found.", 404)
            entry = session.query(CommunicationOutboxEntry).filter_by(
                notification_id=notification.id,
                tenant_id=CONTACT_TENANT_ID,
            ).one_or_none()
            if entry is None or entry.status != "dead_letter":
                return _error("not_retryable", "This notification is not ready to retry.", 409)
            replay_dead_letter(session, entry.id)
            record_admin_action(
                session,
                authorized_user(),
                "contact.notification_retry_queued",
                enquiry.id,
                {"notification_id": notification.id},
            )
            session.commit()
            return jsonify({"status": "queued"}), 202
        except SQLAlchemyError as error:
            session.rollback()
            current_app.logger.error("Contact notification retry failed (%s).", type(error).__name__)
            return _error("service_unavailable", "The notification could not be retried.", 503)
        finally:
            session.close()

    return blueprint


def _positive_int(value: str | None, *, default: int, maximum: int) -> int:
    try:
        parsed = int(value) if value is not None else default
    except ValueError:
        return default
    return min(max(1, parsed), maximum)


def _query_date(value: str | None) -> date | None:
    if not value:
        return None
    try:
        return date.fromisoformat(value)
    except ValueError:
        return None


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _error(code: str, message: str, status: int):
    return jsonify({"error": code, "message": message}), status
