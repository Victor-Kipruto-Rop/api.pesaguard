"""Email-verified guest access to public contact requests."""

from __future__ import annotations

import hashlib
import hmac
import html
import os
import re
import secrets
import unicodedata
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any, BinaryIO

from pesaguard.modules.identity.otp import OtpRateLimited, issue_otp, verify_otp
from pesaguard_backend_pipeline.communications.application.email_service import EmailService
from pesaguard_backend_pipeline.communications.mailer import send_request_tracking_otp_email
from pesaguard.modules.notifications.models import CommunicationOtpChallenge
from pesaguard_backend_pipeline.communications.core.enums import (
    CommunicationChannel,
    CommunicationPriority,
)
from pesaguard_backend_pipeline.communications.core.interfaces import (
    CommunicationProvider,
    NotificationRequest,
)
from pesaguard_backend_pipeline.communications.providers.factory import (
    build_default_provider_for_channel,
)
from pesaguard_backend_pipeline.environment import runtime_environment
from flask import Blueprint, Response, current_app, jsonify, request
from pesaguard.modules.support.models import (
    PublicContactEnquiry,
    PublicContactMessage,
    PublicContactStatusHistory,
    PublicRequestNotificationRead,
    PublicRequestTrackingSession,
    RequestAttachment,
    RequestDocumentRequirement,
    RequestResolutionRecord,
)
from pesaguard.modules.support.attachment_scanning import (
    AttachmentMalwareDetected,
    AttachmentScannerUnavailable,
    scan_request_attachment,
)
from pesaguard.modules.support.lifecycle import (
    PUBLIC_STATUS_NAMES,
    StatusTransitionError,
    record_status_transition,
)
from pesaguard.modules.support.public_contact import (
    _enqueue_contact_email,
    configured_contact_recipient,
)
from pesaguard_backend_pipeline.rate_limiter import rate_limit
from pesaguard.infrastructure.storage.r2 import (
    R2ConfigurationError,
    R2ObjectStore,
    R2StorageError,
)
from pesaguard_backend_pipeline.security_helpers import get_client_ip
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from werkzeug.utils import secure_filename

TRACKING_TENANT_ID = "pesaguard-public-contact"
TRACKING_OTP_PURPOSE = "public_request_tracking"
TRACKING_SESSION_TTL = timedelta(minutes=15)
TRACKING_COOKIE_AUTH_SCHEME = "Bearer"
REFERENCE_PATTERN = re.compile(r"^PG-(?:[A-Z]+-)?[0-9]{4}-[A-F0-9]{12}$")
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
MAX_REQUEST_BODY_BYTES = 16_384
MAX_CUSTOMER_MESSAGE_LENGTH = 10_000
MAX_REQUEST_ATTACHMENT_BYTES = 10 * 1024 * 1024
REQUEST_ATTACHMENT_TYPES = {
    "pdf": ("application/pdf", b"%PDF-"),
    "jpg": ("image/jpeg", b"\xff\xd8\xff"),
    "jpeg": ("image/jpeg", b"\xff\xd8\xff"),
    "png": ("image/png", b"\x89PNG\r\n\x1a\n"),
}
GENERIC_VERIFICATION_MESSAGE = (
    "If the reference and email match, a verification code will be sent."
)


def _session_hmac_key() -> bytes:
    secret = (
        os.getenv("PESAGUARD_REQUEST_TRACKING_SESSION_SECRET", "").strip()
        or os.getenv("OTP_HMAC_SECRET", "").strip()
        or os.getenv("PESAGUARD_OTP_HASH_PEPPER", "").strip()
    )
    if not secret:
        if runtime_environment() in {"production", "staging"}:
            raise RuntimeError("A request tracking session secret is required.")
        secret = "pesaguard-dev-otp-pepper"
    return hmac.new(
        secret.encode("utf-8"),
        b"pesaguard-public-request-tracking-session-v1",
        hashlib.sha256,
    ).digest()


def _session_token_hash(token: str) -> str:
    return hmac.new(_session_hmac_key(), token.encode("utf-8"), hashlib.sha256).hexdigest()


def _json_body() -> dict[str, Any] | None:
    if not request.is_json or len(request.get_data(cache=True)) > MAX_REQUEST_BODY_BYTES:
        return None
    payload = request.get_json(silent=True)
    return payload if isinstance(payload, dict) else None


def _clean_message(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    normalized = unicodedata.normalize("NFKC", value)
    cleaned = "".join(
        character
        for character in normalized
        if character in "\n\t" or not unicodedata.category(character).startswith("C")
    ).strip()
    if not 10 <= len(cleaned) <= MAX_CUSTOMER_MESSAGE_LENGTH:
        return None
    return cleaned


def _reference_email(payload: dict[str, Any]) -> tuple[str, str] | None:
    reference = payload.get("reference")
    email = payload.get("email")
    if not isinstance(reference, str) or not isinstance(email, str):
        return None
    reference = reference.strip().upper()
    email = email.strip().lower()
    if (
        not REFERENCE_PATTERN.fullmatch(reference)
        or len(email) > 254
        or not EMAIL_PATTERN.fullmatch(email)
    ):
        return None
    return reference, email


def _enquiry_for(session: Any, reference: str, email: str) -> PublicContactEnquiry | None:
    return (
        session.query(PublicContactEnquiry)
        .filter(
            PublicContactEnquiry.reference_number == reference,
            PublicContactEnquiry.work_email == email,
        )
        .one_or_none()
    )


def _api_error(code: str, message: str, status: int):
    response = jsonify({"error": code, "message": message})
    response.headers["Cache-Control"] = "private, no-store"
    return response, status


def _tracking_session(session: Any) -> tuple[PublicRequestTrackingSession, PublicContactEnquiry] | None:
    authorization = request.headers.get("Authorization", "")
    scheme, _, token = authorization.partition(" ")
    if scheme != TRACKING_COOKIE_AUTH_SCHEME or not token or len(token) > 128:
        return None

    try:
        token_hash = _session_token_hash(token)
    except RuntimeError:
        current_app.logger.error("Request tracking session secret is not configured.")
        return None

    now = datetime.now(UTC)
    tracking_session = (
        session.query(PublicRequestTrackingSession)
        .filter(
            PublicRequestTrackingSession.token_hash == token_hash,
            PublicRequestTrackingSession.revoked_at.is_(None),
            PublicRequestTrackingSession.expires_at > now,
        )
        .one_or_none()
    )
    if tracking_session is None:
        return None
    enquiry = (
        session.query(PublicContactEnquiry)
        .filter_by(id=tracking_session.enquiry_id)
        .with_for_update()
        .one_or_none()
    )
    if enquiry is None:
        return None
    tracking_session.last_used_at = now
    return tracking_session, enquiry


def _isoformat(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat()


def _request_payload(session: Any, enquiry: PublicContactEnquiry) -> dict[str, Any]:
    messages = (
        session.query(PublicContactMessage)
        .filter_by(enquiry_id=enquiry.id)
        .filter(PublicContactMessage.message_type != "initial")
        .order_by(PublicContactMessage.created_at.asc(), PublicContactMessage.id.asc())
        .all()
    )
    status_history = (
        session.query(PublicContactStatusHistory)
        .filter_by(enquiry_id=enquiry.id)
        .order_by(PublicContactStatusHistory.created_at.asc(), PublicContactStatusHistory.id.asc())
        .all()
    )
    return {
        "reference": enquiry.reference_number,
        "subject": enquiry.subject,
        "category": enquiry.details_json.get("request_category", enquiry.enquiry_type)
        if isinstance(enquiry.details_json, dict)
        else enquiry.enquiry_type,
        "status": PUBLIC_STATUS_NAMES.get(enquiry.status, enquiry.status),
        "description": enquiry.message,
        "submittedAt": _isoformat(enquiry.created_at),
        "updatedAt": _isoformat(enquiry.updated_at),
        "statusHistory": [
            {
                "fromStatus": PUBLIC_STATUS_NAMES.get(item.from_status)
                if item.from_status
                else None,
                "toStatus": PUBLIC_STATUS_NAMES.get(item.to_status, item.to_status),
                "updatedBy": "you" if item.actor_type == "customer" else "PesaGuard",
                "createdAt": _isoformat(item.created_at),
            }
            for item in status_history
        ],
        "messages": [
            {
                "id": item.id,
                "sender": "you" if item.sender_type == "customer" else "PesaGuard",
                "message": item.message,
                "createdAt": _isoformat(item.created_at),
            }
            for item in messages
        ],
    }


def _notification_title(status: str) -> tuple[str, str, str]:
    labels = {
        "new": ("Request submitted", "application", "normal"),
        "open": ("Request received", "application", "normal"),
        "under_review": ("Request under review", "application", "normal"),
        "assigned": ("Request assigned", "application", "normal"),
        "in_progress": ("Review resumed", "application", "normal"),
        "waiting_for_customer": ("Information required", "information", "high"),
        "approved": ("Request approved", "decisions", "high"),
        "on_hold": ("Request on hold", "decisions", "high"),
        "resolved": ("Request resolved", "decisions", "normal"),
        "rejected": ("Request decision available", "decisions", "high"),
        "reopened": ("Request reopened", "application", "normal"),
        "closed": ("Request closed", "application", "normal"),
        "cancelled": ("Request cancelled", "application", "normal"),
        "escalated": ("Request review updated", "application", "normal"),
    }
    return labels.get(status, ("Request updated", "application", "normal"))


def _notification_event_key(event_type: str, event_id: str) -> str:
    return f"{event_type}:{event_id}"


def _notification_records(
    session: Any,
    enquiry: PublicContactEnquiry,
    *,
    limit: int,
    offset: int,
) -> tuple[list[dict[str, Any]], int]:
    take = offset + limit
    status_history = (
        session.query(PublicContactStatusHistory)
        .filter_by(enquiry_id=enquiry.id)
        .order_by(PublicContactStatusHistory.created_at.desc(), PublicContactStatusHistory.id.desc())
        .limit(take)
        .all()
    )
    messages = (
        session.query(PublicContactMessage)
        .filter_by(enquiry_id=enquiry.id)
        .filter(PublicContactMessage.message_type != "initial")
        .order_by(PublicContactMessage.created_at.desc(), PublicContactMessage.id.desc())
        .limit(take)
        .all()
    )
    records: list[dict[str, Any]] = []
    for event in status_history:
        title, category, priority = _notification_title(event.to_status)
        label = PUBLIC_STATUS_NAMES.get(event.to_status, event.to_status).replace("_", " ")
        records.append({
            "id": _notification_event_key("status", event.id),
            "title": title,
            "message": f"Your request status is now {label}.",
            "category": category,
            "priority": priority,
            "href": (
                f"/track-request/{enquiry.reference_number}/decision"
                if category == "decisions"
                else f"/track-request/{enquiry.reference_number}/information"
                if category == "information"
                else f"/track-request/{enquiry.reference_number}"
            ),
            "created_at": event.created_at,
        })
    for message in messages:
        is_customer = message.sender_type == "customer"
        records.append({
            "id": _notification_event_key("message", message.id),
            "title": "Your response was submitted" if is_customer else "PesaGuard sent an update",
            "message": message.message,
            "category": "information",
            "priority": "normal",
            "href": f"/track-request/{enquiry.reference_number}/information",
            "created_at": message.created_at,
        })

    def sort_key(item: dict[str, Any]) -> tuple[datetime, str]:
        timestamp = item["created_at"]
        if timestamp.tzinfo is None or timestamp.utcoffset() is None:
            timestamp = timestamp.replace(tzinfo=UTC)
        return timestamp, item["id"]

    records.sort(key=sort_key, reverse=True)
    page = records[offset:take]
    event_keys = [item["id"] for item in page]
    read_at_by_key = {
        item.event_key: _isoformat(item.read_at)
        for item in session.query(PublicRequestNotificationRead)
        .filter(
            PublicRequestNotificationRead.enquiry_id == enquiry.id,
            PublicRequestNotificationRead.event_key.in_(event_keys),
        )
        .all()
    } if event_keys else {}
    total = (
        session.query(PublicContactStatusHistory.id).filter_by(enquiry_id=enquiry.id).count()
        + session.query(PublicContactMessage.id)
        .filter_by(enquiry_id=enquiry.id)
        .filter(PublicContactMessage.message_type != "initial")
        .count()
    )
    read_count = session.query(PublicRequestNotificationRead.id).filter_by(
        enquiry_id=enquiry.id,
    ).count()
    return [
        {
            **item,
            "created_at": _isoformat(item["created_at"]),
            "read_at": read_at_by_key.get(item["id"]),
        }
        for item in page
    ], max(0, total - read_count)


def _attachment_payload(attachment: RequestAttachment) -> dict[str, Any]:
    return {
        "id": attachment.id,
        "requirement_id": attachment.requirement_id,
        "file_name": attachment.file_name,
        "content_type": attachment.content_type,
        "size_bytes": attachment.size_bytes,
        "review_status": attachment.review_status,
        "review_message": attachment.review_message,
        "created_at": _isoformat(attachment.created_at),
        "reviewed_at": _isoformat(attachment.reviewed_at),
    }


def _document_requirement_payload(requirement: RequestDocumentRequirement) -> dict[str, Any]:
    return {
        "id": requirement.id,
        "title": requirement.title,
        "description": requirement.description,
        "required": requirement.required,
        "status": requirement.status,
        "due_at": _isoformat(requirement.due_at),
        "created_at": _isoformat(requirement.created_at),
        "updated_at": _isoformat(requirement.updated_at),
    }


def _queue_customer_document_email(
    session_factory: Callable[[], Any],
    provider: CommunicationProvider,
    *,
    enquiry: PublicContactEnquiry,
    attachment: RequestAttachment,
) -> bool:
    subject = f"Document received for request {enquiry.reference_number}"
    message = (
        f"We received {attachment.file_name} for request {enquiry.reference_number}. "
        "The document is awaiting review."
    )
    markup = (
        f"<p>We received <strong>{html.escape(attachment.file_name)}</strong> "
        f"for request <strong>{html.escape(enquiry.reference_number)}</strong>.</p>"
        "<p>The document is awaiting review.</p>"
    )
    try:
        with session_factory() as session:
            EmailService(session, provider=provider).enqueue(NotificationRequest(
                tenant_id=TRACKING_TENANT_ID,
                recipient=enquiry.work_email,
                message=message,
                channel=CommunicationChannel.EMAIL,
                priority=CommunicationPriority.HIGH,
                idempotency_key=f"public-request-document:{attachment.id}:customer",
                variables={
                    "subject": subject,
                    "html": markup,
                    "purpose": "transactional",
                },
            ))
            session.commit()
        return True
    except (SQLAlchemyError, ValueError) as error:
        current_app.logger.error(
            "Public request document confirmation could not be queued (reference=%s error_type=%s).",
            enquiry.reference_number,
            type(error).__name__,
        )
        return False


def create_public_request_tracking_blueprint(
    session_factory: Callable[[], Any],
    email_provider: CommunicationProvider | None = None,
    attachment_scanner: Callable[[BinaryIO], None] | None = None,
) -> Blueprint:
    blueprint = Blueprint(
        "public_request_tracking",
        __name__,
        url_prefix="/api/v1/public/requests/track",
    )
    provider = email_provider or build_default_provider_for_channel(
        CommunicationChannel.EMAIL
    )
    scan_attachment = attachment_scanner or scan_request_attachment

    @blueprint.post("/verification")
    @rate_limit(
        max_requests_per_minute=30,
        endpoint_name="public_request_tracking_verification",
        fail_closed=True,
    )
    def request_verification():
        payload = _json_body()
        values = _reference_email(payload) if payload else None
        if values is None:
            return _api_error("invalid_request", "Check the details and try again.", 400)

        reference, email = values
        session = session_factory()
        try:
            enquiry = _enquiry_for(session, reference, email)
            if enquiry is None:
                response = jsonify({"message": GENERIC_VERIFICATION_MESSAGE})
                response.headers["Cache-Control"] = "private, no-store"
                return response, 202

            try:
                challenge, code = issue_otp(
                    session,
                    tenant_id=TRACKING_TENANT_ID,
                    recipient=email,
                    purpose=TRACKING_OTP_PURPOSE,
                    ip_address=get_client_ip(request),
                    context={
                        "user_id": enquiry.id,
                        "request_reference": enquiry.reference_number,
                    },
                )
                session.query(PublicRequestTrackingSession).filter(
                    PublicRequestTrackingSession.enquiry_id == enquiry.id,
                    PublicRequestTrackingSession.revoked_at.is_(None),
                ).update(
                    {PublicRequestTrackingSession.revoked_at: datetime.now(UTC)},
                    synchronize_session="fetch",
                )
                session.commit()
            except OtpRateLimited:
                session.rollback()
                response = jsonify({"message": GENERIC_VERIFICATION_MESSAGE})
                response.headers["Cache-Control"] = "private, no-store"
                return response, 202

            try:
                result = send_request_tracking_otp_email(
                    to=email,
                    code=code,
                    reference=enquiry.reference_number,
                    challenge_id=challenge.id,
                )
            except (OSError, TimeoutError):
                current_app.logger.warning(
                    "Request tracking verification email could not be submitted."
                )
            else:
                if not result.ok:
                    current_app.logger.warning(
                        "Request tracking verification email was not accepted by a provider."
                    )
            response = jsonify({"message": GENERIC_VERIFICATION_MESSAGE})
            response.headers["Cache-Control"] = "private, no-store"
            return response, 202
        except (SQLAlchemyError, IntegrityError):
            session.rollback()
            current_app.logger.error("Request tracking verification could not be stored.")
            return _api_error(
                "verification_unavailable",
                "Verification is temporarily unavailable. Try again later.",
                503,
            )
        finally:
            session.close()

    @blueprint.post("/confirmation")
    @rate_limit(
        max_requests_per_minute=30,
        endpoint_name="public_request_tracking_confirmation",
        fail_closed=True,
    )
    def confirm_verification():
        payload = _json_body()
        values = _reference_email(payload) if payload else None
        code = payload.get("code") if payload else None
        if values is None or not isinstance(code, str) or not re.fullmatch(r"[0-9]{6}", code):
            return _api_error(
                "verification_failed",
                "The code or request details are invalid or expired.",
                401,
            )

        reference, email = values
        session = session_factory()
        try:
            enquiry = _enquiry_for(session, reference, email)
            if enquiry is None:
                return _api_error(
                    "verification_failed",
                    "The code or request details are invalid or expired.",
                    401,
                )

            challenges = (
                session.query(CommunicationOtpChallenge)
                .filter_by(
                    tenant_id=TRACKING_TENANT_ID,
                    recipient=email,
                    purpose=TRACKING_OTP_PURPOSE,
                )
                .order_by(CommunicationOtpChallenge.created_at.desc())
                .limit(10)
                .all()
            )
            challenge = next(
                (
                    item
                    for item in challenges
                    if (item.context_json or {}).get("user_id") == enquiry.id
                    and (item.context_json or {}).get("request_reference") == reference
                ),
                None,
            )
            if challenge is None or not verify_otp(session, challenge, code):
                session.commit()
                return _api_error(
                    "verification_failed",
                    "The code or request details are invalid or expired.",
                    401,
                )

            token = secrets.token_urlsafe(32)
            now = datetime.now(UTC)
            session.query(PublicRequestTrackingSession).filter(
                PublicRequestTrackingSession.enquiry_id == enquiry.id,
                PublicRequestTrackingSession.revoked_at.is_(None),
            ).update(
                {PublicRequestTrackingSession.revoked_at: now},
                synchronize_session="fetch",
            )
            session.add(
                PublicRequestTrackingSession(
                    id=str(uuid.uuid4()),
                    enquiry_id=enquiry.id,
                    token_hash=_session_token_hash(token),
                    created_at=now,
                    expires_at=now + TRACKING_SESSION_TTL,
                )
            )
            session.commit()
            response = jsonify(
                {
                    "trackingToken": token,
                    "expiresInSeconds": int(TRACKING_SESSION_TTL.total_seconds()),
                }
            )
            response.headers["Cache-Control"] = "private, no-store"
            return response
        except (SQLAlchemyError, IntegrityError):
            session.rollback()
            current_app.logger.error("Request tracking verification could not be completed.")
            return _api_error(
                "verification_unavailable",
                "Verification is temporarily unavailable. Try again later.",
                503,
            )
        finally:
            session.close()

    @blueprint.get("/request")
    @rate_limit(
        max_requests_per_minute=60,
        endpoint_name="public_request_tracking_details",
        fail_closed=True,
    )
    def get_request():
        session = session_factory()
        try:
            authorized = _tracking_session(session)
            if authorized is None:
                return _api_error(
                    "tracking_session_invalid",
                    "Verify your email address to access this request.",
                    401,
                )
            _, enquiry = authorized
            payload = _request_payload(session, enquiry)
            session.commit()
            response = jsonify(payload)
            response.headers["Cache-Control"] = "private, no-store"
            return response
        except SQLAlchemyError:
            session.rollback()
            current_app.logger.error("Request tracking details could not be loaded.")
            return _api_error(
                "request_unavailable",
                "Request details are temporarily unavailable.",
                503,
            )
        finally:
            session.close()

    @blueprint.get("/notifications")
    @rate_limit(
        max_requests_per_minute=60,
        endpoint_name="public_request_tracking_notifications",
        fail_closed=True,
    )
    def list_customer_notifications():
        try:
            limit = min(100, max(1, int(request.args.get("limit", "30"))))
            offset = min(10_000, max(0, int(request.args.get("offset", "0"))))
        except ValueError:
            return _api_error("invalid_pagination", "Choose a valid notification page.", 400)
        session = session_factory()
        try:
            authorized = _tracking_session(session)
            if authorized is None:
                return _api_error(
                    "tracking_session_invalid",
                    "Verify your email address to access this request.",
                    401,
                )
            _, enquiry = authorized
            items, unread_count = _notification_records(
                session,
                enquiry,
                limit=limit,
                offset=offset,
            )
            total = (
                session.query(PublicContactStatusHistory.id)
                .filter_by(enquiry_id=enquiry.id)
                .count()
                + session.query(PublicContactMessage.id)
                .filter_by(enquiry_id=enquiry.id)
                .filter(PublicContactMessage.message_type != "initial")
                .count()
            )
            session.commit()
            response = jsonify({
                "items": items,
                "total": total,
                "unread_count": unread_count,
                "limit": limit,
                "offset": offset,
                "has_more": offset + len(items) < total,
            })
            response.headers["Cache-Control"] = "private, no-store"
            return response, 200
        except SQLAlchemyError:
            session.rollback()
            current_app.logger.error("Request notifications could not be loaded.")
            return _api_error(
                "notifications_unavailable",
                "Notifications are temporarily unavailable.",
                503,
            )
        finally:
            session.close()

    @blueprint.post("/notifications/read")
    @rate_limit(
        max_requests_per_minute=30,
        endpoint_name="public_request_tracking_notifications_read",
        fail_closed=True,
    )
    def mark_customer_notifications_read():
        payload = _json_body()
        if payload is None:
            return _api_error("invalid_request", "Choose a valid notification.", 400)
        mark_all = set(payload) == {"all"} and payload.get("all") is True
        is_single = set(payload) == {"event_id"}
        event_id = payload.get("event_id") if is_single else None
        if not mark_all and not is_single:
            return _api_error("invalid_request", "Choose a valid notification.", 400)
        if is_single and (
            not isinstance(event_id, str)
            or len(event_id) > 128
            or not re.fullmatch(r"(?:status|message):[A-Fa-f0-9-]{1,64}", event_id)
        ):
            return _api_error("invalid_request", "Choose a valid notification.", 400)

        session = session_factory()
        try:
            authorized = _tracking_session(session)
            if authorized is None:
                return _api_error(
                    "tracking_session_invalid",
                    "Verify your email address to access this request.",
                    401,
                )
            _, enquiry = authorized
            now = datetime.now(UTC)
            if mark_all:
                event_keys = {
                    *(
                        f"status:{item[0]}"
                        for item in session.query(PublicContactStatusHistory.id)
                        .filter_by(enquiry_id=enquiry.id)
                        .all()
                    ),
                    *(
                        f"message:{item[0]}"
                        for item in session.query(PublicContactMessage.id)
                        .filter_by(enquiry_id=enquiry.id)
                        .filter(PublicContactMessage.message_type != "initial")
                        .all()
                    ),
                }
                existing = {
                    item.event_key
                    for item in session.query(PublicRequestNotificationRead)
                    .filter_by(enquiry_id=enquiry.id)
                    .all()
                }
                session.add_all(
                    PublicRequestNotificationRead(
                        id=str(uuid.uuid4()),
                        enquiry_id=enquiry.id,
                        event_key=key,
                        read_at=now,
                    )
                    for key in event_keys - existing
                )
            else:
                event_type, source_id = event_id.split(":", maxsplit=1)
                if event_type == "status":
                    source_exists = session.query(PublicContactStatusHistory.id).filter_by(
                        id=source_id,
                        enquiry_id=enquiry.id,
                    ).first()
                else:
                    source_exists = (
                        session.query(PublicContactMessage.id)
                        .filter_by(id=source_id, enquiry_id=enquiry.id)
                        .filter(PublicContactMessage.message_type != "initial")
                        .first()
                    )
                if source_exists is None:
                    return _api_error("notification_not_found", "Notification not found.", 404)
                existing = session.query(PublicRequestNotificationRead.id).filter_by(
                    enquiry_id=enquiry.id,
                    event_key=event_id,
                ).first()
                if existing is None:
                    session.add(PublicRequestNotificationRead(
                        id=str(uuid.uuid4()),
                        enquiry_id=enquiry.id,
                        event_key=event_id,
                        read_at=now,
                    ))
            session.commit()
            response = jsonify({
                "read": True,
                "read_at": now.isoformat(),
            })
            response.headers["Cache-Control"] = "private, no-store"
            return response, 200
        except SQLAlchemyError:
            session.rollback()
            current_app.logger.error("Request notification read state could not be saved.")
            return _api_error(
                "notification_unavailable",
                "The notification could not be updated.",
                503,
            )
        finally:
            session.close()

    @blueprint.get("/documents")
    @rate_limit(
        max_requests_per_minute=30,
        endpoint_name="public_request_tracking_documents",
        fail_closed=True,
    )
    def list_customer_documents():
        session = session_factory()
        try:
            authorized = _tracking_session(session)
            if authorized is None:
                return _api_error(
                    "tracking_session_invalid",
                    "Verify your email address to access this request.",
                    401,
                )
            _, enquiry = authorized
            attachments = (
                session.query(RequestAttachment)
                .filter_by(
                    request_id=enquiry.id,
                    visibility="customer",
                    storage_status="stored",
                )
                .order_by(RequestAttachment.created_at.desc(), RequestAttachment.id.desc())
                .limit(50)
                .all()
            )
            requirements = (
                session.query(RequestDocumentRequirement)
                .filter_by(request_id=enquiry.id)
                .filter(RequestDocumentRequirement.status != "cancelled")
                .order_by(
                    RequestDocumentRequirement.created_at.desc(),
                    RequestDocumentRequirement.id.desc(),
                )
                .limit(50)
                .all()
            )
            session.commit()
            response = jsonify({
                "reference": enquiry.reference_number,
                "items": [_attachment_payload(item) for item in attachments],
                "requirements": [_document_requirement_payload(item) for item in requirements],
            })
            response.headers["Cache-Control"] = "private, no-store"
            return response, 200
        except SQLAlchemyError:
            session.rollback()
            current_app.logger.error("Request documents could not be loaded.")
            return _api_error(
                "documents_unavailable",
                "Documents are temporarily unavailable.",
                503,
            )
        finally:
            session.close()

    @blueprint.post("/documents")
    @rate_limit(
        max_requests_per_minute=10,
        endpoint_name="public_request_tracking_document_upload",
        fail_closed=True,
    )
    def upload_customer_document():
        if (
            request.content_length is None
            or request.content_length > MAX_REQUEST_ATTACHMENT_BYTES + 65_536
        ):
            return _api_error(
                "attachment_too_large",
                "Each document must be 10 MB or smaller.",
                413,
            )
        uploaded = request.files.get("file")
        filename = secure_filename(uploaded.filename or "") if uploaded else ""
        extension = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
        expected = REQUEST_ATTACHMENT_TYPES.get(extension)
        if uploaded is None or not filename:
            return _api_error("file_required", "Choose a document to upload.", 400)
        if expected is None:
            return _api_error(
                "unsupported_file_type",
                "Upload a PDF, JPEG, or PNG document.",
                400,
            )
        try:
            upload_id = str(uuid.UUID(request.form.get("upload_id", "")))
            uploaded.stream.seek(0, os.SEEK_END)
            size = uploaded.stream.tell()
            uploaded.stream.seek(0)
        except (ValueError, AttributeError, OSError):
            return _api_error("invalid_file", "This document could not be read.", 400)
        if size <= 0 or size > MAX_REQUEST_ATTACHMENT_BYTES:
            return _api_error(
                "attachment_too_large",
                "Each document must be between 1 byte and 10 MB.",
                413,
            )
        if uploaded.mimetype != expected[0]:
            return _api_error(
                "invalid_file_type",
                "The document content does not match its file type.",
                400,
            )
        signature = uploaded.stream.read(len(expected[1]))
        uploaded.stream.seek(0)
        if not signature.startswith(expected[1]):
            return _api_error(
                "invalid_file_type",
                "The document content does not match its file type.",
                400,
            )
        content_hash = hashlib.sha256()
        while chunk := uploaded.stream.read(64 * 1024):
            content_hash.update(chunk)
        digest = content_hash.hexdigest()
        uploaded.stream.seek(0)
        replaces_attachment_id = request.form.get("replaces_attachment_id", "").strip() or None
        if replaces_attachment_id is not None:
            try:
                replaces_attachment_id = str(uuid.UUID(replaces_attachment_id))
            except ValueError:
                return _api_error(
                    "invalid_replacement",
                    "Choose a valid document to replace.",
                    400,
                )
        requirement_id = request.form.get("requirement_id", "").strip() or None
        if requirement_id is not None:
            try:
                requirement_id = str(uuid.UUID(requirement_id))
            except ValueError:
                return _api_error(
                    "invalid_requirement",
                    "Choose a valid document request.",
                    400,
                )

        initial = session_factory()
        try:
            authorized = _tracking_session(initial)
            if authorized is None:
                return _api_error(
                    "tracking_session_invalid",
                    "Verify your email address to access this request.",
                    401,
                )
            _, enquiry = authorized
            if enquiry.status in {"resolved", "closed", "rejected", "cancelled"}:
                return _api_error(
                    "request_not_open",
                    "This request is not open for document uploads.",
                    409,
                )
            existing = initial.query(RequestAttachment).filter_by(
                id=upload_id,
                request_id=enquiry.id,
            ).one_or_none()
            if existing is not None:
                if (
                    existing.file_name != filename
                    or existing.size_bytes != size
                    or existing.content_sha256 != digest
                    or existing.requirement_id != requirement_id
                ):
                    return _api_error(
                        "upload_id_conflict",
                        "Choose the file again before retrying.",
                        409,
                    )
                response = jsonify({"attachment": _attachment_payload(existing)})
                response.headers["Cache-Control"] = "private, no-store"
                return response, 200
            attachment_count = initial.query(RequestAttachment.id).filter_by(
                request_id=enquiry.id,
                visibility="customer",
                storage_status="stored",
            ).filter(
                RequestAttachment.review_status.notin_(("rejected", "replacement_required"))
            ).count()
            if attachment_count >= 5 and replaces_attachment_id is None:
                return _api_error("attachment_limit_reached", "A request can include at most five documents.", 409)
            if replaces_attachment_id is not None:
                replacement = initial.query(RequestAttachment).filter_by(
                    id=replaces_attachment_id,
                    request_id=enquiry.id,
                    visibility="customer",
                    review_status="replacement_required",
                ).one_or_none()
                if replacement is None:
                    return _api_error(
                        "replacement_not_available",
                        "This document is not awaiting a replacement.",
                        409,
                    )
                if requirement_id is not None and replacement.requirement_id != requirement_id:
                    return _api_error(
                        "invalid_replacement",
                        "The replacement document does not match the request.",
                        409,
                    )
                requirement_id = replacement.requirement_id
            if requirement_id is not None:
                requirement = initial.query(RequestDocumentRequirement).filter_by(
                    id=requirement_id,
                    request_id=enquiry.id,
                ).filter(
                    RequestDocumentRequirement.status.in_(("requested", "rejected", "replacement_required"))
                ).one_or_none()
                if requirement is None:
                    return _api_error(
                        "requirement_not_open",
                        "This document request is no longer open.",
                        409,
                    )
            else:
                required_open = initial.query(RequestDocumentRequirement.id).filter_by(
                    request_id=enquiry.id,
                    required=True,
                ).filter(
                    RequestDocumentRequirement.status.in_(("requested", "rejected", "replacement_required"))
                ).first()
                if required_open is not None:
                    return _api_error(
                        "requirement_required",
                        "Choose one of the requested documents before uploading.",
                        400,
                    )
            enquiry_id = enquiry.id
            tenant_id = enquiry.tenant_id or TRACKING_TENANT_ID
            reference = enquiry.reference_number
        except SQLAlchemyError:
            initial.rollback()
            current_app.logger.error("Request document upload could not be authorized.")
            return _api_error(
                "documents_unavailable",
                "Documents are temporarily unavailable.",
                503,
            )
        finally:
            initial.close()

        try:
            scan_attachment(uploaded.stream)
        except AttachmentMalwareDetected:
            current_app.logger.warning("A public request document was rejected by malware scanning.")
            return _api_error(
                "attachment_rejected",
                "This document could not be accepted. Choose another file.",
                422,
            )
        except AttachmentScannerUnavailable as error:
            current_app.logger.error(
                "Public request document scanning is unavailable (error_type=%s).",
                type(error).__name__,
            )
            return _api_error(
                "attachment_scan_unavailable",
                "Document scanning is temporarily unavailable. Try again later.",
                503,
            )

        object_key = f"public-requests/{tenant_id}/{enquiry_id}/{upload_id}/{digest}"
        try:
            R2ObjectStore().put_stream(object_key, uploaded.stream, expected[0])
        except (R2ConfigurationError, R2StorageError) as error:
            current_app.logger.error(
                "Public request document storage failed (reference=%s error_type=%s).",
                reference,
                type(error).__name__,
            )
            return _api_error(
                "attachment_storage_unavailable",
                "Document storage is temporarily unavailable.",
                503,
            )

        session = session_factory()
        try:
            authorized = _tracking_session(session)
            enquiry = authorized[1] if authorized else None
            if enquiry is None or enquiry.id != enquiry_id or enquiry.status in {
                "resolved",
                "closed",
                "rejected",
                "cancelled",
            }:
                session.rollback()
                try:
                    R2ObjectStore().delete(object_key)
                except (R2ConfigurationError, R2StorageError) as error:
                    current_app.logger.error(
                        "Unattached public request document cleanup failed (reference=%s error_type=%s).",
                        reference,
                        type(error).__name__,
                    )
                return _api_error(
                    "request_unavailable",
                    "The request is no longer available for document uploads.",
                    409,
                )
            session.query(PublicContactEnquiry).filter_by(id=enquiry_id).with_for_update().one()
            existing = session.query(RequestAttachment).filter_by(
                id=upload_id,
                request_id=enquiry_id,
            ).one_or_none()
            if existing is not None:
                if existing.content_sha256 == digest:
                    session.commit()
                    response = jsonify({"attachment": _attachment_payload(existing)})
                    response.headers["Cache-Control"] = "private, no-store"
                    return response, 200
                session.rollback()
                try:
                    R2ObjectStore().delete(object_key)
                except (R2ConfigurationError, R2StorageError) as error:
                    current_app.logger.error(
                        "Unattached public request document cleanup failed (reference=%s error_type=%s).",
                        reference,
                        type(error).__name__,
                    )
                return _api_error(
                    "upload_id_conflict",
                    "Choose the file again before retrying.",
                    409,
                )
            attachment_count = session.query(RequestAttachment.id).filter_by(
                request_id=enquiry_id,
                visibility="customer",
                storage_status="stored",
            ).filter(
                RequestAttachment.review_status.notin_(("rejected", "replacement_required"))
            ).count()
            if attachment_count >= 5 and replaces_attachment_id is None:
                session.rollback()
                try:
                    R2ObjectStore().delete(object_key)
                except (R2ConfigurationError, R2StorageError) as error:
                    current_app.logger.error(
                        "Unattached public request document cleanup failed (reference=%s error_type=%s).",
                        reference,
                        type(error).__name__,
                    )
                return _api_error(
                    "attachment_limit_reached",
                    "A request can include at most five documents.",
                    409,
                )
            if replaces_attachment_id is not None:
                replacement = session.query(RequestAttachment).filter_by(
                    id=replaces_attachment_id,
                    request_id=enquiry_id,
                    visibility="customer",
                    review_status="replacement_required",
                ).with_for_update().one_or_none()
                if replacement is None or replacement.requirement_id != requirement_id:
                    session.rollback()
                    try:
                        R2ObjectStore().delete(object_key)
                    except (R2ConfigurationError, R2StorageError) as error:
                        current_app.logger.error(
                            "Unattached public request document cleanup failed (reference=%s error_type=%s).",
                            reference,
                            type(error).__name__,
                        )
                    return _api_error(
                        "replacement_not_available",
                        "This document is no longer awaiting a replacement.",
                        409,
                    )
            requirement = None
            if requirement_id is not None:
                requirement = session.query(RequestDocumentRequirement).filter_by(
                    id=requirement_id,
                    request_id=enquiry_id,
                ).filter(
                    RequestDocumentRequirement.status.in_(("requested", "rejected", "replacement_required"))
                ).with_for_update().one_or_none()
                if requirement is None:
                    session.rollback()
                    try:
                        R2ObjectStore().delete(object_key)
                    except (R2ConfigurationError, R2StorageError) as error:
                        current_app.logger.error(
                            "Unattached public request document cleanup failed (reference=%s error_type=%s).",
                            reference,
                            type(error).__name__,
                        )
                    return _api_error(
                        "requirement_not_open",
                        "This document request is no longer open.",
                        409,
                    )
            attachment = RequestAttachment(
                id=upload_id,
                request_id=enquiry_id,
                requirement_id=requirement_id,
                tenant_id=tenant_id,
                uploaded_by="customer",
                file_name=filename,
                content_type=expected[0],
                size_bytes=size,
                content_sha256=digest,
                object_key=object_key,
                visibility="customer",
                storage_status="stored",
                review_status="pending_review",
                replaces_attachment_id=replaces_attachment_id,
                created_at=datetime.now(UTC),
            )
            session.add(attachment)
            if requirement is not None:
                requirement.status = "submitted"
                requirement.updated_at = datetime.now(UTC)
            session.add(PublicContactMessage(
                id=str(uuid.uuid4()),
                enquiry_id=enquiry_id,
                idempotency_key=f"request-document-upload:{upload_id}",
                sender_type="customer",
                sender_id=None,
                message=f"Document uploaded: {filename}",
                direction="inbound",
                message_type="document_event",
            ))
            session.commit()
            notification_queued = _queue_customer_document_email(
                session_factory,
                provider,
                enquiry=enquiry,
                attachment=attachment,
            )
            response = jsonify({
                "attachment": _attachment_payload(attachment),
                "notification_queued": notification_queued,
            })
            response.headers["Cache-Control"] = "private, no-store"
            return response, 201
        except (IntegrityError, SQLAlchemyError) as error:
            session.rollback()
            existing = session.query(RequestAttachment).filter_by(
                id=upload_id,
                request_id=enquiry_id,
            ).one_or_none()
            if existing is not None and existing.content_sha256 == digest:
                response = jsonify({"attachment": _attachment_payload(existing)})
                response.headers["Cache-Control"] = "private, no-store"
                return response, 200
            try:
                R2ObjectStore().delete(object_key)
            except (R2ConfigurationError, R2StorageError) as cleanup_error:
                current_app.logger.error(
                    "Unattached public request document cleanup failed (reference=%s error_type=%s).",
                    reference,
                    type(cleanup_error).__name__,
                )
            current_app.logger.error(
                "Public request document metadata could not be saved (reference=%s error_type=%s).",
                reference,
                type(error).__name__,
            )
            return _api_error(
                "attachment_persistence_failed",
                "The document could not be attached. Try again.",
                503,
            )
        finally:
            session.close()

    @blueprint.get("/documents/<attachment_id>")
    @rate_limit(
        max_requests_per_minute=30,
        endpoint_name="public_request_tracking_document_download",
        fail_closed=True,
    )
    def download_customer_document(attachment_id: str):
        session = session_factory()
        try:
            authorized = _tracking_session(session)
            if authorized is None:
                return _api_error(
                    "tracking_session_invalid",
                    "Verify your email address to access this request.",
                    401,
                )
            _, enquiry = authorized
            attachment = session.query(RequestAttachment).filter_by(
                id=attachment_id,
                request_id=enquiry.id,
                visibility="customer",
                storage_status="stored",
            ).one_or_none()
            if attachment is None:
                return _api_error("document_not_found", "Document not found.", 404)
            object_key = attachment.object_key
            filename = secure_filename(attachment.file_name) or "request-document"
            content_type = attachment.content_type
            session.commit()
        except SQLAlchemyError:
            session.rollback()
            current_app.logger.error("Public request document could not be located.")
            return _api_error(
                "document_unavailable",
                "This document is temporarily unavailable.",
                503,
            )
        finally:
            session.close()
        if not object_key:
            return _api_error("document_unavailable", "This document is unavailable.", 503)
        try:
            stream = R2ObjectStore().open_stream(object_key)
        except (R2ConfigurationError, R2StorageError) as error:
            current_app.logger.error(
                "Public request document retrieval failed (reference=%s error_type=%s).",
                enquiry.reference_number,
                type(error).__name__,
            )
            return _api_error(
                "document_unavailable",
                "This document is temporarily unavailable.",
                503,
            )
        response = Response(
            stream,
            mimetype=content_type,
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "Cache-Control": "private, no-store",
                "X-Content-Type-Options": "nosniff",
            },
        )
        response.call_on_close(stream.close)
        return response

    @blueprint.post("/messages")
    @rate_limit(
        max_requests_per_minute=30,
        endpoint_name="public_request_tracking_messages",
        fail_closed=True,
    )
    def add_customer_message():
        payload = _json_body()
        message = _clean_message(payload.get("message")) if payload else None
        try:
            idempotency_key = str(uuid.UUID(request.headers.get("Idempotency-Key", "")))
        except (ValueError, AttributeError):
            idempotency_key = ""
        if message is None or not idempotency_key:
            return _api_error(
                "invalid_request",
                "Enter a message and try again.",
                400,
            )

        session = session_factory()
        try:
            authorized = _tracking_session(session)
            if authorized is None:
                return _api_error(
                    "tracking_session_invalid",
                    "Verify your email address to access this request.",
                    401,
                )
            _, enquiry = authorized
            if enquiry.status in {"resolved", "closed", "rejected", "cancelled"}:
                return _api_error(
                    "request_not_open",
                    "This request is not open for new messages.",
                    409,
                )

            existing = (
                session.query(PublicContactMessage)
                .filter_by(
                    enquiry_id=enquiry.id,
                    idempotency_key=idempotency_key,
                )
                .one_or_none()
            )
            if existing is not None:
                if existing.message != message or existing.sender_type != "customer":
                    return _api_error(
                        "idempotency_key_conflict",
                        "Refresh the page and try again.",
                        409,
                    )
                session.commit()
                return jsonify({"message": "Your message has been received."}), 200

            message_id = str(uuid.uuid4())
            customer_message = PublicContactMessage(
                id=message_id,
                enquiry_id=enquiry.id,
                idempotency_key=idempotency_key,
                sender_type="customer",
                sender_id=None,
                message=message,
                direction="inbound",
                message_type="reply",
            )
            session.add(customer_message)
            if enquiry.status == "waiting_for_customer":
                record_status_transition(
                    session,
                    enquiry,
                    "in_progress",
                    actor_type="customer",
                )
            elif enquiry.status == "reopened":
                record_status_transition(
                    session,
                    enquiry,
                    "in_progress",
                    actor_type="customer",
                )

            details = enquiry.details_json if isinstance(enquiry.details_json, dict) else {}
            sensitive_support = (
                enquiry.enquiry_type == "support"
                and details.get("issue_category") in {"Security", "Security concerns"}
            )
            recipient = configured_contact_recipient(
                "security" if sensitive_support else enquiry.enquiry_type,
                subject=enquiry.subject,
            )
            if not recipient:
                session.rollback()
                current_app.logger.error(
                    "Request tracking message notification recipient is not configured."
                )
                return _api_error(
                    "message_unavailable",
                    "Your message could not be sent. Try again later.",
                    503,
                )

            _enqueue_contact_email(
                session,
                provider,
                enquiry=enquiry,
                values={
                    "full_name": enquiry.full_name,
                    "work_email": enquiry.work_email,
                    "organization": enquiry.organization or "",
                    "subject": enquiry.subject,
                    "message": message,
                },
                purpose="public_contact_team",
                recipient=recipient,
                idempotency_key=f"request-tracking-message-{message_id}",
            )
            session.commit()
            response = jsonify({"message": "Your message has been received."})
            response.status_code = 201
            response.headers["Cache-Control"] = "private, no-store"
            return response
        except (SQLAlchemyError, IntegrityError):
            session.rollback()
            current_app.logger.error("Request tracking message could not be stored.")
            return _api_error(
                "message_unavailable",
                "Your message could not be sent. Try again later.",
                503,
            )
        finally:
            session.close()

    @blueprint.post("/confirm-resolution")
    @rate_limit(
        max_requests_per_minute=30,
        endpoint_name="public_request_tracking_confirm_resolution",
        fail_closed=True,
    )
    def confirm_resolution():
        payload = _json_body()
        decision = payload.get("decision") if payload else None
        if decision not in {"confirmed", "requested_review"}:
            return _api_error(
                "invalid_request",
                "Choose a valid resolution decision.",
                400,
            )
        session = session_factory()
        try:
            authorized = _tracking_session(session)
            if authorized is None:
                return _api_error(
                    "tracking_session_invalid",
                    "Verify your email address to access this request.",
                    401,
                )
            _, enquiry = authorized
            resolution = (
                session.query(RequestResolutionRecord)
                .filter_by(request_id=enquiry.id)
                .one_or_none()
            )
            target_status = "closed" if decision == "confirmed" else "reopened"
            if enquiry.status != "resolved":
                if (
                    enquiry.status == target_status
                    and resolution is not None
                    and resolution.customer_confirmation == decision
                ):
                    response = jsonify({
                        "decision": decision,
                        "status": PUBLIC_STATUS_NAMES.get(enquiry.status, enquiry.status),
                    })
                    response.headers["Cache-Control"] = "private, no-store"
                    return response
                return _api_error(
                    "resolution_not_available",
                    "This request is not awaiting resolution confirmation.",
                    409,
                )
            if resolution is None:
                resolution = RequestResolutionRecord(
                    request_id=enquiry.id,
                    tenant_id=enquiry.tenant_id,
                    summary="Resolution pending confirmation.",
                )
                session.add(resolution)
            now = datetime.now(UTC)
            resolution.customer_confirmation = decision
            resolution.confirmed_at = now
            status_event = record_status_transition(
                session,
                enquiry,
                target_status,
                actor_type="customer",
            )
            if status_event is None:
                raise StatusTransitionError("The resolution decision did not change status.")
            details = enquiry.details_json if isinstance(enquiry.details_json, dict) else {}
            sensitive_support = (
                enquiry.enquiry_type == "support"
                and details.get("issue_category") in {"Security", "Security concerns"}
            )
            recipient = configured_contact_recipient(
                "security" if sensitive_support else enquiry.enquiry_type,
                subject=enquiry.subject,
            )
            if not recipient:
                session.rollback()
                current_app.logger.error(
                    "Request resolution notification recipient is not configured."
                )
                return _api_error(
                    "resolution_unavailable",
                    "Your resolution decision could not be recorded. Try again later.",
                    503,
                )
            decision_message = (
                "The customer confirmed the resolution"
                if decision == "confirmed"
                else "The customer requested additional review"
            )
            _enqueue_contact_email(
                session,
                provider,
                enquiry=enquiry,
                values={
                    "full_name": enquiry.full_name,
                    "work_email": enquiry.work_email,
                    "organization": enquiry.organization or "",
                    "subject": enquiry.subject,
                    "message": f"{decision_message} for {enquiry.reference_number}.",
                },
                purpose="public_contact_team",
                recipient=recipient,
                idempotency_key=f"request-tracking-resolution-{status_event.id}",
            )
            session.commit()
            response = jsonify({
                "decision": decision,
                "status": PUBLIC_STATUS_NAMES.get(enquiry.status, enquiry.status),
            })
            response.headers["Cache-Control"] = "private, no-store"
            return response
        except (StatusTransitionError, SQLAlchemyError, IntegrityError, ValueError):
            session.rollback()
            current_app.logger.error("Request resolution decision could not be stored.")
            return _api_error(
                "resolution_unavailable",
                "Your resolution decision could not be recorded. Try again later.",
                503,
            )
        finally:
            session.close()

    @blueprint.post("/reopen")
    @rate_limit(
        max_requests_per_minute=30,
        endpoint_name="public_request_tracking_reopen",
        fail_closed=True,
    )
    def reopen_request():
        session = session_factory()
        try:
            authorized = _tracking_session(session)
            if authorized is None:
                return _api_error(
                    "tracking_session_invalid",
                    "Verify your email address to access this request.",
                    401,
                )
            _, enquiry = authorized
            if enquiry.status == "reopened":
                session.commit()
                response = jsonify({"message": "The request has been reopened."})
                response.headers["Cache-Control"] = "private, no-store"
                return response
            if enquiry.status != "resolved":
                return _api_error(
                    "request_not_reopenable",
                    "This request is not eligible to be reopened.",
                    409,
                )

            status_event = record_status_transition(
                session,
                enquiry,
                "reopened",
                actor_type="customer",
            )
            if status_event is None:
                raise StatusTransitionError("The request was not reopened.")
            details = enquiry.details_json if isinstance(enquiry.details_json, dict) else {}
            sensitive_support = (
                enquiry.enquiry_type == "support"
                and details.get("issue_category") in {"Security", "Security concerns"}
            )
            recipient = configured_contact_recipient(
                "security" if sensitive_support else enquiry.enquiry_type,
                subject=enquiry.subject,
            )
            if not recipient:
                session.rollback()
                current_app.logger.error(
                    "Request reopening notification recipient is not configured."
                )
                return _api_error(
                    "request_unavailable",
                    "The request could not be reopened. Try again later.",
                    503,
                )
            _enqueue_contact_email(
                session,
                provider,
                enquiry=enquiry,
                values={
                    "full_name": enquiry.full_name,
                    "work_email": enquiry.work_email,
                    "organization": enquiry.organization or "",
                    "subject": enquiry.subject,
                    "message": f"The customer requested to reopen {enquiry.reference_number}.",
                },
                purpose="public_contact_team",
                recipient=recipient,
                idempotency_key=f"request-tracking-reopen-{status_event.id}",
            )
            session.commit()
            response = jsonify({"message": "The request has been reopened."})
            response.headers["Cache-Control"] = "private, no-store"
            return response
        except StatusTransitionError:
            session.rollback()
            return _api_error(
                "request_not_reopenable",
                "This request is not eligible to be reopened.",
                409,
            )
        except SQLAlchemyError:
            session.rollback()
            current_app.logger.error("Request could not be reopened.")
            return _api_error(
                "request_unavailable",
                "The request could not be reopened. Try again later.",
                503,
            )
        finally:
            session.close()

    @blueprint.delete("/session")
    @rate_limit(
        max_requests_per_minute=30,
        endpoint_name="public_request_tracking_revoke",
        fail_closed=True,
    )
    def revoke_tracking_session():
        session = session_factory()
        try:
            authorized = _tracking_session(session)
            if authorized is not None:
                tracking_session, _ = authorized
                tracking_session.revoked_at = datetime.now(UTC)
            session.commit()
            response = jsonify({"message": "Tracking access has ended."})
            response.headers["Cache-Control"] = "private, no-store"
            return response
        except SQLAlchemyError:
            session.rollback()
            current_app.logger.error("Request tracking session could not be revoked.")
            return _api_error(
                "session_unavailable",
                "Tracking access could not be ended. Try again.",
                503,
            )
        finally:
            session.close()

    return blueprint
