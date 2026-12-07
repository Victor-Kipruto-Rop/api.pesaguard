"""Verified Resend webhooks for contact delivery and inbound email events."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import time
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from email.utils import parseaddr
from html.parser import HTMLParser
from typing import Any

import requests
from pesaguard_backend_pipeline.communications.core.enums import (
    CommunicationChannel,
    NotificationStatus,
)
from pesaguard_backend_pipeline.communications.core.state_machine import (
    can_transition,
    transition,
)
from pesaguard.modules.notifications.models import (
    CommunicationNotification,
    CommunicationWebhookEvent,
)
from pesaguard.modules.identity.auth_rbac import AuthRBAC
from pesaguard_backend_pipeline.communications.providers.factory import (
    build_default_provider_for_channel,
)
from flask import Blueprint, current_app, jsonify, request
from pesaguard_backend_pipeline.models import UserAccount
from pesaguard.modules.support.models import (
    PublicContactEmailEvent,
    PublicContactEnquiry,
    PublicContactMessage,
)
from pesaguard.modules.support.public_contact import (
    CONTACT_REPLY_DOMAIN_PATTERN,
    EMAIL_PATTERN,
    _enqueue_contact_email,
    configured_contact_recipient,
)
from pesaguard.modules.support.lifecycle import record_status_transition
from sqlalchemy.exc import SQLAlchemyError

_DELIVERY_STATUSES = {
    "email.sent": "accepted",
    "email.delivered": "delivered",
    "email.delivery_delayed": "deferred",
    "email.bounced": "bounced",
    "email.complained": "complained",
    "email.failed": "failed",
}
_INBOUND_REFERENCE_PATTERN = re.compile(
    r"contact\+((?:pg-\d{4}|pg-(?:sal|sup)-\d{4})-[a-f0-9]{12})"
)
_MAX_RECEIVED_EMAIL_RESPONSE_BYTES = 2_000_000


class InboundEmailFetchError(RuntimeError):
    """Raised when Resend's received-email API cannot provide a message."""


class InboundEmailTooLargeError(InboundEmailFetchError):
    """Raised when Resend returns more received-email content than we can safely process."""


class _PlainTextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self._hidden_depth = 0

    def handle_starttag(self, tag: str, _attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() in {"script", "style"}:
            self._hidden_depth += 1

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in {"script", "style"} and self._hidden_depth:
            self._hidden_depth -= 1

    def handle_data(self, data: str) -> None:
        if not self._hidden_depth:
            self.parts.append(data)


def _fetch_resend_received_email(email_id: str) -> dict[str, Any]:
    api_key = os.getenv("RESEND_API_KEY", "").strip()
    if not api_key:
        raise InboundEmailFetchError("Resend API key is not configured")
    try:
        with requests.get(
            f"https://api.resend.com/emails/receiving/{email_id}",
            headers={"Authorization": f"Bearer {api_key}"},
            params={"html_format": "cid"},
            timeout=(3, 8),
            allow_redirects=False,
            stream=True,
        ) as response:
            response.raise_for_status()
            body = bytearray()
            for chunk in response.iter_content(chunk_size=64 * 1024):
                body.extend(chunk)
                if len(body) > _MAX_RECEIVED_EMAIL_RESPONSE_BYTES:
                    raise InboundEmailTooLargeError(
                        "Received email content exceeds the processing limit"
                    )
        content = json.loads(body.decode("utf-8"))
    except InboundEmailTooLargeError:
        raise
    except (requests.RequestException, ValueError) as error:
        raise InboundEmailFetchError("Resend could not retrieve the received email") from error
    if not isinstance(content, dict):
        raise InboundEmailFetchError("Resend returned an invalid received-email response")
    return content


def _received_message_text(content: dict[str, Any]) -> str:
    text = content.get("text")
    if isinstance(text, str):
        return text.strip()
    markup = content.get("html")
    if not isinstance(markup, str):
        return ""
    parser = _PlainTextExtractor()
    parser.feed(markup)
    return " ".join(" ".join(parser.parts).split())


def _attachment_metadata(content: dict[str, Any]) -> list[dict[str, str]]:
    attachments = content.get("attachments")
    if not isinstance(attachments, list):
        return []
    allowed_fields = (
        "id",
        "filename",
        "content_type",
        "content_disposition",
        "content_id",
    )
    return [
        {
            field: value[:255]
            for field in allowed_fields
            if isinstance((value := attachment.get(field)), str)
        }
        for attachment in attachments
        if isinstance(attachment, dict)
    ]


def _inbound_reference(
    event_data: dict[str, Any],
    content: dict[str, Any],
) -> str | None:
    domain = os.getenv("PESAGUARD_CONTACT_INBOUND_DOMAIN", "").strip().lower()
    if not CONTACT_REPLY_DOMAIN_PATTERN.fullmatch(domain):
        return None

    recipients: list[str] = []
    for source in (event_data.get("received_for"), content.get("to")):
        if isinstance(source, str):
            recipients.append(source)
        elif isinstance(source, list):
            recipients.extend(address for address in source if isinstance(address, str))
    for recipient in recipients:
        address = parseaddr(recipient)[1].strip().lower()
        local, separator, recipient_domain = address.rpartition("@")
        if not separator or recipient_domain != domain:
            continue
        match = _INBOUND_REFERENCE_PATTERN.fullmatch(local)
        if match:
            return match.group(1).upper()
    return None


def _header_value(headers: Any, name: str) -> str | None:
    if not isinstance(headers, dict):
        return None
    value = next(
        (value for key, value in headers.items() if isinstance(key, str) and key.lower() == name),
        None,
    )
    if isinstance(value, list):
        value = value[0] if value else None
    if not isinstance(value, str):
        return None
    return value.strip()[:255] or None


def _quarantine_received_email(
    session,
    *,
    payload: dict[str, Any],
    content: dict[str, Any],
    event_id: str,
    raw_body: bytes,
    reason: str,
) -> dict[str, str]:
    review_payload = {
        **payload,
        "received_content": {
            "from": str(content.get("from", ""))[:320],
            "to": [
                address[:320]
                for address in content.get("to", [])
                if isinstance(address, str)
            ]
            if isinstance(content.get("to"), list)
            else [],
            "subject": str(content.get("subject", ""))[:998],
            "text": _received_message_text(content)[:10_000],
            "attachments": _attachment_metadata(content),
        },
    }
    _store_unmatched_event(
        session,
        event_id=event_id,
        event_type="email.received",
        payload=review_payload,
        raw_body=raw_body,
        last_error=reason,
    )
    current_app.logger.warning(
        "Received contact email quarantined for review (%s).",
        reason,
    )
    return {"status": "pending_review"}


def process_resend_inbound_contact_event(
    session,
    payload: dict[str, Any],
    *,
    event_id: str,
    raw_body: bytes,
    fetch_received_email: Callable[[str], dict[str, Any]] | None = None,
) -> dict[str, str]:
    event_data = payload.get("data")
    if not isinstance(event_data, dict):
        raise ValueError("webhook event data is invalid")
    email_id = event_data.get("email_id")
    if not isinstance(email_id, str):
        raise ValueError("received email ID is invalid")
    try:
        email_id = str(uuid.UUID(email_id))
    except ValueError as error:
        raise ValueError("received email ID is invalid") from error

    if session.query(CommunicationWebhookEvent).filter_by(
        provider="resend",
        provider_event_id=event_id,
        event_type="email.received",
    ).one_or_none() is not None:
        return {"status": "duplicate"}
    if session.query(PublicContactEmailEvent).filter_by(
        provider="resend",
        provider_event_id=event_id,
    ).one_or_none() is not None:
        return {"status": "duplicate"}

    try:
        content = (fetch_received_email or _fetch_resend_received_email)(email_id)
    except InboundEmailTooLargeError:
        return _quarantine_received_email(
            session,
            payload=payload,
            content={
                "from": str(event_data.get("from", "")),
                "to": event_data.get("to", []),
                "subject": str(event_data.get("subject", "")),
                "text": "Received email content exceeded the secure processing limit.",
                "attachments": event_data.get("attachments", []),
            },
            event_id=event_id,
            raw_body=raw_body,
            reason="received email exceeds the secure processing limit",
        )
    if not isinstance(content, dict):
        raise InboundEmailFetchError("Resend returned an invalid received-email response")
    sender = parseaddr(str(content.get("from", "")))[1].strip().lower()
    message_text = _received_message_text(content)
    if len(message_text) > 10_000:
        return _quarantine_received_email(
            session,
            payload=payload,
            content={**content, "text": message_text[:10_000]},
            event_id=event_id,
            raw_body=raw_body,
            reason="message exceeds the contact conversation limit",
        )

    reference = _inbound_reference(event_data, content)
    enquiry = (
        session.query(PublicContactEnquiry).filter_by(reference_number=reference).one_or_none()
        if reference
        else None
    )
    in_reply_to = _header_value(content.get("headers"), "in-reply-to")
    if enquiry is None and in_reply_to:
        related_message = session.query(PublicContactMessage).filter_by(
            email_message_id=in_reply_to,
        ).one_or_none()
        if related_message is not None:
            enquiry = session.query(PublicContactEnquiry).filter_by(
                id=related_message.enquiry_id,
            ).one_or_none()
    if (
        enquiry is None
        or not sender
        or sender != enquiry.work_email.lower()
        or not message_text
    ):
        return _quarantine_received_email(
            session,
            payload=payload,
            content=content,
            event_id=event_id,
            raw_body=raw_body,
            reason="email does not match an active customer conversation",
        )

    enquiry = (
        session.query(PublicContactEnquiry)
        .filter_by(id=enquiry.id)
        .with_for_update()
        .one_or_none()
    )
    if enquiry is None:
        return _quarantine_received_email(
            session,
            payload=payload,
            content=content,
            event_id=event_id,
            raw_body=raw_body,
            reason="request is no longer available",
        )

    inbound_idempotency_key = f"resend-inbound:{email_id}"
    if session.query(PublicContactMessage).filter_by(
        enquiry_id=enquiry.id,
        idempotency_key=inbound_idempotency_key,
    ).one_or_none() is not None:
        return {"status": "duplicate"}

    timestamp = _event_timestamp(payload)
    inbound_message = PublicContactMessage(
        id=str(uuid.uuid4()),
        enquiry_id=enquiry.id,
        idempotency_key=inbound_idempotency_key,
        sender_type="customer",
        sender_id=None,
        message=message_text,
        direction="inbound",
        message_type="email_reply",
        email_delivery_status="received",
        email_provider="resend",
        email_message_id=str(content.get("message_id", ""))[:255] or None,
        in_reply_to=in_reply_to,
        created_at=timestamp,
    )
    session.add(inbound_message)
    session.add(
        PublicContactEmailEvent(
            id=str(uuid.uuid4()),
            enquiry_id=enquiry.id,
            message_id=inbound_message.id,
            provider="resend",
            provider_event_id=event_id,
            event_type="email.received",
            event_timestamp=timestamp,
            event_metadata={
                "email_id": email_id,
                "message_id": inbound_message.email_message_id,
                "in_reply_to": in_reply_to,
                "subject": str(content.get("subject", ""))[:998],
                "attachment_count": len(content.get("attachments", []))
                if isinstance(content.get("attachments"), list)
                else 0,
            },
        )
    )
    enquiry.is_read = False
    if enquiry.status == "resolved":
        record_status_transition(
            session,
            enquiry,
            "reopened",
            actor_type="customer",
        )
        record_status_transition(
            session,
            enquiry,
            "in_progress",
            actor_type="customer",
        )
    elif enquiry.status not in {"closed", "rejected", "cancelled"}:
        record_status_transition(
            session,
            enquiry,
            "in_progress",
            actor_type="customer",
        )

    team_recipient = configured_contact_recipient(
        enquiry.enquiry_type,
        subject=enquiry.subject,
    )
    if enquiry.assigned_to:
        assigned_admin = session.query(UserAccount).filter_by(
            id=enquiry.assigned_to,
            status="active",
        ).one_or_none()
        if (
            assigned_admin is not None
            and AuthRBAC.has_role(assigned_admin, "super-admin")
            and AuthRBAC.has_permission_for_roles(assigned_admin.roles, "manage:all_tenants")
            and isinstance(assigned_admin.email, str)
            and EMAIL_PATTERN.fullmatch(assigned_admin.email)
        ):
            team_recipient = assigned_admin.email
    if not team_recipient or not EMAIL_PATTERN.fullmatch(team_recipient):
        raise InboundEmailFetchError("PesaGuard contact recipient is not configured")
    _enqueue_contact_email(
        session,
        build_default_provider_for_channel(CommunicationChannel.EMAIL),
        enquiry=enquiry,
        values={
            "full_name": enquiry.full_name,
            "work_email": sender,
            "organization": enquiry.organization or "",
            "subject": enquiry.subject,
            "message": message_text,
        },
        purpose="public_contact_team",
        recipient=team_recipient,
        idempotency_key=f"contact-reply:{enquiry.id}:inbound:{email_id}",
    )
    return {"status": "processed", "reference": enquiry.reference_number}


def _secret_bytes(secret: str) -> bytes:
    if not secret.startswith("whsec_"):
        raise ValueError("webhook secret is invalid")
    try:
        return base64.b64decode(secret.removeprefix("whsec_"), validate=True)
    except ValueError as error:
        raise ValueError("webhook secret is invalid") from error


def _verify_resend_signature(
    raw_body: bytes,
    *,
    secret: str,
    event_id: str | None,
    timestamp: str | None,
    signature: str | None,
    now: float | None = None,
) -> None:
    if not event_id or not timestamp or not signature:
        raise ValueError("required webhook signature headers are missing")
    try:
        timestamp_seconds = int(timestamp)
    except ValueError as error:
        raise ValueError("webhook timestamp is invalid") from error
    tolerance = max(0, int(os.getenv("RESEND_WEBHOOK_TOLERANCE_SECONDS", "300")))
    if tolerance and abs((now or time.time()) - timestamp_seconds) > tolerance:
        raise ValueError("webhook timestamp is outside the allowed window")

    signed_content = f"{event_id}.{timestamp}.".encode() + raw_body
    expected = base64.b64encode(
        hmac.new(_secret_bytes(secret), signed_content, hashlib.sha256).digest()
    ).decode("ascii")
    for candidate in signature.split():
        version, separator, provided = candidate.partition(",")
        if (
            separator
            and version == "v1"
            and hmac.compare_digest(provided, expected)
        ):
            return
    raise ValueError("webhook signature is invalid")


def _event_timestamp(payload: dict[str, Any]) -> datetime:
    event_data = payload.get("data")
    raw_timestamp = payload.get("created_at")
    if not raw_timestamp and isinstance(event_data, dict):
        raw_timestamp = event_data.get("created_at")
    if not raw_timestamp:
        return datetime.now(UTC)
    try:
        parsed = datetime.fromisoformat(str(raw_timestamp).replace("Z", "+00:00"))
    except ValueError as error:
        raise ValueError("webhook event timestamp is invalid") from error
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed


def _store_unmatched_event(
    session,
    *,
    event_id: str,
    event_type: str,
    payload: dict[str, Any],
    raw_body: bytes,
    last_error: str = "Resend event does not match a PesaGuard contact message",
) -> None:
    session.add(
        CommunicationWebhookEvent(
            id=f"resend_{uuid.uuid4().hex}",
            tenant_id=None,
            provider="resend",
            provider_event_id=event_id,
            event_type=event_type,
            payload=payload,
            payload_hash=hashlib.sha256(raw_body).hexdigest(),
            status="unmatched",
            processing_status="unprocessed",
            signature_valid=1,
            attempt_count=1,
            received_at=datetime.now(UTC),
            last_error=last_error,
        )
    )


def process_resend_contact_event(
    session,
    payload: dict[str, Any],
    *,
    event_id: str,
    raw_body: bytes,
) -> dict[str, str]:
    event_type = payload.get("type")
    data = payload.get("data")
    if not isinstance(event_type, str) or not event_type or len(event_type) > 64:
        raise ValueError("webhook event type is invalid")
    if not isinstance(data, dict):
        raise ValueError("webhook event data is invalid")

    unmatched = session.query(CommunicationWebhookEvent).filter_by(
        provider="resend",
        provider_event_id=event_id,
        event_type=event_type,
    ).one_or_none()
    if unmatched is not None:
        return {"status": "duplicate"}
    existing = session.query(PublicContactEmailEvent).filter_by(
        provider="resend",
        provider_event_id=event_id,
    ).one_or_none()
    if existing is not None:
        return {"status": "duplicate"}

    event_timestamp = _event_timestamp(payload)
    email_id = data.get("email_id")
    if not isinstance(email_id, str) or not email_id:
        _store_unmatched_event(
            session,
            event_id=event_id,
            event_type=event_type,
            payload=payload,
            raw_body=raw_body,
        )
        return {"status": "pending_review"}

    notification = session.query(CommunicationNotification).filter_by(
        provider="resend",
        provider_message_id=email_id,
    ).one_or_none()
    metadata = notification.metadata_json if notification is not None else {}
    enquiry_id = metadata.get("contact_enquiry_id") if isinstance(metadata, dict) else None
    message_id = metadata.get("contact_message_id") if isinstance(metadata, dict) else None
    message = (
        session.query(PublicContactMessage).filter_by(id=message_id).one_or_none()
        if isinstance(message_id, str)
        else None
    )
    if not isinstance(enquiry_id, str):
        _store_unmatched_event(
            session,
            event_id=event_id,
            event_type=event_type,
            payload=payload,
            raw_body=raw_body,
        )
        return {"status": "pending_review"}

    enquiry = session.query(PublicContactEnquiry).filter_by(id=enquiry_id).one_or_none()
    if enquiry is None:
        _store_unmatched_event(
            session,
            event_id=event_id,
            event_type=event_type,
            payload=payload,
            raw_body=raw_body,
        )
        return {"status": "pending_review"}

    latest_event = None
    if message is not None:
        latest_event = (
            session.query(PublicContactEmailEvent)
            .filter_by(message_id=message.id)
            .order_by(PublicContactEmailEvent.event_timestamp.desc())
            .first()
        )
    session.add(
        PublicContactEmailEvent(
            id=str(uuid.uuid4()),
            enquiry_id=enquiry.id,
            message_id=message.id if message is not None else None,
            provider="resend",
            provider_event_id=event_id,
            event_type=event_type,
            event_timestamp=event_timestamp,
            event_metadata={
                "email_id": email_id,
                "purpose": metadata.get("purpose"),
            },
        )
    )

    latest_timestamp = latest_event.event_timestamp if latest_event else None
    if latest_timestamp is not None and latest_timestamp.tzinfo is None:
        latest_timestamp = latest_timestamp.replace(tzinfo=UTC)
    if latest_timestamp is None or event_timestamp >= latest_timestamp:
        delivery_status = _DELIVERY_STATUSES.get(event_type)
        if delivery_status and message is not None:
            message.email_delivery_status = delivery_status
            message.updated_at = datetime.now(UTC)
            if (
                delivery_status == "delivered"
                and message.sender_type == "administrator"
                and message.message_type == "reply"
                and enquiry.first_response_at is None
            ):
                enquiry.first_response_at = event_timestamp

    notification_status = {
        "email.delivered": NotificationStatus.DELIVERED,
        "email.bounced": NotificationStatus.BOUNCED,
        "email.complained": NotificationStatus.COMPLAINED,
        "email.failed": NotificationStatus.FAILED,
    }.get(event_type)
    if (
        notification is not None
        and notification_status is not None
        and can_transition(notification.status, notification_status)
    ):
        notification.status = transition(notification.status, notification_status)
        notification.updated_at = datetime.now(UTC)
        if notification_status == NotificationStatus.DELIVERED:
            notification.delivered_at = event_timestamp
        elif notification_status == NotificationStatus.FAILED:
            notification.failed_at = event_timestamp

    return {"status": "processed"}


def create_public_contact_webhook_blueprint(session_factory) -> Blueprint:
    blueprint = Blueprint("public_contact_webhooks", __name__)

    @blueprint.post("/api/v1/webhooks/resend")
    def resend_contact_delivery():
        secret = (
            os.getenv("RESEND_CONTACT_WEBHOOK_SECRET", "").strip()
            or os.getenv("RESEND_WEBHOOK_SECRET", "").strip()
        )
        if not secret:
            return jsonify({
                "error": {
                    "code": "WEBHOOK_NOT_CONFIGURED",
                    "message": "Webhook authentication is not configured.",
                },
            }), 503

        raw_body = request.get_data(cache=False)
        max_body_bytes = current_app.config.get("PESAGUARD_WEBHOOK_MAX_BODY_BYTES")
        if max_body_bytes and len(raw_body) > max_body_bytes:
            return jsonify({
                "error": {"code": "PAYLOAD_TOO_LARGE", "message": "Webhook payload exceeds the configured limit."},
            }), 413

        try:
            _verify_resend_signature(
                raw_body,
                secret=secret,
                event_id=request.headers.get("svix-id"),
                timestamp=request.headers.get("svix-timestamp"),
                signature=request.headers.get("svix-signature"),
            )
            payload = json.loads(raw_body.decode("utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("webhook payload must be an object")
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
            return jsonify({
                "error": {"code": "INVALID_WEBHOOK", "message": "Webhook signature or payload is invalid."},
            }), 401

        event_type = payload.get("type")
        if not isinstance(event_type, str) or not event_type.startswith("email."):
            return jsonify({
                "error": {"code": "INVALID_WEBHOOK", "message": "Webhook event type is invalid."},
            }), 400

        session = session_factory()
        try:
            if event_type == "email.received":
                result = process_resend_inbound_contact_event(
                    session,
                    payload,
                    event_id=request.headers["svix-id"],
                    raw_body=raw_body,
                )
            else:
                result = process_resend_contact_event(
                    session,
                    payload,
                    event_id=request.headers["svix-id"],
                    raw_body=raw_body,
                )
            session.commit()
            return jsonify(result), 200
        except InboundEmailFetchError as error:
            session.rollback()
            current_app.logger.error(
                "Resend inbound email retrieval failed (%s).",
                type(error).__name__,
            )
            return jsonify({
                "error": {
                    "code": "INBOUND_EMAIL_UNAVAILABLE",
                    "message": "The received email could not be processed yet.",
                },
            }), 503
        except ValueError:
            session.rollback()
            return jsonify({
                "error": {"code": "INVALID_WEBHOOK", "message": "Webhook payload is invalid."},
            }), 400
        except SQLAlchemyError as error:
            session.rollback()
            current_app.logger.error(
                "Resend contact webhook storage failed (%s).",
                type(error).__name__,
            )
            return jsonify({
                "error": {"code": "WEBHOOK_PROCESSING_FAILED", "message": "Webhook processing failed."},
            }), 500
        finally:
            session.close()

    return blueprint
