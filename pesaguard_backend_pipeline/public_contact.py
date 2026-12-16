"""Public contact form submission and delivery."""

from __future__ import annotations

import hashlib
import hmac
import html
import json
import logging
import os
import re
import unicodedata
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

from communications.application.email_service import EmailService
from communications.core.enums import CommunicationChannel, CommunicationPriority
from communications.core.interfaces import CommunicationProvider, NotificationRequest
from communications.models import CommunicationNotification
from communications.providers.factory import build_default_provider_for_channel
from flask import Blueprint, current_app, jsonify, request
from models import PublicContactEnquiry, PublicContactMessage
from pesaguard_backend_pipeline.email_cta import EmailCTAConfigurationError, email_origin
from rate_limiter import RateLimiter, rate_limit
from security_helpers import get_client_ip
from public_contact_lifecycle import record_initial_status
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from support_sla import enquiry_sla_deadline

CONTACT_SUBJECTS = (
    "General enquiry",
    "Product information",
    "Technical question",
    "Technical support",
    "M-Pesa integration",
    "Partnership",
    "Security and compliance",
    "Security incident",
    "Fraud report",
    "Compliance inquiry",
    "Other",
)
SECURITY_REPORT_SUBJECTS = {
    "Suspected vulnerability": "Security and compliance",
    "Exposed or misused data": "Security incident",
    "Account or credential compromise": "Security incident",
    "Compliance inquiry": "Compliance inquiry",
    "Other security concern": "Security and compliance",
}
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
CONTACT_REPLY_DOMAIN_PATTERN = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
MAX_CONTACT_BODY_BYTES = 32_768
MAX_MESSAGE_LENGTH = 10_000
CONTACT_SUBMISSION_LIMIT = 5
CONTACT_SUBMISSION_WINDOW_SECONDS = 3600
logger = logging.getLogger(__name__)
RECIPIENT_ENV_NAMES = {
    "contact": ("CONTACT_NOTIFICATION_EMAIL", "PESAGUARD_CONTACT_RECIPIENT"),
    "sales": ("SALES_NOTIFICATION_EMAIL", "PESAGUARD_SALES_RECIPIENT"),
    "support": ("SUPPORT_NOTIFICATION_EMAIL", "PESAGUARD_SUPPORT_RECIPIENT"),
    "security": ("SECURITY_NOTIFICATION_EMAIL", "PESAGUARD_SECURITY_RECIPIENT"),
}


def configured_contact_recipient(enquiry_type: str, *, subject: str | None = None) -> str:
    recipient_kind = (
        "security"
        if enquiry_type == "contact"
        and subject in {
            "Security and compliance",
            "Security incident",
            "Fraud report",
            "Compliance inquiry",
        }
        else enquiry_type
    )
    for name in RECIPIENT_ENV_NAMES.get(recipient_kind, ()):
        if value := os.getenv(name, "").strip():
            return value
    return ""


def contact_reply_address(reference_number: str) -> str | None:
    domain = os.getenv("PESAGUARD_CONTACT_INBOUND_DOMAIN", "").strip().lower()
    if not domain:
        return None
    if not CONTACT_REPLY_DOMAIN_PATTERN.fullmatch(domain):
        current_app.logger.error("PesaGuard contact inbound email domain is invalid.")
        return None
    return f"contact+{reference_number.lower()}@{domain}"


def _clean_text(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    normalized = unicodedata.normalize("NFKC", value)
    cleaned = "".join(
        character
        for character in normalized
        if character in "\n\t" or not unicodedata.category(character).startswith("C")
    )
    return cleaned.strip()


def _validate_payload(payload: dict[str, Any]) -> tuple[dict[str, str], dict[str, str]]:
    errors: dict[str, str] = {}
    full_name = _clean_text(payload.get("full_name"))
    work_email = _clean_text(payload.get("work_email"))
    organization = _clean_text(payload.get("organization", ""))
    subject = _clean_text(payload.get("subject"))
    message = _clean_text(payload.get("message"))

    if not full_name:
        errors["full_name"] = "Enter your full name."
    elif len(full_name) < 2:
        errors["full_name"] = "Use at least 2 characters."
    elif len(full_name) > 120:
        errors["full_name"] = "Use 120 characters or fewer."

    if not work_email:
        errors["work_email"] = "Enter your work email."
    elif len(work_email) > 254 or not EMAIL_PATTERN.fullmatch(work_email):
        errors["work_email"] = "Enter a valid email address."

    if organization is None:
        errors["organization"] = "Enter a valid organization."
        organization = ""
    elif len(organization) > 160:
        errors["organization"] = "Use 160 characters or fewer."

    if subject not in CONTACT_SUBJECTS:
        errors["subject"] = "Choose a subject."

    if not message:
        errors["message"] = "Enter a message."
    elif len(message) < 10:
        errors["message"] = "Use at least 10 characters."
    elif len(message) > MAX_MESSAGE_LENGTH:
        errors["message"] = f"Use {MAX_MESSAGE_LENGTH:,} characters or fewer."

    values = {
        "full_name": full_name or "",
        "work_email": work_email.lower() if work_email else "",
        "organization": organization,
        "subject": subject or "",
        "message": message or "",
    }
    return values, errors


def public_tracking_email_origin() -> str:
    # Dedicated backend origin wins; keep both historical Public aliases.
    legacy = None
    if not os.getenv("PESAGUARD_EMAIL_PUBLIC_ORIGIN", "").strip():
        legacy = (os.getenv("PESAGUARD_PUBLIC_SITE_URL", "").strip()
                  or os.getenv("NEXT_PUBLIC_SITE_URL", "").strip() or None)
    return email_origin("public", configured_value=legacy)


def _public_mail_action(
    surface: str, path: str, label: str, fallback: str,
) -> tuple[str, str]:
    try:
        origin = public_tracking_email_origin() if surface == "public" else email_origin(surface)
        url = f"{origin}{path}"
    except EmailCTAConfigurationError:
        logger.error("Public contact email link omitted: %s origin is not trusted.", surface)
        return fallback, f"<p>{html.escape(fallback)}</p>"
    return f"{label}: {url}", f'<p><a href="{html.escape(url, quote=True)}">{html.escape(label)}</a></p>'


def contact_inbox_email_action() -> tuple[str, str]:
    # The contact inbox is still an authenticated, platform-only App route.
    return _public_mail_action(
        "app", "/contact-inbox", "Open the contact inbox",
        "Open the contact inbox in your staff workspace and find this enquiry by reference.",
    )


def contact_tracking_email_action(reference: str, *, page: str = "", label: str) -> tuple[str, str]:
    # Public tracking mints an OTP-authenticated session. Never add an email
    # address, OTP, or tracker session to these deep links.
    if page not in {"", "messages", "documents"}:
        raise ValueError("Unsupported public contact email route.")
    path = f"/track-request/{quote(reference, safe='')}" + (f"/{page}" if page else "")
    return _public_mail_action(
        "public", path, label, "Open PesaGuard request tracking using the reference in this email.",
    )


def _enqueue_contact_email(
    session: Any,
    provider: CommunicationProvider,
    *,
    enquiry: PublicContactEnquiry,
    values: dict[str, str],
    purpose: str,
    recipient: str,
    idempotency_key: str,
) -> CommunicationNotification:
    team_notification = purpose == "public_contact_team"
    enquiry_type = enquiry.enquiry_type
    type_label = {
        "contact": "contact enquiry",
        "sales": "sales enquiry",
        "support": "support ticket",
    }.get(enquiry_type, "enquiry")
    organization = values["organization"] or "Not provided"
    if team_notification and enquiry.source == "security_report":
        # Staff can open the authenticated inbox by reference. Do not duplicate
        # confidential reports, sender info or arbitrary submission metadata by email.
        cta_text, cta_html = contact_inbox_email_action()
        subject = f"PesaGuard security report: {enquiry.reference_number}"
        text = f"New PesaGuard security report\n\nReference: {enquiry.reference_number}\n\n{cta_text}"
        markup = (
            "<h2>New PesaGuard security report</h2>"
            f"<p>Reference: <strong>{html.escape(enquiry.reference_number)}</strong></p>"
            + cta_html
        )
        reply_to = None
    elif team_notification:
        cta_text, cta_html = contact_inbox_email_action()
        message_preview = values["message"].strip()
        if len(message_preview) > 500:
            message_preview = message_preview[:497].rstrip() + "..."
        submitted_at = enquiry.created_at or datetime.now(UTC)
        text = (
            f"New PesaGuard {type_label}\n\n"
            f"Reference: {enquiry.reference_number}\n"
            f"Name: {values['full_name']}\n"
            f"Email: {values['work_email']}\n"
            f"Organization: {organization}\n"
            f"Subject: {values['subject']}\n\n"
            f"Submitted: {submitted_at.isoformat()}\n"
            f"Message preview: {message_preview}\n\n{cta_text}"
        )
        details = enquiry.details_json or {}
        detail_lines = [
            f"{key.replace('_', ' ').title()}: {', '.join(value) if isinstance(value, list) else value}"
            for key, value in details.items()
        ]
        if detail_lines:
            text = text.replace(
                f"\n\n{values['message']}\n\n",
                "\n\n" + "\n".join(detail_lines) + f"\n\n{values['message']}\n\n",
            )
        if enquiry_type == "contact":
            subject = f"PesaGuard contact: {values['subject']}"
        elif enquiry_type == "sales":
            subject = f"PesaGuard sales enquiry: {enquiry.reference_number}"
        else:
            subject = f"PesaGuard support ticket: {enquiry.reference_number}"
        markup = (
            f"<h2>New PesaGuard {html.escape(type_label)}</h2>"
            f"<p><strong>Reference:</strong> {html.escape(enquiry.reference_number)}</p>"
            f"<p><strong>Name:</strong> {html.escape(values['full_name'])}</p>"
            f"<p><strong>Email:</strong> {html.escape(values['work_email'])}</p>"
            f"<p><strong>Organization:</strong> {html.escape(organization)}</p>"
            f"<p><strong>Subject:</strong> {html.escape(values['subject'])}</p>"
        )
        if details:
            markup += "".join(
                "<p><strong>"
                + html.escape(key.replace("_", " ").title())
                + ":</strong> "
                + html.escape(", ".join(value) if isinstance(value, list) else str(value))
                + "</p>"
                for key, value in details.items()
            )
        markup += (
            f"<p><strong>Submitted:</strong> {html.escape(submitted_at.isoformat())}</p>"
            f"<p><strong>Message preview:</strong> "
            f"{html.escape(message_preview).replace(chr(10), '<br>')}</p>"
            + cta_html
        )
        reply_to = values["work_email"]
    else:
        if enquiry.source == "security_report":
            subject = "Your PesaGuard security report was received"
            acknowledgement = "Your report has been recorded for review."
        elif enquiry_type == "sales":
            subject = "Thank you for your interest in PesaGuard"
            acknowledgement = "Your sales enquiry has been received. Our team will review the details and get back to you."
        elif enquiry_type == "support":
            subject = "Your PesaGuard support ticket has been created"
            acknowledgement = "Your support request has been received. Our team will review the issue."
        else:
            subject = "We received your message | PesaGuard"
            acknowledgement = (
                "Thank you for contacting PesaGuard. Your enquiry has been received and "
                "registered. Our team will review your message and respond to you."
            )
        cta_text, cta_html = contact_tracking_email_action(enquiry.reference_number, label="Track your enquiry")
        text = (
            f"Hello {values['full_name']},\n\n"
            f"{acknowledgement}\n\n"
            f"Reference: {enquiry.reference_number}\n\n{cta_text}\n\nPesaGuard"
        )
        markup = (
            f"<p>Hello {html.escape(values['full_name'])},</p>"
            f"<p>{html.escape(acknowledgement)}</p>"
            f"<p>Reference: <strong>{html.escape(enquiry.reference_number)}</strong></p>"
            + cta_html + "<p>PesaGuard</p>"
        )
        reply_to = contact_reply_address(enquiry.reference_number)

    notification_priority = (
        CommunicationPriority.CRITICAL
        if team_notification and enquiry_type == "support" and enquiry.priority == "critical"
        else CommunicationPriority.HIGH
    )
    return EmailService(session, provider=provider).enqueue(
        NotificationRequest(
            tenant_id="pesaguard-public-contact",
            recipient=recipient,
            message=text,
            channel=CommunicationChannel.EMAIL,
            priority=notification_priority,
            idempotency_key=f"{idempotency_key}:{'team' if team_notification else 'ack'}",
            variables={
                "subject": subject,
                "html": markup,
                "reply_to": reply_to,
                "purpose": purpose,
                "contact_enquiry_id": enquiry.id,
                "public_enquiry_type": enquiry_type,
            },
        )
    )


def _error(code: str, message: str, status: int, fields: dict[str, str] | None = None):
    response = {"error": code, "message": message}
    if fields:
        response["fields"] = fields
    return jsonify(response), status


def _release_hourly_reservations(
    limiter: RateLimiter,
    reservations: list[tuple[str, str, str]],
) -> None:
    for client_id, endpoint, value in reversed(reservations):
        try:
            limiter.release_distinct(client_id, endpoint, value)
        except RuntimeError as error:
            current_app.logger.error(
                "Public contact rate-limit reservation cleanup failed (%s).",
                type(error).__name__,
            )


def _reserve_hourly_submission(
    limiter: RateLimiter,
    *,
    client_ip: str,
    email: str,
    idempotency_key: str,
    enquiry_type: str = "contact",
) -> tuple[list[tuple[str, str, str]] | None, int]:
    email_hash = hashlib.sha256(email.encode("utf-8")).hexdigest()
    targets = (
        (f"{enquiry_type}-ip:{client_ip or 'unknown'}", f"public_{enquiry_type}_ip"),
        (f"{enquiry_type}-email:{email_hash}", f"public_{enquiry_type}_email"),
    )
    reservations: list[tuple[str, str, str]] = []
    try:
        for client_id, endpoint in targets:
            allowed, _count, retry_after, newly_reserved = limiter.reserve_distinct(
                client_id,
                endpoint,
                idempotency_key,
                CONTACT_SUBMISSION_WINDOW_SECONDS,
                CONTACT_SUBMISSION_LIMIT,
            )
            if newly_reserved:
                reservations.append((client_id, endpoint, idempotency_key))
            if not allowed:
                _release_hourly_reservations(limiter, reservations)
                return None, retry_after
    except RuntimeError:
        _release_hourly_reservations(limiter, reservations)
        raise
    return reservations, 0


def create_public_contact_blueprint(
    session_factory: Callable[[], Any],
    email_provider: CommunicationProvider | None = None,
    submission_limiter: RateLimiter | None = None,
) -> Blueprint:
    blueprint = Blueprint("public_contact", __name__)
    provider = email_provider or build_default_provider_for_channel(CommunicationChannel.EMAIL)
    hourly_limiter = submission_limiter or RateLimiter(
        default_max_per_minute=30,
        fail_closed=True,
    )

    @blueprint.post("/contact")
    @blueprint.post("/public/contact")
    @blueprint.post("/security/reports")
    @rate_limit(
        max_requests_per_minute=30,
        endpoint_name="public_contact",
        fail_closed=True,
    )
    def submit_contact():
        if not request.is_json:
            return _error("unsupported_media_type", "Send the form as JSON.", 415)
        raw_body = request.get_data(cache=True)
        if len(raw_body) > MAX_CONTACT_BODY_BYTES:
            return _error("request_too_large", "The form is too large.", 413)

        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return _error("invalid_request", "Check the form and try again.", 400)

        honeypot = payload.get("website", "")
        if not isinstance(honeypot, str) or honeypot.strip():
            return _error("invalid_submission", "Check the form and try again.", 400)

        raw_idempotency_key = request.headers.get("Idempotency-Key", "")
        try:
            idempotency_key = str(uuid.UUID(raw_idempotency_key))
        except (ValueError, AttributeError):
            return _error("invalid_idempotency_key", "Refresh the page and try again.", 400)

        is_security_report = request.path == "/security/reports"
        details: dict[str, str] = {}
        if is_security_report:
            category = _clean_text(payload.get("report_category"))
            title = _clean_text(payload.get("subject"))
            routing_subject = SECURITY_REPORT_SUBJECTS.get(category or "")
            values, validation_errors = _validate_payload(
                {**payload, "subject": routing_subject or "Security and compliance"},
            )
            if routing_subject is None:
                validation_errors["report_category"] = "Choose a security category."
            if not title or not 3 <= len(title) <= 160:
                validation_errors["subject"] = "Use between 3 and 160 characters."
            if payload.get("privacy_consent") is not True:
                validation_errors["privacy_consent"] = "Confirm we may use your details to respond."
            details = {"request_category": category or "", "report_summary": title or ""}
        else:
            values, validation_errors = _validate_payload(payload)
        if validation_errors:
            return _error(
                "validation_failed",
                "Check the highlighted fields and try again.",
                400,
                validation_errors,
            )

        try:
            sla_due_at = enquiry_sla_deadline("contact")
        except ValueError as error:
            current_app.logger.error(
                "Contact SLA configuration is invalid (%s).",
                type(error).__name__,
            )
            return _error(
                "submission_unavailable",
                "We couldn't send your message. Please try again.",
                503,
            )

        client_ip = get_client_ip(request)
        fingerprint_secret = os.getenv("PESAGUARD_CONTACT_IDEMPOTENCY_SECRET") or os.getenv(
            "JWT_SECRET_KEY",
            "",
        )
        if len(fingerprint_secret.encode()) < 32:
            current_app.logger.error(
                "Public contact idempotency fingerprint secret is missing or too short."
            )
            return _error(
                "submission_unavailable",
                "We couldn't send your message. Please try again.",
                503,
            )
        client_fingerprint = hmac.new(
            fingerprint_secret.encode(),
            f"{client_ip}\0{values['work_email']}".encode(),
            hashlib.sha256,
        ).hexdigest()

        team_recipient = configured_contact_recipient(
            "contact",
            subject=values["subject"],
        )
        if not team_recipient or not EMAIL_PATTERN.fullmatch(team_recipient):
            current_app.logger.error("Public contact notification recipient is missing or invalid.")
            return _error(
                "submission_unavailable",
                "We couldn't send your message. Please try again.",
                503,
            )

        fingerprint = hashlib.sha256(
            json.dumps(
                {"type": "security_report", "values": values, "details": details}
                if is_security_report else values,
                sort_keys=True, separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()
        session = session_factory()
        reservations: list[tuple[str, str, str]] = []
        try:
            enquiry = (
                session.query(PublicContactEnquiry)
                .filter_by(idempotency_key=idempotency_key)
                .one_or_none()
            )
            if enquiry and (
                enquiry.payload_fingerprint != fingerprint
                or enquiry.idempotency_client_fingerprint != client_fingerprint
            ):
                return _error(
                    "idempotency_key_conflict",
                    "Refresh the page and try again.",
                    409,
                )

            if enquiry is None:
                try:
                    reserved, retry_after = _reserve_hourly_submission(
                        hourly_limiter,
                        client_ip=client_ip,
                        email=values["work_email"],
                        idempotency_key=idempotency_key,
                    )
                except RuntimeError as error:
                    current_app.logger.error(
                        "Public contact hourly rate limiter is unavailable (%s).",
                        type(error).__name__,
                    )
                    return _error(
                        "rate_limiter_unavailable",
                        "Submission protection is temporarily unavailable. Please try again.",
                        503,
                    )
                if reserved is None:
                    response = jsonify({
                        "success": False,
                        "error": {
                            "code": "CONTACT_RATE_LIMIT_EXCEEDED",
                            "message": (
                                "You have reached the maximum of 5 contact submissions "
                                "per hour. Please try again later."
                            ),
                            "retry_after_seconds": retry_after,
                        },
                    })
                    response.headers["Retry-After"] = str(retry_after)
                    return response, 429
                reservations = reserved
                enquiry_id = str(uuid.uuid4())
                reference_number = (
                    f"PG-{datetime.now(UTC).year}-"
                    f"{uuid.UUID(enquiry_id).hex[:12].upper()}"
                )
                enquiry = PublicContactEnquiry(
                    id=enquiry_id,
                    reference_number=reference_number,
                    idempotency_key=idempotency_key,
                    payload_fingerprint=fingerprint,
                    idempotency_client_fingerprint=client_fingerprint,
                    enquiry_type="contact",
                    **({"source": "security_report", "details_json": details} if is_security_report else {}),
                    full_name=values["full_name"],
                    work_email=values["work_email"],
                    organization=values["organization"] or None,
                    subject=values["subject"],
                    message=values["message"],
                    status="new",
                    sla_due_at=sla_due_at,
                )
                session.add(enquiry)
                record_initial_status(
                    session,
                    enquiry,
                    actor_type="customer",
                )
                session.add(
                    PublicContactMessage(
                        id=str(uuid.uuid4()),
                        enquiry_id=enquiry_id,
                        idempotency_key=f"{idempotency_key}:initial",
                        sender_type="customer",
                        sender_id=None,
                        message=values["message"],
                        direction="inbound",
                        message_type="initial",
                        email_delivery_status="not_applicable",
                    )
                )
            if not enquiry.notification_sent:
                _enqueue_contact_email(
                    session,
                    provider,
                    enquiry=enquiry,
                    values=values,
                    purpose="public_contact_team",
                    recipient=team_recipient,
                    idempotency_key=idempotency_key,
                )

            if not enquiry.acknowledgement_sent:
                _enqueue_contact_email(
                    session,
                    provider,
                    enquiry=enquiry,
                    values=values,
                    purpose="public_contact_acknowledgement",
                    recipient=values["work_email"],
                    idempotency_key=idempotency_key,
                )

            session.commit()
            return jsonify({
                "status": "received",
                "reference": enquiry.reference_number,
                "message": "Your message has been received. Our team will get back to you.",
            }), 201
        except IntegrityError as error:
            session.rollback()
            existing = (
                session.query(PublicContactEnquiry)
                .filter_by(idempotency_key=idempotency_key)
                .one_or_none()
            )
            if existing is not None:
                if (
                    existing.payload_fingerprint != fingerprint
                    or existing.idempotency_client_fingerprint != client_fingerprint
                ):
                    if reservations:
                        _release_hourly_reservations(hourly_limiter, reservations)
                        reservations = []
                    return _error(
                        "idempotency_key_conflict",
                        "Refresh the page and try again.",
                        409,
                    )
                # Another identical request won the unique-key race; its stored
                # enquiry means this reservation now represents an accepted submission.
                reservations = []
                return jsonify({
                    "status": "received",
                    "reference": existing.reference_number,
                    "message": "Your message has been received. Our team will get back to you.",
                }), 201
            if reservations:
                _release_hourly_reservations(hourly_limiter, reservations)
                reservations = []
            current_app.logger.error(
                "Public contact storage failed (%s).",
                type(error).__name__,
            )
            return _error(
                "submission_unavailable",
                "We couldn't send your message. Please try again.",
                503,
            )
        except SQLAlchemyError as error:
            session.rollback()
            if reservations:
                _release_hourly_reservations(hourly_limiter, reservations)
                reservations = []
            current_app.logger.error(
                "Public contact storage failed (%s).",
                type(error).__name__,
            )
            return _error(
                "submission_unavailable",
                "We couldn't send your message. Please try again.",
                503,
            )
        finally:
            session.close()

    return blueprint
