"""Public contact form submission and delivery."""

from __future__ import annotations

import hashlib
import hmac
import html
import json
import os
import re
import unicodedata
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from pesaguard_backend_pipeline.communications.application.email_service import EmailService
from pesaguard_backend_pipeline.communications.core.enums import (
    CommunicationChannel,
    CommunicationPriority,
)
from pesaguard_backend_pipeline.communications.core.interfaces import (
    CommunicationProvider,
    NotificationRequest,
)
from pesaguard_backend_pipeline.communications.urls import admin_url
from pesaguard.modules.notifications.models import CommunicationNotification
from pesaguard_backend_pipeline.communications.providers.factory import (
    build_default_provider_for_channel,
)
from flask import Blueprint, current_app, jsonify, request
from werkzeug.utils import secure_filename
from pesaguard.infrastructure.storage.r2 import R2ObjectStore, R2ConfigurationError, R2StorageError
from pesaguard.modules.support.attachment_scanning import (
    AttachmentMalwareDetected,
    AttachmentScannerUnavailable,
    scan_request_attachment,
)
from pesaguard.modules.support.models import RequestAttachment
from pesaguard_backend_pipeline.rate_limiter import RateLimiter, rate_limit
from pesaguard_backend_pipeline.security_helpers import get_client_ip
from pesaguard.modules.support.lifecycle import record_initial_status
from pesaguard.modules.support.models import PublicContactEnquiry, PublicContactMessage
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from pesaguard.modules.support.sla import enquiry_sla_deadline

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
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
CONTACT_REPLY_DOMAIN_PATTERN = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
MAX_CONTACT_BODY_BYTES = 32_768
MAX_MESSAGE_LENGTH = 10_000
CONTACT_PRIVACY_NOTICE_VERSION = "public-contact-v1"
CONTACT_SUBMISSION_LIMIT = 5
CONTACT_SUBMISSION_WINDOW_SECONDS = 3600
CONTACT_CATEGORIES = (
    "General Inquiry",
    "Sales Inquiry",
    "Technical Support",
    "Account and Access Assistance",
    "Billing and Subscription",
    "M-Pesa Integration Assistance",
    "Data and Reconciliation Assistance",
    "Security Concern",
    "Partnership Inquiry",
    "Complaint",
    "Feedback",
    "Other",
)
PHONE_PATTERN = re.compile(r"^\+[1-9]\d{7,14}$")
MAX_INITIAL_ATTACHMENTS = 3
MAX_INITIAL_ATTACHMENT_BYTES = 10 * 1024 * 1024
INITIAL_ATTACHMENT_TYPES = {
    "pdf": ("application/pdf", b"%PDF-"),
    "jpg": ("image/jpeg", b"\xff\xd8\xff"),
    "jpeg": ("image/jpeg", b"\xff\xd8\xff"),
    "png": ("image/png", b"\x89PNG\r\n\x1a\n"),
}
RECIPIENT_ENV_NAMES = {
    "contact": ("CONTACT_NOTIFICATION_EMAIL", "PESAGUARD_CONTACT_RECIPIENT"),
    "sales": ("SALES_NOTIFICATION_EMAIL", "PESAGUARD_SALES_RECIPIENT"),
    "support": ("SUPPORT_NOTIFICATION_EMAIL", "PESAGUARD_SUPPORT_RECIPIENT"),
    "security": ("SECURITY_NOTIFICATION_EMAIL", "PESAGUARD_SECURITY_RECIPIENT"),
}


def contact_admin_url() -> str:
    return admin_url("/contact-inbox")


def configured_contact_recipient(enquiry_type: str, *, subject: str | None = None) -> str:
    recipient_kind = enquiry_type
    if enquiry_type == "contact":
        if subject in {
            "Security and compliance",
            "Security incident",
            "Fraud report",
            "Compliance inquiry",
        }:
            recipient_kind = "security"
        elif subject == "Partnership":
            recipient_kind = "sales"
        elif subject in {
            "Technical question",
            "Technical support",
            "M-Pesa integration",
        }:
            recipient_kind = "support"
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


def _validate_privacy_consent(payload: dict[str, Any], errors: dict[str, str]) -> None:
    if payload.get("privacy_consent") is not True:
        errors["privacy_consent"] = (
            "Confirm that PesaGuard may use your details to respond to this request."
        )


def _validate_payload(payload: dict[str, Any]) -> tuple[dict[str, str], dict[str, Any], dict[str, str]]:
    errors: dict[str, str] = {}
    full_name = _clean_text(payload.get("full_name"))
    work_email = _clean_text(payload.get("work_email"))
    phone = _clean_text(payload.get("phone", ""))
    organization = _clean_text(payload.get("organization", ""))
    existing_customer = _clean_text(payload.get("existing_customer", ""))
    category = _clean_text(payload.get("category", ""))
    preferred_contact_method = _clean_text(payload.get("preferred_contact_method", ""))
    external_reference = _clean_text(payload.get("external_reference", ""))
    subject = _clean_text(payload.get("subject"))
    message = _clean_text(payload.get("message"))
    _validate_privacy_consent(payload, errors)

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

    if phone and not PHONE_PATTERN.fullmatch(phone):
        errors["phone"] = "Use an international phone number."
    elif phone and len(phone) > 32:
        errors["phone"] = "Use 32 characters or fewer."

    if organization is None:
        errors["organization"] = "Enter a valid organization."
        organization = ""
    elif len(organization) > 160:
        errors["organization"] = "Use 160 characters or fewer."

    if category is not None and category and category not in CONTACT_CATEGORIES:
        errors["category"] = "Choose a valid contact category."
    if existing_customer not in {"", "yes", "no", None}:
        errors["existing_customer"] = "Choose yes or no."
    if preferred_contact_method not in {"", "email", "phone", "whatsapp", None}:
        errors["preferred_contact_method"] = "Choose a valid contact method."
    if external_reference and len(external_reference) > 160:
        errors["external_reference"] = "Use 160 characters or fewer."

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
        "phone": phone or "",
        "organization": organization,
        "subject": subject or "",
        "message": message or "",
    }
    details: dict[str, Any] = {}
    if category:
        details["contact_category"] = category
    if phone:
        details["phone"] = phone
    if existing_customer:
        details["existing_customer"] = existing_customer
    if preferred_contact_method:
        details["preferred_contact_method"] = preferred_contact_method
    if external_reference:
        details["external_reference"] = external_reference
    return values, details, errors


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
        "security": "security report",
    }.get(enquiry_type, "enquiry")
    organization = values["organization"] or "Not provided"
    if team_notification:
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
            f"Message preview: {message_preview}\n\n"
            f"Open the contact inbox: {contact_admin_url()}"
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
        elif enquiry_type == "security":
            subject = f"PesaGuard security report: {enquiry.reference_number}"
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
            f'<p><a href="{html.escape(contact_admin_url(), quote=True)}">Open the contact inbox</a></p>'
        )
        reply_to = values["work_email"]
    else:
        if enquiry_type == "sales":
            subject = "Thank you for your interest in PesaGuard"
            acknowledgement = "Your sales enquiry has been received. Our team will review the details and get back to you."
        elif enquiry_type == "support":
            subject = "Your PesaGuard support ticket has been created"
            acknowledgement = "Your support request has been received. Our team will review the issue."
        elif enquiry_type == "security":
            subject = "Your PesaGuard security report has been recorded"
            acknowledgement = (
                "Your security report has been recorded for review by the PesaGuard security team."
            )
        else:
            subject = "We received your message | PesaGuard"
            acknowledgement = (
                "Thank you for contacting PesaGuard. Your enquiry has been received and "
                "registered. Our team will review your message and respond to you."
            )
        text = (
            f"Hello {values['full_name']},\n\n"
            f"{acknowledgement}\n\n"
            f"Reference: {enquiry.reference_number}\n\n"
            "PesaGuard"
        )
        markup = (
            f"<p>Hello {html.escape(values['full_name'])},</p>"
            f"<p>{html.escape(acknowledgement)}</p>"
            f"<p>Reference: <strong>{html.escape(enquiry.reference_number)}</strong></p>"
            "<p>PesaGuard</p>"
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
    @rate_limit(
        max_requests_per_minute=30,
        endpoint_name="public_contact",
        fail_closed=True,
    )
    def submit_contact():
        if request.mimetype == "multipart/form-data":
            if (request.content_length or 0) > (
                MAX_CONTACT_BODY_BYTES + MAX_INITIAL_ATTACHMENTS * MAX_INITIAL_ATTACHMENT_BYTES
            ):
                return _error("request_too_large", "The attachments are too large.", 413)
            payload = request.form.to_dict()
            if payload.get("privacy_consent") in {"true", "1", "on"}:
                payload["privacy_consent"] = True
            else:
                payload["privacy_consent"] = False
        else:
            if not request.is_json:
                return _error("unsupported_media_type", "Send JSON or multipart form data.", 415)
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

        values, details, validation_errors = _validate_payload(payload)
        if validation_errors:
            return _error(
                "validation_failed",
                "Check the highlighted fields and try again.",
                400,
                validation_errors,
            )

        uploaded_files = (
            request.files.getlist("attachments")
            if request.mimetype == "multipart/form-data"
            else []
        )
        if len(uploaded_files) > MAX_INITIAL_ATTACHMENTS:
            return _error(
                "attachment_limit_reached",
                f"A contact request can include at most {MAX_INITIAL_ATTACHMENTS} attachments.",
                400,
            )
        attachment_specs: list[dict[str, Any]] = []
        for uploaded in uploaded_files:
            filename = secure_filename(uploaded.filename or "")
            extension = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
            expected = INITIAL_ATTACHMENT_TYPES.get(extension)
            if not filename or expected is None:
                return _error(
                    "unsupported_file_type",
                    "Attachments must be PDF, JPEG, or PNG files.",
                    400,
                )
            if uploaded.mimetype != expected[0]:
                return _error(
                    "invalid_file_type",
                    "The attachment content does not match its file type.",
                    400,
                )
            try:
                uploaded.stream.seek(0, os.SEEK_END)
                size = uploaded.stream.tell()
                uploaded.stream.seek(0)
            except (OSError, AttributeError):
                return _error("invalid_file", "A contact attachment could not be read.", 400)
            if size <= 0 or size > MAX_INITIAL_ATTACHMENT_BYTES:
                return _error(
                    "attachment_too_large",
                    "Each attachment must be between 1 byte and 10 MB.",
                    413,
                )
            signature = uploaded.stream.read(len(expected[1]))
            uploaded.stream.seek(0)
            if not signature.startswith(expected[1]):
                return _error(
                    "invalid_file_type",
                    "The attachment content does not match its file type.",
                    400,
                )
            content_hash = hashlib.sha256()
            while chunk := uploaded.stream.read(64 * 1024):
                content_hash.update(chunk)
            digest = content_hash.hexdigest()
            uploaded.stream.seek(0)
            try:
                scan_request_attachment(uploaded.stream)
            except AttachmentMalwareDetected:
                return _error(
                    "attachment_rejected",
                    "One attachment could not be accepted.",
                    422,
                )
            except AttachmentScannerUnavailable:
                return _error(
                    "attachment_scan_unavailable",
                    "Attachment scanning is temporarily unavailable.",
                    503,
                )
            attachment_specs.append({
                "stream": uploaded.stream,
                "file_name": filename,
                "content_type": expected[0],
                "size_bytes": size,
                "content_sha256": digest,
                "object_key": "",
            })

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

        category_hint = str(details.get("contact_category") or "")
        if category_hint in {"Sales Inquiry", "Partnership Inquiry"}:
            team_recipient_type = "sales"
        elif category_hint == "Security Concern":
            team_recipient_type = "security"
        elif category_hint in {
            "Technical Support",
            "Account and Access Assistance",
            "Billing and Subscription",
            "M-Pesa Integration Assistance",
            "Data and Reconciliation Assistance",
            "Complaint",
        }:
            team_recipient_type = "support"
        else:
            team_recipient_type = "contact"
        team_recipient = configured_contact_recipient(
            team_recipient_type,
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
                {
                    "values": values,
                    "details": details,
                    "privacy_consent": True,
                    "privacy_consent_version": CONTACT_PRIVACY_NOTICE_VERSION,
                },
                sort_keys=True,
                separators=(",", ":"),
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
            if enquiry is not None:
                # The enquiry and its two outbox entries commit together.
                # Returning the stored reference leaves delivery retries to the worker.
                return jsonify({
                    "status": "received",
                    "reference": enquiry.reference_number,
                    "message": "Your message has been received. Our team will get back to you.",
                }), 201

            else:
                try:
                    category_hint = str(details.get("contact_category") or "")
                    limiter_type = (
                        "sales" if category_hint in {"Sales Inquiry", "Partnership Inquiry"}
                        else "security" if category_hint == "Security Concern"
                        else "support" if category_hint in {
                            "Technical Support",
                            "Account and Access Assistance",
                            "Billing and Subscription",
                            "M-Pesa Integration Assistance",
                            "Data and Reconciliation Assistance",
                            "Complaint",
                        }
                        else "contact"
                    )
                    reserved, retry_after = _reserve_hourly_submission(
                        hourly_limiter,
                        client_ip=client_ip,
                        email=values["work_email"],
                        idempotency_key=idempotency_key,
                        enquiry_type=limiter_type,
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
                category = str(details.get("contact_category") or "")
                if category in {"Sales Inquiry", "Partnership Inquiry"}:
                    enquiry_type = "sales"
                    prefix = "PG-SAL"
                    status = "new"
                    priority = "normal"
                    sales_stage = "new_lead"
                elif category in {
                    "Technical Support",
                    "Account and Access Assistance",
                    "Billing and Subscription",
                    "M-Pesa Integration Assistance",
                    "Data and Reconciliation Assistance",
                    "Complaint",
                }:
                    enquiry_type = "support"
                    prefix = "PG-SUP"
                    status = "open"
                    priority = "high" if category == "Complaint" else "normal"
                    sales_stage = None
                elif category == "Security Concern":
                    enquiry_type = "security"
                    prefix = "PG-SEC"
                    status = "open"
                    priority = "critical"
                    sales_stage = None
                else:
                    enquiry_type = "contact"
                    prefix = "PG"
                    status = "new"
                    priority = "normal"
                    sales_stage = None
                reference_number = (
                    f"{prefix}-{datetime.now(UTC).year}-"
                    f"{uuid.UUID(enquiry_id).hex[:12].upper()}"
                )
                enquiry = PublicContactEnquiry(
                    id=enquiry_id,
                    reference_number=reference_number,
                    idempotency_key=idempotency_key,
                    payload_fingerprint=fingerprint,
                    idempotency_client_fingerprint=client_fingerprint,
                    enquiry_type=enquiry_type,
                    details_json=details,
                    sales_stage=sales_stage,
                    priority=priority,
                    status=status,
                    full_name=values["full_name"],
                    work_email=values["work_email"],
                    organization=values["organization"] or None,
                    subject=values["subject"],
                    message=values["message"],
                    privacy_consent=True,
                    privacy_consent_at=datetime.now(UTC),
                    privacy_consent_version=CONTACT_PRIVACY_NOTICE_VERSION,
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
            for index, attachment_spec in enumerate(attachment_specs):
                attachment_id = str(uuid.uuid5(
                    uuid.NAMESPACE_URL,
                    f"pesaguard-contact-attachment:{idempotency_key}:{index}:{attachment_spec['content_sha256']}",
                ))
                existing_attachment = session.query(RequestAttachment).filter_by(
                    id=attachment_id,
                    request_id=enquiry.id,
                ).one_or_none()
                if existing_attachment is not None:
                    continue
                tenant_id = enquiry.tenant_id or "pesaguard-public-contact"
                object_key = (
                    f"public-requests/{tenant_id}/{enquiry.id}/"
                    f"{attachment_id}/{attachment_spec['content_sha256']}"
                )
                attachment_spec["object_key"] = object_key
                try:
                    R2ObjectStore().put_stream(
                        object_key,
                        attachment_spec["stream"],
                        attachment_spec["content_type"],
                    )
                except (R2ConfigurationError, R2StorageError, RuntimeError) as error:
                    session.rollback()
                    for stored_spec in attachment_specs:
                        stored_key = stored_spec.get("object_key")
                        if stored_key:
                            try:
                                R2ObjectStore().delete(stored_key)
                            except (R2ConfigurationError, R2StorageError, RuntimeError):
                                current_app.logger.error(
                                    "Initial contact attachment cleanup failed "
                                    "(reference=%s).",
                                    enquiry.reference_number,
                                )
                    reservations_to_release = reservations
                    reservations = []
                    _release_hourly_reservations(hourly_limiter, reservations_to_release)
                    current_app.logger.error(
                        "Initial public contact attachment storage failed "
                        "(reference=%s error_type=%s).",
                        enquiry.reference_number,
                        type(error).__name__,
                    )
                    return _error(
                        "attachment_storage_unavailable",
                        "Attachment storage is temporarily unavailable.",
                        503,
                    )
                session.add(RequestAttachment(
                    id=attachment_id,
                    request_id=enquiry.id,
                    tenant_id=tenant_id,
                    uploaded_by="customer",
                    file_name=attachment_spec["file_name"],
                    content_type=attachment_spec["content_type"],
                    size_bytes=attachment_spec["size_bytes"],
                    content_sha256=attachment_spec["content_sha256"],
                    object_key=object_key,
                    visibility="customer",
                    storage_status="stored",
                    review_status="pending_review",
                ))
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
