"""Public Sales and Support enquiry submission workflows."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import uuid
from datetime import UTC, datetime
from typing import Any

from pesaguard_backend_pipeline.communications.core.enums import CommunicationChannel
from pesaguard_backend_pipeline.communications.core.interfaces import CommunicationProvider
from pesaguard_backend_pipeline.communications.providers.factory import (
    build_default_provider_for_channel,
)
from flask import Blueprint, current_app, jsonify, request
from pesaguard.modules.support.models import PublicContactEnquiry, PublicContactMessage
from pesaguard.modules.support.public_contact import (
    CONTACT_SUBMISSION_LIMIT,
    CONTACT_SUBMISSION_WINDOW_SECONDS,
    MAX_CONTACT_BODY_BYTES,
    MAX_MESSAGE_LENGTH,
    EMAIL_PATTERN,
    _clean_text,
    _enqueue_contact_email,
    _error,
    configured_contact_recipient,
    _release_hourly_reservations,
    _reserve_hourly_submission,
    _validate_privacy_consent,
    CONTACT_PRIVACY_NOTICE_VERSION,
)
from pesaguard.modules.support.lifecycle import record_initial_status
from pesaguard_backend_pipeline.rate_limiter import RateLimiter, rate_limit
from pesaguard_backend_pipeline.security_helpers import get_client_ip
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from pesaguard.modules.support.sla import enquiry_sla_deadline

SALES_ORGANIZATION_TYPES = frozenset({
    "SACCO",
    "Merchant",
    "Fintech",
    "Financial institution",
    "Enterprise",
    "Other",
})
SALES_ORGANIZATION_SIZES = frozenset({
    "1–10 employees",
    "11–50 employees",
    "51–200 employees",
    "201–500 employees",
    "More than 500 employees",
})
SALES_VOLUMES = frozenset({
    "Up to 1,000 per month",
    "1,001–10,000 per month",
    "10,001–100,000 per month",
    "More than 100,000 per month",
    "Not sure",
})
SALES_INTERESTS = frozenset({
    "Transaction reconciliation",
    "Fraud and anomaly detection",
    "M-Pesa integration",
    "Data quality and reporting",
    "API integration",
    "Developer API",
    "Product demonstration",
    "Enterprise partnership",
})
SUPPORT_CATEGORIES = frozenset({
    "Technical support",
    "Login and account access",
    "M-Pesa integration",
    "Transaction reconciliation",
    "Missing transactions",
    "Data discrepancies",
    "Reports and analytics",
    "Reports",
    "API and webhooks",
    "Notifications and email",
    "Other",
})
SUPPORT_CUSTOMER_IMPACTS = frozenset({
    "routine",
    "workaround_available",
    "workflow_disrupted",
    "production_blocked",
})
SECURITY_REPORT_CATEGORIES = frozenset({
    "Suspected vulnerability",
    "Exposed or misused data",
    "Account or credential compromise",
    "Compliance inquiry",
    "Other security concern",
})


def _optional_text(payload: dict[str, Any], key: str, maximum: int) -> tuple[str, str | None]:
    value = _clean_text(payload.get(key, ""))
    if value is None:
        return "", f"Enter valid {key.replace('_', ' ')} text."
    if len(value) > maximum:
        return "", f"Use {maximum} characters or fewer."
    return value, None


def _validate_sales(payload: dict[str, Any]) -> tuple[dict[str, str], dict[str, Any], dict[str, str]]:
    errors: dict[str, str] = {}
    _validate_privacy_consent(payload, errors)
    full_name = _clean_text(payload.get("full_name"))
    email = _clean_text(payload.get("work_email"))
    organization = _clean_text(payload.get("organization"))
    if not full_name or len(full_name) < 2:
        errors["full_name"] = "Enter your full name using at least 2 characters."
    elif len(full_name) > 120:
        errors["full_name"] = "Use 120 characters or fewer."
    if not email or len(email) > 254 or not EMAIL_PATTERN.fullmatch(email):
        errors["work_email"] = "Enter a valid business email address."
    if not organization:
        errors["organization"] = "Enter your organization."
    elif len(organization) > 160:
        errors["organization"] = "Use 160 characters or fewer."

    organization_type = _clean_text(payload.get("organization_type"))
    if organization_type not in SALES_ORGANIZATION_TYPES:
        errors["organization_type"] = "Choose an organization type."
    job_title, error = _optional_text(payload, "job_title", 120)
    if error:
        errors["job_title"] = error
    organization_size = _clean_text(payload.get("organization_size", ""))
    if organization_size and organization_size not in SALES_ORGANIZATION_SIZES:
        errors["organization_size"] = "Choose a listed organization size."
    volume = _clean_text(payload.get("estimated_transaction_volume", ""))
    if volume and volume not in SALES_VOLUMES:
        errors["estimated_transaction_volume"] = "Choose a listed transaction-volume range."

    branch_count_value = payload.get("branch_count", "")
    branch_count = None
    if branch_count_value not in (None, ""):
        try:
            branch_count = int(branch_count_value)
        except (TypeError, ValueError):
            errors["branch_count"] = "Enter a whole number of branches."
        else:
            if branch_count < 0 or branch_count > 100_000:
                errors["branch_count"] = "Enter a number between 0 and 100,000."

    interests_value = payload.get("areas_of_interest")
    interests = []
    if isinstance(interests_value, list):
        interests = list(dict.fromkeys(
            item.strip()
            for item in interests_value
            if isinstance(item, str) and item.strip() in SALES_INTERESTS
        ))
    if not interests:
        errors["areas_of_interest"] = "Choose at least one area of interest."
    elif len(interests) != len(interests_value):
        errors["areas_of_interest"] = "Choose only the listed areas of interest."

    additional_information, error = _optional_text(payload, "additional_information", MAX_MESSAGE_LENGTH)
    if error:
        errors["additional_information"] = error
    marketing_consent = payload.get("marketing_consent", False)
    if not isinstance(marketing_consent, bool):
        errors["marketing_consent"] = "Choose a valid marketing preference."

    message_parts = ["Areas of interest: " + ", ".join(interests)]
    if additional_information:
        message_parts.append("Additional information: " + additional_information)
    values = {
        "full_name": full_name or "",
        "work_email": email.lower() if email else "",
        "organization": organization or "",
        "subject": "Sales enquiry",
        "message": "\n\n".join(message_parts),
    }
    details: dict[str, Any] = {
        "organization_type": organization_type or "",
        "job_title": job_title,
        "organization_size": organization_size,
        "estimated_transaction_volume": volume,
        "branch_count": branch_count,
        "areas_of_interest": interests,
        "marketing_consent": marketing_consent,
    }
    return values, details, errors


def _validate_support(payload: dict[str, Any]) -> tuple[dict[str, str], dict[str, Any], dict[str, str]]:
    errors: dict[str, str] = {}
    _validate_privacy_consent(payload, errors)
    full_name = _clean_text(payload.get("full_name"))
    email = _clean_text(payload.get("work_email"))
    organization = _clean_text(payload.get("organization"))
    if not full_name or len(full_name) < 2:
        errors["full_name"] = "Enter your full name using at least 2 characters."
    elif len(full_name) > 120:
        errors["full_name"] = "Use 120 characters or fewer."
    if not email or len(email) > 254 or not EMAIL_PATTERN.fullmatch(email):
        errors["work_email"] = "Enter a valid work email address."
    if not organization:
        errors["organization"] = "Enter your organization."
    elif len(organization) > 160:
        errors["organization"] = "Use 160 characters or fewer."

    category = _clean_text(payload.get("issue_category"))
    if category not in SUPPORT_CATEGORIES:
        errors["issue_category"] = "Choose an issue category."
    customer_impact = _clean_text(payload.get("customer_impact", "routine"))
    if customer_impact not in SUPPORT_CUSTOMER_IMPACTS:
        errors["customer_impact"] = "Choose a valid impact description."
    subject = _clean_text(payload.get("subject"))
    if not subject or len(subject) < 3 or len(subject) > 160 or "\n" in subject or "\r" in subject:
        errors["subject"] = "Enter a subject between 3 and 160 characters."
    message = _clean_text(payload.get("message"))
    if not message or len(message) < 10:
        errors["message"] = "Describe the issue using at least 10 characters."
    elif len(message) > MAX_MESSAGE_LENGTH:
        errors["message"] = f"Use {MAX_MESSAGE_LENGTH:,} characters or fewer."
    tenant_reference, error = _optional_text(payload, "tenant_reference", 128)
    if error:
        errors["tenant_reference"] = error
    external_reference, error = _optional_text(payload, "external_reference", 160)
    if error:
        errors["external_reference"] = error
    return {
        "full_name": full_name or "",
        "work_email": email.lower() if email else "",
        "organization": organization or "",
        "subject": subject or "",
        "message": message or "",
    }, {
        "issue_category": category or "",
        "customer_reported_impact": customer_impact or "",
        "tenant_reference": tenant_reference,
        "external_reference": external_reference,
    }, errors


def _validate_security(payload: dict[str, Any]) -> tuple[dict[str, str], dict[str, Any], dict[str, str]]:
    errors: dict[str, str] = {}
    _validate_privacy_consent(payload, errors)
    full_name = _clean_text(payload.get("full_name"))
    email = _clean_text(payload.get("work_email"))
    organization, organization_error = _optional_text(payload, "organization", 160)
    category = _clean_text(payload.get("report_category"))
    subject = _clean_text(payload.get("subject"))
    message = _clean_text(payload.get("message"))

    if not full_name or len(full_name) < 2:
        errors["full_name"] = "Enter your name using at least 2 characters."
    elif len(full_name) > 120:
        errors["full_name"] = "Use 120 characters or fewer."
    if not email or len(email) > 254 or not EMAIL_PATTERN.fullmatch(email):
        errors["work_email"] = "Enter a valid email address."
    if organization_error:
        errors["organization"] = organization_error
    if category not in SECURITY_REPORT_CATEGORIES:
        errors["report_category"] = "Choose a security report category."
    if not subject or len(subject) < 3 or len(subject) > 160 or "\n" in subject or "\r" in subject:
        errors["subject"] = "Enter a subject between 3 and 160 characters."
    if not message or len(message) < 10:
        errors["message"] = "Describe the concern using at least 10 characters."
    elif len(message) > MAX_MESSAGE_LENGTH:
        errors["message"] = f"Use {MAX_MESSAGE_LENGTH:,} characters or fewer."

    return {
        "full_name": full_name or "",
        "work_email": email.lower() if email else "",
        "organization": organization,
        "subject": subject or "",
        "message": message or "",
    }, {
        "report_category": category or "",
    }, errors


def create_public_sales_support_blueprint(
    session_factory,
    email_provider: CommunicationProvider | None = None,
    submission_limiter: RateLimiter | None = None,
) -> Blueprint:
    blueprint = Blueprint("public_sales_support", __name__)
    provider = email_provider or build_default_provider_for_channel(CommunicationChannel.EMAIL)
    hourly_limiter = submission_limiter or RateLimiter(
        default_max_per_minute=30,
        fail_closed=True,
    )

    def submit(enquiry_type: str, *, source: str = "website"):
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
        try:
            idempotency_key = str(uuid.UUID(request.headers.get("Idempotency-Key", "")))
        except (ValueError, AttributeError):
            return _error("invalid_idempotency_key", "Refresh the page and try again.", 400)

        if enquiry_type == "sales":
            values, details, validation_errors = _validate_sales(payload)
            prefix = "PG-SAL"
        elif enquiry_type == "security":
            values, details, validation_errors = _validate_security(payload)
            prefix = "PG-SEC"
        else:
            values, details, validation_errors = _validate_support(payload)
            prefix = "PG-SUP"
        if validation_errors:
            return _error(
                "validation_failed",
                "Check the highlighted fields and try again.",
                400,
                validation_errors,
            )

        try:
            sla_due_at = enquiry_sla_deadline(
                enquiry_type,
                "normal",
            )
        except ValueError as error:
            current_app.logger.error(
                "%s SLA configuration is invalid (%s).",
                enquiry_type.title(),
                type(error).__name__,
            )
            return _error(
                "submission_unavailable",
                "We couldn't send your request. Please try again.",
                503,
            )

        recipient = configured_contact_recipient(enquiry_type)
        if not recipient or not EMAIL_PATTERN.fullmatch(recipient):
            current_app.logger.error("Public %s recipient is missing or invalid.", enquiry_type)
            return _error(
                "submission_unavailable",
                "We couldn't send your request. Please try again.",
                503,
            )
        client_ip = get_client_ip(request)
        fingerprint_secret = os.getenv("PESAGUARD_CONTACT_IDEMPOTENCY_SECRET") or os.getenv(
            "JWT_SECRET_KEY",
            "",
        )
        if len(fingerprint_secret.encode()) < 32:
            current_app.logger.error("Public enquiry idempotency secret is missing or too short.")
            return _error(
                "submission_unavailable",
                "We couldn't send your request. Please try again.",
                503,
            )
        client_fingerprint = hmac.new(
            fingerprint_secret.encode(),
            f"{client_ip}\0{values['work_email']}".encode(),
            hashlib.sha256,
        ).hexdigest()
        fingerprint = hashlib.sha256(json.dumps(
            {
                "type": enquiry_type,
                "source": source,
                "values": values,
                "details": details,
                "privacy_consent": True,
                "privacy_consent_version": CONTACT_PRIVACY_NOTICE_VERSION,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")).hexdigest()
        session = session_factory()
        reservations: list[tuple[str, str, str]] = []
        try:
            enquiry = session.query(PublicContactEnquiry).filter_by(
                idempotency_key=idempotency_key,
            ).one_or_none()
            if enquiry is not None:
                if (
                    enquiry.payload_fingerprint != fingerprint
                    or enquiry.idempotency_client_fingerprint != client_fingerprint
                ):
                    return _error("idempotency_key_conflict", "Refresh the page and try again.", 409)
                return jsonify({
                    "status": "received",
                    "reference": enquiry.reference_number,
                    "message": "Your request has been received.",
                }), 201
            else:
                reserved, retry_after = _reserve_hourly_submission(
                    hourly_limiter,
                    client_ip=client_ip,
                    email=values["work_email"],
                    idempotency_key=idempotency_key,
                    enquiry_type=enquiry_type,
                )
                if reserved is None:
                    response = jsonify({
                        "success": False,
                        "error": {
                            "code": "CONTACT_RATE_LIMIT_EXCEEDED",
                            "message": (
                                f"You have reached the maximum of {CONTACT_SUBMISSION_LIMIT} "
                                f"{enquiry_type} submissions per hour. Please try again later."
                            ),
                            "retry_after_seconds": retry_after,
                        },
                    })
                    response.headers["Retry-After"] = str(retry_after)
                    return response, 429
                reservations = reserved
                enquiry_id = str(uuid.uuid4())
                reference = (
                    f"{prefix}-{datetime.now(UTC).year}-"
                    f"{uuid.UUID(enquiry_id).hex[:12].upper()}"
                )
                enquiry = PublicContactEnquiry(
                    id=enquiry_id,
                    reference_number=reference,
                    idempotency_key=idempotency_key,
                    payload_fingerprint=fingerprint,
                    idempotency_client_fingerprint=client_fingerprint,
                    enquiry_type=enquiry_type,
                    source=source,
                    sales_stage="new_lead" if enquiry_type == "sales" else None,
                    details_json=details,
                    full_name=values["full_name"],
                    work_email=values["work_email"],
                    organization=values["organization"] or None,
                    subject=values["subject"],
                    message=values["message"],
                    privacy_consent=True,
                    privacy_consent_at=datetime.now(UTC),
                    privacy_consent_version=CONTACT_PRIVACY_NOTICE_VERSION,
                    status="open" if enquiry_type in {"support", "security"} else "new",
                    priority="high" if enquiry_type == "security" else "normal",
                    sla_due_at=sla_due_at,
                )
                session.add(enquiry)
                record_initial_status(
                    session,
                    enquiry,
                    actor_type="customer",
                )
                session.add(PublicContactMessage(
                    id=str(uuid.uuid4()),
                    enquiry_id=enquiry_id,
                    idempotency_key=f"{idempotency_key}:initial",
                    sender_type="customer",
                    sender_id=None,
                    message=values["message"],
                    direction="inbound",
                    message_type="initial",
                    email_delivery_status="not_applicable",
                ))

            if not enquiry.notification_sent:
                _enqueue_contact_email(
                    session,
                    provider,
                    enquiry=enquiry,
                    values=values,
                    purpose="public_contact_team",
                    recipient=recipient,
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
                "message": "Your request has been received.",
            }), 201
        except IntegrityError:
            session.rollback()
            existing = session.query(PublicContactEnquiry).filter_by(
                idempotency_key=idempotency_key,
            ).one_or_none()
            if existing and (
                existing.payload_fingerprint == fingerprint
                and existing.idempotency_client_fingerprint == client_fingerprint
            ):
                reservations = []
                return jsonify({
                    "status": "received",
                    "reference": existing.reference_number,
                    "message": "Your request has been received.",
                }), 201
            if reservations:
                _release_hourly_reservations(hourly_limiter, reservations)
                reservations = []
            if existing:
                return _error("idempotency_key_conflict", "Refresh the page and try again.", 409)
            current_app.logger.error("Public %s storage failed (integrity error).", enquiry_type)
            return _error("submission_unavailable", "We couldn't send your request. Please try again.", 503)
        except SQLAlchemyError as error:
            session.rollback()
            if reservations:
                _release_hourly_reservations(hourly_limiter, reservations)
                reservations = []
            current_app.logger.error(
                "Public %s storage failed (%s).",
                enquiry_type,
                type(error).__name__,
            )
            return _error("submission_unavailable", "We couldn't send your request. Please try again.", 503)
        finally:
            session.close()

    @blueprint.post("/sales/enquiries")
    @rate_limit(max_requests_per_minute=30, endpoint_name="public_sales_enquiries", fail_closed=True)
    def submit_sales_enquiry():
        return submit("sales")

    @blueprint.post("/sales/demo-requests")
    @rate_limit(max_requests_per_minute=30, endpoint_name="public_sales_demo_requests", fail_closed=True)
    def submit_demo_request():
        return submit("sales", source="request_demo")

    @blueprint.post("/support/tickets")
    @rate_limit(max_requests_per_minute=30, endpoint_name="public_support_tickets", fail_closed=True)
    def submit_support_ticket():
        return submit("support")

    @blueprint.post("/security/reports")
    @rate_limit(
        max_requests_per_minute=30,
        endpoint_name="public_security_reports",
        fail_closed=True,
    )
    def submit_security_report():
        return submit("security", source="responsible_disclosure")

    return blueprint
