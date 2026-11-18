"""Public website submissions with durable idempotency and notification outbox delivery."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import uuid
from datetime import datetime, timezone
from typing import Any

from flask import Blueprint, jsonify, request
from sqlalchemy import CheckConstraint, Column, DateTime, Index, JSON, String, UniqueConstraint
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from .models import Base

logger = logging.getLogger(__name__)

_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_IDEMPOTENCY = re.compile(r"^[A-Za-z0-9._:-]{8,255}$")
_SUBMISSION_TYPES = {"contact", "sales_enquiry", "demo_request", "support_ticket"}
_CONTACT_SUBJECTS = {
    "General enquiry", "Product information", "Technical question",
    "M-Pesa integration", "Partnership", "Security and compliance", "Other",
}
_ORGANIZATION_TYPES = {
    "SACCO", "Merchant", "Fintech", "Financial institution", "Enterprise", "Other",
}
_ORGANIZATION_SIZES = {
    "1–10 employees", "11–50 employees", "51–200 employees",
    "201–500 employees", "More than 500 employees",
}
_TRANSACTION_VOLUMES = {
    "Up to 1,000 per month", "1,001–10,000 per month",
    "10,001–100,000 per month", "More than 100,000 per month", "Not sure",
}
_SALES_INTERESTS = {
    "Transaction reconciliation", "Fraud and anomaly detection", "M-Pesa integration",
    "Data quality and reporting", "Developer API", "Product demonstration",
    "Enterprise partnership",
}
_SUPPORT_CATEGORIES = {
    "Login and account access", "M-Pesa integration", "Transaction reconciliation",
    "Missing transactions", "Data discrepancies", "Reports", "API and webhooks",
    "Notifications and email", "Security", "Other",
}


class PublicSubmission(Base):
    """A public website submission; deliberately not tenant-scoped."""

    __tablename__ = "public_submissions"
    __table_args__ = (
        UniqueConstraint("submission_type", "idempotency_key", name="uq_public_submission_idempotency"),
        UniqueConstraint("reference", name="uq_public_submission_reference"),
        CheckConstraint(
            "submission_type IN ('contact', 'sales_enquiry', 'demo_request', 'support_ticket')",
            name="ck_public_submission_type",
        ),
        CheckConstraint("status IN ('received', 'reviewed', 'closed')", name="ck_public_submission_status"),
        Index("ix_public_submission_type_created", "submission_type", "created_at"),
    )

    id = Column(String(36), primary_key=True)
    reference = Column(String(32), nullable=False)
    submission_type = Column(String(32), nullable=False)
    idempotency_key = Column(String(255), nullable=False)
    payload_hash = Column(String(64), nullable=False)
    payload = Column(JSON, nullable=False)
    status = Column(String(24), nullable=False, default="received", server_default="received")
    user_agent = Column(String(255), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))


class _QueueOnlyResendProvider:
    """Validate recipients while persisting Resend delivery intents to the outbox."""

    name = "resend"

    @staticmethod
    def validate_recipient(channel, recipient: str) -> str:
        normalized = str(recipient or "").strip().lower()
        if not _EMAIL.fullmatch(normalized) or len(normalized) > 254:
            raise ValueError("Invalid notification recipient")
        return normalized


def _string(payload: dict[str, Any], key: str, *, required: bool = False, maximum: int = 5000) -> str | None:
    value = payload.get(key, "")
    if value is None and not required:
        return ""
    if not isinstance(value, str):
        raise ValueError(f"{key} must be a string")
    value = value.strip()
    if required and not value:
        raise ValueError(f"{key} is required")
    if len(value) > maximum:
        raise ValueError(f"{key} must be {maximum} characters or fewer")
    return value


def _normalize(submission_type: str, payload: dict[str, Any]) -> dict[str, Any]:
    if "website" in payload and payload.get("website") not in (None, ""):
        raise ValueError("Submission could not be accepted")
    common = {
        "full_name": _string(payload, "full_name", required=True, maximum=120),
        "work_email": _string(payload, "work_email", required=True, maximum=254).lower(),
        "organization": _string(payload, "organization", maximum=160),
    }
    if len(common["full_name"]) < 2:
        raise ValueError("full_name must contain at least 2 characters")
    if not _EMAIL.fullmatch(common["work_email"]):
        raise ValueError("work_email must be a valid email address")

    if submission_type == "contact":
        normalized = {
            **common,
            "subject": _string(payload, "subject", required=True, maximum=120),
            "message": _string(payload, "message", required=True, maximum=10000),
        }
        if normalized["subject"] not in _CONTACT_SUBJECTS:
            raise ValueError("subject is invalid")
        if len(normalized["message"]) < 10:
            raise ValueError("message must contain at least 10 characters")
        return normalized

    if submission_type in {"sales_enquiry", "demo_request"}:
        if not common["organization"]:
            raise ValueError("organization is required")
        interests = payload.get("areas_of_interest", [])
        if interests is None:
            interests = []
        if not isinstance(interests, list) or len(interests) > 12 or any(
            not isinstance(item, str) or not item.strip() or len(item) > 100 for item in interests
        ):
            raise ValueError("areas_of_interest must be a list of up to 12 short strings")
        if not interests:
            raise ValueError("Choose at least one area of interest")
        if any(item.strip() not in _SALES_INTERESTS for item in interests):
            raise ValueError("areas_of_interest contains an unsupported selection")
        organization_type = _string(payload, "organization_type", required=True, maximum=80)
        organization_size = _string(payload, "organization_size", maximum=80)
        transaction_volume = _string(payload, "estimated_transaction_volume", maximum=100)
        if organization_type not in _ORGANIZATION_TYPES:
            raise ValueError("organization_type is invalid")
        if organization_size and organization_size not in _ORGANIZATION_SIZES:
            raise ValueError("organization_size is invalid")
        if transaction_volume and transaction_volume not in _TRANSACTION_VOLUMES:
            raise ValueError("estimated_transaction_volume is invalid")
        branch_count = _string(payload, "branch_count", maximum=40)
        if branch_count and (not branch_count.isdigit() or int(branch_count) > 100000):
            raise ValueError("branch_count must be a whole number between 0 and 100000")
        return {
            **common,
            "job_title": _string(payload, "job_title", maximum=120),
            "organization_type": organization_type,
            "organization_size": organization_size,
            "estimated_transaction_volume": transaction_volume,
            "branch_count": branch_count,
            "areas_of_interest": list(dict.fromkeys(item.strip() for item in interests)),
            "additional_information": _string(payload, "additional_information", maximum=10000),
            "marketing_consent": payload.get("marketing_consent") is True,
        }

    if submission_type == "support_ticket":
        if not common["organization"]:
            raise ValueError("organization is required")
        normalized = {
            **common,
            "tenant_reference": _string(payload, "tenant_reference", maximum=128),
            "issue_category": _string(payload, "issue_category", required=True, maximum=80),
            "priority": _string(payload, "priority", maximum=24) or "normal",
            "subject": _string(payload, "subject", required=True, maximum=160),
            "message": _string(payload, "message", required=True, maximum=10000),
            "external_reference": _string(payload, "external_reference", maximum=160),
        }
        if normalized["priority"].lower() not in {"low", "normal", "high", "critical"}:
            raise ValueError("priority is invalid")
        if normalized["issue_category"] not in _SUPPORT_CATEGORIES:
            raise ValueError("issue_category is invalid")
        if len(normalized["subject"]) < 3:
            raise ValueError("subject must contain at least 3 characters")
        if len(normalized["message"]) < 10:
            raise ValueError("message must contain at least 10 characters")
        normalized["priority"] = normalized["priority"].lower()
        return normalized

    raise ValueError("Unsupported submission type")


def _queue_notifications(session, submission: PublicSubmission) -> None:
    """Queue internal and requester email in the same DB transaction as the submission."""
    from .communications.application.notification_service import NotificationService
    from .communications.core.enums import CommunicationChannel, CommunicationPriority
    from .communications.core.interfaces import NotificationRequest

    internal_recipient = os.environ.get("PESAGUARD_PUBLIC_SUBMISSIONS_NOTIFY_EMAIL", "").strip()
    if not internal_recipient:
        raise RuntimeError("PESAGUARD_PUBLIC_SUBMISSIONS_NOTIFY_EMAIL is not configured")

    provider = _QueueOnlyResendProvider()
    service = NotificationService(session, provider)
    details = submission.payload
    summary = [
        f"Reference: {submission.reference}",
        f"Type: {submission.submission_type}",
        f"Name: {details.get('full_name', '')}",
        f"Email: {details.get('work_email', '')}",
        f"Organization: {details.get('organization') or 'Not provided'}",
        f"Subject: {details.get('subject') or details.get('issue_category') or 'Not provided'}",
    ]
    if details.get("message"):
        summary.append(f"Message: {details['message']}")
    elif details.get("additional_information"):
        summary.append(f"Additional information: {details['additional_information']}")
    service.enqueue(NotificationRequest(
        tenant_id="pesaguard-public-website",
        recipient=internal_recipient,
        message="\n".join(summary),
        channel=CommunicationChannel.EMAIL,
        priority=CommunicationPriority.HIGH,
        idempotency_key=f"public-submission:{submission.reference}:internal",
        template_id="public_submission_internal",
        variables={"purpose": "transactional", "subject": f"PesaGuard {submission.submission_type.replace('_', ' ')} received", "title": "New public website submission"},
    ))
    service.enqueue(NotificationRequest(
        tenant_id="pesaguard-public-website",
        recipient=details["work_email"],
        message=f"We have received your request. Your reference is {submission.reference}. Our team will review it and follow up.",
        channel=CommunicationChannel.EMAIL,
        priority=CommunicationPriority.NORMAL,
        idempotency_key=f"public-submission:{submission.reference}:receipt",
        template_id="public_submission_receipt",
        variables={"purpose": "transactional", "subject": "We received your PesaGuard request", "title": "Your request has been received"},
    ))


def create_public_submissions_blueprint(session_factory) -> Blueprint:
    """Create the four public website POST endpoints using the primary DB session factory."""
    blueprint = Blueprint("public_submissions", __name__)

    def submit(submission_type: str):
        if not request.is_json:
            return jsonify({"error": "invalid_json", "message": "Content-Type must be application/json."}), 415
        try:
            payload = request.get_json(silent=False)
        except Exception:
            return jsonify({"error": "invalid_json", "message": "Request body must contain valid JSON."}), 400
        if not isinstance(payload, dict):
            return jsonify({"error": "invalid_json", "message": "Request body must be a JSON object."}), 400

        key = request.headers.get("Idempotency-Key", "").strip()
        if not _IDEMPOTENCY.fullmatch(key):
            return jsonify({"error": "invalid_idempotency_key", "message": "A valid Idempotency-Key header is required."}), 400
        try:
            normalized = _normalize(submission_type, payload)
        except ValueError as error:
            return jsonify({"error": "invalid_request", "message": str(error)}), 400

        canonical = json.dumps(normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        payload_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        session = session_factory(read_only=False)
        try:
            existing = session.query(PublicSubmission).filter_by(
                submission_type=submission_type, idempotency_key=key
            ).one_or_none()
            if existing is not None:
                if existing.payload_hash != payload_hash:
                    return jsonify({"error": "idempotency_conflict", "message": "This Idempotency-Key was already used for a different request."}), 409
                return jsonify({"status": "received", "reference": existing.reference}), 200

            submission = PublicSubmission(
                id=str(uuid.uuid4()),
                reference=f"PG-{uuid.uuid4().hex[:12].upper()}",
                submission_type=submission_type,
                idempotency_key=key,
                payload_hash=payload_hash,
                payload=normalized,
                status="received",
                user_agent=request.headers.get("User-Agent", "")[:255] or None,
            )
            session.add(submission)
            session.flush()
            _queue_notifications(session, submission)
            session.commit()
            logger.info(
                "Public website submission accepted",
                extra={"submission_reference": submission.reference, "submission_type": submission_type},
            )
            return jsonify({"status": "received", "reference": submission.reference}), 201
        except IntegrityError:
            session.rollback()
            existing = session.query(PublicSubmission).filter_by(
                submission_type=submission_type, idempotency_key=key
            ).one_or_none()
            if existing is not None and existing.payload_hash == payload_hash:
                return jsonify({"status": "received", "reference": existing.reference}), 200
            if existing is not None:
                return jsonify({"error": "idempotency_conflict", "message": "This Idempotency-Key was already used for a different request."}), 409
            logger.exception("Public submission persistence constraint failed")
            return jsonify({"error": "submission_unavailable", "message": "Your request could not be accepted. Please retry shortly."}), 503
        except (SQLAlchemyError, RuntimeError, ValueError):
            session.rollback()
            logger.exception("Public submission could not be persisted with its notification intents")
            return jsonify({"error": "submission_unavailable", "message": "Request protection or notification delivery is temporarily unavailable. Please retry shortly."}), 503
        finally:
            session.close()

    @blueprint.post("/contact")
    def contact():
        return submit("contact")

    @blueprint.post("/sales/enquiries")
    def sales_enquiry():
        return submit("sales_enquiry")

    @blueprint.post("/sales/demo-requests")
    def demo_request():
        return submit("demo_request")

    @blueprint.post("/support/tickets")
    def support_ticket():
        return submit("support_ticket")

    return blueprint
