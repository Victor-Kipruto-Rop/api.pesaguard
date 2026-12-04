"""Tenant-scoped APIs for operational workflows surfaced in app.pesaguard.

These endpoints persist workflow state and validate transitions. Settlement and
refund/reversal routes create review requests only; they never move funds.
Scheduled jobs are registered but require a production scheduler/worker to run
at the configured time. Report runs execute a bounded persisted-data summary.
"""
from __future__ import annotations

import html
import hashlib
import json
import os
import re
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
import uuid
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
from typing import Any

from flask import Blueprint, Response, current_app, jsonify, request, stream_with_context
from sqlalchemy import func, or_
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from werkzeug.utils import secure_filename

from auth_rbac import get_current_user, require_auth
from action_audit import ActionAuditRecord, persist_audit_event
from communications.application.email_service import EmailService
from communications.core.enums import CommunicationChannel, CommunicationPriority
from communications.core.interfaces import NotificationRequest
from communications.providers.factory import build_default_provider_for_channel
from models import (
    DeletionRequest,
    Discrepancy,
    ExpectedLedgerEntry,
    IdempotencyRecord,
    ImportJob,
    Organization,
    Transaction,
    UserAccount,
)
from deletion_workflow import DeletionWorkflow, DeletionWorkflowError
from pesaguard.modules.transactions.application.validation_rules import (
    VALIDATION_RULE_CONDITIONS,
    VALIDATION_RULE_SEVERITIES,
    validation_rule_matches,
)
from r2_storage import R2ConfigurationError, R2ObjectStore, R2StorageError
from reconciliation_sources import validate_reconciliation_selection
from workflow_models import ManualMatchAssociation, TenantWorkflowRecord

DOMAIN_PATHS = {
    "reconciliation-runs": "reconciliation_run",
    "matching-rules": "matching_rule",
    "data-quality-findings": "data_quality_finding",
    "reconciliation-schedules": "scheduled_reconciliation",
    "settlement-reviews": "settlement_review",
    "refund-reversal-requests": "refund_reversal_request",
    "report-definitions": "report_definition",
    "report-runs": "report_run",
    "fraud-investigations": "fraud_investigation",
    "privacy-requests": "privacy_request",
    "support-cases": "support_case",
    "manual-match-proposals": "manual_match_proposal",
    "column-mappings": "column_mapping",
    "validation-rules": "validation_rule",
}
VALID_STATUSES = {
    "reconciliation_run": {"draft", "requested", "queued", "running", "completed", "failed", "cancelled"},
    "matching_rule": {"draft", "open", "disabled"},
    "data_quality_finding": {"open", "triage", "in_progress", "resolved", "closed"},
    "scheduled_reconciliation": {"draft", "scheduled", "disabled", "cancelled"},
    "settlement_review": {"open", "pending_review", "approved", "rejected", "resolved", "closed"},
    "refund_reversal_request": {"requested", "pending_review", "approved", "rejected", "resolved", "closed"},
    "report_definition": {"draft", "open", "scheduled", "disabled"},
    "report_run": {"requested", "queued", "running", "completed", "failed", "cancelled"},
    "fraud_investigation": {"open", "triage", "in_progress", "needs_information", "resolved", "closed"},
    "privacy_request": {"requested", "pending_review", "approved", "rejected", "completed", "failed"},
    "support_case": {"draft", "open", "triage", "in_progress", "needs_information", "resolved", "closed"},
    "manual_match_proposal": {"pending_review", "approved", "rejected"},
    "column_mapping": {"draft"},
    "validation_rule": {"draft"},
}
# Client-supplied status is restricted to safe initial states. Terminal/review states
# must be reached through the versioned transition path and its role checks.
INITIAL_STATUSES = {
    "reconciliation_run": {"draft", "requested"},
    "matching_rule": {"draft"},
    "data_quality_finding": {"open"},
    "scheduled_reconciliation": {"draft", "scheduled", "disabled"},
    "settlement_review": {"open"},
    "refund_reversal_request": {"requested"},
    "report_definition": {"draft", "open", "scheduled", "disabled"},
    "report_run": {"requested"},
    "fraud_investigation": {"open"},
    "privacy_request": {"requested"},
    "support_case": {"draft"},
    "manual_match_proposal": {"pending_review"},
    "column_mapping": {"draft"},
    "validation_rule": {"draft"},
}
TITLE_LIMIT = 200
DESCRIPTION_LIMIT = 4000
SUPPORT_CATEGORIES = {
    "account_access",
    "data_import",
    "reconciliation",
    "integrations",
    "billing",
    "other",
}
SUPPORT_REQUEST_TYPES = {"question", "issue", "feature_request", "data_correction", "other"}
SUPPORT_ATTACHMENT_LIMIT = 5
SUPPORT_ATTACHMENT_MAX_BYTES = 10 * 1024 * 1024
SUPPORT_ATTACHMENT_TYPES = {
    "pdf": ("application/pdf", b"%PDF-"),
    "jpg": ("image/jpeg", b"\xff\xd8\xff"),
    "jpeg": ("image/jpeg", b"\xff\xd8\xff"),
    "png": ("image/png", b"\x89PNG\r\n\x1a\n"),
}
def _normalize_utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _verified_support_requester(session, record):
    requester = session.query(UserAccount).filter_by(
        id=record.created_by,
        tenant_id=record.tenant_id,
    ).one_or_none()
    attributes = (
        requester.attributes
        if requester is not None and isinstance(requester.attributes, dict)
        else {}
    )
    organization_id = attributes.get("organization_id")
    organization = (
        session.query(Organization).filter_by(
            id=organization_id,
            tenant_id=record.tenant_id,
        ).one_or_none()
        if isinstance(organization_id, str) and organization_id.strip()
        else None
    )
    if (
        requester is None
        or attributes.get("email_verified") is not True
        or not isinstance(requester.email, str)
        or requester.status in {"suspended", "deactivated", "deleted"}
        or organization is None
    ):
        return None
    return requester, organization


INVESTIGATION_EMAIL_ROLES = {
    "risk-investigator",
    "compliance-officer",
    "security-admin",
}
INVESTIGATION_EMAIL_PERMISSIONS = {
    "manage:risk_investigations",
    "write:discrepancies",
}


def _is_verified_investigation_account(account, tenant_id):
    attributes = account.attributes if isinstance(account.attributes, dict) else {}
    roles = {
        role.strip().lower().replace("_", "-")
        for role in account.roles
        if isinstance(role, str) and role.strip()
    } if isinstance(account.roles, list) else set()
    permissions = (
        {permission.strip().lower() for permission in account.permissions if isinstance(permission, str)}
        if isinstance(account.permissions, list)
        else set()
    )
    return (
        account.tenant_id == tenant_id
        and account.status == "active"
        and attributes.get("email_verified") is True
        and isinstance(account.email, str)
        and bool(account.email.strip())
        and isinstance(account.username, str)
        and bool(account.username.strip())
        and (
            roles.intersection(INVESTIGATION_EMAIL_ROLES)
            or permissions.intersection(INVESTIGATION_EMAIL_PERMISSIONS)
        )
    )


def _queue_investigation_catalog_email(
    session,
    record,
    *,
    key,
    event_id,
    event_timestamp,
    details,
    recipient_accounts=None,
):
    from communications.email_catalog import queue_catalog_email_for_account

    accounts = (
        recipient_accounts
        if recipient_accounts is not None
        else session.query(UserAccount)
        .filter_by(tenant_id=record.tenant_id, status="active")
        .order_by(UserAccount.id.asc())
        .all()
    )
    organization = session.query(Organization).filter_by(
        tenant_id=record.tenant_id,
    ).first()
    organization_name = (
        organization.name.strip()
        if organization is not None and isinstance(organization.name, str) and organization.name.strip()
        else "Your organization"
    )
    queued = 0
    for account in accounts:
        if not _is_verified_investigation_account(account, record.tenant_id):
            continue
        recipient_digest = hashlib.sha256(
            f"{record.tenant_id}:{account.id}".encode("utf-8")
        ).hexdigest()[:32]
        notification = queue_catalog_email_for_account(
            session,
            key=key,
            tenant_id=record.tenant_id,
            account=account,
            event_id=event_id,
            action_url="https://app.pesaguard.co.ke/dashboard",
            event_timestamp=event_timestamp,
            idempotency_key=f"email-catalog:{key}:{event_id}:{recipient_digest}",
            template_variables={"case_id": record.id},
            details={"organization_name": organization_name, **details},
        )
        if notification is not None:
            queued += 1
    return queued


def _queue_investigation_created_emails(session, record, *, event_timestamp):
    return _queue_investigation_catalog_email(
        session,
        record,
        key="investigation_case_created",
        event_id=record.id,
        event_timestamp=event_timestamp,
        details={
            "case_id": record.id,
            "case_creation_timestamp": event_timestamp,
            "risk_category": "Unspecified",
            "priority": "Unspecified",
            "related_alert_reference": "Not linked",
            "masked_transaction_references": "None attached",
            "initial_case_status": record.status,
            "assignment_status": "Unassigned",
            "investigation_dashboard_link": "https://app.pesaguard.co.ke/dashboard",
        },
    )


ALLOWED_TRANSITIONS = {
    "reconciliation_run": {
        "draft": {"requested", "cancelled"}, "requested": {"queued", "running", "failed", "cancelled"},
        "queued": {"running", "failed", "cancelled"}, "running": {"completed", "failed"},
        "completed": set(), "failed": {"requested"}, "cancelled": set(),
    },
    "matching_rule": {"draft": {"open", "disabled"}, "open": {"disabled"}, "disabled": {"open"}},
    "data_quality_finding": {
        "open": {"triage", "in_progress", "resolved", "closed"},
        "triage": {"in_progress", "resolved", "closed"},
        "in_progress": {"triage", "resolved", "closed"},
        "resolved": {"closed"}, "closed": set(),
    },
    "scheduled_reconciliation": {
        "draft": {"scheduled", "disabled", "cancelled"}, "scheduled": {"disabled", "cancelled"},
        "disabled": {"scheduled", "cancelled"}, "cancelled": set(),
    },
    "settlement_review": {
        "open": {"pending_review", "closed"}, "pending_review": {"approved", "rejected"},
        "approved": {"resolved", "closed"}, "rejected": {"closed"}, "resolved": {"closed"}, "closed": set(),
    },
    "refund_reversal_request": {
        "requested": {"pending_review", "closed"}, "pending_review": {"approved", "rejected"},
        "approved": {"resolved", "closed"}, "rejected": {"closed"}, "resolved": {"closed"}, "closed": set(),
    },
    "report_definition": {
        "draft": {"open", "scheduled", "disabled"}, "open": {"scheduled", "disabled"},
        "scheduled": {"open", "disabled"}, "disabled": {"open"}, 
    },
    "report_run": {
        "requested": {"queued", "running", "completed", "failed", "cancelled"},
        "queued": {"running", "failed", "cancelled"}, "running": {"completed", "failed"},
        "completed": set(), "failed": {"requested"}, "cancelled": set(),
    },
    "fraud_investigation": {
        "open": {"triage", "in_progress", "closed"}, "triage": {"in_progress", "needs_information", "resolved", "closed"},
        "in_progress": {"needs_information", "resolved", "closed"},
        "needs_information": {"in_progress", "closed"}, "resolved": {"closed"}, "closed": set(),
    },
    "privacy_request": {
        "requested": {"pending_review"}, "pending_review": {"approved", "rejected"},
        "approved": set(), "rejected": set(), "completed": set(), "failed": set(),
    },
    "support_case": {
        "open": {"triage", "in_progress", "closed"}, "triage": {"in_progress", "needs_information", "resolved", "closed"},
        "in_progress": {"needs_information", "resolved", "closed"},
        "needs_information": {"in_progress", "closed"}, "resolved": {"closed"}, "closed": set(),
    },
    "manual_match_proposal": {
        "pending_review": {"approved", "rejected"},
        "approved": set(),
        "rejected": set(),
    },
    "column_mapping": {"draft": set()},
    "validation_rule": {"draft": set()},
}


def _contains_sensitive_evidence(value):
    if isinstance(value, dict):
        for key, child in value.items():
            normalized = "".join(character for character in str(key).lower() if character.isalnum())
            if normalized in {"rawpayload", "msisdn", "phonenumber", "accesstoken", "refreshtoken", "secret", "password", "apikey", "authorization", "privatekey"}:
                return True
            if _contains_sensitive_evidence(child):
                return True
    elif isinstance(value, list):
        return any(_contains_sensitive_evidence(item) for item in value)
    return False


def create_workflow_blueprint(session_factory):
    bp = Blueprint("tenant_workflow_api", __name__)

    def _tenant_user():
        user = get_current_user()
        tenant_id = str(getattr(user, "tenant_id", "") or "").strip()
        user_id = str(getattr(user, "user_id", "") or getattr(user, "id", "") or "").strip()
        if not tenant_id or not user_id:
            return None, None
        return tenant_id, user_id

    def _record_workflow_audit(session, *, tenant_id: str, user_id: str, action: str, domain: str, record_id: str, operation: str, version: int, details: dict[str, Any] | None = None) -> None:
        """Persist an append-only audit event in the same transaction as a workflow mutation."""
        request_id = (request.headers.get("X-Request-ID") or "").strip()[:128] or None
        correlation_id = (request.headers.get("X-Correlation-ID") or "").strip()[:128] or None
        audit = ActionAuditRecord(
            tenant_id=tenant_id,
            actor=user_id,
            actor_id=user_id,
            actor_type="user",
            action=action,
            category="operations",
            outcome="success",
            resource_type=domain,
            resource_id=record_id,
            request_id=request_id,
            correlation_id=correlation_id,
            idempotency_key=f"workflow:{record_id}:{operation}:{version}",
            details={
                "domain": domain,
                "operation": operation,
                "status_version": version,
                **(details or {}),
            },
        )
        persist_audit_event(session, audit, event_type=f"workflow.{operation}")

    def _serialize(record: TenantWorkflowRecord) -> dict[str, Any]:
        return {
            "id": record.id,
            "tenant_id": record.tenant_id,
            "domain": record.domain,
            "status": record.status,
            "title": record.title,
            "description": record.description,
            "payload": record.payload or {},
            "version": record.version,
            "created_by": record.created_by,
            "updated_by": record.updated_by,
            "created_at": record.created_at.isoformat() if record.created_at else None,
            "updated_at": record.updated_at.isoformat() if record.updated_at else None,
        }

    def _json_object():
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return None, (jsonify({"error": "invalid_json", "message": "A JSON object is required."}), 400)
        return body, None

    def _validate(domain, body, creating=False):
        title = body.get("title")
        if creating and (not isinstance(title, str) or not title.strip()):
            return None, "title is required"
        if title is not None and (not isinstance(title, str) or not title.strip() or len(title.strip()) > TITLE_LIMIT):
            return None, "title must be a non-empty string of at most 200 characters"
        description = body.get("description")
        if description is not None and (not isinstance(description, str) or len(description) > DESCRIPTION_LIMIT):
            return None, "description must be at most 4000 characters"
        payload = body.get("payload", {})
        if not isinstance(payload, dict):
            return None, "payload must be a JSON object"
        status = body.get("status")
        if status is not None and status not in VALID_STATUSES[domain]:
            return None, "unsupported status for this workflow"
        if domain == "reconciliation_run":
            parsed_bounds = {}
            for field_name in ("start_at", "end_at"):
                if field_name in payload:
                    value = payload[field_name]
                    if not isinstance(value, str):
                        return None, f"{field_name} must be an ISO-8601 timestamp with timezone"
                    try:
                        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
                    except ValueError:
                        return None, f"{field_name} must be an ISO-8601 timestamp with timezone"
                    if parsed.tzinfo is None:
                        return None, f"{field_name} must include a timezone"
                    parsed_bounds[field_name] = parsed.astimezone(timezone.utc)
            if "start_at" in parsed_bounds and "end_at" in parsed_bounds:
                if parsed_bounds["start_at"] > parsed_bounds["end_at"]:
                    return None, "start_at must be earlier than or equal to end_at"
                if (parsed_bounds["end_at"] - parsed_bounds["start_at"]).total_seconds() > 90 * 24 * 3600:
                    return None, "reconciliation run windows cannot exceed 90 days"
            if "provider_account_id" in payload and (
                not isinstance(payload["provider_account_id"], str)
                or not payload["provider_account_id"].strip()
                or len(payload["provider_account_id"]) > 128
            ):
                return None, "provider_account_id must be a non-empty string of at most 128 characters"
            if "max_transactions" in payload and (
                not isinstance(payload["max_transactions"], int)
                or isinstance(payload["max_transactions"], bool)
                or not 1 <= payload["max_transactions"] <= 5000
            ):
                return None, "max_transactions must be an integer between 1 and 5000"
        elif domain == "matching_rule":
            if "amount_tolerance" in payload:
                tolerance = payload["amount_tolerance"]
                if not isinstance(tolerance, (int, float)) or isinstance(tolerance, bool) or not 0 <= tolerance <= 5:
                    return None, "amount_tolerance is a percentage and must be between 0 and 5"
            if "time_window_minutes" in payload:
                window = payload["time_window_minutes"]
                if not isinstance(window, int) or isinstance(window, bool) or not 0 <= window <= 1440:
                    return None, "time_window_minutes must be an integer between 0 and 1440"
            if payload.get("currency") and (
                not isinstance(payload["currency"], str)
                or len(payload["currency"]) != 3
                or payload["currency"] != payload["currency"].upper()
            ):
                return None, "currency must be an uppercase three-character ISO currency code"
            if "provider_account_id" in payload and (
                not isinstance(payload["provider_account_id"], str)
                or not payload["provider_account_id"].strip()
                or len(payload["provider_account_id"]) > 128
            ):
                return None, "provider_account_id must be a non-empty string of at most 128 characters"
        elif domain == "scheduled_reconciliation":
            cadence = payload.get("cadence")
            if cadence not in {"hourly", "daily", "weekly", "monthly"}:
                return None, "cadence must be hourly, daily, weekly or monthly"
            timezone_name = payload.get("timezone", "Africa/Nairobi")
            if not isinstance(timezone_name, str) or not timezone_name or len(timezone_name) > 64:
                return None, "timezone must be a valid timezone name"
            try:
                ZoneInfo(timezone_name)
            except (ZoneInfoNotFoundError, ValueError):
                return None, "timezone must be a valid IANA timezone"
            if not isinstance(payload.get("enabled", True), bool):
                return None, "enabled must be boolean"
        elif domain in {"settlement_review", "refund_reversal_request"}:
            amount = payload.get("amount")
            if amount is not None and (not isinstance(amount, (int, float)) or isinstance(amount, bool) or amount <= 0):
                return None, "amount must be a positive number"
            currency = payload.get("currency", "KES")
            if not isinstance(currency, str) or len(currency) != 3 or currency.upper() != currency:
                return None, "currency must be an uppercase three-character ISO code"
            # Explicitly reject fields that could imply external financial execution.
            forbidden = {"execute", "execute_payment", "provider_command", "destination_account", "settlement_instruction"}
            if forbidden.intersection(payload):
                return None, "financial execution fields are not accepted; this API only records review requests"
        elif domain == "report_definition":
            if payload.get("report_type") not in {"transactions", "discrepancies", "reconciliation_summary"}:
                return None, "report_type must be transactions, discrepancies or reconciliation_summary"
            if "schedule" in payload:
                schedule = payload["schedule"]
                if not isinstance(schedule, dict):
                    return None, "schedule must be an object"
                if schedule.get("cadence") not in {"hourly", "daily", "weekly", "monthly"}:
                    return None, "schedule cadence must be hourly, daily, weekly or monthly"
                timezone_name = schedule.get("timezone", "Africa/Nairobi")
                if not isinstance(timezone_name, str) or not timezone_name or len(timezone_name) > 64:
                    return None, "schedule timezone must be a valid timezone name"
                try:
                    ZoneInfo(timezone_name)
                except (ZoneInfoNotFoundError, ValueError):
                    return None, "schedule timezone must be a valid IANA timezone"
                if not isinstance(schedule.get("enabled", True), bool):
                    return None, "schedule enabled must be boolean"
                if not isinstance(schedule.get("email_digest", False), bool):
                    return None, "schedule email_digest must be boolean"
                if schedule.get("email_digest", False) and payload.get("report_type") != "reconciliation_summary":
                    return None, "email digests are available only for reconciliation summaries"
        elif domain == "report_run":
            if payload.get("report_type") not in {"transactions", "discrepancies", "reconciliation_summary"}:
                return None, "report_type must be transactions, discrepancies or reconciliation_summary"
        elif domain == "privacy_request":
            if payload.get("request_type") not in {"access", "export", "correction", "deletion"}:
                return None, "request_type must be access, export, correction or deletion"
            if payload.get("request_type") == "deletion":
                transaction_id = payload.get("transaction_id")
                reason = payload.get("reason")
                if not isinstance(transaction_id, str) or not transaction_id.strip() or len(transaction_id) > 255:
                    return None, "deletion requests require a transaction_id of at most 255 characters"
                if not isinstance(reason, str) or not reason.strip() or len(reason.strip()) > 1000:
                    return None, "deletion requests require a reason of at most 1000 characters"
                if payload.get("execute_immediately"):
                    return None, "deletion requires a reviewed, separately authorized execution workflow"
        elif domain == "fraud_investigation":
            evidence = payload.get("evidence", [])
            if not isinstance(evidence, list) or len(evidence) > 100:
                return None, "evidence must be a list with at most 100 items"
            if any(not isinstance(item, dict) for item in evidence):
                return None, "each evidence item must be an object"
            assignment_fields = {
                "assigned_investigator_user_id",
                "assigned_at",
                "assigned_by",
            }
            if (creating or "payload" in body) and assignment_fields.intersection(payload):
                return None, "investigator assignment fields must use the assignment workflow"
        elif domain == "support_case":
            if not isinstance(description, str) or len(description.strip()) < 10:
                return None, "description must be at least 10 characters"
            if payload.get("category") not in SUPPORT_CATEGORIES:
                return None, "category must be a supported request category"
            if payload.get("request_type") not in SUPPORT_REQUEST_TYPES:
                return None, "request_type must be a supported request type"
            if creating:
                if set(payload) != {"category", "request_type"}:
                    return None, "only category and request_type may be supplied"
            elif set(payload) - {
                "category", "request_type", "request_reference", "attachments", "submitted_at",
            }:
                return None, "support request payload contains unsupported fields"
        elif domain == "manual_match_proposal":
            if creating and set(payload) != {
                "transaction_id", "expected_ledger_entry_id", "reason",
            }:
                return None, "transaction_id, expected_ledger_entry_id and reason are required"
            if set(payload) - {
                "transaction_id", "expected_ledger_entry_id", "reason",
                "transaction_reference", "transaction_amount", "transaction_currency",
                "transaction_created_at", "expected_reference", "expected_amount",
                "expected_currency", "expected_at",
                "review_decision", "review_decision_at", "reviewed_by",
                "transition_reason", "manual_association",
            }:
                return None, "manual match proposal contains unsupported fields"
            for field_name in ("transaction_id", "expected_ledger_entry_id"):
                value = payload.get(field_name)
                if not isinstance(value, str) or not value.strip() or len(value) > 200:
                    return None, f"{field_name} must be a non-empty string of at most 200 characters"
            reason = payload.get("reason")
            if not isinstance(reason, str) or len(reason.strip()) < 10 or len(reason.strip()) > 1000:
                return None, "reason must be between 10 and 1000 characters"
        elif domain == "column_mapping":
            if set(payload) != {
                "source", "fields", "timestamp_format", "decimal_separator", "thousands_separator",
            }:
                return None, "source, fields and supported parsing formats are required"
            source = payload.get("source")
            if (
                not isinstance(source, str)
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._ -]{0,63}", source.strip())
            ):
                return None, "source must be a short label containing letters, numbers, spaces, dots, underscores or hyphens"
            fields = payload.get("fields")
            required_fields = {"provider_transaction_id", "amount", "currency", "transaction_time"}
            optional_fields = {"account_id", "phone_number", "status"}
            if not isinstance(fields, dict) or not required_fields.issubset(fields) or set(fields) - required_fields - optional_fields:
                return None, "fields must map all required canonical fields and only supported optional fields"
            source_columns = []
            for field_name, column_name in fields.items():
                if (
                    not isinstance(column_name, str)
                    or not column_name.strip()
                    or len(column_name.strip()) > 128
                    or any(ord(character) < 32 for character in column_name)
                ):
                    return None, f"{field_name} must map to a non-empty source column name of at most 128 characters"
                source_columns.append(column_name.strip().casefold())
            if len(source_columns) != len(set(source_columns)):
                return None, "each canonical field must map to a different source column"
            if payload.get("timestamp_format") not in {"iso8601", "dd/MM/yyyy", "MM/dd/yyyy", "yyyy-MM-dd"}:
                return None, "timestamp_format must be a supported format"
            decimal_separator = payload.get("decimal_separator")
            thousands_separator = payload.get("thousands_separator")
            if decimal_separator not in {".", ","}:
                return None, "decimal_separator must be a period or comma"
            if thousands_separator not in {"", ",", ".", " "}:
                return None, "thousands_separator must be empty, a comma, period or space"
            if thousands_separator == decimal_separator:
                return None, "thousands_separator must differ from decimal_separator"
        elif domain == "validation_rule":
            if set(payload) != {"source", "field", "condition", "severity"}:
                return None, "source, field, condition and severity are required"
            source = payload.get("source")
            if (
                not isinstance(source, str)
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._ -]{0,63}", source.strip())
            ):
                return None, "source must be a short label containing letters, numbers, spaces, dots, underscores or hyphens"
            field_name = payload.get("field")
            if not isinstance(field_name, str):
                return None, "field must be a supported canonical transaction field"
            if field_name not in VALIDATION_RULE_CONDITIONS:
                return None, "field must be a supported canonical transaction field"
            condition = payload.get("condition")
            if not isinstance(condition, str) or condition not in VALIDATION_RULE_CONDITIONS[field_name]:
                return None, "condition is not supported for the selected field"
            severity = payload.get("severity")
            if not isinstance(severity, str) or severity not in VALIDATION_RULE_SEVERITIES:
                return None, "severity must be blocking, review or warning"
        return {"title": title.strip() if isinstance(title, str) else None,
                "description": description,
                "payload": payload,
                "status": status}, None

    def _list_domain(domain):
        tenant_id, user_id = _tenant_user()
        if not tenant_id:
            return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
        principal = get_current_user()
        if domain in {"manual_match_proposal", "column_mapping", "validation_rule"} and getattr(principal, "organization_id_explicit", False):
            return jsonify({
                "error": "organization_scope_unsupported",
                "message": "This workflow is tenant-scoped and cannot be safely narrowed to this organization.",
            }), 409
        try:
            page = max(1, min(1000000, int(request.args.get("page", "1"))))
            per_page = max(1, min(100, int(request.args.get("per_page", "25"))))
        except ValueError:
            return jsonify({"error": "invalid_pagination", "message": "page and per_page must be integers."}), 400
        status = request.args.get("status", "").strip()
        statuses = [item.strip() for item in status.split(",") if item.strip()] if status else []
        if statuses and (not statuses or any(item not in VALID_STATUSES[domain] for item in statuses)):
            return jsonify({"error": "invalid_status", "message": "Unsupported status filter."}), 400
        search = request.args.get("q", "").strip()[:200]
        session = session_factory()
        try:
            query = session.query(TenantWorkflowRecord).filter(
                TenantWorkflowRecord.tenant_id == tenant_id,
                TenantWorkflowRecord.domain == domain,
            )
            if domain == "support_case":
                query = query.filter(TenantWorkflowRecord.created_by == user_id)
            if statuses:
                query = query.filter(TenantWorkflowRecord.status.in_(statuses))
            if search:
                query = query.filter(TenantWorkflowRecord.title.ilike(f"%{search}%"))
            total = query.count()
            records = query.order_by(TenantWorkflowRecord.created_at.desc(), TenantWorkflowRecord.id.desc()).offset((page - 1) * per_page).limit(per_page).all()
            return jsonify({"items": [_serialize(item) for item in records], "page": page, "per_page": per_page, "total": total})
        finally:
            session.close()

    def _create_domain(domain):
        tenant_id, user_id = _tenant_user()
        if not tenant_id:
            return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
        principal = get_current_user()
        if domain in {"reconciliation_run", "column_mapping", "validation_rule"} and getattr(principal, "organization_id_explicit", False):
            return jsonify({
                "error": "organization_scope_unsupported",
                "message": "This workflow is tenant-scoped and cannot be safely narrowed to this organization.",
            }), 409
        body, error = _json_object()
        if error:
            return error
        requested_status = body.get("status")
        if requested_status is not None:
            if requested_status not in VALID_STATUSES[domain]:
                return jsonify({"error": "unsupported_status", "message": "Unsupported status for this workflow."}), 400
            if requested_status not in INITIAL_STATUSES[domain]:
                return jsonify({
                    "error": "invalid_initial_status",
                    "message": "The requested status cannot be used at creation; use the audited status-transition workflow.",
                }), 400
        valid, message = _validate(domain, body, creating=True)
        if message:
            return jsonify({"error": "validation_error", "message": message}), 400
        requested_status = valid["status"]
        if requested_status is not None and requested_status not in INITIAL_STATUSES[domain]:
            return jsonify({
                "error": "invalid_initial_status",
                "message": "The requested status cannot be used at creation; use the audited status-transition workflow.",
            }), 400
        if domain == "report_definition" and requested_status == "scheduled":
            schedule = valid["payload"].get("schedule")
            if not isinstance(schedule, dict) or schedule.get("enabled", True) is not True:
                return jsonify({"error": "schedule_required", "message": "An enabled, valid schedule is required before a report definition can be scheduled."}), 400
        if domain == "reconciliation_run":
            worker_fields = {
                "execution_status",
                "progress",
                "started_at",
                "completed_at",
                "lease_expires_at",
                "failure_reason",
            }
            valid["payload"] = {
                **{
                    key: value
                    for key, value in valid["payload"].items()
                    if key not in worker_fields
                },
                "execution_status": "queued_for_reconciliation_worker",
            }
        status = requested_status or {
            "reconciliation_run": "requested",
            "matching_rule": "draft",
            "data_quality_finding": "open",
            "scheduled_reconciliation": "scheduled" if valid["payload"].get("enabled", True) else "disabled",
            "settlement_review": "open",
            "refund_reversal_request": "requested",
            "report_definition": "draft",
            "report_run": "requested",
            "fraud_investigation": "open",
            "privacy_request": "requested",
            "support_case": "draft",
            "manual_match_proposal": "pending_review",
            "column_mapping": "draft",
            "validation_rule": "draft",
        }[domain]
        if domain == "scheduled_reconciliation" and status == "scheduled" and valid["payload"].get("enabled", True) is not True:
            return jsonify({"error": "schedule_disabled", "message": "A disabled schedule cannot be created in scheduled status."}), 400
        if domain == "report_run":
            # A bounded execution reads only persisted rows belonging to the authenticated tenant.
            report_type = valid["payload"]["report_type"]
            session = session_factory()
            try:
                if report_type == "transactions":
                    count = session.query(func.count(Transaction.id)).filter(Transaction.tenant_id == tenant_id).scalar() or 0
                    amounts = session.query(Transaction.currency, func.sum(Transaction.trans_amount)).filter(
                        Transaction.tenant_id == tenant_id
                    ).group_by(Transaction.currency).all()
                    result = {
                        "report_type": report_type,
                        "row_count": int(count),
                        "recorded_amount_by_currency": {str(currency): str(amount or 0) for currency, amount in amounts},
                    }
                elif report_type == "discrepancies":
                    count = session.query(func.count(Discrepancy.id)).filter(Discrepancy.tenant_id == tenant_id).scalar() or 0
                    open_count = session.query(func.count(Discrepancy.id)).filter(Discrepancy.tenant_id == tenant_id, Discrepancy.resolved.is_(False)).scalar() or 0
                    result = {"report_type": report_type, "row_count": int(count), "open_count": int(open_count)}
                else:
                    tx_count = session.query(func.count(Transaction.id)).filter(Transaction.tenant_id == tenant_id).scalar() or 0
                    discrepancy_count = session.query(func.count(Discrepancy.id)).filter(Discrepancy.tenant_id == tenant_id).scalar() or 0
                    result = {"report_type": report_type, "transaction_count": int(tx_count), "discrepancy_count": int(discrepancy_count)}
                valid["payload"] = {**valid["payload"], "result": result, "executed_at": datetime.now(timezone.utc).isoformat(), "execution_mode": "synchronous_summary"}
                status = "completed"
            except Exception:
                session.rollback()
                return jsonify({"error": "report_execution_failed", "message": "Report summary could not be generated."}), 500
            finally:
                session.close()
        session = session_factory()
        manual_idempotency_key = None
        manual_request_hash = None
        reconciliation_idempotency_key = None
        reconciliation_request_hash = None
        if domain in {"manual_match_proposal", "reconciliation_run"}:
            idempotency_key = request.headers.get("Idempotency-Key", "").strip()
            if not idempotency_key or len(idempotency_key) > 200:
                session.close()
                return jsonify({
                    "error": "invalid_idempotency_key",
                    "message": "A valid Idempotency-Key header of at most 200 characters is required.",
                }), 400
            if domain == "manual_match_proposal":
                manual_idempotency_key = idempotency_key
            else:
                reconciliation_idempotency_key = idempotency_key
                reconciliation_request_hash = hashlib.sha256(
                    json.dumps(
                        {
                            "tenant_id": tenant_id,
                            "title": valid["title"],
                            "description": valid["description"],
                            "payload": valid["payload"],
                            "status": status,
                        },
                        sort_keys=True,
                        separators=(",", ":"),
                        ensure_ascii=False,
                    ).encode("utf-8")
                ).hexdigest()
        try:
            if domain == "reconciliation_run":
                existing_idempotency = session.query(IdempotencyRecord).filter(
                    IdempotencyRecord.tenant_id == tenant_id,
                    IdempotencyRecord.provider == "reconciliation-run-api",
                    IdempotencyRecord.idempotency_key == reconciliation_idempotency_key,
                ).one_or_none()
                if existing_idempotency is not None:
                    if existing_idempotency.request_hash != reconciliation_request_hash:
                        return jsonify({
                            "error": "idempotency_conflict",
                            "message": "This Idempotency-Key was already used for a different reconciliation run.",
                        }), 409
                    if isinstance(existing_idempotency.response, dict):
                        return jsonify({
                            **existing_idempotency.response,
                            "idempotent_replay": True,
                        }), 200
                    return jsonify({
                        "error": "idempotency_conflict",
                        "message": "The original reconciliation response is unavailable; use a new Idempotency-Key.",
                    }), 409
                validation = validate_reconciliation_selection(
                    session,
                    tenant_id,
                    valid["payload"],
                )
                if not validation["ready"]:
                    return jsonify({
                        "error": "reconciliation_selection_invalid",
                        "message": "The selected reconciliation sources or configuration are not ready.",
                        "validation": validation,
                    }), 422
                active_runs = session.query(TenantWorkflowRecord).filter(
                    TenantWorkflowRecord.tenant_id == tenant_id,
                    TenantWorkflowRecord.domain == "reconciliation_run",
                    TenantWorkflowRecord.status.in_(("requested", "queued", "running")),
                ).with_for_update().limit(100).all()
                selected = validation["selection"]
                for active_run in active_runs:
                    active_payload = active_run.payload if isinstance(active_run.payload, dict) else {}
                    try:
                        active_start = datetime.fromisoformat(
                            str(active_payload.get("start_at") or "").replace("Z", "+00:00")
                        ).astimezone(timezone.utc)
                        active_end = datetime.fromisoformat(
                            str(active_payload.get("end_at") or "").replace("Z", "+00:00")
                        ).astimezone(timezone.utc)
                        selected_start = datetime.fromisoformat(selected["start_at"])
                        selected_end = datetime.fromisoformat(selected["end_at"])
                    except (TypeError, ValueError):
                        continue
                    if (
                        active_start == selected_start
                        and active_end == selected_end
                        and active_payload.get("provider_account_id") == selected.get("provider_account_id")
                        and active_payload.get("expected_ledger_import_id") == selected.get("expected_ledger_import_id")
                    ):
                        return jsonify({
                            "error": "reconciliation_already_running",
                            "message": "A reconciliation for this period and selected sources is already active.",
                            "run_id": active_run.id,
                            "status": active_run.status,
                        }), 409
            if domain == "manual_match_proposal":
                if getattr(get_current_user(), "organization_id_explicit", False):
                    return jsonify({
                        "error": "organization_scope_unsupported",
                        "message": "Expected-ledger imports are tenant-scoped and cannot be safely narrowed to this organization.",
                    }), 409
                transaction = session.query(Transaction).filter(
                    Transaction.id == valid["payload"]["transaction_id"],
                    Transaction.tenant_id == tenant_id,
                ).one_or_none()
                expected_entry = session.query(ExpectedLedgerEntry).join(
                    ImportJob,
                    (ImportJob.id == ExpectedLedgerEntry.import_id)
                    & (ImportJob.tenant_id == ExpectedLedgerEntry.tenant_id),
                ).filter(
                    ExpectedLedgerEntry.id == valid["payload"]["expected_ledger_entry_id"],
                    ExpectedLedgerEntry.tenant_id == tenant_id,
                    ImportJob.source == "expected_ledger",
                    ImportJob.status == "completed",
                ).one_or_none()
                if transaction is None or expected_entry is None:
                    return jsonify({
                        "error": "candidate_not_found",
                        "message": "The transaction or completed expected-ledger candidate was not found.",
                    }), 404
                transaction_time = _normalize_utc(transaction.created_at)
                expected_time = _normalize_utc(expected_entry.expected_at)
                if abs((expected_time - transaction_time).total_seconds()) > 24 * 60 * 60:
                    return jsonify({
                        "error": "candidate_outside_window",
                        "message": "The expected-ledger entry is outside the 24-hour manual-match candidate window.",
                    }), 409
                valid["payload"] = {
                    **valid["payload"],
                    "transaction_reference": transaction.trans_id,
                    "transaction_amount": str(transaction.trans_amount),
                    "transaction_currency": transaction.currency,
                    "transaction_created_at": transaction_time.isoformat(),
                    "expected_reference": expected_entry.expected_reference,
                    "expected_amount": str(expected_entry.expected_amount),
                    "expected_currency": expected_entry.currency,
                    "expected_at": expected_time.isoformat(),
                }
                request_facts = {
                    "tenant_id": tenant_id,
                    "title": valid["title"],
                    "description": valid["description"],
                    "payload": valid["payload"],
                }
                manual_request_hash = hashlib.sha256(
                    json.dumps(
                        request_facts,
                        sort_keys=True,
                        separators=(",", ":"),
                        ensure_ascii=False,
                    ).encode("utf-8")
                ).hexdigest()
                idempotency_provider = "manual-match-review"
                existing_idempotency = session.query(IdempotencyRecord).filter(
                    IdempotencyRecord.tenant_id == tenant_id,
                    IdempotencyRecord.provider == idempotency_provider,
                    IdempotencyRecord.idempotency_key == manual_idempotency_key,
                ).one_or_none()
                if existing_idempotency is not None:
                    if existing_idempotency.request_hash != manual_request_hash:
                        return jsonify({
                            "error": "idempotency_conflict",
                            "message": "This Idempotency-Key was already used for a different proposal.",
                        }), 409
                    if isinstance(existing_idempotency.response, dict):
                        return jsonify({
                            **existing_idempotency.response,
                            "idempotent_replay": True,
                        }), 200
                    return jsonify({
                        "error": "idempotency_conflict",
                        "message": "The original proposal response is unavailable; use a new Idempotency-Key.",
                    }), 409
                existing_association = session.query(ManualMatchAssociation.id).filter(
                    ManualMatchAssociation.tenant_id == tenant_id,
                    or_(
                        ManualMatchAssociation.transaction_id == transaction.id,
                        ManualMatchAssociation.expected_ledger_entry_id == expected_entry.id,
                    ),
                ).first()
                if existing_association is not None:
                    return jsonify({
                        "error": "candidate_already_associated",
                        "message": "The transaction or expected-ledger entry already has a manual association.",
                    }), 409
            if domain == "support_case":
                valid["payload"] = {
                    "category": valid["payload"]["category"],
                    "request_type": valid["payload"]["request_type"],
                    "attachments": [],
                }
            record = TenantWorkflowRecord(
                tenant_id=tenant_id, domain=domain, status=status,
                title=valid["title"], description=valid["description"],
                payload=valid["payload"], created_by=user_id, updated_by=user_id,
            )
            session.add(record)
            session.flush()
            response_body = {"item": _serialize(record)}
            if domain == "reconciliation_run":
                response_body["validation"] = {
                    "summary": validation["summary"],
                    "warnings": validation["warnings"],
                }
            if domain == "fraud_investigation":
                _queue_investigation_created_emails(
                    session,
                    record,
                    event_timestamp=(
                        _normalize_utc(record.created_at)
                        if record.created_at is not None
                        else datetime.now(timezone.utc)
                    ),
                )
            _record_workflow_audit(
                session, tenant_id=tenant_id, user_id=user_id,
                action="configuration.created", domain=domain, record_id=record.id,
                operation="created", version=record.version,
            )
            if domain == "manual_match_proposal":
                session.add(IdempotencyRecord(
                    id="idem_" + uuid.uuid4().hex,
                    tenant_id=tenant_id,
                    provider="manual-match-review",
                    idempotency_key=manual_idempotency_key,
                    provider_transaction_id=f"manual-match-proposal:{manual_idempotency_key}",
                    request_hash=manual_request_hash,
                    response=response_body,
                ))
            elif domain == "reconciliation_run":
                session.add(IdempotencyRecord(
                    id="idem_" + uuid.uuid4().hex,
                    tenant_id=tenant_id,
                    provider="reconciliation-run-api",
                    idempotency_key=reconciliation_idempotency_key,
                    provider_transaction_id=f"reconciliation-run:{record.id}",
                    request_hash=reconciliation_request_hash,
                    response=response_body,
                ))
            session.commit()
            return jsonify(response_body), 201
        except IntegrityError:
            session.rollback()
            if domain in {"manual_match_proposal", "reconciliation_run"}:
                idempotency_provider = (
                    "manual-match-review"
                    if domain == "manual_match_proposal"
                    else "reconciliation-run-api"
                )
                idempotency_key = (
                    manual_idempotency_key
                    if domain == "manual_match_proposal"
                    else reconciliation_idempotency_key
                )
                request_hash = (
                    manual_request_hash
                    if domain == "manual_match_proposal"
                    else reconciliation_request_hash
                )
                replay_session = session_factory()
                try:
                    existing = replay_session.query(IdempotencyRecord).filter(
                        IdempotencyRecord.tenant_id == tenant_id,
                        IdempotencyRecord.provider == idempotency_provider,
                        IdempotencyRecord.idempotency_key == idempotency_key,
                    ).one_or_none()
                    if (
                        existing is not None
                        and existing.request_hash == request_hash
                        and isinstance(existing.response, dict)
                    ):
                        return jsonify({
                            **existing.response,
                            "idempotent_replay": True,
                        }), 200
                    if existing is not None:
                        return jsonify({
                            "error": "idempotency_conflict",
                            "message": "This Idempotency-Key was already used for a different request.",
                        }), 409
                finally:
                    replay_session.close()
                return jsonify({
                    "error": "workflow_persistence_failed",
                    "message": "The workflow record could not be saved.",
                }), 500
            return jsonify({"error": "workflow_persistence_failed", "message": "Workflow record could not be saved."}), 500
        except Exception as error:
            session.rollback()
            if domain == "fraud_investigation":
                current_app.logger.error(
                    "Fraud investigation creation failed (error_type=%s).",
                    type(error).__name__,
                )
            return jsonify({"error": "workflow_persistence_failed", "message": "Workflow record could not be saved."}), 500
        finally:
            session.close()

    def _get_domain_record(domain, record_id, *, for_update=False):
        tenant_id, user_id = _tenant_user()
        if not tenant_id:
            return None, (jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403)
        principal = get_current_user()
        if domain in {"manual_match_proposal", "column_mapping", "validation_rule"} and getattr(principal, "organization_id_explicit", False):
            return None, (jsonify({
                "error": "organization_scope_unsupported",
                "message": "This workflow is tenant-scoped and cannot be safely narrowed to this organization.",
            }), 409)
        session = session_factory()
        query = session.query(TenantWorkflowRecord).filter_by(
            id=record_id,
            tenant_id=tenant_id,
            domain=domain,
        )
        if domain == "support_case":
            query = query.filter(TenantWorkflowRecord.created_by == user_id)
        if for_update:
            query = query.with_for_update()
        record = query.first()
        if record is None:
            session.close()
            return None, (jsonify({"error": "not_found", "message": "Workflow record was not found."}), 404)
        return (session, record), None

    def _update_domain(domain, record_id):
        tenant_id, user_id = _tenant_user()
        if not tenant_id:
            return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
        body, error = _json_object()
        if error:
            return error
        result, error = _get_domain_record(domain, record_id, for_update=True)
        if error:
            return error
        session, record = result
        try:
            if domain == "manual_match_proposal" and set(body) - {
                "status", "version", "transition_reason",
            }:
                return jsonify({
                    "error": "proposal_immutable",
                    "message": "Manual match proposal evidence is immutable after creation.",
                }), 400
            if domain == "manual_match_proposal":
                if not isinstance(body.get("version"), int) or isinstance(body.get("version"), bool):
                    return jsonify({
                        "error": "version_required",
                        "message": "A current integer record version is required for review.",
                    }), 400
                if body.get("status") not in {"approved", "rejected"}:
                    return jsonify({
                        "error": "review_decision_required",
                        "message": "A proposal may only be approved or rejected through the review workflow.",
                    }), 400
            if domain == "support_case" and "payload" in body:
                return jsonify({"error": "support_payload_read_only", "message": "Support request details and attachment metadata cannot be replaced."}), 400
            if body.get("version") is not None and body["version"] != record.version:
                return jsonify({"error": "version_conflict", "message": "The record changed; reload it before retrying.", "current_version": record.version}), 409
            validation_body = body
            if "payload" not in body:
                existing_payload = dict(record.payload or {})
                if domain == "fraud_investigation":
                    for field_name in {
                        "assigned_investigator_user_id",
                        "assigned_at",
                        "assigned_by",
                    }:
                        existing_payload.pop(field_name, None)
                validation_body = {**body, "payload": existing_payload}
            valid, message = _validate(domain, validation_body, creating=False)
            if message:
                return jsonify({"error": "validation_error", "message": message}), 400
            target_payload = valid["payload"] if "payload" in body else dict(record.payload or {})
            previous_status = record.status
            target_status = valid["status"] or record.status
            if domain == "scheduled_reconciliation" and target_status == "scheduled":
                cadence = target_payload.get("cadence")
                timezone_name = target_payload.get("timezone", "Africa/Nairobi")
                if cadence not in {"hourly", "daily", "weekly", "monthly"} or target_payload.get("enabled", True) is not True:
                    return jsonify({"error": "schedule_required", "message": "A scheduled reconciliation requires an enabled supported cadence."}), 400
                try:
                    ZoneInfo(timezone_name)
                except (ZoneInfoNotFoundError, TypeError, ValueError):
                    return jsonify({"error": "invalid_schedule_timezone", "message": "A scheduled reconciliation requires a valid IANA timezone."}), 400
            if domain == "report_definition" and target_status == "scheduled":
                schedule = target_payload.get("schedule")
                if not isinstance(schedule, dict) or schedule.get("cadence") not in {"hourly", "daily", "weekly", "monthly"} or schedule.get("enabled", True) is not True:
                    return jsonify({"error": "schedule_required", "message": "An enabled, valid report schedule is required before scheduling."}), 400
                try:
                    ZoneInfo(schedule.get("timezone", "Africa/Nairobi"))
                except (ZoneInfoNotFoundError, TypeError, ValueError):
                    return jsonify({"error": "invalid_schedule_timezone", "message": "A report schedule requires a valid IANA timezone."}), 400
            if valid["title"] is not None:
                record.title = valid["title"]
            if valid["description"] is not None:
                record.description = valid["description"]
            if "payload" in body:
                next_payload = dict(valid["payload"])
                if domain == "reconciliation_run":
                    worker_fields = {"execution_status", "progress", "started_at", "completed_at", "lease_expires_at", "failure_reason"}
                    previous_payload = dict(record.payload or {})
                    for field_name in worker_fields:
                        next_payload.pop(field_name, None)
                        if field_name in previous_payload:
                            next_payload[field_name] = previous_payload[field_name]
                if domain == "fraud_investigation":
                    previous_payload = dict(record.payload or {})
                    for field_name in {
                        "assigned_investigator_user_id",
                        "assigned_at",
                        "assigned_by",
                    }:
                        if field_name in previous_payload:
                            next_payload[field_name] = previous_payload[field_name]
                record.payload = next_payload
            if valid["status"] is not None and valid["status"] != record.status:
                allowed = ALLOWED_TRANSITIONS[domain].get(record.status, set())
                if valid["status"] not in allowed:
                    return jsonify({"error": "invalid_status_transition", "message": f"Cannot transition {domain} from {record.status} to {valid['status']}."}), 409
                if domain in {"settlement_review", "refund_reversal_request", "privacy_request", "manual_match_proposal"}:
                    current_user = get_current_user()
                    roles = {str(role).lower() for role in (getattr(current_user, "roles", []) or [])}
                    if not roles.intersection({"admin", "owner", "finance_manager", "compliance_officer", "security_admin"}):
                        return jsonify({"error": "review_permission_required", "message": "A privileged reviewer is required to change this request status."}), 403
                if domain == "manual_match_proposal":
                    transition_reason = body.get("transition_reason")
                    if not isinstance(transition_reason, str) or not 10 <= len(transition_reason.strip()) <= 1000:
                        return jsonify({
                            "error": "transition_reason_required",
                            "message": "A transition reason between 10 and 1000 characters is required.",
                        }), 400
                    if user_id == record.created_by:
                        return jsonify({
                            "error": "separation_of_duties_required",
                            "message": "The proposal creator cannot review their own manual match proposal.",
                        }), 403
                    if valid["status"] == "approved":
                        payload = dict(record.payload or {})
                        transaction = session.query(Transaction).filter(
                            Transaction.id == payload.get("transaction_id"),
                            Transaction.tenant_id == tenant_id,
                        ).with_for_update().one_or_none()
                        expected_entry = session.query(ExpectedLedgerEntry).join(
                            ImportJob,
                            (ImportJob.id == ExpectedLedgerEntry.import_id)
                            & (ImportJob.tenant_id == ExpectedLedgerEntry.tenant_id),
                        ).filter(
                            ExpectedLedgerEntry.id == payload.get("expected_ledger_entry_id"),
                            ExpectedLedgerEntry.tenant_id == tenant_id,
                            ImportJob.source == "expected_ledger",
                            ImportJob.status == "completed",
                        ).with_for_update().one_or_none()
                        if transaction is None or expected_entry is None:
                            return jsonify({
                                "error": "proposal_evidence_unavailable",
                                "message": "The transaction or completed ledger evidence is no longer available.",
                            }), 409
                        try:
                            amounts_match = Decimal(str(transaction.trans_amount)) == Decimal(str(expected_entry.expected_amount))
                        except (InvalidOperation, TypeError, ValueError):
                            amounts_match = False
                        transaction_time = _normalize_utc(transaction.created_at)
                        expected_time = _normalize_utc(expected_entry.expected_at)
                        if (
                            not amounts_match
                            or transaction.currency != expected_entry.currency
                            or payload.get("transaction_amount") != str(transaction.trans_amount)
                            or payload.get("expected_amount") != str(expected_entry.expected_amount)
                            or payload.get("transaction_currency") != transaction.currency
                            or payload.get("expected_currency") != expected_entry.currency
                            or payload.get("transaction_reference") != transaction.trans_id
                            or payload.get("expected_reference") != expected_entry.expected_reference
                            or payload.get("transaction_created_at") != transaction_time.isoformat()
                            or payload.get("expected_at") != expected_time.isoformat()
                        ):
                            return jsonify({
                                "error": "proposal_evidence_mismatch",
                                "message": "Approval requires exact amount and currency matches plus unchanged evidence.",
                            }), 409
                        existing_association = session.query(ManualMatchAssociation.id).filter(
                            ManualMatchAssociation.tenant_id == tenant_id,
                            or_(
                                ManualMatchAssociation.transaction_id == transaction.id,
                                ManualMatchAssociation.expected_ledger_entry_id == expected_entry.id,
                            ),
                        ).with_for_update().first()
                        if existing_association is not None:
                            return jsonify({
                                "error": "manual_match_association_conflict",
                                "message": "The transaction or expected-ledger entry is already associated with another manual match.",
                            }), 409
                        association = ManualMatchAssociation(
                            tenant_id=tenant_id,
                            proposal_id=record.id,
                            transaction_id=transaction.id,
                            expected_ledger_entry_id=expected_entry.id,
                            transaction_reference=transaction.trans_id,
                            expected_reference=expected_entry.expected_reference,
                            amount=str(transaction.trans_amount),
                            currency=transaction.currency,
                            created_by=record.created_by,
                            reviewed_by=user_id,
                            review_reason=transition_reason.strip(),
                        )
                        session.add(association)
                        session.flush()
                    record.payload = {
                        **(record.payload or {}),
                        "transition_reason": transition_reason.strip(),
                        "review_decision_at": datetime.now(timezone.utc).isoformat(),
                        "reviewed_by": user_id,
                        "review_decision": valid["status"],
                        **(
                            {
                                "manual_association": {
                                    "id": association.id,
                                    "transaction_id": association.transaction_id,
                                    "expected_ledger_entry_id": association.expected_ledger_entry_id,
                                    "transaction_reference": association.transaction_reference,
                                    "expected_reference": association.expected_reference,
                                    "amount": association.amount,
                                    "currency": association.currency,
                                    "created_at": association.created_at.isoformat(),
                                },
                            }
                            if valid["status"] == "approved"
                            else {}
                        ),
                    }
                if domain == "privacy_request" and valid["status"] == "completed":
                    return jsonify({"error": "separate_execution_required", "message": "A privacy request cannot be marked completed until an approved export/deletion execution workflow confirms completion."}), 409
                record.status = valid["status"]
            if domain in {"settlement_review", "refund_reversal_request", "privacy_request"} and record.status in {"approved", "rejected"}:
                # Review decisions are auditable metadata only; financial provider actions are never triggered.
                record.payload = {
                    **(record.payload or {}),
                    "review_decision_at": datetime.now(timezone.utc).isoformat(),
                    "reviewed_by": user_id,
                    "review_decision": record.status,
                }
            record.updated_by = user_id
            record.version += 1
            record.updated_at = datetime.now(timezone.utc)
            if (
                domain == "fraud_investigation"
                and valid["status"] is not None
                and valid["status"] != previous_status
            ):
                event_timestamp = _normalize_utc(record.updated_at)
                event_id = f"{record.id}:{record.version}"
                if record.status == "resolved":
                    _queue_investigation_catalog_email(
                        session,
                        record,
                        key="investigation_case_resolved",
                        event_id=event_id,
                        event_timestamp=event_timestamp,
                        details={
                            "case_id": record.id,
                            "resolution_timestamp": event_timestamp,
                            "resolution_category": "Not specified",
                            "final_case_status": record.status,
                            "authorized_resolution_summary": (
                                "The investigation was marked resolved. Sign in to review "
                                "the case record and any documented follow-up."
                            ),
                            "investigator": "Not assigned",
                            "follow_up_action_if_required": "No additional follow-up is recorded.",
                            "case_reference": record.id,
                        },
                    )
                else:
                    _queue_investigation_catalog_email(
                        session,
                        record,
                        key="investigation_case_updated",
                        event_id=event_id,
                        event_timestamp=event_timestamp,
                        details={
                            "case_id": record.id,
                            "previous_status": previous_status,
                            "new_status": record.status,
                            "update_timestamp": event_timestamp,
                            "update_category": "Status transition",
                            "public_authorized_summary": (
                                "The investigation status changed. Sign in to review "
                                "the latest case record."
                            ),
                            "assigned_investigator": "Not assigned",
                            "next_action": "Review the case in the PesaGuard dashboard.",
                            "secure_case_link": "https://app.pesaguard.co.ke/dashboard",
                        },
                    )
            _record_workflow_audit(
                session, tenant_id=tenant_id, user_id=user_id,
                action="configuration.updated", domain=domain, record_id=record.id,
                operation="updated", version=record.version,
                details=(
                    {
                        "review_decision": record.status,
                        **(
                            {"manual_association_id": record.payload["manual_association"]["id"]}
                            if record.status == "approved"
                            else {}
                        ),
                    }
                    if domain == "manual_match_proposal"
                    else None
                ),
            )
            session.commit()
            return jsonify({"item": _serialize(record)})
        except IntegrityError:
            session.rollback()
            if domain == "manual_match_proposal":
                return jsonify({
                    "error": "manual_match_association_conflict",
                    "message": "The transaction or expected-ledger entry was concurrently associated with another proposal.",
                }), 409
            return jsonify({"error": "workflow_update_failed", "message": "Workflow record could not be updated."}), 500
        except Exception:
            session.rollback()
            return jsonify({"error": "workflow_update_failed", "message": "Workflow record could not be updated."}), 500
        finally:
            session.close()

    @bp.get("/api/v1/approvals")
    @require_auth("read:discrepancies")
    def list_tenant_approval_reviews():
        tenant_id, _ = _tenant_user()
        if not tenant_id:
            return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
        try:
            page = int(request.args.get("page", "1"))
            per_page = int(request.args.get("per_page", "25"))
        except ValueError:
            return jsonify({"error": "invalid_pagination", "message": "page and per_page must be integers."}), 400
        if page < 1 or per_page < 1 or per_page > 100:
            return jsonify({"error": "invalid_pagination", "message": "page must be positive and per_page must be between 1 and 100."}), 400

        supported_statuses = {"open", "requested", "pending_review"}
        statuses = [
            item.strip()
            for item in request.args.get("status", "").split(",")
            if item.strip()
        ]
        if any(status not in supported_statuses for status in statuses):
            return jsonify({"error": "invalid_status", "message": "Unsupported approval queue status."}), 400
        search = request.args.get("q", "").strip()[:200]

        session = session_factory()
        try:
            query = session.query(TenantWorkflowRecord).filter(
                TenantWorkflowRecord.tenant_id == tenant_id,
                TenantWorkflowRecord.domain.in_({"settlement_review", "refund_reversal_request"}),
                TenantWorkflowRecord.status.in_(statuses or supported_statuses),
            )
            if search:
                query = query.filter(TenantWorkflowRecord.title.ilike(f"%{search}%"))
            total = query.count()
            records = (
                query.order_by(
                    TenantWorkflowRecord.created_at.desc(),
                    TenantWorkflowRecord.id.asc(),
                )
                .offset((page - 1) * per_page)
                .limit(per_page)
                .all()
            )
            return jsonify({
                "items": [{
                    "id": record.id,
                    "domain": record.domain,
                    "status": record.status,
                    "title": record.title,
                    "description": record.description,
                    "version": record.version,
                    "created_by": record.created_by,
                    "created_at": record.created_at.isoformat() if record.created_at else None,
                    "updated_at": record.updated_at.isoformat() if record.updated_at else None,
                } for record in records],
                "page": page,
                "per_page": per_page,
                "total": total,
            })
        finally:
            session.close()

    @bp.get("/api/v1/analytics/data-quality-trends")
    @require_auth("read:analytics")
    def data_quality_trends():
        tenant_id, _ = _tenant_user()
        if not tenant_id:
            return jsonify({
                "error": "tenant_context_required",
                "message": "Authenticated tenant context is required.",
            }), 403
        try:
            days = int(request.args.get("days", "30"))
        except ValueError:
            return jsonify({
                "error": "invalid_window",
                "message": "days must be one of 7, 30, or 90.",
            }), 400
        if days not in {7, 30, 90}:
            return jsonify({
                "error": "invalid_window",
                "message": "days must be one of 7, 30, or 90.",
            }), 400

        today = datetime.now(timezone.utc).date()
        start_day = today - timedelta(days=days - 1)
        window_start = datetime.combine(start_day, datetime.min.time(), tzinfo=timezone.utc)
        window_end = window_start + timedelta(days=days)
        session = session_factory()
        try:
            query_scope = (
                TenantWorkflowRecord.tenant_id == tenant_id,
                TenantWorkflowRecord.domain == "data_quality_finding",
            )
            status_rows = session.query(
                TenantWorkflowRecord.status,
                func.count(TenantWorkflowRecord.id),
            ).filter(*query_scope).group_by(TenantWorkflowRecord.status).all()
            status_counts = {
                status: 0
                for status in ("open", "triage", "in_progress", "resolved", "closed")
            }
            total_findings = 0
            for status, count in status_rows:
                total_findings += int(count or 0)
                if status in status_counts:
                    status_counts[status] = int(count or 0)

            created_day = func.date(TenantWorkflowRecord.created_at)
            if session.get_bind().dialect.name == "postgresql":
                created_day = func.date(func.timezone("UTC", TenantWorkflowRecord.created_at))
            daily_rows = session.query(
                created_day,
                func.count(TenantWorkflowRecord.id),
            ).filter(
                *query_scope,
                TenantWorkflowRecord.created_at >= window_start,
                TenantWorkflowRecord.created_at < window_end,
            ).group_by(created_day).all()
            daily_counts = {str(day): int(count or 0) for day, count in daily_rows}
            series = [
                {
                    "date": (start_day + timedelta(days=offset)).isoformat(),
                    "new_findings": daily_counts.get(
                        (start_day + timedelta(days=offset)).isoformat(),
                        0,
                    ),
                }
                for offset in range(days)
            ]
            return jsonify({
                "window_days": days,
                "window_start": window_start.isoformat(),
                "window_end": window_end.isoformat(),
                "total_findings": total_findings,
                "status_counts": status_counts,
                "series": series,
            })
        except SQLAlchemyError:
            current_app.logger.exception("Data-quality trend query failed")
            return jsonify({
                "error": "data_quality_trends_unavailable",
                "message": "Data-quality trends are temporarily unavailable.",
            }), 503
        finally:
            session.close()

    for slug, domain in DOMAIN_PATHS.items():
        endpoint = slug.replace("-", "_")
        read_permission = (
            "read:discrepancies" if domain == "manual_match_proposal"
            else "read:transactions" if domain == "reconciliation_run"
            else "read:settings" if domain in {"column_mapping", "validation_rule"}
            else "read:analytics" if domain in {"report_definition", "report_run"}
            else "read:settings" if domain in {"privacy_request", "support_case"}
            else "read:discrepancies"
        )
        write_permission = "write:discrepancies"
        if domain in {"privacy_request", "support_case", "report_definition", "report_run", "column_mapping", "validation_rule"}:
            write_permission = "write:settings"
        bp.add_url_rule(f"/api/v1/{slug}", endpoint=f"list_{endpoint}", view_func=require_auth(read_permission)(_make_list(domain, _list_domain)), methods=["GET"])
        bp.add_url_rule(f"/api/v1/{slug}", endpoint=f"create_{endpoint}", view_func=require_auth(write_permission)(_make_create(domain, _create_domain)), methods=["POST"])
        bp.add_url_rule(f"/api/v1/{slug}/<record_id>", endpoint=f"get_{endpoint}", view_func=require_auth(read_permission)(_make_get(domain, _get_domain_record, _serialize)), methods=["GET"])
        if domain != "support_case":
            bp.add_url_rule(f"/api/v1/{slug}/<record_id>", endpoint=f"update_{endpoint}", view_func=require_auth(write_permission)(_make_update(domain, _update_domain)), methods=["PATCH"])

    @bp.post("/api/v1/column-mappings/preview")
    @require_auth("read:settings")
    def preview_column_mapping():
        tenant_id, _ = _tenant_user()
        if not tenant_id:
            return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
        if getattr(get_current_user(), "organization_id_explicit", False):
            return jsonify({
                "error": "organization_scope_unsupported",
                "message": "Column mapping previews are tenant-scoped and cannot be safely narrowed to this organization.",
            }), 409
        max_preview_bytes = 20 * 1024
        if request.content_length is not None and request.content_length > max_preview_bytes:
            return jsonify({"error": "preview_too_large", "message": "Preview requests must be at most 20 KB."}), 413
        raw_body = request.stream.read(max_preview_bytes + 1)
        if len(raw_body) > max_preview_bytes:
            return jsonify({"error": "preview_too_large", "message": "Preview requests must be at most 20 KB."}), 413
        try:
            body = json.loads(raw_body)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return jsonify({"error": "invalid_json", "message": "A valid JSON object is required."}), 400
        if not isinstance(body, dict):
            return jsonify({"error": "invalid_json", "message": "A JSON object is required."}), 400
        if set(body) != {"mapping", "rows"}:
            return jsonify({"error": "validation_error", "message": "mapping and rows are required."}), 400
        valid_mapping, message = _validate(
            "column_mapping",
            {"title": "Preview", "payload": body.get("mapping")},
            creating=True,
        )
        if message:
            return jsonify({"error": "validation_error", "message": message}), 400
        rows = body.get("rows")
        if not isinstance(rows, list) or not 1 <= len(rows) <= 10:
            return jsonify({"error": "validation_error", "message": "rows must contain between 1 and 10 sample objects."}), 400

        mapping = valid_mapping["payload"]
        fields = mapping["fields"]
        preview = []
        for index, row in enumerate(rows, start=1):
            errors = []
            canonical = {
                "provider_transaction_id": None,
                "amount": None,
                "currency": None,
                "transaction_time": None,
            }
            if not isinstance(row, dict) or len(row) > 50:
                preview.append({
                    "row_number": index,
                    "valid": False,
                    "canonical": canonical,
                    "errors": ["row_must_be_object_with_at_most_50_columns"],
                })
                continue
            if any(
                not isinstance(key, str)
                or not key.strip()
                or len(key) > 128
                or not isinstance(value, str)
                or len(value) > 512
                for key, value in row.items()
            ):
                preview.append({
                    "row_number": index,
                    "valid": False,
                    "canonical": canonical,
                    "errors": ["sample_columns_must_be_strings_of_at_most_512_characters"],
                })
                continue

            reference = row.get(fields["provider_transaction_id"], "").strip()
            if not reference or len(reference) > 200:
                errors.append("invalid_provider_transaction_id")
            else:
                canonical["provider_transaction_id"] = reference

            amount_text = row.get(fields["amount"], "").strip()
            integer_text, separator, fraction_text = amount_text.partition(mapping["decimal_separator"])
            thousands_separator = mapping["thousands_separator"]
            if separator and mapping["decimal_separator"] in fraction_text:
                errors.append("invalid_amount")
            elif fraction_text and not fraction_text.isdigit():
                errors.append("invalid_amount")
            else:
                sign = integer_text[:1] if integer_text.startswith(("+", "-")) else ""
                unsigned_integer = integer_text[len(sign):]
                if thousands_separator and thousands_separator in unsigned_integer:
                    groups = unsigned_integer.split(thousands_separator)
                    grouped_valid = (
                        1 <= len(groups[0]) <= 3
                        and groups[0].isdigit()
                        and all(len(group) == 3 and group.isdigit() for group in groups[1:])
                    )
                    integer_valid = grouped_valid
                    normalized_integer = "".join(groups)
                else:
                    integer_valid = bool(re.fullmatch(r"\d+", unsigned_integer))
                    normalized_integer = unsigned_integer
                if (
                    not integer_valid
                    or (separator and not fraction_text)
                    or (not separator and mapping["decimal_separator"] in amount_text)
                ):
                    errors.append("invalid_amount")
                else:
                    normalized_amount = sign + normalized_integer
                    if separator:
                        normalized_amount += "." + fraction_text
                    try:
                        amount = Decimal(normalized_amount)
                        if not amount.is_finite():
                            raise InvalidOperation
                        canonical["amount"] = format(amount, "f")
                    except (InvalidOperation, ValueError):
                        errors.append("invalid_amount")

            currency = row.get(fields["currency"], "").strip()
            if not re.fullmatch(r"[A-Z]{3}", currency):
                errors.append("invalid_currency")
            else:
                canonical["currency"] = currency

            timestamp_text = row.get(fields["transaction_time"], "").strip()
            try:
                if mapping["timestamp_format"] == "iso8601":
                    parsed_timestamp = datetime.fromisoformat(timestamp_text.replace("Z", "+00:00"))
                else:
                    date_format = {
                        "dd/MM/yyyy": "%d/%m/%Y",
                        "MM/dd/yyyy": "%m/%d/%Y",
                        "yyyy-MM-dd": "%Y-%m-%d",
                    }[mapping["timestamp_format"]]
                    parsed_timestamp = datetime.strptime(timestamp_text, date_format)
                if parsed_timestamp.tzinfo is None:
                    parsed_timestamp = parsed_timestamp.replace(tzinfo=timezone.utc)
                canonical["transaction_time"] = parsed_timestamp.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
            except (ValueError, OverflowError):
                errors.append("invalid_transaction_time")

            preview.append({
                "row_number": index,
                "valid": not errors,
                "canonical": canonical,
                "errors": errors,
            })
        return jsonify({
            "preview_only": True,
            "rows": preview,
            "valid_count": sum(1 for item in preview if item["valid"]),
            "invalid_count": sum(1 for item in preview if not item["valid"]),
        })

    @bp.post("/api/v1/validation-rules/preview")
    @require_auth("read:settings")
    def preview_validation_rule():
        tenant_id, _ = _tenant_user()
        if not tenant_id:
            return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
        if getattr(get_current_user(), "organization_id_explicit", False):
            return jsonify({
                "error": "organization_scope_unsupported",
                "message": "Validation rule previews are tenant-scoped and cannot be safely narrowed to this organization.",
            }), 409
        max_preview_bytes = 20 * 1024
        if request.content_length is not None and request.content_length > max_preview_bytes:
            return jsonify({"error": "preview_too_large", "message": "Preview requests must be at most 20 KB."}), 413
        raw_body = request.stream.read(max_preview_bytes + 1)
        if len(raw_body) > max_preview_bytes:
            return jsonify({"error": "preview_too_large", "message": "Preview requests must be at most 20 KB."}), 413
        try:
            body = json.loads(raw_body)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return jsonify({"error": "invalid_json", "message": "A valid JSON object is required."}), 400
        if not isinstance(body, dict) or set(body) != {"rule", "sample_values"}:
            return jsonify({"error": "validation_error", "message": "rule and sample_values are required."}), 400
        valid_rule, message = _validate(
            "validation_rule",
            {"title": "Preview", "payload": body.get("rule")},
            creating=True,
        )
        if message:
            return jsonify({"error": "validation_error", "message": message}), 400
        sample_values = body.get("sample_values")
        if (
            not isinstance(sample_values, list)
            or not 1 <= len(sample_values) <= 10
            or any(not isinstance(value, str) or len(value) > 512 for value in sample_values)
        ):
            return jsonify({
                "error": "validation_error",
                "message": "sample_values must contain between 1 and 10 strings of at most 512 characters.",
            }), 400

        rule = valid_rule["payload"]
        rows = []
        for index, value in enumerate(sample_values, start=1):
            matches = validation_rule_matches(rule["condition"], value)
            rows.append({
                "row_number": index,
                "valid": matches,
                "severity": rule["severity"],
                "issue_code": None if matches else "rule_condition_failed",
            })
        valid_count = sum(1 for row in rows if row["valid"])
        return jsonify({
            "preview_only": True,
            "rows": rows,
            "valid_count": valid_count,
            "invalid_count": len(rows) - valid_count,
        })

    @bp.post("/api/v1/privacy-requests/<record_id>/execute")
    @require_auth("write:settings")
    def execute_privacy_deletion(record_id):
        tenant_id, user_id = _tenant_user()
        if not tenant_id:
            return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
        body, error = _json_object()
        if error:
            return error
        authorization_reference = body.get("authorization_reference")
        if not isinstance(authorization_reference, str) or not authorization_reference.strip() or len(authorization_reference.strip()) > 255:
            return jsonify({"error": "authorization_reference_required", "message": "A reviewed authorization reference is required."}), 400
        result, error = _get_domain_record("privacy_request", record_id)
        if error:
            return error
        session, record = result
        try:
            principal = get_current_user()
            roles = {str(role).lower() for role in (getattr(principal, "roles", []) or [])}
            if not roles.intersection({"admin", "owner", "compliance_officer", "security_admin"}):
                return jsonify({"error": "privacy_execution_permission_required", "message": "A privileged compliance/security reviewer is required."}), 403
            payload = dict(record.payload or {})
            if payload.get("request_type") != "deletion":
                return jsonify({"error": "unsupported_privacy_execution", "message": "This execution endpoint currently supports approved transaction-deletion requests only."}), 409
            if record.status != "approved":
                return jsonify({"error": "privacy_request_not_approved", "message": "The privacy request must be approved before execution."}), 409
            if not payload.get("reviewed_by") or payload.get("reviewed_by") == record.created_by or user_id == record.created_by:
                return jsonify({"error": "separation_of_duties_required", "message": "A different privileged reviewer must approve and execute the request."}), 403
            transaction_id = payload.get("transaction_id")
            reason = payload.get("reason")
            if not isinstance(transaction_id, str) or not transaction_id.strip():
                return jsonify({"error": "transaction_id_required", "message": "The approved request has no valid transaction_id."}), 400

            deletion_request_id = payload.get("deletion_request_id")
            deletion_request = None
            if deletion_request_id:
                deletion_request = session.query(DeletionRequest).filter_by(
                    id=deletion_request_id, tenant_id=tenant_id, transaction_id=transaction_id
                ).with_for_update().first()
                if deletion_request is None:
                    return jsonify({"error": "deletion_execution_record_missing", "message": "The linked deletion execution record was not found."}), 409
                if deletion_request.status in {"deleted", "anonymized"}:
                    payload.update({
                        "execution_status": "completed",
                        "execution_decision": deletion_request.decision,
                        "execution_completed_at": deletion_request.completed_at.isoformat() if deletion_request.completed_at else datetime.now(timezone.utc).isoformat(),
                    })
                    record.payload = payload
                    record.status = "completed"
                    record.updated_by = user_id
                    record.updated_at = datetime.now(timezone.utc)
                    record.version += 1
                    _record_workflow_audit(
                        session, tenant_id=tenant_id, user_id=user_id,
                        action="configuration.updated", domain="privacy_request", record_id=record.id,
                        operation="privacy_execution_reconciled", version=record.version,
                    )
                    session.commit()
                    return jsonify({"item": _serialize(record), "execution": {"status": deletion_request.status, "decision": deletion_request.decision}}), 200
                if deletion_request.status != "pending":
                    return jsonify({"error": "deletion_execution_not_pending", "message": "The linked deletion execution is not pending."}), 409
            else:
                deletion_request = DeletionRequest(
                    id=f"del_{uuid.uuid4().hex}",
                    tenant_id=tenant_id,
                    transaction_id=transaction_id,
                    requested_by=record.created_by,
                    reason=reason.strip()[:1000],
                    status="pending",
                )
                session.add(deletion_request)
                session.flush()
                payload["deletion_request_id"] = deletion_request.id
                payload["execution_status"] = "running"
                payload["execution_started_at"] = datetime.now(timezone.utc).isoformat()
                record.payload = payload
                record.updated_by = user_id
                record.updated_at = datetime.now(timezone.utc)
                record.version += 1
                _record_workflow_audit(
                    session, tenant_id=tenant_id, user_id=user_id,
                    action="configuration.updated", domain="privacy_request", record_id=record.id,
                    operation="privacy_execution_started", version=record.version,
                )
                session.commit()

            deletion_workflow = DeletionWorkflow()
            deletion_request = deletion_workflow.execute(
                session,
                deletion_request.id,
                authorize=lambda item: (
                    item.tenant_id == tenant_id
                    and item.transaction_id == transaction_id
                    and item.requested_by == record.created_by
                    and payload.get("reviewed_by") != item.requested_by
                    and user_id != item.requested_by
                    and bool(roles.intersection({"admin", "owner", "compliance_officer", "security_admin"}))
                ),
                authorization_reference=authorization_reference.strip(),
            )
            session.refresh(record)
            payload = dict(record.payload or {})
            payload.update({
                "execution_status": "completed" if deletion_request.status in {"deleted", "anonymized"} else "failed",
                "execution_decision": deletion_request.decision,
                "execution_completed_at": deletion_request.completed_at.isoformat() if deletion_request.completed_at else datetime.now(timezone.utc).isoformat(),
                "dependency_report": dict(deletion_request.dependency_report or {}),
            })
            record.payload = payload
            record.status = "completed" if deletion_request.status in {"deleted", "anonymized"} else "failed"
            record.updated_by = user_id
            record.updated_at = datetime.now(timezone.utc)
            record.version += 1
            _record_workflow_audit(
                session, tenant_id=tenant_id, user_id=user_id,
                action="configuration.updated", domain="privacy_request", record_id=record.id,
                operation="privacy_execution_completed", version=record.version,
            )
            session.commit()
            return jsonify({"item": _serialize(record), "execution": {
                "status": deletion_request.status,
                "decision": deletion_request.decision,
                "dependency_report": dict(deletion_request.dependency_report or {}),
            }}), 200
        except DeletionWorkflowError as exc:
            session.rollback()
            return jsonify({"error": "privacy_execution_failed", "message": str(exc)}), 409
        except Exception:
            session.rollback()
            return jsonify({"error": "privacy_execution_failed", "message": "The privacy request could not be executed safely."}), 500
        finally:
            session.close()

    # Matching-rule deletion is a soft-disable to preserve auditability of prior runs.
    @bp.delete("/api/v1/matching-rules/<record_id>")
    @require_auth("write:discrepancies")
    def disable_matching_rule(record_id):
        tenant_id, user_id = _tenant_user()
        if not tenant_id:
            return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
        result, error = _get_domain_record("matching_rule", record_id)
        if error:
            return error
        session, record = result
        try:
            if record.status == "disabled":
                return jsonify({"item": _serialize(record), "already_disabled": True})
            record.status = "disabled"
            record.updated_by = user_id
            record.updated_at = datetime.now(timezone.utc)
            record.version += 1
            _record_workflow_audit(
                session, tenant_id=tenant_id, user_id=user_id,
                action="configuration.updated", domain="matching_rule", record_id=record.id,
                operation="soft_disabled", version=record.version,
            )
            session.commit()
            return jsonify({"item": _serialize(record), "disabled": True})
        except Exception:
            session.rollback()
            return jsonify({"error": "matching_rule_disable_failed", "message": "Matching rule could not be disabled."}), 500
        finally:
            session.close()

    # Evidence is append-only metadata attached to a tenant-scoped investigation.
    @bp.post("/api/v1/fraud-investigations/<record_id>/evidence")
    @require_auth("write:discrepancies")
    def append_investigation_evidence(record_id):
        tenant_id, user_id = _tenant_user()
        if not tenant_id:
            return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
        body, error = _json_object()
        if error:
            return error
        evidence = body.get("evidence")
        if not isinstance(evidence, dict):
            return jsonify({"error": "validation_error", "message": "evidence must be a JSON object."}), 400
        if not isinstance(evidence.get("type"), str) or not evidence["type"].strip():
            return jsonify({"error": "validation_error", "message": "evidence.type is required."}), 400
        if _contains_sensitive_evidence(evidence):
            return jsonify({"error": "sensitive_evidence_rejected", "message": "Raw payment payloads and sensitive credentials cannot be attached."}), 400
        result, error = _get_domain_record("fraud_investigation", record_id)
        if error:
            return error
        session, record = result
        try:
            payload = dict(record.payload or {})
            evidence_items = list(payload.get("evidence") or [])
            if len(evidence_items) >= 100:
                return jsonify({"error": "evidence_limit_reached", "message": "A case can contain at most 100 evidence items."}), 409
            evidence_items.append({
                **evidence,
                "evidence_id": "ev_" + __import__("uuid").uuid4().hex,
                "added_by": user_id,
                "added_at": datetime.now(timezone.utc).isoformat(),
            })
            payload["evidence"] = evidence_items
            record.payload = payload
            record.updated_by = user_id
            record.updated_at = datetime.now(timezone.utc)
            record.version += 1
            _record_workflow_audit(
                session, tenant_id=tenant_id, user_id=user_id,
                action="configuration.updated", domain="fraud_investigation", record_id=record.id,
                operation="evidence_appended", version=record.version,
            )
            session.commit()
            return jsonify({"item": _serialize(record)}), 201
        except Exception:
            session.rollback()
            return jsonify({"error": "evidence_persistence_failed", "message": "Evidence could not be attached."}), 500
        finally:
            session.close()

    @bp.post("/api/v1/fraud-investigations/<record_id>/assignment")
    @require_auth("write:discrepancies")
    def assign_investigation(record_id):
        tenant_id, user_id = _tenant_user()
        if not tenant_id:
            return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
        body, error = _json_object()
        if error:
            return error
        investigator_user_id = body.get("investigator_user_id")
        version = body.get("version")
        if (
            set(body) != {"investigator_user_id", "version"}
            or not isinstance(investigator_user_id, str)
            or not investigator_user_id.strip()
            or len(investigator_user_id.strip()) > 128
            or not isinstance(version, int)
            or isinstance(version, bool)
        ):
            return jsonify({
                "error": "invalid_assignment",
                "message": "A verified investigator_user_id and current integer version are required.",
            }), 400
        investigator_user_id = investigator_user_id.strip()
        result, error = _get_domain_record("fraud_investigation", record_id, for_update=True)
        if error:
            return error
        session, record = result
        try:
            if version != record.version:
                return jsonify({
                    "error": "version_conflict",
                    "message": "The investigation changed; reload it before retrying.",
                    "current_version": record.version,
                }), 409
            investigator = session.query(UserAccount).filter_by(
                id=investigator_user_id,
                tenant_id=tenant_id,
                status="active",
            ).one_or_none()
            if investigator is None or not _is_verified_investigation_account(investigator, tenant_id):
                return jsonify({
                    "error": "investigator_not_found",
                    "message": "An active, verified investigator in this tenant was not found.",
                }), 404

            payload = dict(record.payload or {})
            previous_user_id = payload.get("assigned_investigator_user_id")
            if previous_user_id == investigator.id:
                return jsonify({"item": _serialize(record), "already_assigned": True}), 200
            previous_assignee = None
            if isinstance(previous_user_id, str) and previous_user_id:
                previous_assignee = session.query(UserAccount).filter_by(
                    id=previous_user_id,
                    tenant_id=tenant_id,
                    status="active",
                ).one_or_none()
                if (
                    previous_assignee is None
                    or not _is_verified_investigation_account(previous_assignee, tenant_id)
                ):
                    previous_assignee = None

            actor = session.query(UserAccount).filter_by(
                id=user_id,
                tenant_id=tenant_id,
            ).one_or_none()
            assigned_by = (
                actor.username.strip()
                if actor is not None and isinstance(actor.username, str) and actor.username.strip()
                else "Authorized PesaGuard user"
            )
            now = datetime.now(timezone.utc)
            payload.update({
                "assigned_investigator_user_id": investigator.id,
                "assigned_at": now.isoformat(),
                "assigned_by": user_id,
            })
            record.payload = payload
            record.updated_by = user_id
            record.updated_at = now
            record.version += 1
            is_reassignment = isinstance(previous_user_id, str) and bool(previous_user_id)
            _record_workflow_audit(
                session,
                tenant_id=tenant_id,
                user_id=user_id,
                action="configuration.updated",
                domain="fraud_investigation",
                record_id=record.id,
                operation="investigator_reassigned" if is_reassignment else "investigator_assigned",
                version=record.version,
                details={
                    "assigned_investigator_user_id": investigator.id,
                    **({"previous_investigator_user_id": previous_user_id} if is_reassignment else {}),
                },
            )
            event_timestamp = _normalize_utc(now)
            event_id = f"{record.id}:{record.version}"
            if is_reassignment:
                recipients = [investigator]
                if previous_assignee is not None:
                    recipients.append(previous_assignee)
                _queue_investigation_catalog_email(
                    session,
                    record,
                    key="investigation_case_reassigned",
                    event_id=event_id,
                    event_timestamp=event_timestamp,
                    recipient_accounts=recipients,
                    details={
                        "case_id": record.id,
                        "previous_assignee": previous_assignee.username if previous_assignee else "Former assignee",
                        "new_assignee": investigator.username,
                        "reassignment_timestamp": event_timestamp,
                        "current_case_status": record.status,
                        "next_action": "Review the case in the PesaGuard dashboard.",
                        "investigation_link": "https://app.pesaguard.co.ke/dashboard",
                    },
                )
            else:
                _queue_investigation_catalog_email(
                    session,
                    record,
                    key="investigation_case_assigned",
                    event_id=event_id,
                    event_timestamp=event_timestamp,
                    recipient_accounts=[investigator],
                    details={
                        "case_id": record.id,
                        "investigator_name": investigator.username,
                        "risk_category": "Unspecified",
                        "priority": "Unspecified",
                        "assignment_timestamp": event_timestamp,
                        "assigned_by": assigned_by,
                        "required_next_action": "Review the case in the PesaGuard dashboard.",
                        "investigation_link": "https://app.pesaguard.co.ke/dashboard",
                    },
                )
            session.commit()
            return jsonify({"item": _serialize(record)}), 200
        except Exception as error:
            session.rollback()
            current_app.logger.error(
                "Investigation assignment failed (record_id=%s error_type=%s).",
                record_id,
                type(error).__name__,
            )
            return jsonify({
                "error": "investigation_assignment_failed",
                "message": "The investigation assignment could not be saved.",
            }), 500
        finally:
            session.close()

    def support_attachment_key(tenant_id: str, record_id: str, attachment_id: str) -> str:
        safe_tenant = re.sub(r"[^A-Za-z0-9._-]", "_", tenant_id)
        return f"support-case-attachments/{safe_tenant}/{record_id}/{attachment_id}"

    @bp.patch("/api/v1/support-cases/<record_id>")
    @require_auth("write:settings")
    def update_support_case_draft(record_id: str):
        tenant_id, user_id = _tenant_user()
        if not tenant_id:
            return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
        body, error = _json_object()
        if error:
            return error
        if set(body) - {"title", "description", "category", "request_type", "version"}:
            return jsonify({"error": "unsupported_field", "message": "Only draft request details can be changed."}), 400
        if not {"title", "description", "category", "request_type"}.issubset(body):
            return jsonify({"error": "validation_error", "message": "Title, description, category, and request type are required."}), 400
        validation, message = _validate("support_case", {
            "title": body.get("title"),
            "description": body.get("description"),
            "payload": {
                "category": body.get("category"),
                "request_type": body.get("request_type"),
            },
        })
        if message:
            return jsonify({"error": "validation_error", "message": message}), 400
        with session_factory() as session:
            record = session.query(TenantWorkflowRecord).filter_by(
                id=record_id, tenant_id=tenant_id, domain="support_case",
                created_by=user_id,
            ).with_for_update().one_or_none()
            if record is None:
                return jsonify({"error": "not_found", "message": "Support request was not found."}), 404
            if record.status != "draft":
                return jsonify({"error": "request_already_submitted", "message": "Only draft requests can be changed."}), 409
            if body.get("version") is not None and body["version"] != record.version:
                return jsonify({"error": "version_conflict", "message": "The draft changed; reload it before retrying.", "current_version": record.version}), 409
            record.title = validation["title"]
            record.description = validation["description"].strip()
            payload = dict(record.payload or {})
            payload.update(validation["payload"])
            record.payload = payload
            record.updated_by = user_id
            record.updated_at = datetime.now(timezone.utc)
            record.version += 1
            _record_workflow_audit(
                session, tenant_id=tenant_id, user_id=user_id,
                action="configuration.updated", domain="support_case", record_id=record.id,
                operation="draft_updated", version=record.version,
            )
            try:
                session.commit()
            except Exception as error:
                session.rollback()
                current_app.logger.error(
                    "Support request draft could not be updated (record_id=%s error_type=%s).",
                    record_id,
                    type(error).__name__,
                )
                return jsonify({"error": "support_request_update_failed", "message": "The draft request could not be updated."}), 500
            return jsonify({"item": _serialize(record)})

    def authorized_platform_admin():
        user = get_current_user()
        return bool(
            user
            and getattr(user, "principal_type", "user") == "user"
            and "platform-admin" in set(getattr(user, "roles", []) or [])
            and "manage:all_tenants" in set(getattr(user, "permissions", []) or [])
        )

    @bp.get("/api/v1/admin/support-cases/<record_id>/attachments/<attachment_id>")
    @require_auth("manage:all_tenants")
    def download_admin_support_case_attachment(record_id: str, attachment_id: str):
        if not authorized_platform_admin():
            return jsonify({"error": "forbidden", "message": "Access is not permitted."}), 403
        with session_factory() as session:
            record = session.query(TenantWorkflowRecord).filter_by(
                id=record_id, domain="support_case",
            ).one_or_none()
            if record is None or record.status == "draft":
                return jsonify({"error": "not_found", "message": "Support request was not found."}), 404
            attachment = next(
                (item for item in (record.payload or {}).get("attachments", []) if item.get("id") == attachment_id),
                None,
            )
            if attachment is None:
                return jsonify({"error": "not_found", "message": "Document was not found."}), 404
            object_key = support_attachment_key(record.tenant_id, record_id, attachment_id)
            filename = secure_filename(attachment["file_name"]) or "support-document"
            content_type = attachment["content_type"]
        try:
            stream = R2ObjectStore().open_stream(object_key)
        except (R2ConfigurationError, R2StorageError) as error:
            current_app.logger.error(
                "Support request attachment retrieval failed (record_id=%s error_type=%s).",
                record_id,
                type(error).__name__,
            )
            return jsonify({"error": "attachment_unavailable", "message": "This document is temporarily unavailable."}), 503
        return Response(
            stream,
            mimetype=content_type,
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "Cache-Control": "private, no-store",
                "X-Content-Type-Options": "nosniff",
            },
        )

    @bp.post("/api/v1/support-cases/<record_id>/attachments")
    @require_auth("write:settings")
    def upload_support_case_attachment(record_id: str):
        tenant_id, user_id = _tenant_user()
        if not tenant_id:
            return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
        if request.content_length is None or request.content_length > SUPPORT_ATTACHMENT_MAX_BYTES + 65536:
            return jsonify({"error": "attachment_too_large", "message": "Each attachment must be 10 MB or smaller."}), 413
        uploaded = request.files.get("file")
        try:
            upload_id = str(uuid.UUID(request.form.get("upload_id", "")))
        except (ValueError, AttributeError):
            return jsonify({"error": "invalid_upload_id", "message": "Refresh the page and try again."}), 400
        if uploaded is None or not uploaded.filename:
            return jsonify({"error": "file_required", "message": "Choose a document to attach."}), 400
        filename = secure_filename(os.path.basename(uploaded.filename))[:180]
        extension = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
        expected = SUPPORT_ATTACHMENT_TYPES.get(extension)
        if not filename or expected is None:
            return jsonify({"error": "unsupported_file_type", "message": "Attach a PDF, JPEG, or PNG document."}), 400
        try:
            uploaded.stream.seek(0, os.SEEK_END)
            size = uploaded.stream.tell()
            uploaded.stream.seek(0)
        except (AttributeError, OSError):
            return jsonify({"error": "invalid_file", "message": "This document could not be read."}), 400
        if size <= 0 or size > SUPPORT_ATTACHMENT_MAX_BYTES:
            return jsonify({"error": "attachment_too_large", "message": "Each attachment must be between 1 byte and 10 MB."}), 413
        signature = uploaded.stream.read(len(expected[1]))
        uploaded.stream.seek(0)
        if uploaded.mimetype != expected[0] or not signature.startswith(expected[1]):
            return jsonify({"error": "invalid_file_type", "message": "The document content does not match its file type."}), 400

        with session_factory() as session:
            record = session.query(TenantWorkflowRecord).filter_by(
                id=record_id, tenant_id=tenant_id, domain="support_case",
                created_by=user_id,
            ).one_or_none()
            if record is None:
                return jsonify({"error": "not_found", "message": "Support request was not found."}), 404
            payload = dict(record.payload or {})
            attachments = list(payload.get("attachments") or [])
            existing = next((item for item in attachments if item.get("upload_id") == upload_id), None)
            if existing is not None:
                if existing.get("file_name") != filename or existing.get("size_bytes") != size:
                    return jsonify({"error": "upload_id_conflict", "message": "Choose the file again before retrying."}), 409
                return jsonify({"item": _serialize(record), "attachment": existing}), 200
            if record.status != "draft":
                return jsonify({"error": "request_already_submitted", "message": "Documents can only be attached to a draft request."}), 409
            if len(attachments) >= SUPPORT_ATTACHMENT_LIMIT:
                return jsonify({"error": "attachment_limit_reached", "message": "A request can include at most five documents."}), 409

        object_key = support_attachment_key(tenant_id, record_id, upload_id)
        try:
            R2ObjectStore().put_stream(object_key, uploaded.stream, expected[0])
        except (R2ConfigurationError, R2StorageError) as error:
            current_app.logger.error(
                "Support request attachment storage failed (record_id=%s error_type=%s).",
                record_id,
                type(error).__name__,
            )
            return jsonify({"error": "attachment_storage_unavailable", "message": "Document storage is temporarily unavailable. Try again shortly."}), 503

        with session_factory() as session:
            record = session.query(TenantWorkflowRecord).filter_by(
                id=record_id, tenant_id=tenant_id, domain="support_case",
                created_by=user_id,
            ).with_for_update().one_or_none()
            if record is None or record.status != "draft":
                try:
                    R2ObjectStore().delete(object_key)
                except (R2ConfigurationError, R2StorageError) as error:
                    current_app.logger.error(
                        "Unattached support document cleanup failed (record_id=%s error_type=%s).",
                        record_id,
                        type(error).__name__,
                    )
                return jsonify({"error": "request_unavailable", "message": "The draft request is no longer available."}), 409
            payload = dict(record.payload or {})
            attachments = list(payload.get("attachments") or [])
            if len(attachments) >= SUPPORT_ATTACHMENT_LIMIT:
                try:
                    R2ObjectStore().delete(object_key)
                except (R2ConfigurationError, R2StorageError) as error:
                    current_app.logger.error(
                        "Unattached support document cleanup failed (record_id=%s error_type=%s).",
                        record_id,
                        type(error).__name__,
                    )
                return jsonify({"error": "attachment_limit_reached", "message": "A request can include at most five documents."}), 409
            attachment = {
                "id": upload_id,
                "upload_id": upload_id,
                "file_name": filename,
                "content_type": expected[0],
                "size_bytes": size,
                "uploaded_at": datetime.now(timezone.utc).isoformat(),
            }
            attachments.append(attachment)
            payload["attachments"] = attachments
            record.payload = payload
            record.updated_by = user_id
            record.updated_at = datetime.now(timezone.utc)
            record.version += 1
            _record_workflow_audit(
                session, tenant_id=tenant_id, user_id=user_id,
                action="configuration.updated", domain="support_case", record_id=record.id,
                operation="attachment_added", version=record.version,
            )
            try:
                session.commit()
            except Exception as error:
                session.rollback()
                try:
                    R2ObjectStore().delete(object_key)
                except (R2ConfigurationError, R2StorageError) as cleanup_error:
                    current_app.logger.error(
                        "Unattached support document cleanup failed (record_id=%s error_type=%s).",
                        record_id,
                        type(cleanup_error).__name__,
                    )
                current_app.logger.error(
                    "Support request attachment metadata could not be saved (record_id=%s error_type=%s).",
                    record_id,
                    type(error).__name__,
                )
                return jsonify({"error": "attachment_persistence_failed", "message": "The document could not be attached. Try again."}), 500
            return jsonify({"item": _serialize(record), "attachment": attachment}), 201

    @bp.get("/api/v1/support-cases/<record_id>/attachments/<attachment_id>")
    @require_auth("read:settings")
    def download_support_case_attachment(record_id: str, attachment_id: str):
        tenant_id, user_id = _tenant_user()
        if not tenant_id:
            return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
        with session_factory() as session:
            record = session.query(TenantWorkflowRecord).filter_by(
                id=record_id, tenant_id=tenant_id, domain="support_case",
                created_by=user_id,
            ).one_or_none()
            if record is None:
                return jsonify({"error": "not_found", "message": "Support request was not found."}), 404
            attachment = next(
                (item for item in (record.payload or {}).get("attachments", []) if item.get("id") == attachment_id),
                None,
            )
            if attachment is None:
                return jsonify({"error": "not_found", "message": "Document was not found."}), 404
            object_key = support_attachment_key(tenant_id, record_id, attachment_id)
            filename = secure_filename(attachment["file_name"]) or "support-document"
            content_type = attachment["content_type"]
        try:
            stream = R2ObjectStore().open_stream(object_key)
        except (R2ConfigurationError, R2StorageError) as error:
            current_app.logger.error(
                "Support request attachment retrieval failed (record_id=%s error_type=%s).",
                record_id,
                type(error).__name__,
            )
            return jsonify({"error": "attachment_unavailable", "message": "This document is temporarily unavailable."}), 503
        return Response(
            stream,
            mimetype=content_type,
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "Cache-Control": "private, no-store",
                "X-Content-Type-Options": "nosniff",
            },
        )

    @bp.post("/api/v1/support-cases/<record_id>/submit")
    @require_auth("write:settings")
    def submit_support_case(record_id: str):
        tenant_id, user_id = _tenant_user()
        if not tenant_id:
            return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
        from pesaguard.modules.support.public_contact import configured_contact_recipient

        with session_factory() as session:
            record = session.query(TenantWorkflowRecord).filter_by(
                id=record_id, tenant_id=tenant_id, domain="support_case",
                created_by=user_id,
            ).with_for_update().one_or_none()
            if record is None:
                return jsonify({"error": "not_found", "message": "Support request was not found."}), 404
            if record.status != "draft":
                if record.status == "open":
                    return jsonify({"item": _serialize(record), "idempotent_replay": True}), 200
                return jsonify({"error": "request_already_submitted", "message": "This support request is no longer a draft."}), 409
            recipient = configured_contact_recipient("support")
            if not recipient:
                return jsonify({"error": "support_notification_unavailable", "message": "Support request delivery is temporarily unavailable. Please try again later."}), 503
            payload = dict(record.payload or {})
            now = datetime.now(timezone.utc)
            reference = f"PG-SUP-{now:%Y}-{uuid.uuid4().hex[:10].upper()}"
            subject = f"New PesaGuard support request: {reference}"
            text = (
                "A new support request is ready in the PesaGuard support queue.\n\n"
                f"Reference: {reference}\n"
                f"Category: {payload['category']}\n"
                f"Request type: {payload['request_type']}\n"
                f"Title: {record.title}\n"
            )
            markup = (
                "<h2>New PesaGuard support request</h2>"
                f"<p><strong>Reference:</strong> {html.escape(reference)}</p>"
                f"<p><strong>Category:</strong> {html.escape(payload['category'])}</p>"
                f"<p><strong>Request type:</strong> {html.escape(payload['request_type'])}</p>"
                f"<p><strong>Title:</strong> {html.escape(record.title)}</p>"
                "<p>Open the authenticated PesaGuard support request queue to review the request.</p>"
            )
            try:
                support_context = _verified_support_requester(session, record)
                if support_context is not None:
                    requester, organization = support_context
                    from communications.email_catalog import (
                        queue_catalog_email_for_account,
                    )

                    queue_catalog_email_for_account(
                        session,
                        key="support_request_received",
                        tenant_id=tenant_id,
                        account=requester,
                        event_id=record.id,
                        event_timestamp=now,
                        idempotency_key=(
                            f"email-catalog:support-request-received:{record.id}"
                        ),
                        details={
                            "organization_name": organization.name,
                            "ticket_id": reference,
                            "support_category": payload["category"],
                            "subject": record.title,
                            "submitted_description_summary": (
                                "Your request was recorded. Sign in to view the details "
                                "in your support request."
                            ),
                            "current_ticket_status": "Open",
                        },
                    )
                provider = build_default_provider_for_channel(CommunicationChannel.EMAIL)
                EmailService(session, provider=provider).enqueue(NotificationRequest(
                    tenant_id="pesaguard-platform-support",
                    recipient=recipient,
                    message=text,
                    channel=CommunicationChannel.EMAIL,
                    priority=CommunicationPriority.HIGH,
                    idempotency_key=f"support-case-submission:{record.id}",
                    correlation_id=record.id,
                    variables={
                        "subject": subject,
                        "html": markup,
                        "reply_to": "support@pesaguard.co.ke",
                        "purpose": "tenant_support_case",
                        "support_case_id": record.id,
                    },
                ))
            except Exception as error:
                session.rollback()
                current_app.logger.error(
                    "Support request notification could not be queued "
                    "(record_id=%s error_type=%s).",
                    record.id,
                    type(error).__name__,
                )
                return jsonify({"error": "support_notification_unavailable", "message": "Support request delivery is temporarily unavailable. Please try again later."}), 503
            payload["request_reference"] = reference
            payload["submitted_at"] = now.isoformat()
            record.payload = payload
            record.status = "open"
            record.updated_by = user_id
            record.updated_at = now
            record.version += 1
            _record_workflow_audit(
                session, tenant_id=tenant_id, user_id=user_id,
                action="configuration.updated", domain="support_case", record_id=record.id,
                operation="submitted", version=record.version,
            )
            try:
                session.commit()
            except Exception as error:
                session.rollback()
                current_app.logger.error(
                    "Support request submission could not be committed (record_id=%s error_type=%s).",
                    record_id,
                    type(error).__name__,
                )
                return jsonify({"error": "support_request_submission_failed", "message": "The support request could not be submitted. Please try again."}), 500
            return jsonify({"item": _serialize(record), "idempotent_replay": False}), 201

    @bp.get("/api/v1/admin/support-cases")
    @require_auth("manage:all_tenants")
    def list_admin_support_cases():
        user = get_current_user()
        if not (
            user
            and getattr(user, "principal_type", "user") == "user"
            and "platform-admin" in set(getattr(user, "roles", []) or [])
            and "manage:all_tenants" in set(getattr(user, "permissions", []) or [])
        ):
            return jsonify({"error": "forbidden", "message": "Access is not permitted."}), 403
        try:
            page = max(1, min(1_000_000, int(request.args.get("page", "1"))))
            per_page = max(1, min(100, int(request.args.get("per_page", "25"))))
        except ValueError:
            return jsonify({"error": "invalid_pagination", "message": "page and per_page must be integers."}), 400
        status = request.args.get("status", "").strip()
        if status and status not in VALID_STATUSES["support_case"] - {"draft"}:
            return jsonify({"error": "invalid_status", "message": "Unsupported support request status."}), 400
        session = session_factory()
        try:
            query = session.query(TenantWorkflowRecord).filter(
                TenantWorkflowRecord.domain == "support_case",
                TenantWorkflowRecord.status != "draft",
            )
            if status:
                query = query.filter(TenantWorkflowRecord.status == status)
            total = query.count()
            records = query.order_by(
                TenantWorkflowRecord.created_at.desc(),
                TenantWorkflowRecord.id.desc(),
            ).offset((page - 1) * per_page).limit(per_page).all()
            return jsonify({
                "items": [_serialize(item) for item in records],
                "page": page,
                "per_page": per_page,
                "total": total,
            })
        finally:
            session.close()

    @bp.patch("/api/v1/admin/support-cases/<record_id>")
    @require_auth("manage:all_tenants")
    def update_admin_support_case(record_id: str):
        user = get_current_user()
        if not (
            user
            and getattr(user, "principal_type", "user") == "user"
            and "platform-admin" in set(getattr(user, "roles", []) or [])
            and "manage:all_tenants" in set(getattr(user, "permissions", []) or [])
        ):
            return jsonify({"error": "forbidden", "message": "Access is not permitted."}), 403
        body, error = _json_object()
        if error:
            return error
        if set(body) != {"status", "version"} or not isinstance(body.get("version"), int) or isinstance(body.get("version"), bool):
            return jsonify({"error": "invalid_request", "message": "A support status and current version are required."}), 400
        status = body.get("status")
        if status not in VALID_STATUSES["support_case"] - {"draft"}:
            return jsonify({"error": "invalid_status", "message": "Choose a supported support request status."}), 400
        session = session_factory()
        record = session.query(TenantWorkflowRecord).filter_by(
            id=record_id, domain="support_case",
        ).with_for_update().one_or_none()
        if record is None:
            session.close()
            return jsonify({"error": "not_found", "message": "Support request was not found."}), 404
        try:
            if body["version"] != record.version:
                return jsonify({"error": "version_conflict", "message": "The support request changed; reload it before retrying.", "current_version": record.version}), 409
            if status != record.status and status not in ALLOWED_TRANSITIONS["support_case"].get(record.status, set()):
                return jsonify({"error": "invalid_status_transition", "message": "This support request cannot move to the selected status."}), 409
            if status != record.status:
                record.status = status
                record.updated_by = str(getattr(user, "user_id", "") or "")
                record.updated_at = datetime.now(timezone.utc)
                record.version += 1
                _record_workflow_audit(
                    session, tenant_id=record.tenant_id, user_id=record.updated_by,
                    action="configuration.updated", domain="support_case", record_id=record.id,
                    operation="admin_status_updated", version=record.version,
                )
                if status == "needs_information":
                    support_context = _verified_support_requester(session, record)
                    payload = record.payload if isinstance(record.payload, dict) else {}
                    ticket_id = payload.get("request_reference")
                    if support_context is not None and isinstance(ticket_id, str) and ticket_id:
                        requester, _organization = support_context
                        from communications.email_catalog import (
                            queue_catalog_email_for_account,
                        )

                        queue_catalog_email_for_account(
                            session,
                            key="support_request_updated",
                            tenant_id=record.tenant_id,
                            account=requester,
                            event_id=f"{record.id}:{record.version}",
                            event_timestamp=record.updated_at,
                            idempotency_key=(
                                "email-catalog:support-request-needs-information:"
                                f"{record.id}:{record.version}"
                            ),
                            details={
                                "ticket_id": ticket_id,
                                "ticket_subject": record.title,
                                "update_timestamp": record.updated_at,
                                "support_response_summary": (
                                    "Support needs more information to continue. Sign in to "
                                    "your PesaGuard support request to review and respond."
                                ),
                                "current_status": "Needs information",
                                "secure_conversation_link": (
                                    "https://app.pesaguard.co.ke/dashboard"
                                ),
                            },
                        )
                if status == "resolved":
                    support_context = _verified_support_requester(session, record)
                    payload = record.payload if isinstance(record.payload, dict) else {}
                    ticket_id = payload.get("request_reference")
                    if support_context is not None and isinstance(ticket_id, str) and ticket_id:
                        requester, organization = support_context
                        from communications.email_catalog import (
                            queue_catalog_email_for_account,
                        )

                        queue_catalog_email_for_account(
                            session,
                            key="support_request_resolved",
                            tenant_id=record.tenant_id,
                            account=requester,
                            event_id=record.id,
                            event_timestamp=record.updated_at,
                            idempotency_key=(
                                f"email-catalog:support-request-resolved:{record.id}"
                            ),
                            details={
                                "ticket_id": ticket_id,
                                "ticket_subject": record.title,
                                "resolution_timestamp": record.updated_at,
                                "resolution_summary": (
                                    "Support marked this request resolved. Sign in to view "
                                    "the latest status of your request."
                                ),
                                "resolution_status": "Resolved",
                            },
                        )
            session.commit()
            return jsonify({"item": _serialize(record)})
        except Exception as error:
            session.rollback()
            current_app.logger.error(
                "Support request review could not be saved (record_id=%s error_type=%s).",
                record_id,
                type(error).__name__,
            )
            return jsonify({"error": "support_request_update_failed", "message": "The support request could not be updated."}), 500
        finally:
            session.close()

    return bp


def _make_get(domain, handler, serializer):
    def view(record_id):
        result, error = handler(domain, record_id)
        if error:
            return error
        session, record = result
        try:
            return jsonify({"item": serializer(record)})
        finally:
            session.close()
    view.__name__ = f"get_{domain}"
    return view


def _make_list(domain, handler):
    def view():
        return handler(domain)
    view.__name__ = f"list_{domain}"
    return view


def _make_create(domain, handler):
    def view():
        return handler(domain)
    view.__name__ = f"create_{domain}"
    return view


def _make_update(domain, handler):
    def view(record_id):
        return handler(domain, record_id)
    view.__name__ = f"update_{domain}"
    return view
