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
import time
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
import uuid
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
from typing import Any

from flask import Blueprint, Response, current_app, jsonify, request, stream_with_context
from sqlalchemy import DateTime, Float, Integer, Text, and_, case, cast, func, or_
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from werkzeug.utils import secure_filename

from auth_rbac import AuthRBAC, get_current_user, require_auth
from action_audit import ActionAuditEntry, ActionAuditRecord, persist_audit_event
from communications.application.email_service import EmailService
from communications.core.enums import CommunicationChannel, CommunicationPriority
from communications.core.interfaces import NotificationRequest
from communications.providers.factory import build_default_provider_for_channel
from communications.urls import app_url
from models import (
    DeletionRequest,
    Discrepancy,
    ExpectedLedgerEntry,
    IdempotencyRecord,
    ImportJob,
    MpesaIntegration,
    Organization,
    OrganizationMembership,
    QuarantineRecord,
    ReconciliationMatch,
    reconciliation_match_source,
    Transaction,
    UserAccount,
    ProcessedTransaction,
)
from deletion_workflow import DeletionWorkflow, DeletionWorkflowError
from pesaguard.modules.transactions.application.validation_rules import (
    VALIDATION_RULE_CONDITIONS,
    VALIDATION_RULE_SEVERITIES,
    validation_rule_matches,
    validate_validation_rule_payload,
)
from pesaguard.modules.risk.models import (
    FraudRiskAssessment,
    RiskRuleExecution,
    RiskRuleSimulationRun,
)
from pesaguard.modules.risk.engine import (
    MODEL_VERSION,
    RISK_SCORE_BASIS,
    RULE_EXPLANATIONS,
    assess_transaction,
)
from pesaguard.workers.scheduled.recurrence import (
    next_schedule_run,
    validate_recurrence_options,
)
from r2_storage import R2ConfigurationError, R2ObjectStore, R2StorageError
from reconciliation_sources import (
    _parse_matching_configuration as parse_matching_configuration,
    expected_ledger_snapshot_digest,
    select_reconciliation_transaction_ids,
    validate_reconciliation_selection,
)
from report_exports import (
    DOWNLOAD_URL_TTL_SECONDS,
    ReportExportError,
    create_download_url,
    report_artifact_key,
)
from workflow_models import ManualMatchAssociation, ReconciliationBatchRunItem, TenantWorkflowRecord

DOMAIN_PATHS = {
    "reconciliation-runs": "reconciliation_run",
    "matching-rules": "matching_rule",
    "risk-rules": "risk_rule",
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
    "risk_rule": {"draft", "open", "disabled", "archived"},
    "data_quality_finding": {"open", "triage", "in_progress", "resolved", "closed"},
    "scheduled_reconciliation": {"draft", "scheduled", "disabled", "cancelled"},
    "settlement_review": {"open", "pending_review", "rejected", "resolved", "closed"},
    "refund_reversal_request": {"requested", "pending_review", "rejected", "resolved", "closed"},
    "report_definition": {"draft", "open", "scheduled", "disabled"},
    "report_run": {"requested", "queued", "running", "completed", "failed", "cancelled", "expired"},
    "fraud_investigation": {"open", "triage", "in_progress", "needs_information", "resolved", "closed"},
    "privacy_request": {"requested", "pending_review", "approved", "rejected", "completed", "failed"},
    "support_case": {"draft", "open", "triage", "in_progress", "needs_information", "resolved", "closed"},
    "manual_match_proposal": {"pending_review", "approved", "rejected"},
    "column_mapping": {"draft"},
    "validation_rule": {"draft"},
}
DEFAULT_DATA_QUALITY_TIME_ZONE = "Africa/Nairobi"
INVESTIGATION_RESOLUTION_OUTCOMES = {
    "legitimate_activity",
    "data_quality_issue",
    "reconciliation_discrepancy",
    "policy_violation",
    "inconclusive",
    "other",
}
# Client-supplied status is restricted to safe initial states. Terminal/review states
# must be reached through the versioned transition path and its role checks.
INITIAL_STATUSES = {
    "reconciliation_run": {"draft", "requested"},
    "matching_rule": {"draft"},
    "risk_rule": {"draft"},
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


def _investigation_risk_assessment_view(assessment: FraudRiskAssessment) -> dict[str, Any]:
    rule_codes = list(assessment.rules_triggered or assessment.reason_codes or [])
    current_model = assessment.model_version == MODEL_VERSION
    return {
        "id": assessment.id,
        "risk_score": str(assessment.risk_score),
        "risk_level": assessment.risk_level,
        "action": assessment.action,
        "reason_codes": assessment.reason_codes or [],
        "rules_triggered": assessment.rules_triggered or [],
        "rule_explanations": [{
            "code": code,
            "explanation": RULE_EXPLANATIONS.get(code) if current_model else None,
        } for code in rule_codes if isinstance(code, str)],
        "score_basis": RISK_SCORE_BASIS if current_model else None,
        "model_version": assessment.model_version,
        "detected_at": assessment.created_at.isoformat(),
    }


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
        or requester.status != "active"
        or organization is None
    ):
        return None
    return requester, organization


INVESTIGATION_EMAIL_ROLES = {
    "analyst",
    "auditor",
    "owner",
}
INVESTIGATION_EMAIL_PERMISSIONS = {
    "manage:risk_investigations",
    "write:discrepancies",
}


def _is_verified_investigation_account(account, tenant_id):
    attributes = account.attributes if isinstance(account.attributes, dict) else {}
    roles = AuthRBAC.normalize_roles(account.roles)
    permissions = set(AuthRBAC._get_permissions_for_roles(sorted(roles)))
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


def _is_organization_member(session, account, organization_id, tenant_id):
    return session.query(OrganizationMembership.id).filter_by(
        organization_id=organization_id,
        tenant_id=tenant_id,
        user_id=account.id,
        active=True,
    ).first() is not None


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

    accounts_query = session.query(UserAccount).filter_by(
        tenant_id=record.tenant_id,
        status="active",
    )
    if record.organization_id:
        organization_members = session.query(OrganizationMembership.user_id).filter_by(
            organization_id=record.organization_id,
            tenant_id=record.tenant_id,
            active=True,
        )
        accounts_query = accounts_query.filter(UserAccount.id.in_(organization_members))
    accounts = (
        recipient_accounts
        if recipient_accounts is not None
        else accounts_query.order_by(UserAccount.id.asc()).all()
    )
    organization_query = session.query(Organization).filter_by(
        tenant_id=record.tenant_id,
    )
    if record.organization_id:
        organization_query = organization_query.filter_by(id=record.organization_id)
    organization = organization_query.first()
    organization_name = (
        organization.name.strip()
        if organization is not None and isinstance(organization.name, str) and organization.name.strip()
        else "Your organization"
    )
    queued = 0
    for account in accounts:
        if not _is_verified_investigation_account(account, record.tenant_id):
            continue
        if record.organization_id and not _is_organization_member(
            session, account, record.organization_id, record.tenant_id
        ):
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
            action_url=app_url("/dashboard"),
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
            "assignment_status": "Assigned to the case creator",
            "investigation_dashboard_link": app_url("/dashboard"),
        },
    )


ALLOWED_TRANSITIONS = {
    "reconciliation_run": {
        "draft": {"requested", "cancelled"}, "requested": {"queued", "running", "failed", "cancelled"},
        "queued": {"running", "failed", "cancelled"}, "running": {"completed", "failed"},
        "completed": set(), "failed": {"requested"}, "cancelled": set(),
    },
    "matching_rule": {"draft": {"open", "disabled"}, "open": {"disabled"}, "disabled": {"open"}},
    "risk_rule": {"draft": {"open", "disabled", "archived"}, "open": {"disabled", "archived"}, "disabled": {"open", "archived"}, "archived": set()},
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
        "open": {"pending_review", "closed"}, "pending_review": {"rejected", "resolved", "closed"},
        "rejected": {"closed"}, "resolved": {"closed"}, "closed": set(),
    },
    "refund_reversal_request": {
        "requested": {"pending_review", "closed"}, "pending_review": {"rejected", "resolved", "closed"},
        "rejected": {"closed"}, "resolved": {"closed"}, "closed": set(),
    },
    "report_definition": {
        "draft": {"open", "scheduled", "disabled"}, "open": {"scheduled", "disabled"},
        "scheduled": {"open", "disabled"}, "disabled": {"open"}, 
    },
    "report_run": {
        "requested": {"queued", "running", "completed", "failed", "cancelled"},
        "queued": {"running", "failed", "cancelled"}, "running": {"completed", "failed"},
        "completed": {"expired"}, "failed": {"requested"}, "cancelled": set(), "expired": set(),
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

    def _organization_scope(principal, session, tenant_id: str, user_id: str):
        if not getattr(principal, "organization_id_explicit", False):
            return None, None
        organization_id = str(getattr(principal, "organization_id", "") or "").strip()
        if not organization_id or session.query(OrganizationMembership.id).filter_by(
            organization_id=organization_id,
            tenant_id=tenant_id,
            user_id=user_id,
            active=True,
        ).first() is None:
            return None, (jsonify({
                "error": "organization_access_required",
                "message": "An active organization membership is required for this workflow.",
            }), 403)
        if session.query(Organization.id).filter_by(
            id=organization_id,
            tenant_id=tenant_id,
        ).first() is None:
            return None, (jsonify({
                "error": "organization_access_required",
                "message": "An active organization membership is required for this workflow.",
            }), 403)
        return organization_id, None

    def _data_quality_time_zone(session, tenant_id: str, organization_id: str | None) -> str:
        organizations = session.query(Organization).filter_by(tenant_id=tenant_id)
        if organization_id:
            organization = organizations.filter_by(id=organization_id).one_or_none()
        else:
            matches = organizations.order_by(Organization.id).limit(2).all()
            organization = matches[0] if len(matches) == 1 else None
        settings = organization.settings if organization and isinstance(organization.settings, dict) else {}
        configured_time_zone = settings.get("time_zone")
        if isinstance(configured_time_zone, str) and configured_time_zone.strip():
            candidate = configured_time_zone.strip()
            try:
                ZoneInfo(candidate)
            except ZoneInfoNotFoundError:
                pass
            else:
                return candidate
        return DEFAULT_DATA_QUALITY_TIME_ZONE

    def _investigation_scope(principal, session, tenant_id: str, user_id: str):
        organization_id, error = _organization_scope(
            principal, session, tenant_id, user_id
        )
        if error:
            return organization_id, error
        if organization_id:
            organization = session.query(Organization).filter_by(
                id=organization_id,
                tenant_id=tenant_id,
                status="active",
            ).one_or_none()
            if organization is None:
                return None, (jsonify({
                    "error": "organization_access_required",
                    "message": "Investigation access requires an active organization.",
                }), 403)
            return organization.id, None

        memberships = session.query(OrganizationMembership.organization_id).filter_by(
            tenant_id=tenant_id,
            user_id=user_id,
            active=True,
        ).distinct().all()
        organization_ids = [item[0] for item in memberships]
        if len(organization_ids) != 1:
            return None, (jsonify({
                "error": "organization_scope_required",
                "message": "Investigation access requires one explicit active organization.",
            }), 403)
        organization = session.query(Organization).filter_by(
            id=organization_ids[0],
            tenant_id=tenant_id,
            status="active",
        ).one_or_none()
        if organization is None:
            return None, (jsonify({
                "error": "organization_access_required",
                "message": "An active organization membership is required for this workflow.",
            }), 403)
        return organization.id, None

    def _organization_account_ids(session, tenant_id: str, organization_id: str):
        return session.query(MpesaIntegration.shortcode).filter(
            MpesaIntegration.tenant_id == tenant_id,
            MpesaIntegration.organization_id == organization_id,
        )

    def _scope_transactions(query, session, tenant_id: str, organization_id: str | None):
        if organization_id:
            query = query.filter(Transaction.provider_account_id.in_(
                _organization_account_ids(session, tenant_id, organization_id),
            ))
        return query

    def _scope_discrepancies(query, session, tenant_id: str, organization_id: str | None):
        if organization_id:
            organization_transactions = session.query(Transaction.trans_id).filter(
                Transaction.tenant_id == tenant_id,
                Transaction.provider_account_id.in_(
                    _organization_account_ids(session, tenant_id, organization_id),
                ),
            )
            query = query.filter(Discrepancy.trans_id.in_(organization_transactions))
        return query

    def _record_workflow_audit(session, *, tenant_id: str, user_id: str, action: str, domain: str, record_id: str, operation: str, version: int, details: dict[str, Any] | None = None, event_key: str | None = None) -> None:
        """Persist an append-only audit event in the same transaction as a workflow mutation."""
        request_id = (request.headers.get("X-Request-ID") or "").strip()[:128] or None
        correlation_id = (request.headers.get("X-Correlation-ID") or "").strip()[:128] or None
        audit_details = {
            "domain": domain,
            "operation": operation,
            "status_version": version,
            **(details or {}),
        }
        reason = audit_details.get("reason")
        if not isinstance(reason, str) or not reason.strip():
            audit_details["reason"] = f"Workflow {operation} recorded for {domain}."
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
            idempotency_key=f"workflow:{record_id}:{operation}:{version}:{event_key or 'version'}",
            details=audit_details,
        )
        persist_audit_event(session, audit, event_type=f"workflow.{operation}")

    def _is_organization_owner(session, record, user_id: str) -> bool:
        principal = get_current_user()
        roles = AuthRBAC.normalize_roles(getattr(principal, "roles", []))
        if "super-admin" in roles:
            return True
        return session.query(OrganizationMembership.id).filter_by(
            tenant_id=record.tenant_id,
            organization_id=record.organization_id,
            user_id=user_id,
            role="owner",
            active=True,
        ).first() is not None

    def _serialize(record: TenantWorkflowRecord) -> dict[str, Any]:
        payload = dict(record.payload or {})
        if record.domain == "report_run":
            payload.pop("request_hash", None)
            payload.pop("artifact_object_key", None)
            artifact = payload.get("artifact")
            if isinstance(artifact, dict):
                artifact = dict(artifact)
                artifact.pop("object_key", None)
                payload["artifact"] = artifact
            payload["download_endpoint"] = (
                f"/api/v1/report-runs/{record.id}/download"
                if record.status == "completed"
                and isinstance(artifact, dict)
                and artifact.get("status") != "expired"
                else None
            )
        return {
            "id": record.id,
            "tenant_id": record.tenant_id,
            "organization_id": record.organization_id,
            "domain": record.domain,
            "status": record.status,
            "title": record.title,
            "description": record.description,
            "payload": payload,
            "owner_user_id": record.owner_user_id,
            "version": record.version,
            "created_by": record.created_by,
            "updated_by": record.updated_by,
            "created_at": _normalize_utc(record.created_at).isoformat() if record.created_at else None,
            "updated_at": _normalize_utc(record.updated_at).isoformat() if record.updated_at else None,
        }

    def _matching_rule_snapshot(record: TenantWorkflowRecord) -> dict[str, Any]:
        return {
            "title": record.title,
            "description": record.description,
            "payload": dict(record.payload or {}),
            "status": record.status,
        }

    def _risk_rule_snapshot(record: TenantWorkflowRecord) -> dict[str, Any]:
        return {
            "title": record.title,
            "description": record.description,
            "payload": dict(record.payload or {}),
            "status": record.status,
        }

    def _risk_rule_conflict(session, *, record_id: str, tenant_id: str, organization_id: str, rule_code: str):
        return session.query(TenantWorkflowRecord).filter(
            TenantWorkflowRecord.tenant_id == tenant_id,
            TenantWorkflowRecord.organization_id == organization_id,
            TenantWorkflowRecord.domain == "risk_rule",
            TenantWorkflowRecord.status == "open",
            TenantWorkflowRecord.id != record_id,
            TenantWorkflowRecord.payload["rule_code"].as_string() == rule_code,
        ).order_by(TenantWorkflowRecord.id.asc()).first()

    def _matching_rule_conflicts(
        session,
        *,
        tenant_id: str,
        record_id: str,
        organization_id: str | None,
        payload: dict[str, Any],
    ) -> tuple[list[dict[str, str]], bool]:
        currency = str(payload.get("currency") or "").strip().upper()
        account = str(payload.get("provider_account_id") or "").strip()
        conflicts = []
        active_rules = session.query(TenantWorkflowRecord).filter(
            TenantWorkflowRecord.tenant_id == tenant_id,
            TenantWorkflowRecord.domain == "matching_rule",
            TenantWorkflowRecord.status == "open",
            TenantWorkflowRecord.id != record_id,
        ).order_by(
            TenantWorkflowRecord.updated_at.desc(),
            TenantWorkflowRecord.id.asc(),
        ).limit(100).all()
        has_conflict = False
        for active_rule in active_rules:
            active_payload = active_rule.payload if isinstance(active_rule.payload, dict) else {}
            active_currency = str(active_payload.get("currency") or "").strip().upper()
            active_account = str(active_payload.get("provider_account_id") or "").strip()
            currency_overlaps = not currency or not active_currency or currency == active_currency
            account_overlaps = not account or not active_account or account == active_account
            if currency_overlaps and account_overlaps:
                has_conflict = True
                if active_rule.organization_id == organization_id:
                    conflicts.append({"id": active_rule.id, "title": active_rule.title})
        return conflicts, has_conflict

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
            schedule_id = payload.get("schedule_id")
            if schedule_id is not None and (
                not isinstance(schedule_id, str)
                or not schedule_id.strip()
                or len(schedule_id.strip()) > 128
            ):
                return None, "schedule_id must be a non-empty identifier of at most 128 characters"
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
        elif domain == "risk_rule":
            supported_fields = {
                "rule_code", "risk_category", "severity", "priority", "currency",
                "amount_threshold", "velocity_limit", "window_seconds",
                "min_transactions", "cooldown_seconds", "notifications_enabled",
                "assignment_team", "internal_reference", "internal_notes",
            }
            unsupported = set(payload) - supported_fields
            if unsupported:
                return None, "Unsupported risk rule fields: " + ", ".join(sorted(unsupported))
            if payload.get("rule_code") not in {
                "velocity", "amount_threshold", "duplicate_activity", "unusual_time",
                "rapid_transaction_changes", "cumulative_subthreshold_activity",
            }:
                return None, "rule_code is not supported by the existing risk engine"
            if payload.get("risk_category") not in {
                "velocity", "amount", "duplicate", "timing", "transaction_changes", "cumulative",
            }:
                return None, "risk_category is not supported"
            expected_category = {
                "velocity": "velocity",
                "amount_threshold": "amount",
                "duplicate_activity": "duplicate",
                "unusual_time": "timing",
                "rapid_transaction_changes": "transaction_changes",
                "cumulative_subthreshold_activity": "cumulative",
            }[payload["rule_code"]]
            if payload["risk_category"] != expected_category:
                return None, "risk_category must match the selected rule_code"
            if payload.get("severity") not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
                return None, "severity must be LOW, MEDIUM, HIGH or CRITICAL"
            if not isinstance(payload.get("priority"), int) or isinstance(payload["priority"], bool) or not 1 <= payload["priority"] <= 100:
                return None, "priority must be an integer between 1 and 100"
            if payload.get("currency") != "KES":
                return None, "currency must be KES"
            if payload["rule_code"] in {"amount_threshold", "cumulative_subthreshold_activity"} and "amount_threshold" not in payload:
                return None, "amount_threshold is required for this rule_code"
            if payload["rule_code"] == "velocity" and "velocity_limit" not in payload:
                return None, "velocity_limit is required for the velocity rule"
            if "amount_threshold" in payload:
                try:
                    amount = Decimal(str(payload["amount_threshold"]))
                except (InvalidOperation, ValueError):
                    return None, "amount_threshold must be a valid decimal amount"
                if not amount.is_finite() or amount < 0:
                    return None, "amount_threshold must be a non-negative decimal amount"
            if "velocity_limit" in payload:
                limit = payload["velocity_limit"]
                if not isinstance(limit, (int, float)) or isinstance(limit, bool) or limit <= 0:
                    return None, "velocity_limit must be positive"
            if "window_seconds" in payload:
                window = payload["window_seconds"]
                if not isinstance(window, int) or isinstance(window, bool) or not 60 <= window <= 604800:
                    return None, "window_seconds must be between 60 and 604800"
            if "min_transactions" in payload:
                minimum = payload["min_transactions"]
                if not isinstance(minimum, int) or isinstance(minimum, bool) or not 2 <= minimum <= 100:
                    return None, "min_transactions must be between 2 and 100"
            if "cooldown_seconds" in payload:
                cooldown = payload["cooldown_seconds"]
                if not isinstance(cooldown, int) or isinstance(cooldown, bool) or not 0 <= cooldown <= 604800:
                    return None, "cooldown_seconds must be between 0 and 604800"
            if not isinstance(payload.get("notifications_enabled"), bool):
                return None, "notifications_enabled must be boolean"
            if "max_transactions" in payload and (
                not isinstance(payload["max_transactions"], int)
                or isinstance(payload["max_transactions"], bool)
                or not 1 <= payload["max_transactions"] <= 5000
            ):
                return None, "max_transactions must be an integer between 1 and 5000"
        elif domain == "matching_rule":
            unsupported_fields = set(payload) - {
                "amount_tolerance",
                "time_window_minutes",
                "currency",
                "provider_account_id",
            }
            if unsupported_fields:
                return None, "Unsupported matching rule fields: " + ", ".join(sorted(unsupported_fields))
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
            recurrence_fields = {
                "schedule_time", "schedule_minute", "start_date", "weekdays", "month_day",
            }
            if cadence not in {"hourly", "daily", "weekly", "monthly", "once"}:
                return None, "cadence must be once, hourly, daily, weekly or monthly"
            if cadence == "once" or recurrence_fields.intersection(payload):
                try:
                    validate_recurrence_options(payload)
                except ValueError as exc:
                    return None, str(exc)
            timezone_name = payload.get("timezone", "Africa/Nairobi")
            if not isinstance(timezone_name, str) or not timezone_name or len(timezone_name) > 64:
                return None, "timezone must be a valid timezone name"
            try:
                ZoneInfo(timezone_name)
            except (ZoneInfoNotFoundError, ValueError):
                return None, "timezone must be a valid IANA timezone"
            if not isinstance(payload.get("enabled", True), bool):
                return None, "enabled must be boolean"
            if payload.get("enabled", True) is True:
                for field_name, max_length in (("provider_account_id", 128), ("expected_ledger_import_id", 128)):
                    value = payload.get(field_name)
                    if not isinstance(value, str) or not value.strip() or len(value.strip()) > max_length:
                        return None, f"{field_name} is required and must be at most {max_length} characters"
                lookback_days = payload.get("lookback_days")
                if not isinstance(lookback_days, int) or isinstance(lookback_days, bool) or not 1 <= lookback_days <= 90:
                    return None, "lookback_days must be an integer between 1 and 90"
                try:
                    payload["matching_configuration"] = parse_matching_configuration(
                        payload.get("matching_configuration")
                    )
                except ValueError as exc:
                    return None, str(exc)
        elif domain in {"settlement_review", "refund_reversal_request"}:
            amount = payload.get("amount")
            if amount is not None:
                if isinstance(amount, str):
                    if not re.fullmatch(r"[0-9]+(?:\.[0-9]{1,6})?", amount):
                        return None, "amount must be a positive decimal amount"
                    try:
                        parsed_amount = Decimal(amount)
                    except InvalidOperation:
                        return None, "amount must be a positive decimal amount"
                elif isinstance(amount, (int, float)) and not isinstance(amount, bool):
                    try:
                        parsed_amount = Decimal(str(amount))
                    except InvalidOperation:
                        return None, "amount must be a positive number"
                else:
                    return None, "amount must be a positive number"
                if not parsed_amount.is_finite() or parsed_amount <= 0:
                    return None, "amount must be a positive number"
            currency = payload.get("currency", "KES")
            if not isinstance(currency, str) or len(currency) != 3 or currency.upper() != currency:
                return None, "currency must be an uppercase three-character ISO code"
            # Explicitly reject fields that could imply external financial execution.
            forbidden = {
                "execute",
                "execute_payment",
                "provider_command",
                "destination_account",
                "settlement_instruction",
                "transfer",
                "transfer_money",
                "b2c",
                "b2b",
                "refund",
                "reverse",
                "settle",
                "disburse",
                "approve_disbursement",
            }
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
            allowed = {"report_type", "period_start", "period_end", "filters"}
            if set(payload) - allowed:
                return None, "report runs accept only report_type, period_start, period_end and filters"
            normalized_filters = payload.get("filters", {})
            if not isinstance(normalized_filters, dict):
                return None, "filters must be an object"
            report_type = payload["report_type"]
            filter_fields = {
                "transactions": {"status"},
                "discrepancies": {"status", "severity", "resolved"},
                "reconciliation_summary": set(),
            }[report_type]
            if set(normalized_filters) - filter_fields:
                return None, "filters contain unsupported fields for this report type"
            if "status" in normalized_filters:
                allowed_statuses = (
                    {"RECEIVED", "VALIDATED", "PROCESSING", "RECONCILING", "RECONCILED", "FAILED", "REJECTED"}
                    if report_type == "transactions"
                    else {"needs_review", "reviewed", "resolved", "escalated"}
                )
                if normalized_filters["status"] not in allowed_statuses:
                    return None, "filters.status is not supported"
            if "severity" in normalized_filters and normalized_filters["severity"] not in {"info", "warning", "critical"}:
                return None, "filters.severity is not supported"
            if "resolved" in normalized_filters and not isinstance(normalized_filters["resolved"], bool):
                return None, "filters.resolved must be boolean"
            parsed_period: dict[str, str] = {}
            now = datetime.now(timezone.utc)
            for name, default in (
                ("period_start", now - timedelta(days=30)),
                ("period_end", now),
            ):
                value = payload.get(name)
                if value is None:
                    parsed_period[name] = default.isoformat()
                    continue
                if not isinstance(value, str):
                    return None, f"{name} must be an ISO-8601 timestamp"
                try:
                    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
                except ValueError:
                    return None, f"{name} must be an ISO-8601 timestamp"
                if parsed.tzinfo is None:
                    return None, f"{name} must include a timezone"
                parsed_period[name] = parsed.astimezone(timezone.utc).isoformat()
            period_start = datetime.fromisoformat(parsed_period["period_start"])
            period_end = datetime.fromisoformat(parsed_period["period_end"])
            if period_start >= period_end:
                return None, "period_start must be earlier than period_end"
            payload = {
                "report_type": report_type,
                **parsed_period,
                "filters": normalized_filters,
            }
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
            if creating and evidence:
                return None, "evidence must be added through the append-only evidence workflow"
            assignment_fields = {
                "assigned_investigator_user_id",
                "assigned_at",
                "assigned_by",
            }
            if (creating or "payload" in body) and assignment_fields.intersection(payload):
                return None, "investigator assignment fields must use the assignment workflow"
            system_fields = {
                "finding_origin",
                "transition_history",
                "automated_risk_assessment",
                "automated_risk_is_proven_fraud",
            }
            if creating and system_fields.intersection(payload):
                return None, "system-controlled investigation fields cannot be supplied"
            if creating and {
                "risk_score",
                "fraud_risk_score",
                "risk_level",
                "rules_triggered",
                "reason_codes",
                "risk_category",
            }.intersection(payload):
                return None, "risk indicators and scores must come from a persisted risk assessment"
            for association_field in ("transaction_id", "risk_assessment_id"):
                association_id = payload.get(association_field)
                if association_id is not None and (
                    not isinstance(association_id, str)
                    or not association_id.strip()
                    or len(association_id.strip()) > 255
                ):
                    return None, f"{association_field} must be a non-empty identifier of at most 255 characters"
            if creating and (
                payload.get("fraud_confirmed") is True
                or payload.get("fraud_proven") is True
                or payload.get("conclusion") in {"fraud", "fraud_confirmed", "proven_fraud"}
            ):
                return None, "automated risk signals cannot be recorded as proven fraud"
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
            scope_resolver = (
                _investigation_scope
                if domain in {"fraud_investigation", "risk_rule", "report_run"}
                else _organization_scope
            )
            organization_id, scope_error = scope_resolver(
                principal, session, tenant_id, user_id
            )
            if scope_error:
                return scope_error
            data_quality_timezone = (
                _data_quality_time_zone(session, tenant_id, organization_id)
                if domain == "data_quality_finding"
                else None
            )
            query = session.query(TenantWorkflowRecord).filter(
                TenantWorkflowRecord.tenant_id == tenant_id,
                TenantWorkflowRecord.domain == domain,
            )
            if organization_id:
                query = query.filter(TenantWorkflowRecord.organization_id == organization_id)
            if domain == "fraud_investigation":
                investigation_transaction_id = TenantWorkflowRecord.payload["transaction_id"].as_string()
                unique_assessment_receipts = session.query(Transaction.trans_id).filter(
                    Transaction.tenant_id == tenant_id,
                ).group_by(Transaction.trans_id).having(func.count(Transaction.id) == 1)
                query = query.outerjoin(
                    Transaction,
                    and_(
                        Transaction.id == investigation_transaction_id,
                        Transaction.tenant_id == tenant_id,
                        Transaction.organization_id == organization_id,
                    ),
                ).outerjoin(
                    FraudRiskAssessment,
                    and_(
                        FraudRiskAssessment.tenant_id == tenant_id,
                        or_(
                            FraudRiskAssessment.transaction_id == Transaction.id,
                            and_(
                                FraudRiskAssessment.transaction_id == Transaction.trans_id,
                                Transaction.trans_id.in_(unique_assessment_receipts),
                            ),
                        ),
                    ),
                )
            elif domain == "scheduled_reconciliation":
                query = query.filter(TenantWorkflowRecord.organization_id.is_(None))
            if domain == "support_case":
                query = query.filter(TenantWorkflowRecord.created_by == user_id)

            if domain == "risk_rule":
                category = request.args.get("category", "").strip()
                severity = request.args.get("severity", "").strip().upper()
                creator = request.args.get("creator", "").strip()[:128]
                if category:
                    if category not in {"velocity", "amount", "duplicate", "timing", "transaction_changes", "cumulative"}:
                        return jsonify({"error": "invalid_category", "message": "Unsupported risk-rule category."}), 400
                    query = query.filter(TenantWorkflowRecord.payload["risk_category"].as_string() == category)
                if severity:
                    if severity not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
                        return jsonify({"error": "invalid_severity", "message": "Unsupported risk-rule severity."}), 400
                    query = query.filter(TenantWorkflowRecord.payload["severity"].as_string() == severity)
                if creator:
                    query = query.filter(TenantWorkflowRecord.created_by == creator)
                date_from = request.args.get("date_from", "").strip()
                date_to = request.args.get("date_to", "").strip()
                try:
                    parsed_from = date.fromisoformat(date_from) if date_from else None
                    parsed_to = date.fromisoformat(date_to) if date_to else None
                    if ((parsed_from and parsed_from.isoformat() != date_from)
                            or (parsed_to and parsed_to.isoformat() != date_to)
                            or (parsed_from and parsed_to and parsed_from > parsed_to)):
                        raise ValueError
                except ValueError:
                    return jsonify({"error": "invalid_date_range", "message": "date_from and date_to must be valid YYYY-MM-DD dates, with date_from on or before date_to."}), 400
                nairobi = ZoneInfo("Africa/Nairobi")
                if parsed_from:
                    query = query.filter(TenantWorkflowRecord.updated_at >= datetime.combine(parsed_from, datetime.min.time(), tzinfo=nairobi))
                if parsed_to:
                    query = query.filter(TenantWorkflowRecord.updated_at < datetime.combine(parsed_to + timedelta(days=1), datetime.min.time(), tzinfo=nairobi))
                risk_rule_sort = request.args.get("sort_by", "updated_at").strip()
                risk_rule_sort_order = request.args.get("sort_order", "desc").strip().lower()
                if risk_rule_sort not in {"updated_at", "created_at", "title", "status", "severity", "priority"}:
                    return jsonify({"error": "invalid_sort", "message": "Unsupported risk-rule sort field."}), 400
                if risk_rule_sort_order not in {"asc", "desc"}:
                    return jsonify({"error": "invalid_sort", "message": "sort_order must be asc or desc."}), 400
            data_quality_sort = None
            data_quality_sort_order = None
            if domain == "data_quality_finding":
                severity = request.args.get("severity", "").strip().lower()
                if severity:
                    if severity not in {"low", "medium", "high", "critical", "warning", "review", "blocking"}:
                        return jsonify({
                            "error": "invalid_severity",
                            "message": "Unsupported data-quality finding severity.",
                        }), 400
                    query = query.filter(
                        func.lower(TenantWorkflowRecord.payload["severity"].as_string()) == severity
                    )

                source = request.args.get("source", "").strip()[:128]
                if source:
                    query = query.filter(
                        TenantWorkflowRecord.payload["source_name"].as_string() == source
                    )

                date_from = request.args.get("date_from", "").strip()
                date_to = request.args.get("date_to", "").strip()
                try:
                    parsed_from = date.fromisoformat(date_from) if date_from else None
                    parsed_to = date.fromisoformat(date_to) if date_to else None
                    if (
                        (parsed_from and parsed_from.isoformat() != date_from)
                        or (parsed_to and parsed_to.isoformat() != date_to)
                        or (parsed_from and parsed_to and parsed_from > parsed_to)
                    ):
                        raise ValueError
                except ValueError:
                    return jsonify({
                        "error": "invalid_date_range",
                        "message": "date_from and date_to must be valid YYYY-MM-DD dates, with date_from on or before date_to.",
                    }), 400
                finding_zone = ZoneInfo(
                    data_quality_timezone or DEFAULT_DATA_QUALITY_TIME_ZONE
                )
                if parsed_from:
                    query = query.filter(
                        TenantWorkflowRecord.created_at
                        >= datetime.combine(
                            parsed_from,
                            datetime.min.time(),
                            tzinfo=finding_zone,
                        ).astimezone(timezone.utc)
                    )
                if parsed_to:
                    query = query.filter(
                        TenantWorkflowRecord.created_at
                        < datetime.combine(
                            parsed_to + timedelta(days=1),
                            datetime.min.time(),
                            tzinfo=finding_zone,
                        ).astimezone(timezone.utc)
                    )

                data_quality_sort = request.args.get("sort_by", "created_at").strip()
                data_quality_sort_order = request.args.get("sort_order", "desc").strip().lower()
                if data_quality_sort not in {"created_at", "updated_at", "title", "status"}:
                    return jsonify({
                        "error": "invalid_sort",
                        "message": "sort_by must be created_at, updated_at, title or status.",
                    }), 400
                if data_quality_sort_order not in {"asc", "desc"}:
                    return jsonify({
                        "error": "invalid_sort",
                        "message": "sort_order must be asc or desc.",
                    }), 400

            summary_query = query
            run_filters: dict[str, Any] | None = None
            if domain == "reconciliation_run":
                date_from = request.args.get("date_from", "").strip()
                date_to = request.args.get("date_to", "").strip()
                try:
                    parsed_from = date.fromisoformat(date_from) if date_from else None
                    parsed_to = date.fromisoformat(date_to) if date_to else None
                    if (
                        (parsed_from and parsed_from.isoformat() != date_from)
                        or (parsed_to and parsed_to.isoformat() != date_to)
                    ):
                        raise ValueError
                except ValueError:
                    return jsonify({
                        "error": "invalid_date_range",
                        "message": "date_from and date_to must use YYYY-MM-DD.",
                    }), 400
                if parsed_from and parsed_to and parsed_from > parsed_to:
                    return jsonify({
                        "error": "invalid_date_range",
                        "message": "date_from must be on or before date_to.",
                    }), 400

                nairobi = ZoneInfo("Africa/Nairobi")
                if parsed_from:
                    query = query.filter(
                        TenantWorkflowRecord.created_at
                        >= datetime.combine(parsed_from, datetime.min.time(), tzinfo=nairobi).astimezone(timezone.utc)
                    )
                if parsed_to:
                    query = query.filter(
                        TenantWorkflowRecord.created_at
                        < datetime.combine(
                            parsed_to + timedelta(days=1),
                            datetime.min.time(),
                            tzinfo=nairobi,
                        ).astimezone(timezone.utc)
                    )

                run_type = request.args.get("run_type", "").strip()
                if run_type and run_type != "batch":
                    return jsonify({
                        "error": "invalid_run_type",
                        "message": "The only supported reconciliation run type is batch.",
                    }), 400

                source_expression = TenantWorkflowRecord.payload["provider_account_id"].as_string()
                source_filter = request.args.get("source", "").strip()[:128]
                if source_filter:
                    query = query.filter(source_expression == source_filter)

                minimum_rate = request.args.get("min_match_rate", "").strip()
                maximum_rate = request.args.get("max_match_rate", "").strip()
                try:
                    min_rate = Decimal(minimum_rate) if minimum_rate else None
                    max_rate = Decimal(maximum_rate) if maximum_rate else None
                    if any(
                        value is not None and (not value.is_finite() or value < 0 or value > 100)
                        for value in (min_rate, max_rate)
                    ):
                        raise ValueError
                    if min_rate is not None and max_rate is not None and min_rate > max_rate:
                        raise ValueError
                except (InvalidOperation, ValueError):
                    return jsonify({
                        "error": "invalid_match_rate_range",
                        "message": "Match-rate bounds must be between 0 and 100 and minimum must not exceed maximum.",
                    }), 400

                match_rate_expression = cast(
                    TenantWorkflowRecord.payload["results"]["match_rate"].as_string(),
                    Float,
                )
                if min_rate is not None:
                    query = query.filter(match_rate_expression >= float(min_rate))
                if max_rate is not None:
                    query = query.filter(match_rate_expression <= float(max_rate))

                with_exceptions = request.args.get("with_exceptions", "").strip().lower()
                if with_exceptions not in {"", "true", "false"}:
                    return jsonify({
                        "error": "invalid_exception_filter",
                        "message": "with_exceptions must be true or false.",
                    }), 400
                if with_exceptions:
                    discrepancies = cast(
                        TenantWorkflowRecord.payload["results"]["discrepancies"].as_string(),
                        Integer,
                    )
                    execution_status = TenantWorkflowRecord.payload["execution_status"].as_string()
                    has_exceptions = or_(
                        execution_status == "completed_with_exceptions",
                        discrepancies > 0,
                    )
                    query = query.filter(has_exceptions if with_exceptions == "true" else ~has_exceptions)

                sort_by = request.args.get("sort_by", "created_at").strip()
                sort_order = request.args.get("sort_order", "desc").strip().lower()
                if sort_by not in {"started_at", "created_at", "duration", "status", "match_rate"}:
                    return jsonify({
                        "error": "invalid_sort",
                        "message": "sort_by must be started_at, created_at, duration, status or match_rate.",
                    }), 400
                if sort_order not in {"asc", "desc"}:
                    return jsonify({
                        "error": "invalid_sort",
                        "message": "sort_order must be asc or desc.",
                    }), 400

                source_options_query = session.query(source_expression).filter(
                    TenantWorkflowRecord.tenant_id == tenant_id,
                    TenantWorkflowRecord.domain == domain,
                )
                if organization_id:
                    source_options_query = source_options_query.filter(
                        TenantWorkflowRecord.organization_id == organization_id,
                    )
                if parsed_from:
                    source_options_query = source_options_query.filter(
                        TenantWorkflowRecord.created_at
                        >= datetime.combine(parsed_from, datetime.min.time(), tzinfo=nairobi).astimezone(timezone.utc)
                    )
                if parsed_to:
                    source_options_query = source_options_query.filter(
                        TenantWorkflowRecord.created_at
                        < datetime.combine(
                            parsed_to + timedelta(days=1),
                            datetime.min.time(),
                            tzinfo=nairobi,
                        ).astimezone(timezone.utc)
                    )
                available_sources = sorted({
                    str(row[0])
                    for row in source_options_query
                    .filter(source_expression.is_not(None))
                    .distinct()
                    .all()
                    if row[0]
                })
                run_filters = {
                    "date_from": date_from or None,
                    "date_to": date_to or None,
                    "run_type": run_type or None,
                    "source": source_filter or None,
                    "min_match_rate": float(min_rate) if min_rate is not None else None,
                    "max_match_rate": float(max_rate) if max_rate is not None else None,
                    "with_exceptions": with_exceptions == "true" if with_exceptions else None,
                    "sort_by": sort_by,
                    "sort_order": sort_order,
                    "available_sources": available_sources,
                }

            if statuses:
                query = query.filter(TenantWorkflowRecord.status.in_(statuses))
            investigation_sort_by = None
            investigation_sort_order = None
            if domain == "fraud_investigation":
                date_from = request.args.get("date_from", "").strip()
                date_to = request.args.get("date_to", "").strip()
                try:
                    parsed_from = date.fromisoformat(date_from) if date_from else None
                    parsed_to = date.fromisoformat(date_to) if date_to else None
                    if (
                        (parsed_from and parsed_from.isoformat() != date_from)
                        or (parsed_to and parsed_to.isoformat() != date_to)
                    ):
                        raise ValueError
                except ValueError:
                    return jsonify({
                        "error": "invalid_date_range",
                        "message": "date_from and date_to must use YYYY-MM-DD.",
                    }), 400
                if parsed_from and parsed_to and parsed_from > parsed_to:
                    return jsonify({
                        "error": "invalid_date_range",
                        "message": "date_from must be on or before date_to.",
                    }), 400
                if parsed_from:
                    query = query.filter(
                        TenantWorkflowRecord.created_at
                        >= datetime.combine(parsed_from, datetime.min.time(), timezone.utc)
                    )
                if parsed_to:
                    query = query.filter(
                        TenantWorkflowRecord.created_at
                        < datetime.combine(
                            parsed_to + timedelta(days=1),
                            datetime.min.time(),
                            timezone.utc,
                        )
                    )

                assigned_expression = func.coalesce(
                    TenantWorkflowRecord.payload["assigned_investigator_user_id"].as_string(),
                    TenantWorkflowRecord.owner_user_id,
                )
                assigned_to = request.args.get("assigned_to", "").strip()
                if assigned_to == "me":
                    query = query.filter(assigned_expression == user_id)
                elif assigned_to == "unassigned":
                    query = query.filter(or_(
                        assigned_expression.is_(None),
                        assigned_expression == "",
                    ))
                elif assigned_to:
                    return jsonify({
                        "error": "invalid_assigned_to",
                        "message": "assigned_to must be me or unassigned.",
                    }), 400
                investigator_id = request.args.get("investigator_id", "").strip()
                if investigator_id:
                    query = query.filter(assigned_expression == investigator_id)

                severity = request.args.get("severity", "").strip().upper()
                if severity:
                    if severity not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
                        return jsonify({
                            "error": "invalid_severity",
                            "message": "severity must be LOW, MEDIUM, HIGH or CRITICAL.",
                        }), 400
                    query = query.filter(FraudRiskAssessment.risk_level == severity)
                category = request.args.get("category", "").strip()
                if category:
                    if not re.fullmatch(r"[a-z0-9_]{1,64}", category):
                        return jsonify({
                            "error": "invalid_category",
                            "message": "category must be a risk-engine indicator code.",
                        }), 400
                    query = query.filter(
                        cast(FraudRiskAssessment.rules_triggered, Text)
                        .ilike(f'%"{category}"%')
                    )

                investigation_sort_by = request.args.get("sort_by", "created_at").strip()
                investigation_sort_order = request.args.get("sort_order", "desc").strip().lower()
                if investigation_sort_by not in {
                    "created_at", "updated_at", "title", "status", "severity",
                }:
                    return jsonify({
                        "error": "invalid_sort",
                        "message": "sort_by must be created_at, updated_at, title, status or severity.",
                    }), 400
                if investigation_sort_order not in {"asc", "desc"}:
                    return jsonify({
                        "error": "invalid_sort",
                        "message": "sort_order must be asc or desc.",
                    }), 400
            if search:
                pattern = f"%{search}%"
                search_fields = [
                    TenantWorkflowRecord.id.ilike(pattern),
                    TenantWorkflowRecord.title.ilike(pattern),
                    TenantWorkflowRecord.status.ilike(pattern),
                    TenantWorkflowRecord.description.ilike(pattern),
                ]
                if domain == "fraud_investigation":
                    search_fields.extend([
                        Transaction.trans_id.ilike(pattern),
                        Transaction.external_reference.ilike(pattern),
                        Transaction.provider_transaction_id.ilike(pattern),
                        Transaction.id.ilike(pattern),
                        FraudRiskAssessment.id.ilike(pattern),
                    ])
                elif domain == "data_quality_finding":
                    search_fields.extend([
                        TenantWorkflowRecord.payload["finding_code"].as_string().ilike(pattern),
                        TenantWorkflowRecord.payload["source_name"].as_string().ilike(pattern),
                    ])
                query = query.filter(or_(*search_fields))
            total = query.count()
            matching_rule_summary = None
            risk_rule_summary = None
            matching_rule_sort = None
            matching_rule_sort_order = None
            if domain == "matching_rule":
                matching_rule_sort = request.args.get("sort_by", "updated_at").strip()
                matching_rule_sort_order = request.args.get("sort_order", "desc").strip().lower()
                if matching_rule_sort not in {"updated_at", "title", "status"}:
                    return jsonify({
                        "error": "invalid_sort",
                        "message": "sort_by must be updated_at, title or status.",
                    }), 400
                if matching_rule_sort_order not in {"asc", "desc"}:
                    return jsonify({
                        "error": "invalid_sort",
                        "message": "sort_order must be asc or desc.",
                    }), 400
                status_counts = dict(summary_query.with_entities(
                    TenantWorkflowRecord.status,
                    func.count(TenantWorkflowRecord.id),
                ).group_by(TenantWorkflowRecord.status).all())
                matching_rule_summary = {
                    "total": sum(status_counts.values()),
                    "active": status_counts.get("open", 0),
                    "inactive": status_counts.get("disabled", 0),
                    "draft": status_counts.get("draft", 0),
                }
            if domain == "risk_rule":
                status_counts = dict(summary_query.with_entities(
                    TenantWorkflowRecord.status,
                    func.count(TenantWorkflowRecord.id),
                ).group_by(TenantWorkflowRecord.status).all())
                last_updated_at = summary_query.with_entities(
                    func.max(TenantWorkflowRecord.updated_at),
                ).scalar()
                risk_rule_summary = {
                    "total": sum(status_counts.values()),
                    "active": status_counts.get("open", 0),
                    "inactive": status_counts.get("disabled", 0),
                    "draft": status_counts.get("draft", 0),
                    "archived": status_counts.get("archived", 0),
                    "last_updated_at": last_updated_at.isoformat() if last_updated_at is not None else None,
                }
            if domain == "reconciliation_run":
                if sort_by == "started_at":
                    sort_expression = TenantWorkflowRecord.payload["started_at"].as_string()
                elif sort_by == "duration":
                    started_at = TenantWorkflowRecord.payload["started_at"].as_string()
                    completed_at = TenantWorkflowRecord.payload["completed_at"].as_string()
                    if session.bind.dialect.name == "sqlite":
                        sort_expression = func.julianday(completed_at) - func.julianday(started_at)
                    else:
                        sort_expression = func.extract(
                            "epoch",
                            cast(completed_at, DateTime(timezone=True))
                            - cast(started_at, DateTime(timezone=True)),
                        )
                elif sort_by == "match_rate":
                    sort_expression = cast(
                        TenantWorkflowRecord.payload["results"]["match_rate"].as_string(),
                        Float,
                    )
                elif sort_by == "status":
                    sort_expression = TenantWorkflowRecord.status
                else:
                    sort_expression = TenantWorkflowRecord.created_at
                ordered = sort_expression.asc().nullslast() if sort_order == "asc" else sort_expression.desc().nullslast()
                records = query.order_by(
                    ordered,
                    TenantWorkflowRecord.id.asc(),
                ).offset((page - 1) * per_page).limit(per_page).all()
            elif domain == "matching_rule":
                sort_expression = {
                    "updated_at": TenantWorkflowRecord.updated_at,
                    "title": TenantWorkflowRecord.title,
                    "status": TenantWorkflowRecord.status,
                }[matching_rule_sort]
                ordered = (
                    sort_expression.asc().nullslast()
                    if matching_rule_sort_order == "asc"
                    else sort_expression.desc().nullslast()
                )
                records = query.order_by(
                    ordered,
                    TenantWorkflowRecord.id.asc(),
                ).offset((page - 1) * per_page).limit(per_page).all()
            elif domain == "risk_rule":
                if risk_rule_sort == "severity":
                    sort_expression = TenantWorkflowRecord.payload["severity"].as_string()
                elif risk_rule_sort == "priority":
                    sort_expression = cast(TenantWorkflowRecord.payload["priority"].as_string(), Integer)
                else:
                    sort_expression = {
                        "updated_at": TenantWorkflowRecord.updated_at,
                        "created_at": TenantWorkflowRecord.created_at,
                        "title": TenantWorkflowRecord.title,
                        "status": TenantWorkflowRecord.status,
                    }[risk_rule_sort]
                ordered = sort_expression.asc().nullslast() if risk_rule_sort_order == "asc" else sort_expression.desc().nullslast()
                records = query.order_by(ordered, TenantWorkflowRecord.id.asc()).offset((page - 1) * per_page).limit(per_page).all()
            elif domain == "fraud_investigation":
                severity_order = case(
                    (FraudRiskAssessment.risk_level == "CRITICAL", 4),
                    (FraudRiskAssessment.risk_level == "HIGH", 3),
                    (FraudRiskAssessment.risk_level == "MEDIUM", 2),
                    (FraudRiskAssessment.risk_level == "LOW", 1),
                    else_=0,
                )
                sort_expression = {
                    "created_at": TenantWorkflowRecord.created_at,
                    "updated_at": TenantWorkflowRecord.updated_at,
                    "title": TenantWorkflowRecord.title,
                    "status": TenantWorkflowRecord.status,
                    "severity": severity_order,
                }[investigation_sort_by]
                ordered = (
                    sort_expression.asc().nullslast()
                    if investigation_sort_order == "asc"
                    else sort_expression.desc().nullslast()
                )
                records = query.order_by(
                    ordered,
                    TenantWorkflowRecord.id.asc(),
                ).offset((page - 1) * per_page).limit(per_page).all()
            elif domain == "data_quality_finding":
                sort_expression = {
                    "created_at": TenantWorkflowRecord.created_at,
                    "updated_at": TenantWorkflowRecord.updated_at,
                    "title": TenantWorkflowRecord.title,
                    "status": TenantWorkflowRecord.status,
                }[data_quality_sort]
                ordered = (
                    sort_expression.asc().nullslast()
                    if data_quality_sort_order == "asc"
                    else sort_expression.desc().nullslast()
                )
                records = query.order_by(
                    ordered,
                    TenantWorkflowRecord.id.asc(),
                ).offset((page - 1) * per_page).limit(per_page).all()
            else:
                records = query.order_by(TenantWorkflowRecord.created_at.desc(), TenantWorkflowRecord.id.desc()).offset((page - 1) * per_page).limit(per_page).all()
            items = []
            investigation_transaction_ids = set()
            investigator_ids = set()
            for item in records:
                serialized = _serialize(item)
                if domain == "fraud_investigation":
                    serialized["payload"] = dict(serialized["payload"])
                    serialized["payload"].pop("evidence", None)
                    transaction_id = serialized["payload"].get("transaction_id")
                    if isinstance(transaction_id, str) and transaction_id:
                        investigation_transaction_ids.add(transaction_id)
                    investigator_id = (
                        serialized["payload"].get("assigned_investigator_user_id")
                        or item.owner_user_id
                    )
                    if isinstance(investigator_id, str) and investigator_id:
                        investigator_ids.add(investigator_id)
                items.append(serialized)
            response = {"items": items, "page": page, "per_page": per_page, "total": total}
            if domain == "data_quality_finding":
                response["time_zone"] = data_quality_timezone
            if domain == "fraud_investigation":
                scoped_transactions = {}
                if investigation_transaction_ids:
                    transactions = session.query(Transaction).filter(
                        Transaction.id.in_(investigation_transaction_ids),
                        Transaction.tenant_id == tenant_id,
                        Transaction.organization_id == organization_id,
                    ).all()
                    scoped_transactions = {transaction.id: transaction for transaction in transactions}
                assessment_by_transaction = {}
                if scoped_transactions:
                    assessments = session.query(FraudRiskAssessment).filter(
                        FraudRiskAssessment.tenant_id == tenant_id,
                        or_(
                            FraudRiskAssessment.transaction_id.in_(scoped_transactions),
                            FraudRiskAssessment.transaction_id.in_(
                                session.query(Transaction.trans_id).filter(
                                    Transaction.tenant_id == tenant_id,
                                    Transaction.organization_id == organization_id,
                                    Transaction.id.in_(scoped_transactions),
                                    Transaction.trans_id.in_(
                                        session.query(Transaction.trans_id).filter(
                                            Transaction.tenant_id == tenant_id,
                                        ).group_by(Transaction.trans_id).having(
                                            func.count(Transaction.id) == 1
                                        ),
                                    ),
                                ),
                            ),
                        ),
                    ).all()
                    assessment_by_transaction = {
                        assessment.transaction_id: assessment
                        for assessment in assessments
                    }
                investigator_names = {}
                if investigator_ids:
                    memberships = session.query(
                        UserAccount.id,
                        UserAccount.username,
                    ).join(
                        OrganizationMembership,
                        and_(
                            OrganizationMembership.user_id == UserAccount.id,
                            OrganizationMembership.tenant_id == UserAccount.tenant_id,
                        ),
                    ).filter(
                        UserAccount.id.in_(investigator_ids),
                        UserAccount.tenant_id == tenant_id,
                        UserAccount.status == "active",
                        OrganizationMembership.organization_id == organization_id,
                        OrganizationMembership.tenant_id == tenant_id,
                        OrganizationMembership.active.is_(True),
                    ).all()
                    investigator_names = {
                        user_id: username
                        for user_id, username in memberships
                        if isinstance(username, str) and username.strip()
                    }
                reconciliation_by_transaction = {}
                transaction_references = {
                    transaction.trans_id
                    for transaction in scoped_transactions.values()
                }
                if transaction_references:
                    matches = session.query(ReconciliationMatch, Transaction.id).join(
                        Transaction,
                        reconciliation_match_source(),
                    ).filter(
                        ReconciliationMatch.tenant_id == tenant_id,
                        Transaction.id.in_(investigation_transaction_ids),
                        Transaction.organization_id == organization_id,
                    ).order_by(
                        ReconciliationMatch.created_at.desc(),
                        ReconciliationMatch.id.desc(),
                    ).all()
                    for match, source_id in matches:
                        reconciliation_by_transaction.setdefault(source_id, match)

                for item in items:
                    transaction_id = item["payload"].get("transaction_id")
                    transaction = scoped_transactions.get(transaction_id)
                    assessment = assessment_by_transaction.get(transaction_id)
                    investigator_id = (
                        item["payload"].get("assigned_investigator_user_id")
                        or item.get("owner_user_id")
                    )
                    item["assigned_investigator"] = {
                        "id": investigator_id,
                        "name": investigator_names.get(investigator_id),
                    } if investigator_id else None
                    item["related_transaction"] = None
                    item["risk_assessment"] = None
                    if transaction is not None:
                        match = reconciliation_by_transaction.get(transaction.id)
                        assessment = (
                            assessment_by_transaction.get(transaction.id)
                            or assessment_by_transaction.get(transaction.trans_id)
                        )
                        item["related_transaction"] = {
                            "id": transaction.id,
                            "receipt_number": transaction.trans_id,
                            "reference": transaction.external_reference
                            or transaction.provider_transaction_id,
                            "amount": str(transaction.trans_amount),
                            "currency": transaction.currency,
                            "transaction_type": transaction.provider,
                            "transaction_date": transaction.trans_time,
                            "status": transaction.status,
                            "reconciliation_status": match.status if match else None,
                        }
                        if assessment is not None:
                            item["risk_assessment"] = _investigation_risk_assessment_view(assessment)
                response["filters"] = {
                    "statuses": sorted(VALID_STATUSES["fraud_investigation"]),
                    "severities": ["LOW", "MEDIUM", "HIGH", "CRITICAL"],
                    "sort_by": investigation_sort_by,
                    "sort_order": investigation_sort_order,
                }
            if matching_rule_summary is not None:
                response["summary"] = matching_rule_summary
            if risk_rule_summary is not None:
                response["summary"] = risk_rule_summary
            if domain == "reconciliation_run":
                payload = TenantWorkflowRecord.payload
                result_data = payload["results"]
                progress = payload["progress"]
                run_status = TenantWorkflowRecord.status
                result_source_records = result_data["source_records"].as_integer()
                progress_completed = progress["completed"].as_integer()
                progress_failed = progress["failed"].as_integer()
                processed_per_run = case(
                    (result_source_records.is_not(None), result_source_records),
                    (run_status.in_(("draft", "requested", "queued")), 0),
                    (
                        progress_completed.is_not(None),
                        func.coalesce(progress_completed, 0) + func.coalesce(progress_failed, 0),
                    ),
                    else_=None,
                )
                processed_unknown = query.filter(
                    run_status.in_(("running", "completed", "failed", "cancelled")),
                    processed_per_run.is_(None),
                ).count()
                processed_total = query.with_entities(func.sum(processed_per_run)).scalar()

                status_counts = dict(query.with_entities(
                    run_status,
                    func.count(TenantWorkflowRecord.id),
                ).group_by(run_status).all())
                discrepancies = cast(result_data["discrepancies"].as_string(), Integer)
                exceptions_count = query.filter(or_(
                    payload["execution_status"].as_string() == "completed_with_exceptions",
                    discrepancies > 0,
                )).count()

                matched_count = result_data["matched"].as_integer()
                considered_count = result_data["considered"].as_integer()
                completed_results = query.filter(run_status == "completed")
                completed_results_missing = completed_results.filter(or_(
                    matched_count.is_(None),
                    considered_count.is_(None),
                )).count()
                matched_total = completed_results.with_entities(
                    func.sum(matched_count),
                ).scalar()
                considered_total = completed_results.with_entities(
                    func.sum(considered_count),
                ).scalar()
                reliable_match_rate = (
                    round(int(matched_total) * 100 / int(considered_total), 2)
                    if completed_results_missing == 0
                    and considered_total is not None
                    and int(considered_total) > 0
                    else None
                )

                run_ids = query.with_entities(TenantWorkflowRecord.id).statement
                unmatched_summary = session.query(
                    func.count(ReconciliationMatch.id),
                    func.sum(Transaction.trans_amount),
                ).select_from(ReconciliationMatch).join(
                    Transaction,
                    reconciliation_match_source(),
                ).join(
                    ReconciliationBatchRunItem,
                    and_(
                        ReconciliationBatchRunItem.tenant_id == Transaction.tenant_id,
                        ReconciliationBatchRunItem.transaction_id == Transaction.id,
                        ReconciliationBatchRunItem.run_id == ReconciliationMatch.reconciliation_run_id,
                    ),
                ).filter(
                    ReconciliationBatchRunItem.tenant_id == tenant_id,
                    ReconciliationBatchRunItem.run_id.in_(run_ids),
                    ReconciliationBatchRunItem.status == "completed",
                    ReconciliationMatch.reconciliation_run_id.in_(run_ids),
                    ReconciliationMatch.status == "UNMATCHED",
                    Transaction.currency == "KES",
                )
                if organization_id:
                    unmatched_summary = unmatched_summary.filter(
                        Transaction.organization_id == organization_id,
                    )
                unmatched_match_count, unmatched_value = unmatched_summary.one()
                expected_unmatched_count = completed_results.with_entities(
                    func.sum(result_data["unmatched"].as_integer()),
                ).scalar()
                has_completed_results = completed_results.filter(
                    result_source_records.is_not(None),
                ).count() > 0
                unmatched_value_available = (
                    has_completed_results
                    and expected_unmatched_count is not None
                    and int(expected_unmatched_count) == int(unmatched_match_count or 0)
                )
                unmatched_value_kes = (
                    format(Decimal(unmatched_value or 0), "f")
                    if unmatched_value_available
                    else None
                )

                response["summary"] = {
                    "total_runs": total,
                    "pending_runs": int(status_counts.get("requested", 0)),
                    "queued_runs": int(status_counts.get("queued", 0)),
                    "completed_runs": int(status_counts.get("completed", 0)),
                    "running_runs": int(status_counts.get("running", 0)),
                    "failed_runs": int(status_counts.get("failed", 0)),
                    "cancelled_runs": int(status_counts.get("cancelled", 0)),
                    "runs_with_exceptions": exceptions_count,
                    "transactions_processed": (
                        int(processed_total or 0) if processed_unknown == 0 else None
                    ),
                    "match_rate": reliable_match_rate,
                    "unmatched_value_kes": unmatched_value_kes,
                }
                response["filters"] = run_filters
            return jsonify(response)
        finally:
            session.close()

    def _queue_report_run(tenant_id, organization_id, user_id, body, valid):
        key = request.headers.get("Idempotency-Key", "").strip()
        if len(key) > 200:
            return jsonify({"error": "invalid_idempotency_key", "message": "Idempotency-Key is too long."}), 400
        run_id = "wf_" + (
            hashlib.sha256(json.dumps([tenant_id, organization_id, user_id, key]).encode()).hexdigest()[:32]
            if key else uuid.uuid4().hex
        )
        request_hash = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        with session_factory() as session:
            def replay(existing):
                if existing is not None and existing.payload.get("request_hash") == request_hash:
                    return jsonify({"item": _serialize(existing), "idempotent_replay": True}), 200
                return jsonify({
                    "error": "idempotency_conflict",
                    "message": "This Idempotency-Key was already used for a different report request.",
                }), 409

            existing = session.get(TenantWorkflowRecord, run_id) if key else None
            if existing is not None:
                return replay(existing)
            record = TenantWorkflowRecord(
                id=run_id, tenant_id=tenant_id, organization_id=organization_id, domain="report_run",
                status="queued", title=valid["title"], description=valid["description"],
                created_by=user_id, updated_by=user_id,
                payload={
                    **valid["payload"],
                    "request_hash": request_hash,
                    "execution_mode": "queued_csv",
                    "artifact_object_key": report_artifact_key(tenant_id, organization_id, run_id),
                },
            )
            try:
                session.add(record)
                _record_workflow_audit(
                    session, tenant_id=tenant_id, user_id=user_id, action="report.queued",
                    domain="report_run", record_id=run_id, operation="report.queued", version=1,
                )
                response = {"item": _serialize(record)}
                session.commit()
                return jsonify(response), 201
            except IntegrityError:
                session.rollback()
                existing = session.get(TenantWorkflowRecord, run_id) if key else None
                if existing is not None:
                    return replay(existing)
            except SQLAlchemyError:
                session.rollback()
            return jsonify({
                "error": "workflow_persistence_failed",
                "message": "The report run could not be queued.",
            }), 500

    def _create_domain(domain):
        tenant_id, user_id = _tenant_user()
        if not tenant_id:
            return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
        principal = get_current_user()
        scope_session = session_factory()
        try:
            scope_resolver = (
                _investigation_scope
                if domain in {"fraud_investigation", "risk_rule", "report_run"}
                else _organization_scope
            )
            organization_id, scope_error = scope_resolver(
                principal, scope_session, tenant_id, user_id
            )
        finally:
            scope_session.close()
        if scope_error:
            return scope_error
        if domain == "reconciliation_run" and not organization_id:
            return jsonify({
                "error": "organization_scope_required",
                "message": "Reconciliation runs must be scoped to an active organization.",
            }), 403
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
        if domain == "fraud_investigation":
            payload = dict(valid["payload"])
            transaction_id = payload.get("transaction_id")
            risk_assessment_id = payload.get("risk_assessment_id")
            association_session = session_factory()
            try:
                transaction = None
                if isinstance(risk_assessment_id, str):
                    assessment = association_session.query(FraudRiskAssessment).filter(
                        FraudRiskAssessment.id == risk_assessment_id,
                        FraudRiskAssessment.tenant_id == tenant_id,
                    ).one_or_none()
                    if assessment is None:
                        return jsonify({
                            "error": "risk_assessment_not_found",
                            "message": "The risk assessment is not available in this organization.",
                        }), 404
                    associated_transactions = association_session.query(Transaction).filter(
                        Transaction.tenant_id == tenant_id,
                        Transaction.organization_id == organization_id,
                        or_(
                            Transaction.id == assessment.transaction_id,
                            Transaction.trans_id == assessment.transaction_id,
                        ),
                    ).limit(2).all()
                    if len(associated_transactions) != 1:
                        return jsonify({
                            "error": "risk_assessment_not_found",
                            "message": "The risk assessment is not available in this organization.",
                        }), 404
                    transaction = associated_transactions[0]
                    tenant_association_count = association_session.query(func.count(Transaction.id)).filter(
                        Transaction.tenant_id == tenant_id,
                        or_(
                            Transaction.id == assessment.transaction_id,
                            Transaction.trans_id == assessment.transaction_id,
                        ),
                    ).scalar()
                    if tenant_association_count != 1:
                        return jsonify({
                            "error": "risk_assessment_not_found",
                            "message": "The risk assessment cannot be safely associated with this organization.",
                        }), 404
                    if transaction_id and transaction_id.strip() not in {
                        assessment.transaction_id,
                        transaction.id,
                        transaction.trans_id,
                    }:
                        return jsonify({
                            "error": "risk_assessment_transaction_mismatch",
                            "message": "The risk assessment does not belong to the selected transaction.",
                        }), 400
                    transaction_id = transaction.id
                elif isinstance(transaction_id, str):
                    transaction = association_session.query(Transaction).filter_by(
                        id=transaction_id,
                        tenant_id=tenant_id,
                        organization_id=organization_id,
                    ).one_or_none()
                    if transaction is None:
                        receipt_matches = association_session.query(Transaction).filter_by(
                            trans_id=transaction_id,
                            tenant_id=tenant_id,
                            organization_id=organization_id,
                        ).limit(2).all()
                        receipt_count = association_session.query(func.count(Transaction.id)).filter_by(
                            trans_id=transaction_id,
                            tenant_id=tenant_id,
                        ).scalar()
                        if len(receipt_matches) == 1 and receipt_count == 1:
                            transaction = receipt_matches[0]
                    if transaction is None:
                        return jsonify({
                            "error": "transaction_not_found",
                            "message": "The transaction is not available in this organization.",
                        }), 404
                    transaction_id = transaction.id
                if transaction is not None:
                    payload["transaction_id"] = transaction.id
                if risk_assessment_id:
                    payload["risk_assessment_id"] = risk_assessment_id
            finally:
                association_session.close()
            payload.update({
                "assigned_investigator_user_id": user_id,
                "assigned_at": datetime.now(timezone.utc).isoformat(),
                "assigned_by": user_id,
                "finding_origin": "human_conclusion",
            })
            valid["payload"] = payload
        elif domain == "data_quality_finding":
            payload = dict(valid["payload"])
            sensitivity = str(payload.get("sensitivity_level", "")).lower()
            review_required = sensitivity in {"sensitive", "high", "critical"}
            payload.update({
                "finding_origin": "human_conclusion",
                "review_required": review_required,
                "review_status": "pending" if review_required else "not_required",
                "automated_risk_is_proven_fraud": False,
            })
            valid["payload"] = payload
        status = requested_status or {
            "reconciliation_run": "requested",
            "matching_rule": "draft",
            "risk_rule": "draft",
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
            return _queue_report_run(tenant_id, organization_id, user_id, body, valid)
        session = session_factory()
        reconciliation_transaction_ids: list[str] = []
        reconciliation_validation: dict[str, Any] | None = None
        manual_idempotency_key = None
        manual_request_hash = None
        reconciliation_idempotency_key = None
        reconciliation_request_hash = None
        reconciliation_idempotency_provider = (
            "reconciliation-run-api"
            if not organization_id
            else f"reconciliation-run-api:{organization_id}"
        )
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
                            "organization_id": organization_id,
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
            scope_resolver = (
                _investigation_scope
                if domain == "fraud_investigation"
                else _organization_scope
            )
            organization_id, scope_error = scope_resolver(
                principal, session, tenant_id, user_id
            )
            if scope_error:
                return scope_error
            if domain == "scheduled_reconciliation" and status == "scheduled":
                if not organization_id:
                    return jsonify({
                        "error": "organization_scope_required",
                        "message": "Scheduled reconciliations require an explicit active organization.",
                    }), 403
                schedule_payload = valid["payload"]
                schedule_end = datetime.now(timezone.utc)
                schedule_start = schedule_end - timedelta(days=schedule_payload["lookback_days"])
                schedule_validation = validate_reconciliation_selection(
                    session,
                    tenant_id,
                    {
                        **schedule_payload,
                        "start_at": schedule_start.isoformat(),
                        "end_at": schedule_end.isoformat(),
                    },
                    organization_id=organization_id,
                )
                if not schedule_validation["ready"]:
                    return jsonify({
                        "error": "scheduled_reconciliation_selection_invalid",
                        "message": "The schedule requires a valid organization-owned source, ledger import, matching configuration, and eligible data.",
                        "validation": schedule_validation,
                    }), 422
                schedule_payload.pop("next_run_at", None)
                schedule_payload.pop("last_run_at", None)
                if (
                    "schedule_time" in schedule_payload
                    or "schedule_minute" in schedule_payload
                    or schedule_payload.get("cadence") == "once"
                ):
                    next_run_at = next_schedule_run(
                        schedule_end,
                        schedule_payload,
                        schedule_payload.get("timezone", "Africa/Nairobi"),
                    )
                    if next_run_at is None:
                        return jsonify({
                            "error": "schedule_time_in_past",
                            "message": "Choose a future date and time for this schedule.",
                        }), 400
                    schedule_payload["next_run_at"] = next_run_at.isoformat()
            if domain == "reconciliation_run":
                # Serialize creation per organization so concurrent requests
                # cannot both pass the active-scope guard.
                session.query(Organization.id).filter_by(
                    id=organization_id, tenant_id=tenant_id
                ).with_for_update().one()
                existing_idempotency = session.query(IdempotencyRecord).filter(
                    IdempotencyRecord.tenant_id == tenant_id,
                    IdempotencyRecord.organization_id == organization_id,
                    IdempotencyRecord.provider == reconciliation_idempotency_provider,
                    IdempotencyRecord.provider_account_id.is_(None),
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
                schedule_id = str(valid["payload"].get("schedule_id") or "").strip()
                if schedule_id:
                    schedule = session.query(TenantWorkflowRecord).filter_by(
                        id=schedule_id,
                        tenant_id=tenant_id,
                        organization_id=organization_id,
                        domain="scheduled_reconciliation",
                    ).with_for_update().one_or_none()
                    if schedule is None:
                        return jsonify({
                            "error": "schedule_not_found",
                            "message": "The selected reconciliation schedule was not found.",
                        }), 404
                    schedule_config = dict(schedule.payload or {})
                    if schedule.status != "scheduled" or schedule_config.get("enabled") is not True:
                        return jsonify({
                            "error": "schedule_not_active",
                            "message": "Only an active reconciliation schedule can be run now.",
                        }), 409
                    lookback_days = schedule_config.get("lookback_days")
                    if not isinstance(lookback_days, int) or isinstance(lookback_days, bool):
                        return jsonify({
                            "error": "schedule_configuration_invalid",
                            "message": "The schedule configuration is not valid for an immediate run.",
                        }), 409
                    run_end = datetime.now(timezone.utc)
                    valid["title"] = (schedule.title + " — manual run")[:200]
                    valid["description"] = "Immediate reconciliation using the saved schedule configuration."
                    valid["payload"] = {
                        "schedule_id": schedule.id,
                        "trigger_type": "manual_schedule_run",
                        "cadence": schedule_config.get("cadence"),
                        "start_at": (run_end - timedelta(days=lookback_days)).isoformat(),
                        "end_at": run_end.isoformat(),
                        "provider_account_id": schedule_config.get("provider_account_id"),
                        "expected_ledger_import_id": schedule_config.get("expected_ledger_import_id"),
                        "matching_configuration": schedule_config.get("matching_configuration", {}),
                        "max_transactions": 5000,
                        "execution_status": "queued_for_reconciliation_worker",
                    }
                validation = validate_reconciliation_selection(
                    session,
                    tenant_id,
                    valid["payload"],
                    organization_id=organization_id,
                )
                if not validation["ready"]:
                    return jsonify({
                        "error": "reconciliation_selection_invalid",
                        "message": "The selected reconciliation sources or configuration are not ready.",
                        "validation": validation,
                    }), 422
                try:
                    reconciliation_transaction_ids = select_reconciliation_transaction_ids(
                        session,
                        tenant_id,
                        organization_id,
                        validation["selection"],
                    )
                except ValueError:
                    return jsonify({
                        "error": "reconciliation_input_changed",
                        "message": "The selected source data changed during validation. Refresh the selection and try again.",
                    }), 409
                reconciliation_validation = validation
                selection = validation["selection"]
                config = selection["matching_configuration"]
                config_hash = hashlib.sha256(json.dumps(
                    config, sort_keys=True, separators=(",", ":"),
                ).encode("utf-8")).hexdigest()
                input_hash = hashlib.sha256("\n".join(sorted(reconciliation_transaction_ids)).encode("utf-8")).hexdigest()
                expected_count, expected_hash = expected_ledger_snapshot_digest(
                    session,
                    tenant_id,
                    organization_id,
                    selection["expected_ledger_import_id"],
                )
                if expected_count <= 0:
                    return jsonify({
                        "error": "reconciliation_input_changed",
                        "message": "The selected ledger dataset changed during validation. Refresh the selection and try again.",
                    }), 409
                valid["payload"] = {
                    **valid["payload"],
                    "input_scope": {
                        "organization_id": organization_id,
                        "provider": "mpesa",
                        "provider_account_id": selection["provider_account_id"],
                        "expected_ledger_import_id": selection["expected_ledger_import_id"],
                        "start_at": selection["start_at"],
                        "end_at": selection["end_at"],
                        "transaction_count": len(reconciliation_transaction_ids),
                        "transaction_ids_sha256": input_hash,
                        "expected_ledger_entry_count": expected_count,
                        "expected_ledger_sha256": expected_hash,
                    },
                    "matching_rule_snapshot": config,
                    "matching_configuration_sha256": config_hash,
                    "snapshot_created_at": datetime.now(timezone.utc).isoformat(),
                }
                active_runs = session.query(TenantWorkflowRecord).filter(
                    TenantWorkflowRecord.tenant_id == tenant_id,
                    TenantWorkflowRecord.domain == "reconciliation_run",
                    TenantWorkflowRecord.status.in_(("requested", "queued", "running")),
                )
                if organization_id:
                    active_runs = active_runs.filter(
                        TenantWorkflowRecord.organization_id == organization_id
                    )
                active_runs = active_runs.with_for_update().limit(100).all()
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
                        active_start <= selected_end
                        and active_end >= selected_start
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
                transaction_query = session.query(Transaction).filter(
                    Transaction.id == valid["payload"]["transaction_id"],
                    Transaction.tenant_id == tenant_id,
                )
                if organization_id:
                    transaction_query = _scope_transactions(
                        transaction_query, session, tenant_id, organization_id
                    )
                transaction = transaction_query.one_or_none()
                expected_query = session.query(ExpectedLedgerEntry).join(
                    ImportJob,
                    (ImportJob.id == ExpectedLedgerEntry.import_id)
                    & (ImportJob.tenant_id == ExpectedLedgerEntry.tenant_id),
                ).filter(
                    ExpectedLedgerEntry.id == valid["payload"]["expected_ledger_entry_id"],
                    ExpectedLedgerEntry.tenant_id == tenant_id,
                    ImportJob.source == "expected_ledger",
                    ImportJob.status == "completed",
                )
                if organization_id:
                    expected_query = expected_query.filter(
                        ImportJob.organization_id == organization_id
                    )
                expected_entry = expected_query.one_or_none()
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
                    IdempotencyRecord.organization_id == transaction.organization_id,
                    IdempotencyRecord.provider == idempotency_provider,
                    IdempotencyRecord.provider_account_id == transaction.provider_account_id,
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
                pending_proposal = session.query(TenantWorkflowRecord.id).filter(
                    TenantWorkflowRecord.tenant_id == tenant_id,
                    TenantWorkflowRecord.organization_id == organization_id,
                    TenantWorkflowRecord.domain == "manual_match_proposal",
                    TenantWorkflowRecord.status == "pending_review",
                    TenantWorkflowRecord.payload["transaction_id"].as_string() == transaction.id,
                    TenantWorkflowRecord.payload["expected_ledger_entry_id"].as_string() == expected_entry.id,
                ).first()
                if pending_proposal is not None:
                    return jsonify({
                        "error": "proposal_already_pending",
                        "message": "A proposal for this transaction and expected-ledger entry is already pending independent review.",
                    }), 409
            if domain == "support_case":
                valid["payload"] = {
                    "category": valid["payload"]["category"],
                    "request_type": valid["payload"]["request_type"],
                    "attachments": [],
                }
            record = TenantWorkflowRecord(
                tenant_id=tenant_id, domain=domain, status=status,
                organization_id=organization_id,
                owner_user_id=user_id if domain == "fraud_investigation" else None,
                title=valid["title"], description=valid["description"],
                payload=valid["payload"], created_by=user_id, updated_by=user_id,
            )
            session.add(record)
            session.flush()
            if domain == "reconciliation_run":
                session.add_all([
                    ReconciliationBatchRunItem(
                        id="rri_" + hashlib.sha256(
                            f"{record.id}:{transaction_id}".encode("utf-8")
                        ).hexdigest()[:32],
                        tenant_id=tenant_id,
                        run_id=record.id,
                        transaction_id=transaction_id,
                        status="queued",
                        created_at=datetime.now(timezone.utc),
                    )
                    for transaction_id in reconciliation_transaction_ids
                ])
            response_body = {"item": _serialize(record)}
            if domain == "reconciliation_run":
                response_body["validation"] = {
                    "summary": reconciliation_validation["summary"],
                    "warnings": reconciliation_validation["warnings"],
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
                action="configuration.created",
                domain=domain,
                record_id=record.id,
                operation="created",
                version=record.version,
                details=(
                    {"configuration_snapshot": _matching_rule_snapshot(record)}
                    if domain == "matching_rule"
                    else {"configuration_snapshot": _risk_rule_snapshot(record)}
                    if domain == "risk_rule"
                    else None
                ),
            )
            if domain == "manual_match_proposal":
                session.add(IdempotencyRecord(
                    id="idem_" + uuid.uuid4().hex,
                    tenant_id=tenant_id,
                    organization_id=transaction.organization_id,
                    provider="manual-match-review",
                    provider_account_id=transaction.provider_account_id,
                    idempotency_key=manual_idempotency_key,
                    provider_transaction_id=f"manual-match-proposal:{manual_idempotency_key}",
                    request_hash=manual_request_hash,
                    response=response_body,
                ))
            elif domain == "reconciliation_run":
                session.add(IdempotencyRecord(
                    id="idem_" + uuid.uuid4().hex,
                    tenant_id=tenant_id,
                    organization_id=organization_id,
                    provider=reconciliation_idempotency_provider,
                    provider_account_id=None,
                    idempotency_key=reconciliation_idempotency_key,
                    provider_transaction_id=f"reconciliation-run:{record.id}",
                    request_hash=reconciliation_request_hash,
                    response=response_body,
                ))
            session.commit()
            if domain == "reconciliation_run":
                try:
                    from pesaguard.workers.reconciliation.queue import enqueue_reconciliation_batch_run

                    enqueue_reconciliation_batch_run(
                        tenant_id,
                        record.id,
                        reconciliation_idempotency_key,
                    )
                except Exception as enqueue_error:
                    current_app.logger.warning(
                        "Reconciliation run persisted but direct queue dispatch failed "
                        "(run_id=%s, error_type=%s). The workflow scheduler remains responsible.",
                        record.id,
                        type(enqueue_error).__name__,
                    )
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
                        IdempotencyRecord.organization_id == (
                            transaction.organization_id
                            if domain == "manual_match_proposal"
                            else organization_id
                        ),
                        IdempotencyRecord.provider == idempotency_provider,
                        IdempotencyRecord.provider_account_id == (
                            transaction.provider_account_id
                            if domain == "manual_match_proposal"
                            else None
                        ),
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
        session = session_factory()
        scope_resolver = (
            _investigation_scope
            if domain in {"fraud_investigation", "risk_rule", "report_run"}
            else _organization_scope
        )
        organization_id, scope_error = scope_resolver(
            principal, session, tenant_id, user_id
        )
        if scope_error:
            session.close()
            return None, scope_error
        query = session.query(TenantWorkflowRecord).filter_by(
            id=record_id,
            tenant_id=tenant_id,
            domain=domain,
        )
        if organization_id:
            query = query.filter(TenantWorkflowRecord.organization_id == organization_id)
        elif domain == "scheduled_reconciliation":
            query = query.filter(TenantWorkflowRecord.organization_id.is_(None))
        if domain == "support_case":
            query = query.filter(TenantWorkflowRecord.created_by == user_id)
        if for_update:
            query = query.with_for_update()
        record = query.first()
        if record is None:
            session.close()
            return None, (jsonify({"error": "not_found", "message": "Workflow record was not found."}), 404)
        if domain == "fraud_investigation" and not for_update:
            try:
                _record_workflow_audit(
                    session,
                    tenant_id=tenant_id,
                    user_id=user_id,
                    action="evidence.viewed",
                    domain=domain,
                    record_id=record.id,
                    operation="evidence_viewed",
                    version=record.version,
                    details={
                        "evidence_count": len((record.payload or {}).get("evidence") or []),
                    },
                    event_key=uuid.uuid4().hex,
                )
                session.commit()
            except Exception:
                session.rollback()
                session.close()
                return None, (jsonify({
                    "error": "evidence_audit_failed",
                    "message": "Evidence access could not be audited.",
                }), 500)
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
            if domain == "report_run":
                return jsonify({
                    "error": "report_run_immutable",
                    "message": "Generated report metadata and artifacts cannot be changed through this endpoint.",
                }), 409
            if (
                domain in {"settlement_review", "refund_reversal_request"}
                and body.get("status") == "approved"
            ):
                return jsonify({
                    "error": "financial_action_approval_not_supported",
                    "message": "PesaGuard does not approve financial disbursements, settlements, refunds, or reversals.",
                }), 409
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
            previous_payload = dict(record.payload or {})
            if domain == "scheduled_reconciliation":
                if "last_run_at" in previous_payload:
                    target_payload["last_run_at"] = previous_payload["last_run_at"]
                else:
                    target_payload.pop("last_run_at", None)
                if "next_run_at" in previous_payload:
                    target_payload["next_run_at"] = previous_payload["next_run_at"]
                else:
                    target_payload.pop("next_run_at", None)
                target_payload["enabled"] = target_status == "scheduled"
            if domain == "fraud_investigation":
                if "payload" in body and target_payload.get("evidence", []) != previous_payload.get("evidence", []):
                    return jsonify({
                        "error": "investigation_evidence_immutable",
                        "message": "Investigation evidence can only be appended through the evidence workflow.",
                    }), 409
                protected_fields = {
                    "assigned_investigator_user_id",
                    "assigned_at",
                    "assigned_by",
                    "finding_origin",
                    "automated_risk_assessment",
                    "automated_risk_is_proven_fraud",
                    "transition_history",
                    "transition_reason",
                }
                if any(
                    field_name in target_payload
                    and target_payload[field_name] != previous_payload.get(field_name)
                    for field_name in protected_fields
                ):
                    return jsonify({
                        "error": "investigation_system_fields_immutable",
                        "message": "Assignment, origin and transition records cannot be replaced.",
                    }), 409
                for field_name in protected_fields:
                    if field_name in previous_payload:
                        target_payload[field_name] = previous_payload[field_name]
            elif domain == "data_quality_finding":
                protected_fields = {
                    "finding_origin",
                    "review_required",
                    "review_status",
                    "reviewed_by",
                    "reviewed_at",
                    "review_reason",
                    "automated_risk_is_proven_fraud",
                }
                if any(
                    field_name in target_payload
                    and target_payload[field_name] != previous_payload.get(field_name)
                    for field_name in protected_fields
                ):
                    return jsonify({
                        "error": "finding_review_fields_immutable",
                        "message": "Finding origin and review metadata are controlled by the review workflow.",
                    }), 409
                for field_name in protected_fields:
                    if field_name in previous_payload:
                        target_payload[field_name] = previous_payload[field_name]
            if "payload" in body:
                valid["payload"] = target_payload
            if domain == "reconciliation_run":
                if previous_status == "completed":
                    return jsonify({
                        "error": "completed_reconciliation_immutable",
                        "message": "Completed reconciliation runs and results cannot be modified.",
                    }), 409
                if previous_status != "draft" and any(
                    field in body for field in ("title", "description", "payload")
                ):
                    return jsonify({
                        "error": "reconciliation_configuration_immutable",
                        "message": "The input scope and matching configuration are fixed once a run is submitted.",
                    }), 409
                if valid["status"] in {"queued", "running", "completed", "failed"}:
                    return jsonify({
                        "error": "worker_managed_reconciliation_status",
                        "message": "Only the reconciliation worker can queue, execute, complete, or fail a run.",
                    }), 409
            if domain == "scheduled_reconciliation" and target_status == "scheduled":
                if not record.organization_id:
                    return jsonify({
                        "error": "organization_scope_required",
                        "message": "Scheduled reconciliations require an explicit active organization.",
                    }), 403
                cadence = target_payload.get("cadence")
                timezone_name = target_payload.get("timezone", "Africa/Nairobi")
                if cadence not in {"once", "hourly", "daily", "weekly", "monthly"} or target_payload.get("enabled", True) is not True:
                    return jsonify({"error": "schedule_required", "message": "A scheduled reconciliation requires an enabled supported cadence."}), 400
                try:
                    ZoneInfo(timezone_name)
                except (ZoneInfoNotFoundError, TypeError, ValueError):
                    return jsonify({"error": "invalid_schedule_timezone", "message": "A scheduled reconciliation requires a valid IANA timezone."}), 400
                schedule_end = datetime.now(timezone.utc)
                schedule_validation = validate_reconciliation_selection(
                    session,
                    tenant_id,
                    {
                        **target_payload,
                        "start_at": (schedule_end - timedelta(days=target_payload["lookback_days"])).isoformat(),
                        "end_at": schedule_end.isoformat(),
                    },
                    organization_id=record.organization_id,
                )
                if not schedule_validation["ready"]:
                    return jsonify({
                        "error": "scheduled_reconciliation_selection_invalid",
                        "message": "The schedule requires a valid organization-owned source, ledger import, matching configuration, and eligible data.",
                        "validation": schedule_validation,
                    }), 422
                if (
                    "payload" in body or target_status != previous_status
                ) and (
                    "schedule_time" in target_payload
                    or "schedule_minute" in target_payload
                    or cadence == "once"
                ):
                    next_run_at = next_schedule_run(
                        datetime.now(timezone.utc),
                        target_payload,
                        timezone_name,
                    )
                    if next_run_at is None:
                        return jsonify({
                            "error": "schedule_time_in_past",
                            "message": "Choose a future date and time for this schedule.",
                        }), 400
                    target_payload["next_run_at"] = next_run_at.isoformat()
            if domain == "report_definition" and target_status == "scheduled":
                schedule = target_payload.get("schedule")
                if not isinstance(schedule, dict) or schedule.get("cadence") not in {"hourly", "daily", "weekly", "monthly"} or schedule.get("enabled", True) is not True:
                    return jsonify({"error": "schedule_required", "message": "An enabled, valid report schedule is required before scheduling."}), 400
                try:
                    ZoneInfo(schedule.get("timezone", "Africa/Nairobi"))
                except (ZoneInfoNotFoundError, TypeError, ValueError):
                    return jsonify({"error": "invalid_schedule_timezone", "message": "A report schedule requires a valid IANA timezone."}), 400
            if (
                domain == "matching_rule"
                and target_status == "open"
                and (target_status != previous_status or "payload" in body)
            ):
                conflicts, has_conflict = _matching_rule_conflicts(
                    session,
                    tenant_id=tenant_id,
                    record_id=record.id,
                    organization_id=record.organization_id,
                    payload=target_payload,
                )
                if has_conflict:
                    return jsonify({
                        "error": "matching_rule_conflict",
                        "message": "This rule overlaps with an enabled rule. Disable or narrow the existing rule before enabling this one.",
                        "conflicts": conflicts,
                    }), 409

            if domain == "risk_rule" and target_status == "open":
                # Serialize activations within an organization so concurrent requests
                # cannot both pass the one-active-detector-per-code check.
                session.query(Organization.id).filter_by(
                    id=record.organization_id,
                    tenant_id=tenant_id,
                ).with_for_update().first()
                conflicting_rule = _risk_rule_conflict(
                    session,
                    record_id=record.id,
                    tenant_id=tenant_id,
                    organization_id=record.organization_id,
                    rule_code=str(target_payload.get("rule_code") or ""),
                )
                if conflicting_rule is not None:
                    return jsonify({
                        "error": "risk_rule_code_conflict",
                        "message": "Only one active organization rule can use each supported detection code. Deactivate the existing rule before activating another.",
                        "conflicting_rule_id": conflicting_rule.id,
                    }), 409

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
                        "resolution_outcome",
                        "resolution_explanation",
                        "resolution_history",
                        "resolved_by",
                        "resolved_at",
                    }:
                        if field_name in previous_payload:
                            next_payload[field_name] = previous_payload[field_name]
                record.payload = next_payload
            if domain == "scheduled_reconciliation":
                record.payload = target_payload
            if valid["status"] is not None and valid["status"] != record.status:
                allowed = ALLOWED_TRANSITIONS[domain].get(record.status, set())
                if valid["status"] not in allowed:
                    return jsonify({"error": "invalid_status_transition", "message": f"Cannot transition {domain} from {record.status} to {valid['status']}."}), 409
                if domain == "reconciliation_run":
                    retry_payload = dict(record.payload or {})
                    now = datetime.now(timezone.utc)
                    if valid["status"] == "cancelled":
                        retry_payload.update({
                            "execution_status": "cancelled",
                            "completed_at": now.isoformat(),
                            "lease_expires_at": None,
                        })
                        session.query(ReconciliationBatchRunItem).filter(
                            ReconciliationBatchRunItem.tenant_id == tenant_id,
                            ReconciliationBatchRunItem.run_id == record.id,
                            ReconciliationBatchRunItem.status.in_(("queued", "running", "failed")),
                        ).update({
                            ReconciliationBatchRunItem.status: "cancelled",
                            ReconciliationBatchRunItem.error_code: "RECONCILIATION_CANCELLED",
                            ReconciliationBatchRunItem.completed_at: now,
                        }, synchronize_session=False)
                        record.payload = retry_payload
                    elif valid["status"] == "requested" and previous_status == "failed":
                        retry_payload.update({
                            "execution_status": "queued_for_reconciliation_worker",
                            "started_at": None,
                            "completed_at": None,
                            "lease_expires_at": None,
                            "progress": None,
                        })
                        retry_payload.pop("failure_reason", None)
                        retry_payload.pop("failure_code", None)
                        record.payload = retry_payload
                        session.query(ReconciliationBatchRunItem).filter(
                            ReconciliationBatchRunItem.tenant_id == tenant_id,
                            ReconciliationBatchRunItem.run_id == record.id,
                            ReconciliationBatchRunItem.status.in_(("failed", "cancelled", "skipped")),
                        ).update({
                            ReconciliationBatchRunItem.status: "queued",
                            ReconciliationBatchRunItem.error_code: None,
                            ReconciliationBatchRunItem.started_at: None,
                            ReconciliationBatchRunItem.completed_at: None,
                        }, synchronize_session=False)
                if domain == "fraud_investigation":
                    transition_reason = body.get("transition_reason")
                    resolution_outcome = body.get("resolution_outcome")
                    if valid["status"] == "resolved" and (
                        not isinstance(resolution_outcome, str)
                        or resolution_outcome not in INVESTIGATION_RESOLUTION_OUTCOMES
                    ):
                        return jsonify({
                            "error": "resolution_outcome_required",
                            "message": "Choose a supported resolution outcome.",
                        }), 400
                    if valid["status"] != "resolved" and resolution_outcome is not None:
                        return jsonify({
                            "error": "resolution_outcome_not_applicable",
                            "message": "A resolution outcome is only accepted when resolving an investigation.",
                        }), 400
                    if valid["status"] in {"resolved", "closed"} and (
                        not isinstance(transition_reason, str)
                        or not 10 <= len(transition_reason.strip()) <= 1000
                    ):
                        return jsonify({
                            "error": "transition_reason_required",
                            "message": "A reason between 10 and 1000 characters is required to resolve or close an investigation.",
                        }), 400
                    if valid["status"] == "closed" and not _is_organization_owner(
                        session, record, user_id
                    ):
                        return jsonify({
                            "error": "investigation_closure_forbidden",
                            "message": "Only an organization owner may close an investigation.",
                        }), 403
                    if valid["status"] == "resolved" and (
                        user_id != record.owner_user_id
                        and not _is_organization_owner(session, record, user_id)
                    ):
                        return jsonify({
                            "error": "investigation_resolution_forbidden",
                            "message": "Only the assigned investigation owner or an organization owner may resolve an investigation.",
                        }), 403
                    history = list(previous_payload.get("transition_history") or [])
                    transition = {
                        "from_status": previous_status,
                        "to_status": valid["status"],
                        "changed_by": user_id,
                        "changed_at": datetime.now(timezone.utc).isoformat(),
                    }
                    if isinstance(transition_reason, str) and transition_reason.strip():
                        transition["reason"] = transition_reason.strip()
                    if valid["status"] == "resolved":
                        resolved_at = datetime.now(timezone.utc).isoformat()
                        transition["resolution_outcome"] = resolution_outcome
                        history_of_resolutions = list(previous_payload.get("resolution_history") or [])
                        history_of_resolutions.append({
                            "outcome": resolution_outcome,
                            "explanation": transition_reason.strip(),
                            "resolved_by": user_id,
                            "resolved_at": resolved_at,
                        })
                        target_payload.update({
                            "resolution_outcome": resolution_outcome,
                            "resolution_explanation": transition_reason.strip(),
                            "resolution_history": history_of_resolutions,
                            "resolved_by": user_id,
                            "resolved_at": resolved_at,
                        })
                    history.append(transition)
                    target_payload["transition_history"] = history
                    if valid["status"] in {"resolved", "closed"}:
                        target_payload["transition_reason"] = transition_reason.strip()
                    record.payload = target_payload
                if domain == "data_quality_finding":
                    review_required = previous_payload.get("review_required") is True
                    if review_required:
                        transition_reason = body.get("transition_reason")
                        if user_id == record.created_by:
                            return jsonify({
                                "error": "independent_review_required",
                                "message": "A different authorized reviewer must review this sensitive finding.",
                            }), 403
                        if not _is_organization_owner(session, record, user_id):
                            return jsonify({
                                "error": "finding_review_permission_required",
                                "message": "An organization owner must review this sensitive finding.",
                            }), 403
                        if (
                            not isinstance(transition_reason, str)
                            or not 10 <= len(transition_reason.strip()) <= 1000
                        ):
                            return jsonify({
                                "error": "transition_reason_required",
                                "message": "A review reason between 10 and 1000 characters is required.",
                            }), 400
                        target_payload.update({
                            "review_status": "reviewed",
                            "reviewed_by": user_id,
                            "reviewed_at": datetime.now(timezone.utc).isoformat(),
                            "review_reason": transition_reason.strip(),
                        })
                        record.payload = target_payload
                if domain in {"settlement_review", "refund_reversal_request", "privacy_request", "manual_match_proposal"}:
                    current_user = get_current_user()
                    roles = AuthRBAC.normalize_roles(getattr(current_user, "roles", []))
                    if not roles.intersection({"owner", "super-admin"}):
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
                        transaction_query = session.query(Transaction).filter(
                            Transaction.id == payload.get("transaction_id"),
                            Transaction.tenant_id == tenant_id,
                        )
                        if record.organization_id:
                            transaction_query = _scope_transactions(
                                transaction_query,
                                session,
                                tenant_id,
                                record.organization_id,
                            )
                        transaction = transaction_query.with_for_update().one_or_none()
                        expected_query = session.query(ExpectedLedgerEntry).join(
                            ImportJob,
                            (ImportJob.id == ExpectedLedgerEntry.import_id)
                            & (ImportJob.tenant_id == ExpectedLedgerEntry.tenant_id),
                        ).filter(
                            ExpectedLedgerEntry.id == payload.get("expected_ledger_entry_id"),
                            ExpectedLedgerEntry.tenant_id == tenant_id,
                            ImportJob.source == "expected_ledger",
                            ImportJob.status == "completed",
                        )
                        if record.organization_id:
                            expected_query = expected_query.filter(
                                ImportJob.organization_id == record.organization_id
                            )
                        expected_entry = expected_query.with_for_update().one_or_none()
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
                            "secure_case_link": app_url("/dashboard"),
                        },
                    )
            audit_details = {
                "from_status": previous_status,
                "to_status": record.status,
                "changed_fields": sorted(
                    field for field in ("title", "description", "payload", "status")
                    if field in body
                ),
            }
            if domain == "matching_rule":
                audit_details["configuration_snapshot"] = _matching_rule_snapshot(record)
            elif domain == "risk_rule":
                audit_details["configuration_snapshot"] = _risk_rule_snapshot(record)
            elif domain == "manual_match_proposal":
                audit_details["review_decision"] = record.status
                if record.status == "approved":
                    audit_details["manual_association_id"] = record.payload["manual_association"]["id"]
            _record_workflow_audit(
                session, tenant_id=tenant_id, user_id=user_id,
                action="configuration.updated", domain=domain, record_id=record.id,
                operation="status_transition" if valid["status"] is not None and valid["status"] != previous_status else "updated",
                version=record.version,
                details=audit_details,
            )
            session.commit()
            if domain == "reconciliation_run" and previous_status == "failed" and record.status == "requested":
                try:
                    from pesaguard.workers.reconciliation.queue import enqueue_reconciliation_batch_run

                    enqueue_reconciliation_batch_run(
                        tenant_id,
                        record.id,
                        f"reconciliation-retry:{record.id}:{record.version}",
                    )
                except Exception as enqueue_error:
                    current_app.logger.warning(
                        "Reconciliation retry persisted but direct queue dispatch failed "
                        "(run_id=%s, error_type=%s).",
                        record.id,
                        type(enqueue_error).__name__,
                    )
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
            principal = get_current_user()
            user_id = str(getattr(principal, "user_id", "") or getattr(principal, "id", "") or "").strip()
            organization_id, scope_error = _organization_scope(principal, session, tenant_id, user_id)
            if scope_error:
                return scope_error
            query = session.query(TenantWorkflowRecord).filter(
                TenantWorkflowRecord.tenant_id == tenant_id,
                TenantWorkflowRecord.domain.in_({"settlement_review", "refund_reversal_request"}),
                TenantWorkflowRecord.status.in_(statuses or supported_statuses),
            )
            if organization_id:
                query = query.filter(TenantWorkflowRecord.organization_id == organization_id)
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
            principal = get_current_user()
            user_id = str(getattr(principal, "user_id", "") or getattr(principal, "id", "") or "").strip()
            organization_id, scope_error = _organization_scope(principal, session, tenant_id, user_id)
            if scope_error:
                return scope_error
            query_scope = (
                TenantWorkflowRecord.tenant_id == tenant_id,
                TenantWorkflowRecord.domain == "data_quality_finding",
            )
            if organization_id:
                query_scope += (TenantWorkflowRecord.organization_id == organization_id,)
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

    def _quarantine_item(record: QuarantineRecord) -> dict[str, Any]:
        return {
            "id": record.id,
            "organization_id": record.organization_id,
            "source": record.source_type or record.provider_id,
            "import_id": record.source_import_id,
            "record_number": record.source_record_number,
            "transaction_id": record.transaction_id,
            "reason": record.reason,
            "failure_rule": record.failure_rule,
            "quality_rule_version": record.quality_rule_version,
            "status": record.status,
            "payload": record.payload,
            "normalized_payload": record.normalized_payload,
            "rejection_context": record.rejection_context,
            "reviewed_by": record.reviewed_by,
            "reviewed_at": record.reviewed_at.isoformat() if record.reviewed_at else None,
            "review_reason": record.review_reason,
            "review_action": record.review_action,
            "correction_payload": record.correction_payload,
            "reprocessed_at": record.reprocessed_at.isoformat() if record.reprocessed_at else None,
            "reprocessed_transaction_id": record.reprocessed_transaction_id,
            "created_at": record.created_at.isoformat() if record.created_at else None,
        }

    @bp.get("/api/v1/quarantine-records")
    @require_auth("read:transactions")
    def list_quarantine_records():
        tenant_id, user_id = _tenant_user()
        if not tenant_id:
            return jsonify({"error": "tenant_context_required"}), 403
        session = session_factory()
        try:
            organization_id, scope_error = _organization_scope(
                get_current_user(), session, tenant_id, user_id,
            )
            if scope_error:
                return scope_error
            page = max(1, min(1000000, int(request.args.get("page", "1"))))
            per_page = max(1, min(100, int(request.args.get("per_page", "25"))))
            query = session.query(QuarantineRecord).filter(QuarantineRecord.tenant_id == tenant_id)
            if organization_id:
                query = query.filter(QuarantineRecord.organization_id == organization_id)
            status = request.args.get("status", "").strip()
            if status:
                allowed = {"quarantined", "rejected", "corrected", "reprocessing", "reprocessed", "reprocess_failed"}
                if status not in allowed:
                    return jsonify({"error": "invalid_quarantine_status"}), 400
                query = query.filter(QuarantineRecord.status == status)
            import_id = request.args.get("import_id", "").strip()
            if import_id:
                query = query.filter(QuarantineRecord.source_import_id == import_id)
            total = query.count()
            rows = query.order_by(
                QuarantineRecord.created_at.desc(), QuarantineRecord.id.desc(),
            ).offset((page - 1) * per_page).limit(per_page).all()
            return jsonify({"items": [_quarantine_item(row) for row in rows], "page": page, "per_page": per_page, "total": total})
        except ValueError:
            return jsonify({"error": "invalid_pagination"}), 400
        finally:
            session.close()

    @bp.post("/api/v1/quarantine-records/<record_id>/review")
    @require_auth("write:settings")
    def review_quarantine_record(record_id: str):
        tenant_id, user_id = _tenant_user()
        if not tenant_id:
            return jsonify({"error": "tenant_context_required"}), 403
        body, error = _json_object()
        if error:
            return error
        action = body.get("action")
        reason = body.get("reason")
        correction = body.get("corrected_payload")
        if action not in {"reject", "reprocess"}:
            return jsonify({"error": "invalid_quarantine_action", "message": "Choose reject or reprocess."}), 400
        if not isinstance(reason, str) or not 3 <= len(reason.strip()) <= 512:
            return jsonify({"error": "review_reason_required", "message": "A review reason between 3 and 512 characters is required."}), 400
        if action == "reprocess" and (not isinstance(correction, dict) or not correction):
            return jsonify({"error": "corrected_payload_required", "message": "Reprocessing requires a corrected data object."}), 400
        if action == "reprocess" and len(json.dumps(correction, default=str).encode("utf-8")) > 65536:
            return jsonify({"error": "corrected_payload_too_large"}), 413

        session = session_factory()
        try:
            organization_id, scope_error = _organization_scope(
                get_current_user(), session, tenant_id, user_id,
            )
            if scope_error:
                return scope_error
            query = session.query(QuarantineRecord).filter_by(id=record_id, tenant_id=tenant_id).with_for_update()
            if organization_id:
                query = query.filter(QuarantineRecord.organization_id == organization_id)
            record = query.one_or_none()
            if record is None:
                return jsonify({"error": "quarantine_record_not_found"}), 404
            if record.status not in {"quarantined", "corrected", "reprocess_failed"}:
                return jsonify({"error": "quarantine_record_not_reviewable", "status": record.status}), 409

            review_context = dict(record.rejection_context or {})
            review_version = int(review_context.get("review_version", 0)) + 1
            timestamp = datetime.now(timezone.utc)
            record.reviewed_by = user_id
            record.reviewed_at = timestamp
            record.review_reason = reason.strip()
            record.review_action = action
            review_context["review_version"] = review_version
            if action == "reject":
                record.status = "rejected"
                record.rejection_context = review_context
                _record_workflow_audit(
                    session, tenant_id=tenant_id, user_id=user_id,
                    action="quarantine.rejected", domain="quarantine_record",
                    record_id=record.id, operation="review", version=review_version,
                    details={"reason": reason.strip(), "source_import_id": record.source_import_id},
                )
                session.commit()
                return jsonify({"item": _quarantine_item(record)}), 200

            for snapshot in (review_context.get("validation_rule_snapshots") or []):
                try:
                    rule = validate_validation_rule_payload(snapshot.get("payload"))
                except (AttributeError, ValueError, TypeError):
                    return jsonify({"error": "quality_rule_snapshot_invalid"}), 409
                raw_value = correction.get(rule["field"])
                if not validation_rule_matches(rule["condition"], "" if raw_value is None else str(raw_value)):
                    return jsonify({
                        "error": "corrected_payload_fails_quality_rule",
                        "field": rule["field"],
                        "rule_version": snapshot.get("version"),
                    }), 422

            record.correction_payload = json.loads(json.dumps(correction, ensure_ascii=False, default=str))
            record.status = "reprocessing"
            record.rejection_context = review_context
            correction_hash = hashlib.sha256(json.dumps(
                record.correction_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
            ).encode("utf-8")).hexdigest()
            _record_workflow_audit(
                session, tenant_id=tenant_id, user_id=user_id,
                action="quarantine.reprocess_requested", domain="quarantine_record",
                record_id=record.id, operation="reprocess", version=review_version,
                details={"reason": reason.strip(), "correction_sha256": correction_hash, "source_import_id": record.source_import_id},
            )
            session.commit()
            source_type = record.source_type or record.provider_id
            target_organization_id = record.organization_id
            source_import_id = record.source_import_id
            record_payload = dict(record.correction_payload)
            record_id_value = record.id
        finally:
            session.close()

        try:
            from event_store import EventStore, ProcessResult
            from pesaguard.modules.transactions.application.ingestion import IngestionService
            result = IngestionService(EventStore()).ingest(
                source_type,
                record_payload,
                tenant_id=tenant_id,
                organization_id=target_organization_id or "",
                source_job_id=source_import_id,
            )
            successful = result.result in {ProcessResult.STORED, ProcessResult.DUPLICATE}
            transaction_id = result.envelope.canonical.transaction_id
            failure_code = None if successful else "corrected_payload_rejected"
        except Exception as exc:
            current_app.logger.warning(
                "Quarantined record reprocessing failed (record_id=%s, error_type=%s).",
                record_id_value,
                type(exc).__name__,
            )
            successful = False
            transaction_id = None
            failure_code = "reprocessing_unavailable"

        session = session_factory()
        try:
            record = session.query(QuarantineRecord).filter_by(
                id=record_id_value, tenant_id=tenant_id,
            ).with_for_update().one_or_none()
            if record is None or record.status != "reprocessing":
                return jsonify({"error": "quarantine_review_state_changed"}), 409
            record.status = "reprocessed" if successful else "reprocess_failed"
            record.reprocessed_at = datetime.now(timezone.utc)
            record.reprocessed_transaction_id = transaction_id
            review_context = dict(record.rejection_context or {})
            review_context["reprocessing_result"] = "accepted" if successful else failure_code
            record.rejection_context = review_context
            review_version = int(review_context.get("review_version", 1)) + 1
            _record_workflow_audit(
                session, tenant_id=tenant_id, user_id=user_id,
                action="quarantine.reprocessed" if successful else "quarantine.reprocess_failed",
                domain="quarantine_record", record_id=record.id,
                operation="reprocess_result", version=review_version,
                details={"result": "accepted" if successful else failure_code, "transaction_id": transaction_id},
            )
            session.commit()
            if not successful:
                return jsonify({
                    "error": failure_code,
                    "message": "The corrected record did not pass ingestion. The original remains quarantined for another review.",
                    "item": _quarantine_item(record),
                }), 422
            return jsonify({"item": _quarantine_item(record)}), 200
        finally:
            session.close()

    @bp.get("/api/v1/reconciliation-schedules/summary")
    @require_auth("read:transactions")
    def reconciliation_schedule_summary():
        tenant_id, user_id = _tenant_user()
        if not tenant_id:
            return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
        session = session_factory()
        try:
            organization_id, scope_error = _organization_scope(
                get_current_user(), session, tenant_id, user_id
            )
            if scope_error:
                return scope_error
            if not organization_id:
                return jsonify({
                    "error": "organization_scope_required",
                    "message": "Scheduled reconciliations require an explicit active organization.",
                }), 403

            schedules = session.query(TenantWorkflowRecord).filter_by(
                tenant_id=tenant_id,
                organization_id=organization_id,
                domain="scheduled_reconciliation",
            ).order_by(TenantWorkflowRecord.updated_at.desc()).all()
            schedule_ids = {item.id for item in schedules}
            runs = session.query(TenantWorkflowRecord).filter(
                TenantWorkflowRecord.tenant_id == tenant_id,
                TenantWorkflowRecord.organization_id == organization_id,
                TenantWorkflowRecord.domain == "reconciliation_run",
                TenantWorkflowRecord.payload["schedule_id"].as_string().is_not(None),
            ).order_by(
                TenantWorkflowRecord.updated_at.desc(),
                TenantWorkflowRecord.id.desc(),
            ).all()
            execution_counts: dict[str, int] = {}
            latest_runs: dict[str, TenantWorkflowRecord] = {}
            last_successful_run_at = None
            for run in runs:
                schedule_id = str((run.payload or {}).get("schedule_id") or "")
                if schedule_id not in schedule_ids:
                    continue
                execution_counts[schedule_id] = execution_counts.get(schedule_id, 0) + 1
                latest_runs.setdefault(schedule_id, run)
                if run.status == "completed" and last_successful_run_at is None:
                    last_successful_run_at = run.updated_at

            upcoming = []
            now = datetime.now(timezone.utc)
            for schedule in schedules:
                if schedule.status != "scheduled":
                    continue
                config = dict(schedule.payload or {})
                next_run_at = config.get("next_run_at")
                if not isinstance(next_run_at, str):
                    continue
                try:
                    scheduled_at = datetime.fromisoformat(
                        next_run_at.replace("Z", "+00:00")
                    ).astimezone(timezone.utc)
                except (TypeError, ValueError):
                    continue
                upcoming.append({
                    "id": schedule.id,
                    "title": schedule.title,
                    "cadence": config.get("cadence"),
                    "timezone": config.get("timezone", "Africa/Nairobi"),
                    "next_run_at": scheduled_at.isoformat(),
                    "overdue": scheduled_at <= now,
                })
            upcoming.sort(key=lambda item: (item["next_run_at"], item["id"]))

            status_counts = {
                status: sum(item.status == status for item in schedules)
                for status in ("scheduled", "disabled", "draft", "cancelled")
            }
            return jsonify({
                "total": len(schedules),
                "active": status_counts["scheduled"],
                "paused": status_counts["disabled"],
                "draft": status_counts["draft"],
                "cancelled": status_counts["cancelled"],
                "requiring_attention": sum(
                    latest_runs.get(schedule.id) is not None
                    and latest_runs[schedule.id].status == "failed"
                    for schedule in schedules
                ),
                "total_executions": sum(execution_counts.values()),
                "last_successful_run_at": (
                    last_successful_run_at.isoformat()
                    if last_successful_run_at is not None else None
                ),
                "upcoming": upcoming[:5],
            }), 200
        except SQLAlchemyError:
            current_app.logger.exception("Scheduled reconciliation summary query failed")
            return jsonify({
                "error": "reconciliation_schedule_summary_unavailable",
                "message": "Schedule summary is temporarily unavailable.",
            }), 503
        finally:
            session.close()

    @bp.get("/api/v1/reconciliation-schedules/<record_id>/runs")
    @require_auth("read:transactions")
    def reconciliation_schedule_runs(record_id: str):
        result, error = _get_domain_record(
            "scheduled_reconciliation", record_id
        )
        if error:
            return error
        session, _schedule = result
        try:
            raw_page = request.args.get("page", "1")
            raw_per_page = request.args.get("per_page", "10")
            if (
                not raw_page.isascii()
                or not raw_page.isdecimal()
                or not raw_per_page.isascii()
                or not raw_per_page.isdecimal()
            ):
                return jsonify({
                    "error": "invalid_pagination",
                    "message": "page must be positive and per_page must be between 1 and 100.",
                }), 400
            page = int(raw_page)
            per_page = int(raw_per_page)
            if page < 1 or page > 1_000_000 or not 1 <= per_page <= 100:
                return jsonify({
                    "error": "invalid_pagination",
                    "message": "page must be positive and per_page must be between 1 and 100.",
                }), 400
            query = session.query(TenantWorkflowRecord).filter(
                TenantWorkflowRecord.tenant_id == _schedule.tenant_id,
                TenantWorkflowRecord.organization_id == _schedule.organization_id,
                TenantWorkflowRecord.domain == "reconciliation_run",
                TenantWorkflowRecord.payload["schedule_id"].as_string() == _schedule.id,
            )
            total = query.count()
            records = query.order_by(
                TenantWorkflowRecord.created_at.desc(),
                TenantWorkflowRecord.id.desc(),
            ).offset((page - 1) * per_page).limit(per_page).all()
            return jsonify({
                "items": [_serialize(record) for record in records],
                "page": page,
                "per_page": per_page,
                "total": total,
            }), 200
        except SQLAlchemyError:
            current_app.logger.exception("Scheduled reconciliation execution history query failed")
            return jsonify({
                "error": "reconciliation_schedule_history_unavailable",
                "message": "Execution history is temporarily unavailable.",
            }), 503
        finally:
            session.close()

    for slug, domain in DOMAIN_PATHS.items():
        endpoint = slug.replace("-", "_")
        read_permission = (
            "read:discrepancies" if domain == "manual_match_proposal"
            else "read:transactions" if domain in {"reconciliation_run", "scheduled_reconciliation"}
            else "read:settings" if domain in {"column_mapping", "validation_rule"}
            else "read:analytics" if domain in {"report_definition", "report_run"}
            else "read:settings" if domain in {"privacy_request", "support_case"}
            else "read:discrepancies"
        )
        create_permission = "write:discrepancies"
        update_permission = "write:discrepancies"
        if domain == "reconciliation_run":
            create_permission = "execute:reconciliation"
            update_permission = "execute:reconciliation"
        if domain in {"privacy_request", "support_case", "report_definition", "report_run", "column_mapping", "validation_rule"}:
            create_permission = "write:settings"
            update_permission = "write:settings"
        if domain == "report_run":
            create_permission = "generate:reports"
        bp.add_url_rule(f"/api/v1/{slug}", endpoint=f"list_{endpoint}", view_func=require_auth(read_permission)(_make_list(domain, _list_domain)), methods=["GET"])
        bp.add_url_rule(f"/api/v1/{slug}", endpoint=f"create_{endpoint}", view_func=require_auth(create_permission)(_make_create(domain, _create_domain)), methods=["POST"])
        bp.add_url_rule(f"/api/v1/{slug}/<record_id>", endpoint=f"get_{endpoint}", view_func=require_auth(read_permission)(_make_get(domain, _get_domain_record, _serialize)), methods=["GET"])
        if domain != "support_case":
            bp.add_url_rule(f"/api/v1/{slug}/<record_id>", endpoint=f"update_{endpoint}", view_func=require_auth(update_permission)(_make_update(domain, _update_domain)), methods=["PATCH"])

    @bp.get("/api/v1/data-quality-findings/summary")
    @require_auth("read:discrepancies")
    def data_quality_findings_summary():
        tenant_id, user_id = _tenant_user()
        if not tenant_id:
            return jsonify({
                "error": "tenant_context_required",
                "message": "Authenticated tenant context is required.",
            }), 403
        session = session_factory()
        try:
            organization_id, scope_error = _organization_scope(
                get_current_user(), session, tenant_id, user_id
            )
            if scope_error:
                return scope_error
            query = session.query(TenantWorkflowRecord).filter(
                TenantWorkflowRecord.tenant_id == tenant_id,
                TenantWorkflowRecord.domain == "data_quality_finding",
            )
            if organization_id:
                query = query.filter(TenantWorkflowRecord.organization_id == organization_id)

            status_counts = dict(query.with_entities(
                TenantWorkflowRecord.status,
                func.count(TenantWorkflowRecord.id),
            ).group_by(TenantWorkflowRecord.status).all())
            total = int(sum(status_counts.values()))
            source_expression = TenantWorkflowRecord.payload["source_name"].as_string()
            source_rows = session.query(source_expression).select_from(
                TenantWorkflowRecord
            ).filter(
                TenantWorkflowRecord.tenant_id == tenant_id,
                TenantWorkflowRecord.domain == "data_quality_finding",
                source_expression.is_not(None),
                source_expression != "",
            )
            if organization_id:
                source_rows = source_rows.filter(
                    TenantWorkflowRecord.organization_id == organization_id
                )
            sources = [
                source[0]
                for source in source_rows.distinct().order_by(source_expression).limit(100).all()
                if isinstance(source[0], str) and source[0].strip()
            ]
            last_updated_at = query.with_entities(
                func.max(TenantWorkflowRecord.updated_at)
            ).scalar()
            return jsonify({
                "summary": {
                    "total": total,
                    "open": int(status_counts.get("open", 0)),
                    "under_review": int(status_counts.get("triage", 0))
                    + int(status_counts.get("in_progress", 0)),
                    "resolved": int(status_counts.get("resolved", 0)),
                    "closed": int(status_counts.get("closed", 0)),
                },
                "source_options": sources,
                "time_zone": _data_quality_time_zone(
                    session, tenant_id, organization_id
                ),
                "last_updated_at": _normalize_utc(last_updated_at).isoformat()
                if last_updated_at
                else None,
            })
        except SQLAlchemyError as error:
            current_app.logger.exception(
                "Data-quality finding summary query failed: %s",
                type(error).__name__,
            )
            return jsonify({
                "error": "data_quality_summary_unavailable",
                "message": "Data-quality finding summary is temporarily unavailable.",
            }), 503
        finally:
            session.close()

    @bp.get("/api/v1/data-quality-findings/<record_id>/history")
    @require_auth("read:discrepancies")
    def data_quality_finding_history(record_id: str):
        tenant_id, user_id = _tenant_user()
        if not tenant_id:
            return jsonify({
                "error": "tenant_context_required",
                "message": "Authenticated tenant context is required.",
            }), 403
        try:
            page = max(1, min(1_000_000, int(request.args.get("page", "1"))))
            per_page = max(1, min(100, int(request.args.get("per_page", "20"))))
        except ValueError:
            return jsonify({
                "error": "invalid_pagination",
                "message": "page and per_page must be integers.",
            }), 400
        session = session_factory()
        try:
            organization_id, scope_error = _organization_scope(
                get_current_user(), session, tenant_id, user_id
            )
            if scope_error:
                return scope_error
            record_query = session.query(TenantWorkflowRecord).filter_by(
                id=record_id,
                tenant_id=tenant_id,
                domain="data_quality_finding",
            )
            if organization_id:
                record_query = record_query.filter(
                    TenantWorkflowRecord.organization_id == organization_id
                )
            if record_query.first() is None:
                return jsonify({
                    "error": "not_found",
                    "message": "Data-quality finding was not found.",
                }), 404

            history_query = session.query(ActionAuditEntry).filter(
                ActionAuditEntry.tenant_id == tenant_id,
                ActionAuditEntry.resource_type == "data_quality_finding",
                ActionAuditEntry.resource_id == record_id,
                ActionAuditEntry.outcome == "success",
            )
            total = history_query.count()
            entries = history_query.order_by(
                ActionAuditEntry.created_at.desc(),
                ActionAuditEntry.tenant_sequence.desc(),
            ).offset((page - 1) * per_page).limit(per_page).all()
            valid_statuses = VALID_STATUSES["data_quality_finding"]
            events = []
            for entry in reversed(entries):
                details = entry.details if isinstance(entry.details, dict) else {}
                operation = details.get("operation")
                if operation not in {"created", "updated", "status_transition"}:
                    operation = "updated"
                from_status = details.get("from_status")
                to_status = details.get("to_status")
                events.append({
                    "operation": operation,
                    "from_status": from_status if from_status in valid_statuses else None,
                    "to_status": to_status if to_status in valid_statuses else None,
                    "actor_type": "user" if entry.actor_type == "user" else "system",
                    "created_at": _normalize_utc(entry.created_at).isoformat(),
                })
            return jsonify({
                "items": events,
                "total": total,
                "page": page,
                "per_page": per_page,
            })
        except SQLAlchemyError as error:
            current_app.logger.exception(
                "Data-quality finding history query failed: %s",
                type(error).__name__,
            )
            return jsonify({
                "error": "data_quality_history_unavailable",
                "message": "Finding activity is temporarily unavailable.",
            }), 503
        finally:
            session.close()

    @bp.get("/api/v1/fraud-investigations/summary")
    @require_auth("read:discrepancies")
    def fraud_investigation_summary():
        tenant_id, user_id = _tenant_user()
        if not tenant_id:
            return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
        session = session_factory()
        try:
            organization_id, scope_error = _investigation_scope(
                get_current_user(), session, tenant_id, user_id
            )
            if scope_error:
                return scope_error
            case_query = session.query(TenantWorkflowRecord).filter(
                TenantWorkflowRecord.tenant_id == tenant_id,
                TenantWorkflowRecord.organization_id == organization_id,
                TenantWorkflowRecord.domain == "fraud_investigation",
            )
            status_counts = dict(case_query.with_entities(
                TenantWorkflowRecord.status,
                func.count(TenantWorkflowRecord.id),
            ).group_by(TenantWorkflowRecord.status).all())
            statuses = sorted(VALID_STATUSES["fraud_investigation"])
            by_status = {status: int(status_counts.get(status, 0)) for status in statuses}

            transaction_id_expression = TenantWorkflowRecord.payload["transaction_id"].as_string()
            risk_rows = session.query(
                FraudRiskAssessment.risk_level,
                FraudRiskAssessment.rules_triggered,
            ).select_from(TenantWorkflowRecord).join(
                Transaction,
                and_(
                    Transaction.id == transaction_id_expression,
                    Transaction.tenant_id == tenant_id,
                    Transaction.organization_id == organization_id,
                ),
            ).join(
                FraudRiskAssessment,
                and_(
                    FraudRiskAssessment.transaction_id == Transaction.id,
                    FraudRiskAssessment.tenant_id == tenant_id,
                ),
            ).filter(
                TenantWorkflowRecord.tenant_id == tenant_id,
                TenantWorkflowRecord.organization_id == organization_id,
                TenantWorkflowRecord.domain == "fraud_investigation",
            ).all()
            by_severity = {level: 0 for level in ("LOW", "MEDIUM", "HIGH", "CRITICAL")}
            by_category: dict[str, int] = {}
            for risk_level, rules_triggered in risk_rows:
                if risk_level in by_severity:
                    by_severity[risk_level] += 1
                if isinstance(rules_triggered, list):
                    for rule_code in set(rules_triggered):
                        if isinstance(rule_code, str) and re.fullmatch(r"[a-z0-9_]{1,64}", rule_code):
                            by_category[rule_code] = by_category.get(rule_code, 0) + 1

            outcome_expression = TenantWorkflowRecord.payload["resolution_outcome"].as_string()
            resolution_outcomes = dict(case_query.filter(
                TenantWorkflowRecord.status.in_(("resolved", "closed")),
                outcome_expression.is_not(None),
            ).with_entities(
                outcome_expression,
                func.count(TenantWorkflowRecord.id),
            ).group_by(outcome_expression).all())

            today_utc = datetime.now(timezone.utc).date()
            first_day = today_utc - timedelta(days=29)
            daily_counts = dict(case_query.filter(
                TenantWorkflowRecord.created_at
                >= datetime.combine(first_day, datetime.min.time(), timezone.utc),
            ).with_entities(
                func.date(TenantWorkflowRecord.created_at),
                func.count(TenantWorkflowRecord.id),
            ).group_by(func.date(TenantWorkflowRecord.created_at)).all())
            volume_over_time = []
            for offset in range(30):
                bucket_date = first_day + timedelta(days=offset)
                count = daily_counts.get(bucket_date)
                if count is None:
                    count = daily_counts.get(bucket_date.isoformat(), 0)
                volume_over_time.append({
                    "date": bucket_date.isoformat(),
                    "count": int(count or 0),
                })

            return jsonify({
                "total": int(sum(by_status.values())),
                "by_status": by_status,
                "by_severity": by_severity,
                "by_category": dict(sorted(by_category.items())),
                "high_priority": by_severity["HIGH"] + by_severity["CRITICAL"],
                "volume_over_time": volume_over_time,
                "resolution_outcomes": resolution_outcomes,
                "average_resolution_minutes": None,
            }), 200, {"Cache-Control": "private, no-store"}
        except SQLAlchemyError:
            current_app.logger.exception("Investigation summary query failed")
            return jsonify({
                "error": "investigation_summary_unavailable",
                "message": "Investigation summary is temporarily unavailable.",
            }), 503
        finally:
            session.close()

    @bp.get("/api/v1/fraud-investigations/investigators")
    @require_auth("read:discrepancies")
    def fraud_investigation_investigators():
        tenant_id, user_id = _tenant_user()
        if not tenant_id:
            return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
        session = session_factory()
        try:
            organization_id, scope_error = _investigation_scope(
                get_current_user(), session, tenant_id, user_id
            )
            if scope_error:
                return scope_error
            members = session.query(UserAccount).join(
                OrganizationMembership,
                and_(
                    OrganizationMembership.user_id == UserAccount.id,
                    OrganizationMembership.tenant_id == UserAccount.tenant_id,
                ),
            ).filter(
                UserAccount.tenant_id == tenant_id,
                UserAccount.status == "active",
                OrganizationMembership.tenant_id == tenant_id,
                OrganizationMembership.organization_id == organization_id,
                OrganizationMembership.active.is_(True),
            ).order_by(UserAccount.username.asc(), UserAccount.id.asc()).all()
            return jsonify({
                "items": [{
                    "id": member.id,
                    "name": member.username.strip() if isinstance(member.username, str) else member.id,
                } for member in members if _is_verified_investigation_account(member, tenant_id)],
            }), 200, {"Cache-Control": "private, no-store"}
        except SQLAlchemyError:
            current_app.logger.exception("Investigation member directory query failed")
            return jsonify({
                "error": "investigation_investigators_unavailable",
                "message": "The organization investigator list is temporarily unavailable.",
            }), 503
        finally:
            session.close()

    @bp.get("/api/v1/fraud-investigations/<record_id>/context")
    @require_auth("read:discrepancies")
    def fraud_investigation_context(record_id: str):
        result, error = _get_domain_record("fraud_investigation", record_id)
        if error:
            return error
        session, record = result
        try:
            payload = record.payload if isinstance(record.payload, dict) else {}
            transaction_id = payload.get("transaction_id")
            transaction = None
            risk_assessment = None
            related_exceptions = []
            reconciliation_status = None
            if isinstance(transaction_id, str) and transaction_id:
                transaction = session.query(Transaction).filter_by(
                    id=transaction_id,
                    tenant_id=record.tenant_id,
                    organization_id=record.organization_id,
                ).one_or_none()
                if transaction is None:
                    same_tenant_transaction = session.query(Transaction.id).filter_by(
                        id=transaction_id,
                        tenant_id=record.tenant_id,
                    ).first()
                    if same_tenant_transaction is None:
                        receipt_matches = session.query(Transaction).filter_by(
                            trans_id=transaction_id,
                            tenant_id=record.tenant_id,
                            organization_id=record.organization_id,
                        ).limit(2).all()
                        receipt_count = session.query(func.count(Transaction.id)).filter_by(
                            trans_id=transaction_id,
                            tenant_id=record.tenant_id,
                        ).scalar()
                        if len(receipt_matches) == 1 and receipt_count == 1:
                            transaction = receipt_matches[0]
            if transaction is not None:
                risk_assessment_id = payload.get("risk_assessment_id")
                if isinstance(risk_assessment_id, str) and risk_assessment_id:
                    risk_query = session.query(FraudRiskAssessment).filter_by(
                        tenant_id=record.tenant_id,
                        id=risk_assessment_id,
                    )
                    assessment = risk_query.one_or_none()
                    if assessment is not None and assessment.transaction_id not in {
                        transaction.id,
                        transaction.trans_id,
                    }:
                        assessment = None
                else:
                    assessment = session.query(FraudRiskAssessment).filter_by(
                        tenant_id=record.tenant_id,
                        transaction_id=transaction.id,
                    ).one_or_none()
                    if assessment is None:
                        legacy_assessments = session.query(FraudRiskAssessment).filter_by(
                            tenant_id=record.tenant_id,
                            transaction_id=transaction.trans_id,
                        ).limit(2).all()
                        receipt_count = session.query(func.count(Transaction.id)).filter_by(
                            tenant_id=record.tenant_id,
                            trans_id=transaction.trans_id,
                        ).scalar()
                        if len(legacy_assessments) == 1 and receipt_count == 1:
                            assessment = legacy_assessments[0]
                if assessment is not None:
                    risk_assessment = _investigation_risk_assessment_view(assessment)

                transaction_count = session.query(func.count(Transaction.id)).filter_by(
                    tenant_id=record.tenant_id,
                    organization_id=record.organization_id,
                    trans_id=transaction.trans_id,
                ).scalar()
                if transaction_count == 1:
                    match = session.query(ReconciliationMatch).filter_by(
                        tenant_id=record.tenant_id,
                        transaction_id=transaction.trans_id,
                    ).order_by(
                        ReconciliationMatch.created_at.desc(),
                        ReconciliationMatch.id.desc(),
                    ).first()
                    reconciliation_status = match.status if match is not None else None

                discrepancies = session.query(Discrepancy).filter_by(
                    tenant_id=record.tenant_id,
                    source_type="transaction",
                    source_transaction_id=transaction.id,
                ).order_by(Discrepancy.detected_at.desc(), Discrepancy.id.asc()).all()
                related_exceptions = [{
                    "id": item.id,
                    "category": item.anomaly_type,
                    "severity": item.severity,
                    "status": item.status,
                    "detected_at": item.detected_at.isoformat() if item.detected_at else None,
                } for item in discrepancies]

            related_transaction = None
            if transaction is not None:
                related_transaction = {
                    "id": transaction.id,
                    "receipt_number": transaction.trans_id,
                    "reference": transaction.external_reference
                    or transaction.provider_transaction_id,
                    "amount": str(transaction.trans_amount),
                    "currency": transaction.currency,
                    "transaction_type": transaction.provider,
                    "transaction_date": transaction.trans_time,
                    "source_account_reference": transaction.provider_account_id,
                    "status": transaction.status,
                    "reconciliation_status": reconciliation_status,
                }
            return jsonify({
                "transaction": related_transaction,
                "risk_assessment": risk_assessment,
                "related_exceptions": related_exceptions,
            }), 200, {"Cache-Control": "private, no-store"}
        except SQLAlchemyError:
            current_app.logger.exception(
                "Investigation context query failed (record_id=%s)",
                record_id,
            )
            return jsonify({
                "error": "investigation_context_unavailable",
                "message": "Investigation context is temporarily unavailable.",
            }), 503
        finally:
            session.close()

    @bp.get("/api/v1/fraud-investigations/<record_id>/timeline")
    @require_auth("read:discrepancies")
    def fraud_investigation_timeline(record_id: str):
        result, error = _get_domain_record("fraud_investigation", record_id)
        if error:
            return error
        session, record = result
        try:
            try:
                page = max(1, min(1_000_000, int(request.args.get("page", "1"))))
                per_page = max(1, min(100, int(request.args.get("per_page", "25"))))
            except ValueError:
                return jsonify({
                    "error": "invalid_pagination",
                    "message": "page and per_page must be integers.",
                }), 400
            query = session.query(ActionAuditEntry).filter(
                ActionAuditEntry.tenant_id == record.tenant_id,
                ActionAuditEntry.resource_type == "fraud_investigation",
                ActionAuditEntry.resource_id == record.id,
            )
            total = query.count()
            events = query.order_by(
                ActionAuditEntry.created_at.desc(),
                ActionAuditEntry.id.desc(),
            ).offset((page - 1) * per_page).limit(per_page).all()
            items = []
            for event in reversed(events):
                details = event.details if isinstance(event.details, dict) else {}
                items.append({
                    "id": event.id,
                    "action": event.action,
                    "operation": details.get("operation"),
                    "status_version": details.get("status_version"),
                    "reason": details.get("reason") if isinstance(details.get("reason"), str) else None,
                    "actor": event.actor_display_name or event.actor,
                    "actor_id": event.actor_id,
                    "created_at": event.created_at.isoformat(),
                })
            return jsonify({
                "items": items,
                "page": page,
                "per_page": per_page,
                "total": total,
            }), 200, {"Cache-Control": "private, no-store"}
        except SQLAlchemyError:
            current_app.logger.exception(
                "Investigation timeline query failed (record_id=%s)",
                record_id,
            )
            return jsonify({
                "error": "investigation_timeline_unavailable",
                "message": "Investigation timeline is temporarily unavailable.",
            }), 503
        finally:
            session.close()

    @bp.get("/api/v1/reconciliation-runs/<record_id>/results")
    @require_auth("read:transactions")
    def reconciliation_run_results(record_id: str):
        result, error = _get_domain_record("reconciliation_run", record_id)
        if error:
            return error
        session, run = result
        try:
            try:
                page = max(1, min(1_000_000, int(request.args.get("page", "1"))))
                per_page = max(1, min(100, int(request.args.get("per_page", "25"))))
            except ValueError:
                return jsonify({
                    "error": "invalid_pagination",
                    "message": "page and per_page must be integers.",
                }), 400

            status = request.args.get("status", "").strip().upper()
            supported_match_statuses = {
                "MATCHED", "UNMATCHED", "PARTIAL", "MISMATCH",
                "DUPLICATE", "PENDING", "EXCEPTION", "AMBIGUOUS",
            }
            if status and status not in supported_match_statuses:
                return jsonify({
                    "error": "invalid_status",
                    "message": "Unsupported reconciliation result status.",
                }), 400
            search = request.args.get("q", "").strip()[:200]

            base_query = session.query(ReconciliationMatch, Transaction).join(
                Transaction,
                reconciliation_match_source(),
            ).join(
                ReconciliationBatchRunItem,
                and_(
                    ReconciliationBatchRunItem.tenant_id == Transaction.tenant_id,
                    ReconciliationBatchRunItem.transaction_id == Transaction.id,
                    ReconciliationBatchRunItem.run_id == ReconciliationMatch.reconciliation_run_id,
                ),
            ).filter(
                ReconciliationMatch.tenant_id == run.tenant_id,
                ReconciliationMatch.reconciliation_run_id == run.id,
                ReconciliationBatchRunItem.status == "completed",
            )
            if run.organization_id:
                base_query = base_query.filter(
                    Transaction.organization_id == run.organization_id,
                )

            if status:
                filtered_query = base_query.filter(ReconciliationMatch.status == status)
            else:
                filtered_query = base_query
            if search:
                pattern = f"%{search}%"
                filtered_query = filtered_query.filter(or_(
                    ReconciliationMatch.id.ilike(pattern),
                    ReconciliationMatch.transaction_id.ilike(pattern),
                    Transaction.provider_transaction_id.ilike(pattern),
                    Transaction.external_reference.ilike(pattern),
                ))

            total = filtered_query.count()
            rows = filtered_query.order_by(
                ReconciliationMatch.match_timestamp.desc(),
                ReconciliationMatch.id.asc(),
            ).offset((page - 1) * per_page).limit(per_page).all()

            grouped = base_query.with_entities(
                ReconciliationMatch.status,
                func.count(ReconciliationMatch.id),
                func.sum(case(
                    (Transaction.currency == "KES", Transaction.trans_amount),
                    else_=Decimal("0.00"),
                )),
            ).group_by(ReconciliationMatch.status).all()
            counts_by_status = {str(row[0]): int(row[1] or 0) for row in grouped}
            values_by_status = {
                str(row[0]): format(Decimal(row[2] or 0), "f")
                for row in grouped
            }
            considered = sum(
                count for result_status, count in counts_by_status.items()
                if result_status != "PENDING"
            )
            matched = counts_by_status.get("MATCHED", 0)
            return jsonify({
                "run_id": run.id,
                "items": [
                    {
                        "id": match.id,
                        "transaction_id": transaction.id,
                        "transaction_reference": match.transaction_id,
                        "amount": format(Decimal(transaction.trans_amount), "f"),
                        "currency": transaction.currency,
                        "status": match.status,
                        "match_score": float(match.match_score),
                        "match_timestamp": (
                            match.match_timestamp.isoformat()
                            if match.match_timestamp else None
                        ),
                        "processing_latency_ms": float(match.processing_latency_ms),
                        "matching_rules": (
                            list(match.matching_rules)
                            if isinstance(match.matching_rules, list)
                            else []
                        ),
                    }
                    for match, transaction in rows
                ],
                "page": page,
                "per_page": per_page,
                "total": total,
                "summary": {
                    "total": sum(counts_by_status.values()),
                    "matched": matched,
                    "partial": counts_by_status.get("PARTIAL", 0),
                    "unmatched": counts_by_status.get("UNMATCHED", 0),
                    "exceptions": sum(
                        counts_by_status.get(result_status, 0)
                        for result_status in ("MISMATCH", "DUPLICATE", "EXCEPTION", "AMBIGUOUS")
                    ),
                    "match_rate": round(matched * 100 / considered, 2) if considered else None,
                    "matched_value_kes": values_by_status.get("MATCHED", "0.00"),
                    "unmatched_value_kes": values_by_status.get("UNMATCHED", "0.00"),
                    "counts_by_status": counts_by_status,
                },
            })
        except SQLAlchemyError:
            session.rollback()
            current_app.logger.exception("reconciliation_run_results_unavailable")
            return jsonify({
                "error": "reconciliation_results_unavailable",
                "message": "Run results are temporarily unavailable. Please retry.",
            }), 503
        finally:
            session.close()

    @bp.get("/api/v1/report-runs/<record_id>/download")
    @require_auth("read:analytics")
    def report_run_download(record_id: str):
        result, error = _get_domain_record("report_run", record_id, for_update=True)
        if error:
            return error
        session, record = result
        try:
            payload = dict(record.payload or {})
            artifact = payload.get("artifact")
            object_key = payload.get("artifact_object_key")
            if record.status == "expired":
                return jsonify({
                    "error": "report_expired",
                    "message": "This report artifact has expired.",
                }), 410
            if record.status != "completed" or not isinstance(artifact, dict) or not object_key:
                return jsonify({
                    "error": "report_not_downloadable",
                    "message": "This report has no available generated artifact.",
                }), 409
            try:
                expires_at = datetime.fromisoformat(artifact["expires_at"].replace("Z", "+00:00"))
                if expires_at.tzinfo is None:
                    raise ValueError("Artifact expiry must be timezone-aware")
            except (KeyError, AttributeError, ValueError):
                return jsonify({
                    "error": "report_not_downloadable",
                    "message": "This report has no available generated artifact.",
                }), 409
            now = datetime.now(timezone.utc)
            seconds_remaining = int((expires_at - now).total_seconds())
            if seconds_remaining < 1:
                previous_status = record.status
                record.status = "expired"
                artifact["status"] = "expired"
                payload["artifact"] = artifact
                record.payload = payload
                tenant_id, user_id = _tenant_user()
                record.updated_by = user_id
                record.updated_at = now
                _record_workflow_audit(
                    session,
                    tenant_id=tenant_id,
                    user_id=user_id,
                    action="report.expired",
                    domain="report_run",
                    record_id=record.id,
                    operation="report.expired",
                    version=record.version,
                    details={"previous_status": previous_status, "new_status": "expired"},
                )
                session.commit()
                return jsonify({
                    "error": "report_expired",
                    "message": "This report artifact has expired.",
                }), 410
            lifetime = min(seconds_remaining, DOWNLOAD_URL_TTL_SECONDS)
            download_url = create_download_url(object_key, expires_in=lifetime)
            link_expiry = (now + timedelta(seconds=lifetime)).isoformat()
            tenant_id, user_id = _tenant_user()
            _record_workflow_audit(
                session,
                tenant_id=tenant_id,
                user_id=user_id,
                action="report.download_link_issued",
                domain="report_run",
                record_id=record.id,
                operation="report.download_link_issued",
                version=record.version,
                details={
                    "expires_at": link_expiry,
                    "format": artifact.get("format"),
                },
            )
            session.commit()
            return jsonify({
                "download_url": download_url,
                "expires_at": link_expiry,
            })
        except ReportExportError:
            session.rollback()
            return jsonify({
                "error": "report_download_unavailable",
                "message": "The report download is temporarily unavailable.",
            }), 503
        finally:
            session.close()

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
            roles = AuthRBAC.normalize_roles(getattr(principal, "roles", []))
            if not roles.intersection({"owner", "super-admin"}):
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
                    and bool(roles.intersection({"owner", "super-admin"}))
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

    @bp.get("/api/v1/matching-rules/<record_id>/versions")
    @require_auth("read:discrepancies")
    def matching_rule_versions(record_id):
        tenant_id, _ = _tenant_user()
        if not tenant_id:
            return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
        result, error = _get_domain_record("matching_rule", record_id)
        if error:
            return error
        session, record = result
        try:
            audit_entries = session.query(ActionAuditEntry).filter(
                ActionAuditEntry.tenant_id == tenant_id,
                ActionAuditEntry.resource_type == "matching_rule",
                ActionAuditEntry.resource_id == record.id,
                ActionAuditEntry.outcome == "success",
            ).order_by(
                ActionAuditEntry.created_at.asc(),
                ActionAuditEntry.tenant_sequence.asc(),
            ).all()
            versions = []
            for entry in audit_entries:
                details = entry.details if isinstance(entry.details, dict) else {}
                snapshot = details.get("configuration_snapshot")
                version = details.get("status_version")
                if not isinstance(snapshot, dict) or not isinstance(version, int):
                    continue
                versions.append({
                    "version": version,
                    "operation": details.get("operation"),
                    "changed_by": entry.actor_id or entry.actor,
                    "changed_at": entry.created_at.isoformat() if entry.created_at else None,
                    "configuration": snapshot,
                })
            recorded_versions = {item["version"] for item in versions}
            return jsonify({
                "items": versions,
                "current_version": record.version,
                "history_complete": recorded_versions == set(range(1, record.version + 1)),
            })
        finally:
            session.close()

    @bp.get("/api/v1/risk-rules/<record_id>/versions")
    @require_auth("read:discrepancies")
    def risk_rule_versions(record_id):
        tenant_id, _ = _tenant_user()
        if not tenant_id:
            return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
        result, error = _get_domain_record("risk_rule", record_id)
        if error:
            return error
        session, record = result
        try:
            audit_entries = session.query(ActionAuditEntry).filter(
                ActionAuditEntry.tenant_id == tenant_id,
                ActionAuditEntry.resource_type == "risk_rule",
                ActionAuditEntry.resource_id == record.id,
                ActionAuditEntry.outcome == "success",
            ).order_by(
                ActionAuditEntry.created_at.asc(),
                ActionAuditEntry.tenant_sequence.asc(),
            ).all()
            versions = []
            for entry in audit_entries:
                details = entry.details if isinstance(entry.details, dict) else {}
                snapshot = details.get("configuration_snapshot")
                version = details.get("status_version")
                if not isinstance(snapshot, dict) or not isinstance(version, int):
                    continue
                versions.append({
                    "version": version,
                    "operation": details.get("operation"),
                    "reason": details.get("reason"),
                    "changed_by": entry.actor_id or entry.actor,
                    "changed_at": entry.created_at.isoformat() if entry.created_at else None,
                    "configuration": snapshot,
                })
            recorded_versions = {item["version"] for item in versions}
            return jsonify({
                "items": versions,
                "current_version": record.version,
                "history_complete": recorded_versions == set(range(1, record.version + 1)),
            })
        finally:
            session.close()

    @bp.get("/api/v1/risk-rules/<record_id>/executions")
    @require_auth("read:discrepancies")
    def risk_rule_executions(record_id):
        tenant_id, _ = _tenant_user()
        if not tenant_id:
            return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
        result, error = _get_domain_record("risk_rule", record_id)
        if error:
            return error
        session, record = result
        try:
            try:
                page = max(1, min(1_000_000, int(request.args.get("page", "1"))))
                per_page = max(1, min(100, int(request.args.get("per_page", "25"))))
            except ValueError:
                return jsonify({"error": "invalid_pagination", "message": "page and per_page must be integers."}), 400
            execution_type = request.args.get("type", "").strip().lower()
            if execution_type and execution_type not in {"live", "simulation"}:
                return jsonify({"error": "invalid_execution_type", "message": "type must be live or simulation."}), 400
            query = session.query(RiskRuleExecution).filter(
                RiskRuleExecution.tenant_id == tenant_id,
                RiskRuleExecution.organization_id == record.organization_id,
                RiskRuleExecution.rule_id == record.id,
            )
            if execution_type:
                query = query.filter(RiskRuleExecution.execution_type == execution_type)
            total = query.count()
            summary = {
                "evaluated": query.count(),
                "matched": query.filter(RiskRuleExecution.result == "matched").count(),
                "not_matched": query.filter(RiskRuleExecution.result == "not_matched").count(),
                "errors": query.filter(RiskRuleExecution.result == "error").count(),
            }
            entries = query.order_by(
                RiskRuleExecution.evaluated_at.desc(),
                RiskRuleExecution.id.desc(),
            ).offset((page - 1) * per_page).limit(per_page).all()
            return jsonify({
                "items": [{
                    "id": item.id,
                    "run_id": item.run_id,
                    "execution_type": item.execution_type,
                    "result": item.result,
                    "rule_code": item.rule_code,
                    "rule_version": item.rule_version,
                    "priority": item.priority,
                    "severity": item.severity,
                    "evaluated_at": item.evaluated_at.isoformat(),
                    "duration_ms": item.duration_ms,
                    "error_code": item.error_code,
                    "simulation_run_id": item.simulation_run_id,
                } for item in entries],
                "summary": summary,
                "page": page,
                "per_page": per_page,
                "total": total,
            })
        finally:
            session.close()

    @bp.post("/api/v1/risk-rules/<record_id>/simulate")
    @require_auth("write:discrepancies")
    def simulate_risk_rule(record_id):
        tenant_id, user_id = _tenant_user()
        if not tenant_id or not user_id:
            return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
        body, body_error = _json_object()
        if body_error:
            return body_error
        if set(body) != {"start_at", "end_at"}:
            return jsonify({"error": "invalid_simulation_scope", "message": "Only start_at and end_at may be supplied."}), 400
        idempotency_key = request.headers.get("Idempotency-Key", "").strip()
        if not re.fullmatch(r"[A-Za-z0-9._:-]{16,128}", idempotency_key):
            return jsonify({"error": "idempotency_key_required", "message": "Provide an Idempotency-Key between 16 and 128 safe characters."}), 400
        parsed_bounds = {}
        for field_name in ("start_at", "end_at"):
            value = body.get(field_name)
            if not isinstance(value, str):
                return jsonify({"error": "invalid_simulation_scope", "message": f"{field_name} must be an ISO-8601 timestamp with timezone."}), 400
            try:
                parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            except ValueError:
                return jsonify({"error": "invalid_simulation_scope", "message": f"{field_name} must be an ISO-8601 timestamp with timezone."}), 400
            if parsed.tzinfo is None or parsed.utcoffset() is None:
                return jsonify({"error": "invalid_simulation_scope", "message": f"{field_name} must include a timezone."}), 400
            parsed_bounds[field_name] = parsed.astimezone(timezone.utc)
        start_at, end_at = parsed_bounds["start_at"], parsed_bounds["end_at"]
        duration_seconds = (end_at - start_at).total_seconds()
        if duration_seconds < 0 or duration_seconds > 7 * 24 * 3600:
            return jsonify({"error": "invalid_simulation_period", "message": "The simulation period must be ordered and no longer than seven days."}), 400

        result, record_error = _get_domain_record("risk_rule", record_id, for_update=True)
        if record_error:
            return record_error
        session, record = result
        started_at = datetime.now(timezone.utc)
        timer_start = time.perf_counter()
        try:
            prior_run = session.query(RiskRuleSimulationRun).filter_by(
                tenant_id=tenant_id,
                rule_id=record.id,
                created_by=user_id,
                idempotency_key=idempotency_key,
            ).first()
            if prior_run is not None:
                prior_scope = prior_run.input_scope if isinstance(prior_run.input_scope, dict) else {}
                if prior_scope.get("start_at") != start_at.isoformat() or prior_scope.get("end_at") != end_at.isoformat():
                    return jsonify({
                        "error": "idempotency_key_conflict",
                        "message": "This idempotency key was already used for a different simulation period.",
                    }), 409
                return jsonify({
                    "run": {
                        "id": prior_run.id,
                        "status": prior_run.status,
                        "rule_id": prior_run.rule_id,
                        "rule_version": prior_run.rule_version,
                        "input_scope": prior_run.input_scope,
                        "evaluated_count": prior_run.evaluated_count,
                        "matched_count": prior_run.matched_count,
                        "not_matched_count": prior_run.evaluated_count - prior_run.matched_count - prior_run.error_count,
                        "error_count": prior_run.error_count,
                        "duration_ms": prior_run.duration_ms,
                        "started_at": prior_run.started_at.isoformat(),
                        "completed_at": prior_run.completed_at.isoformat(),
                    },
                    "production_alerts_created": 0,
                    "source_transactions_modified": 0,
                    "duplicate_request": True,
                })
            transaction_query = session.query(Transaction).filter(
                Transaction.tenant_id == tenant_id,
                Transaction.organization_id == record.organization_id,
                Transaction.provider == "mpesa",
                Transaction.created_at >= start_at,
                Transaction.created_at <= end_at,
            )
            transaction_count = transaction_query.count()
            if transaction_count > 500:
                return jsonify({
                    "error": "simulation_scope_too_large",
                    "message": "The selected period contains more than 500 M-Pesa transactions. Choose a narrower period.",
                    "transaction_count": transaction_count,
                    "maximum_transactions": 500,
                }), 422
            transactions = transaction_query.order_by(Transaction.created_at.asc(), Transaction.id.asc()).all()
            simulation_id = "rrsim_" + uuid.uuid4().hex
            payload = dict(record.payload or {})
            config = {
                **payload,
                "_rule_id": record.id,
                "_rule_version": record.version,
                "_rule_title": record.title,
            }
            matched_count = 0
            error_count = 0
            for transaction in transactions:
                item_started = time.perf_counter()
                result_code = "not_matched"
                error_code = None
                try:
                    history_rows = session.query(Transaction).filter(
                        Transaction.tenant_id == tenant_id,
                        Transaction.organization_id == record.organization_id,
                        Transaction.provider == "mpesa",
                        Transaction.provider_account_id == transaction.provider_account_id,
                        Transaction.created_at < transaction.created_at,
                    ).order_by(Transaction.created_at.desc(), Transaction.id.desc()).limit(100).all()
                    transaction_data = {
                        "TransID": transaction.trans_id,
                        "TransAmount": str(transaction.trans_amount),
                        "MSISDN": transaction.msisdn,
                        "BusinessShortCode": transaction.business_short_code,
                        "TransTime": transaction.trans_time,
                        "Currency": transaction.currency,
                    }
                    history = [{
                        "TransID": item.trans_id,
                        "TransAmount": str(item.trans_amount),
                        "MSISDN": item.msisdn,
                        "BusinessShortCode": item.business_short_code,
                        "TransTime": item.trans_time,
                        "Currency": item.currency,
                    } for item in history_rows]
                    decision = assess_transaction(transaction_data, history, rule_configs=[config])
                    is_match = record.payload.get("rule_code") in decision.rules_triggered
                    result_code = "matched" if is_match else "not_matched"
                    matched_count += int(is_match)
                except Exception as exc:
                    result_code = "error"
                    error_code = type(exc).__name__[:64]
                    error_count += 1
                item_duration_ms = max(0, int((time.perf_counter() - item_started) * 1000))
                session.add(RiskRuleExecution(
                    id="rrex_" + uuid.uuid4().hex,
                    run_id=simulation_id,
                    tenant_id=tenant_id,
                    organization_id=record.organization_id,
                    rule_id=record.id,
                    rule_version=record.version,
                    rule_code=str(payload["rule_code"]),
                    priority=int(payload["priority"]),
                    severity=str(payload["severity"]),
                    transaction_id=transaction.trans_id,
                    execution_type="simulation",
                    simulation_run_id=simulation_id,
                    result=result_code,
                    error_code=error_code,
                    duration_ms=item_duration_ms,
                    evaluated_at=datetime.now(timezone.utc),
                ))

            completed_at = datetime.now(timezone.utc)
            elapsed_ms = max(0, int((time.perf_counter() - timer_start) * 1000))
            run_status = "completed_with_errors" if error_count else "completed"
            scope = {
                "provider": "mpesa",
                "start_at": start_at.isoformat(),
                "end_at": end_at.isoformat(),
                "transaction_count": len(transactions),
                "maximum_transactions": 500,
            }
            session.add(RiskRuleSimulationRun(
                id=simulation_id,
                tenant_id=tenant_id,
                organization_id=record.organization_id,
                rule_id=record.id,
                rule_version=record.version,
                created_by=user_id,
                idempotency_key=idempotency_key,
                status=run_status,
                input_scope=scope,
                evaluated_count=len(transactions),
                matched_count=matched_count,
                error_count=error_count,
                duration_ms=elapsed_ms,
                started_at=started_at,
                completed_at=completed_at,
                created_at=completed_at,
            ))
            _record_workflow_audit(
                session,
                tenant_id=tenant_id,
                user_id=user_id,
                action="risk_rule.simulated",
                domain="risk_rule",
                record_id=record.id,
                operation="simulation.completed",
                version=record.version,
                event_key=simulation_id,
                details={
                    "simulation_run_id": simulation_id,
                    "simulation_status": run_status,
                    "input_scope": scope,
                    "evaluated_count": len(transactions),
                    "matched_count": matched_count,
                    "error_count": error_count,
                    "duration_ms": elapsed_ms,
                },
            )
            session.commit()
            return jsonify({
                "run": {
                    "id": simulation_id,
                    "status": run_status,
                    "rule_id": record.id,
                    "rule_version": record.version,
                    "input_scope": scope,
                    "evaluated_count": len(transactions),
                    "matched_count": matched_count,
                    "not_matched_count": len(transactions) - matched_count - error_count,
                    "error_count": error_count,
                    "duration_ms": elapsed_ms,
                    "started_at": started_at.isoformat(),
                    "completed_at": completed_at.isoformat(),
                },
                "production_alerts_created": 0,
                "source_transactions_modified": 0,
            }), 201
        except SQLAlchemyError:
            session.rollback()
            current_app.logger.exception("Risk-rule simulation persistence failed (rule_id=%s).", record.id)
            return jsonify({"error": "risk_rule_simulation_unavailable", "message": "Simulation results could not be recorded safely."}), 503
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
                details={"configuration_snapshot": _matching_rule_snapshot(record)},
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
    @require_auth("write:investigation_notes")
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
        result, error = _get_domain_record(
            "fraud_investigation", record_id, for_update=True
        )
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
                "evidence_id": "ev_" + uuid.uuid4().hex,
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
                operation="evidence_added", version=record.version,
                details={
                    "evidence_id": evidence_items[-1]["evidence_id"],
                    "evidence_type": evidence_items[-1]["type"],
                },
            )
            session.commit()
            return jsonify({"item": _serialize(record)}), 201
        except Exception:
            session.rollback()
            return jsonify({"error": "evidence_persistence_failed", "message": "Evidence could not be attached."}), 500
        finally:
            session.close()

    @bp.get("/api/v1/fraud-investigations/<record_id>/evidence")
    @require_auth("read:discrepancies")
    def list_investigation_evidence(record_id):
        result, error = _get_domain_record("fraud_investigation", record_id)
        if error:
            return error
        session, record = result
        try:
            return jsonify({
                "items": list((record.payload or {}).get("evidence") or []),
                "version": record.version,
            })
        finally:
            session.close()

    @bp.get("/api/v1/fraud-investigations/<record_id>/evidence/export")
    @require_auth("read:discrepancies")
    def export_investigation_evidence(record_id):
        tenant_id, user_id = _tenant_user()
        result, error = _get_domain_record("fraud_investigation", record_id)
        if error:
            return error
        session, record = result
        try:
            evidence_items = list((record.payload or {}).get("evidence") or [])
            _record_workflow_audit(
                session,
                tenant_id=tenant_id,
                user_id=user_id,
                action="evidence.exported",
                domain="fraud_investigation",
                record_id=record.id,
                operation="evidence_exported",
                version=record.version,
                details={
                    "evidence_count": len(evidence_items),
                    "evidence_ids": [
                        item["evidence_id"]
                        for item in evidence_items
                        if isinstance(item, dict) and isinstance(item.get("evidence_id"), str)
                    ],
                },
                event_key=uuid.uuid4().hex,
            )
            session.commit()
            return Response(
                json.dumps({"items": evidence_items}, ensure_ascii=False),
                mimetype="application/json",
                headers={
                    "Cache-Control": "private, no-store",
                    "Content-Disposition": f'attachment; filename="investigation-{record.id}-evidence.json"',
                },
            )
        except Exception:
            session.rollback()
            return jsonify({
                "error": "evidence_export_failed",
                "message": "Evidence export could not be audited or generated.",
            }), 500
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
            if (
                investigator is None
                or not _is_verified_investigation_account(investigator, tenant_id)
                or (
                    record.organization_id
                    and not _is_organization_member(
                        session, investigator, record.organization_id, tenant_id
                    )
                )
            ):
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
                    or (
                        record.organization_id
                        and not _is_organization_member(
                            session, previous_assignee, record.organization_id, tenant_id
                        )
                    )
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
                        "investigation_link": app_url("/dashboard"),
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
                        "investigation_link": app_url("/dashboard"),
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

    def _owned_support_case_query(session, record_id, tenant_id, user_id):
        query = session.query(TenantWorkflowRecord).filter_by(
            id=record_id,
            tenant_id=tenant_id,
            domain="support_case",
            created_by=user_id,
        )
        principal = get_current_user()
        if getattr(principal, "organization_id_explicit", False):
            query = query.filter(
                TenantWorkflowRecord.organization_id
                == getattr(principal, "organization_id", None)
            )
        return query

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
            record = _owned_support_case_query(
                session, record_id, tenant_id, user_id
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
            and AuthRBAC.has_role(user, "super-admin")
            and AuthRBAC.check_permission(user, "manage:all_tenants")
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
            record = _owned_support_case_query(
                session, record_id, tenant_id, user_id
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
            record = _owned_support_case_query(
                session, record_id, tenant_id, user_id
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
            record = _owned_support_case_query(
                session, record_id, tenant_id, user_id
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
            record = _owned_support_case_query(
                session, record_id, tenant_id, user_id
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
            and AuthRBAC.has_role(user, "super-admin")
            and AuthRBAC.check_permission(user, "manage:all_tenants")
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
            and AuthRBAC.has_role(user, "super-admin")
            and AuthRBAC.check_permission(user, "manage:all_tenants")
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
                                    app_url("/dashboard")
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
