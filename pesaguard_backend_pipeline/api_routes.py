"""
Versioned Data APIs and developer infrastructure for PesaGuard.

Consolidates versioned transaction APIs, reconciliation result APIs,
risk-event APIs, report/export APIs, webhook event contracts, API usage/
latency metrics, idempotency keys, pagination/filtering, rate limiting,
API schema documentation, and request tracing/correlation IDs.

All endpoints are registered under the /api/v1 URL prefix and are
tenant-isolated, authenticated, rate-limited, and traced.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import re
import re
import secrets
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlencode, urlsplit

import jwt
import requests
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from flask import Blueprint, jsonify, make_response, redirect, request
from jwt.algorithms import RSAAlgorithm
from sqlalchemy import func, or_, text
from sqlalchemy.orm import sessionmaker

from api_governance import ApiVersioningService
from auth_rbac import (
    ALGORITHM,
    JWT_AUDIENCE,
    JWT_ISSUER,
    TENANT_ID_PATTERN,
    AuthRBAC,
    _jwt_signing_key,
    get_current_user,
    require_auth,
)
from data_protection import decrypt_value, encrypt_value
from database_service import create_database_engine
from environment import required_env
from logging_utils import get_correlation_id
from metrics import record_business_metric, record_http_request
from models import (
    Alert,
    AuditEvent,
    Discrepancy,
    ExternalIdentity,
    IdempotencyRecord,
    OIDCProvider,
    ProcessedTransaction,
    RateLimitRecord,
    ReconciliationMatch,
    ReportExport,
    RiskEvent,
    ScheduledReport,
    Transaction,
    TransactionEvent,
    TransactionVersion,
    TenantRecord,
    UserAccount,
    UserIdentity,
    UserSession,
    WebhookConfig,
)
from rate_limiter import RateLimiter, rate_limit
from request_context import RequestContext

logger = logging.getLogger(__name__)

bp = Blueprint("api_routes", __name__, url_prefix="/api/v1")

api_versioning_service = ApiVersioningService()
api_rate_limiter = RateLimiter()
api_rate_limiter.set_limits(int(os.getenv("PESAGUARD_API_RATE_LIMIT_PER_MINUTE", "120")))


def _tenant_id_from_context() -> tuple[Optional[str], Optional[tuple]]:
    """Extract and validate tenant ID from authenticated user + X-Tenant-ID header."""
    user = get_current_user()
    authenticated_tenant = str(getattr(user, "tenant_id", "") or "").strip()
    requested_tenant = request.headers.get("X-Tenant-ID", "").strip()

    if authenticated_tenant and requested_tenant and requested_tenant != authenticated_tenant:
        return None, (
            jsonify({"error": "tenant_access_denied", "message": "Tenant access denied."}),
            403,
        )

    tenant_id = authenticated_tenant or requested_tenant
    if not tenant_id:
        return None, (
            jsonify({"error": "tenant_context_required", "message": "Tenant context is required."}),
            400,
        )
    if not TENANT_ID_PATTERN.fullmatch(tenant_id):
        return None, (
            jsonify({"error": "invalid_tenant_id", "message": "Tenant ID is invalid."}),
            400,
        )
    return tenant_id, None


def _pagination_params() -> tuple[int, int]:
    """Parse page and per_page query params with sane bounds."""
    try:
        page = max(1, int(request.args.get("page", "1")))
    except (TypeError, ValueError):
        page = 1
    try:
        per_page = min(100, max(1, int(request.args.get("per_page", "20"))))
    except (TypeError, ValueError):
        per_page = 20
    return page, per_page


def _paginate(query: Any, page: int, per_page: int) -> tuple[list[Any], int]:
    """Apply pagination to a SQLAlchemy query and return (items, total)."""
    total = query.count()
    items = query.offset((page - 1) * per_page).limit(per_page).all()
    return items, total


def _meta_pagination(page: int, per_page: int, total: int) -> Dict[str, Any]:
    pages = max(1, (total + per_page - 1) // per_page)
    return {
        "page": page,
        "per_page": per_page,
        "total": total,
        "pages": pages,
        "has_next": page < pages,
        "has_prev": page > 1,
    }


def _iso(dt: Optional[datetime]) -> Optional[str]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat()


def _record_api_metric(endpoint: str, status: int, tenant_id: str) -> None:
    """Record API usage/latency business metrics."""
    try:
        record_http_request(endpoint=endpoint, status=status)
        record_business_metric("api_requests_total")
        if status >= 400:
            record_business_metric("api_request_errors_total")
    except Exception:
        pass


def _apply_rate_limit(tenant_id: str, endpoint: str) -> Optional[tuple]:
    """Apply per-tenant rate limiting; returns a 429 response if limited."""
    try:
        client_id = f"tenant:{tenant_id}"
        allowed, status = api_rate_limiter.is_allowed(client_id, endpoint)
        if not allowed:
            retry_after = status.get("reset_in", 60)
            resp = jsonify({
                "error": "rate_limit_exceeded",
                "message": "Too many requests. Please slow down.",
                "retry_after": retry_after,
            })
            resp.status_code = 429
            resp.headers["Retry-After"] = str(retry_after)
            resp.headers["X-RateLimit-Limit"] = str(status.get("limit", 120))
            resp.headers["X-RateLimit-Remaining"] = "0"
            resp.headers["X-RateLimit-Reset"] = str(retry_after)
            return resp
    except Exception:
        try:
            from metrics import record_security_event
            record_security_event()
        except Exception:
            pass
    return None


def _response_headers() -> Dict[str, str]:
    headers: Dict[str, str] = {}
    correlation_id = get_correlation_id()
    if correlation_id:
        headers["X-Correlation-ID"] = correlation_id
    headers["X-API-Version"] = "1.0"
    return headers


# ---------------------------------------------------------------------------
# Transactions
# ---------------------------------------------------------------------------

@bp.get("/transactions")
@require_auth(required_permission="read:transactions")
@rate_limit(max_requests_per_minute=120)
def list_transactions():
    tenant_id, error = _tenant_id_from_context()
    if error is not None:
        return error

    rl_response = _apply_rate_limit(tenant_id, "/api/v1/transactions")
    if rl_response is not None:
        return rl_response

    from event_store import EventStore
    event_store = EventStore()
    event_store._ensure_ready()
    session = event_store.Session()

    try:
        query = session.query(Transaction).filter(Transaction.tenant_id == tenant_id)

        status = request.args.get("status", "").strip()
        if status:
            query = query.filter(Transaction.status == status)
        provider = request.args.get("provider", "").strip()
        if provider:
            query = query.filter(Transaction.provider == provider)
        currency = request.args.get("currency", "").strip()
        if currency:
            query = query.filter(Transaction.currency == currency.upper())
        trans_id = request.args.get("trans_id", "").strip()
        if trans_id:
            query = query.filter(Transaction.trans_id == trans_id)
        msisdn = request.args.get("msisdn", "").strip()
        if msisdn:
            query = query.filter(Transaction.msisdn == msisdn)
        from_str = request.args.get("from", "").strip()
        if from_str:
            try:
                from_dt = datetime.fromisoformat(from_str.replace("Z", "+00:00"))
                query = query.filter(Transaction.created_at >= from_dt)
            except ValueError:
                resp = jsonify({"error": "invalid_date_format", "message": "Invalid 'from' ISO timestamp."})
                resp.status_code = 400
                for k, v in _response_headers().items():
                    resp.headers[k] = v
                return resp
        to_str = request.args.get("to", "").strip()
        if to_str:
            try:
                to_dt = datetime.fromisoformat(to_str.replace("Z", "+00:00"))
                query = query.filter(Transaction.created_at <= to_dt)
            except ValueError:
                resp = jsonify({"error": "invalid_date_format", "message": "Invalid 'to' ISO timestamp."})
                resp.status_code = 400
                for k, v in _response_headers().items():
                    resp.headers[k] = v
                return resp
        min_amount = request.args.get("min_amount", "").strip()
        if min_amount:
            try:
                query = query.filter(Transaction.trans_amount >= float(min_amount))
            except ValueError:
                resp = jsonify({"error": "invalid_amount", "message": "Invalid min_amount."})
                resp.status_code = 400
                for k, v in _response_headers().items():
                    resp.headers[k] = v
                return resp
        max_amount = request.args.get("max_amount", "").strip()
        if max_amount:
            try:
                query = query.filter(Transaction.trans_amount <= float(max_amount))
            except ValueError:
                resp = jsonify({"error": "invalid_amount", "message": "Invalid max_amount."})
                resp.status_code = 400
                for k, v in _response_headers().items():
                    resp.headers[k] = v
                return resp

        page, per_page = _pagination_params()
        items, total = _paginate(query, page, per_page)

        results = []
        for t in items:
            results.append({
                "id": t.id,
                "tenant_id": t.tenant_id,
                "trans_id": t.trans_id,
                "status": t.status,
                "trans_amount": str(t.trans_amount),
                "currency": t.currency,
                "provider": t.provider,
                "msisdn": t.msisdn,
                "business_short_code": t.business_short_code,
                "trans_time": t.trans_time,
                "external_reference": t.external_reference,
                "provider_transaction_id": t.provider_transaction_id,
                "idempotency_key": t.idempotency_key,
                "lifecycle_stage": t.lifecycle_stage,
                "created_at": _iso(t.created_at),
            })

        resp = jsonify({
            "items": results,
            "meta": _meta_pagination(page, per_page, total),
        })
        resp.status_code = 200
        for k, v in _response_headers().items():
            resp.headers[k] = v
        _record_api_metric("/api/v1/transactions", 200, tenant_id)
        return resp
    except Exception:
        session.rollback()
        resp = jsonify({"error": "list_failed", "message": "Failed to list transactions."})
        resp.status_code = 500
        for k, v in _response_headers().items():
            resp.headers[k] = v
        _record_api_metric("/api/v1/transactions", 500, tenant_id)
        return resp
    finally:
        session.close()


@bp.get("/transactions/<transaction_id>/versions")
@require_auth(required_permission="read:transactions")
@rate_limit(max_requests_per_minute=120)
def get_transaction_versions(transaction_id: str):
    tenant_id, error = _tenant_id_from_context()
    if error is not None:
        return error

    rl_response = _apply_rate_limit(tenant_id, "/api/v1/transactions/<id>/versions")
    if rl_response is not None:
        return rl_response

    from event_store import EventStore
    event_store = EventStore()
    event_store._ensure_ready()
    session = event_store.Session()

    try:
        transaction = session.query(Transaction).filter(
            Transaction.tenant_id == tenant_id,
            or_(
                Transaction.id == transaction_id,
                Transaction.trans_id == transaction_id,
            ),
        ).one_or_none()

        if transaction is None:
            resp = jsonify({"error": "not_found", "message": "Transaction not found."})
            resp.status_code = 404
            for k, v in _response_headers().items():
                resp.headers[k] = v
            return resp

        page, per_page = _pagination_params()
        query = session.query(TransactionVersion).filter(
            TransactionVersion.tenant_id == tenant_id,
            TransactionVersion.transaction_id == transaction.id,
        ).order_by(TransactionVersion.version_number.desc())

        items, total = _paginate(query, page, per_page)

        results = []
        for v in items:
            results.append({
                "id": v.id,
                "version_number": v.version_number,
                "changed_fields": v.changed_fields,
                "previous_values": v.previous_values,
                "new_values": v.new_values,
                "changed_by": v.changed_by,
                "change_reason": v.change_reason,
                "created_at": _iso(v.created_at),
            })

        resp = jsonify({
            "transaction_id": transaction.id,
            "trans_id": transaction.trans_id,
            "items": results,
            "meta": _meta_pagination(page, per_page, total),
        })
        resp.status_code = 200
        for k, v in _response_headers().items():
            resp.headers[k] = v
        _record_api_metric("/api/v1/transactions/<id>/versions", 200, tenant_id)
        return resp
    except Exception:
        session.rollback()
        resp = jsonify({"error": "fetch_failed", "message": "Failed to retrieve transaction versions."})
        resp.status_code = 500
        for k, v in _response_headers().items():
            resp.headers[k] = v
        _record_api_metric("/api/v1/transactions/<id>/versions", 500, tenant_id)
        return resp
    finally:
        session.close()


# ---------------------------------------------------------------------------
# Reconciliation results
# ---------------------------------------------------------------------------

@bp.get("/reconciliation")
@require_auth(required_permission="read:reconciliation")
@rate_limit(max_requests_per_minute=120)
def list_reconciliation():
    tenant_id, error = _tenant_id_from_context()
    if error is not None:
        return error

    rl_response = _apply_rate_limit(tenant_id, "/api/v1/reconciliation")
    if rl_response is not None:
        return rl_response

    from event_store import EventStore
    event_store = EventStore()
    event_store._ensure_ready()
    session = event_store.Session()

    try:
        page, per_page = _pagination_params()

        match_query = session.query(ReconciliationMatch).filter(
            ReconciliationMatch.tenant_id == tenant_id
        )
        status = request.args.get("status", "").strip()
        if status:
            match_query = match_query.filter(ReconciliationMatch.status == status)
        from_str = request.args.get("from", "").strip()
        if from_str:
            try:
                from_dt = datetime.fromisoformat(from_str.replace("Z", "+00:00"))
                match_query = match_query.filter(ReconciliationMatch.created_at >= from_dt)
            except ValueError:
                resp = jsonify({"error": "invalid_date_format", "message": "Invalid 'from' ISO timestamp."})
                resp.status_code = 400
                for k, v in _response_headers().items():
                    resp.headers[k] = v
                return resp
        matches, match_total = _paginate(match_query, page, per_page)

        disc_query = session.query(Discrepancy).filter(Discrepancy.tenant_id == tenant_id)
        disc_status = request.args.get("discrepancy_status", "").strip()
        if disc_status:
            disc_query = disc_query.filter(Discrepancy.status == disc_status)
        discrepancies, disc_total = _paginate(disc_query, page, per_page)

        match_results = []
        for m in matches:
            match_results.append({
                "id": m.id,
                "tenant_id": m.tenant_id,
                "transaction_id": m.transaction_id,
                "status": m.status,
                "matched_amount": str(m.matched_amount) if m.matched_amount is not None else None,
                "discrepancy_amount": str(m.discrepancy_amount) if m.discrepancy_amount is not None else None,
                "match_type": m.match_type,
                "confidence_score": str(m.confidence_score) if m.confidence_score is not None else None,
                "reason_codes": m.reason_codes,
                "created_at": _iso(m.created_at),
                "updated_at": _iso(m.updated_at),
            })

        disc_results = []
        for d in discrepancies:
            disc_results.append({
                "id": d.id,
                "tenant_id": d.tenant_id,
                "trans_id": d.trans_id,
                "anomaly_type": d.anomaly_type,
                "status": d.status,
                "severity": d.severity,
                "details": d.details,
                "resolved": d.resolved,
                "detected_at": _iso(d.detected_at),
                "resolved_at": _iso(d.resolved_at),
            })

        resp = jsonify({
            "matches": match_results,
            "discrepancies": disc_results,
            "meta": {
                "matches": _meta_pagination(page, per_page, match_total),
                "discrepancies": _meta_pagination(page, per_page, disc_total),
            },
        })
        resp.status_code = 200
        for k, v in _response_headers().items():
            resp.headers[k] = v
        _record_api_metric("/api/v1/reconciliation", 200, tenant_id)
        return resp
    except Exception:
        session.rollback()
        resp = jsonify({"error": "list_failed", "message": "Failed to list reconciliation results."})
        resp.status_code = 500
        for k, v in _response_headers().items():
            resp.headers[k] = v
        _record_api_metric("/api/v1/reconciliation", 500, tenant_id)
        return resp
    finally:
        session.close()


# ---------------------------------------------------------------------------
# Risk events
# ---------------------------------------------------------------------------

@bp.get("/risk-events")
@require_auth(required_permission="read:transactions")
@rate_limit(max_requests_per_minute=120)
def list_risk_events():
    tenant_id, error = _tenant_id_from_context()
    if error is not None:
        return error

    rl_response = _apply_rate_limit(tenant_id, "/api/v1/risk-events")
    if rl_response is not None:
        return rl_response

    from event_store import EventStore
    event_store = EventStore()
    event_store._ensure_ready()
    session = event_store.Session()

    try:
        page, per_page = _pagination_params()
        query = session.query(RiskEvent).filter(RiskEvent.tenant_id == tenant_id)
        risk_level = request.args.get("risk_level", "").strip()
        if risk_level:
            query = query.filter(RiskEvent.risk_level == risk_level)
        status = request.args.get("status", "").strip()
        if status:
            query = query.filter(RiskEvent.status == status)
        event_type = request.args.get("event_type", "").strip()
        if event_type:
            query = query.filter(RiskEvent.event_type == event_type)
        items, total = _paginate(query, page, per_page)
        results = []
        for e in items:
            results.append({
                "id": e.id,
                "tenant_id": e.tenant_id,
                "event_type": e.event_type,
                "risk_level": e.risk_level,
                "risk_score": str(e.risk_score),
                "transaction_id": e.transaction_id,
                "description": e.description,
                "evidence": e.evidence,
                "status": e.status,
                "resolved_at": _iso(e.resolved_at),
                "resolution_note": e.resolution_note,
                "created_at": _iso(e.created_at),
                "updated_at": _iso(e.updated_at),
            })
        resp = jsonify({
            "items": results,
            "meta": _meta_pagination(page, per_page, total),
        })
        resp.status_code = 200
        for k, v in _response_headers().items():
            resp.headers[k] = v
        _record_api_metric("/api/v1/risk-events", 200, tenant_id)
        return resp
    except Exception:
        session.rollback()
        resp = jsonify({"error": "list_failed", "message": "Failed to list risk events."})
        resp.status_code = 500
        for k, v in _response_headers().items():
            resp.headers[k] = v
        _record_api_metric("/api/v1/risk-events", 500, tenant_id)
        return resp
    finally:
        session.close()


@bp.get("/risk-events/<event_id>")
@require_auth(required_permission="read:transactions")
@rate_limit(max_requests_per_minute=120)
def get_risk_event(event_id: str):
    tenant_id, error = _tenant_id_from_context()
    if error is not None:
        return error

    rl_response = _apply_rate_limit(tenant_id, "/api/v1/risk-events/<id>")
    if rl_response is not None:
        return rl_response

    from event_store import EventStore
    event_store = EventStore()
    event_store._ensure_ready()
    session = event_store.Session()

    try:
        event = session.query(RiskEvent).filter(
            RiskEvent.tenant_id == tenant_id,
            RiskEvent.id == event_id,
        ).one_or_none()
        if event is None:
            resp = jsonify({"error": "not_found", "message": "Risk event not found."})
            resp.status_code = 404
            for k, v in _response_headers().items():
                resp.headers[k] = v
            return resp
        resp = jsonify(_risk_event_payload(event))
        resp.status_code = 200
        for k, v in _response_headers().items():
            resp.headers[k] = v
        _record_api_metric("/api/v1/risk-events/<id>", 200, tenant_id)
        return resp
    except Exception:
        session.rollback()
        resp = jsonify({"error": "fetch_failed", "message": "Failed to retrieve risk event."})
        resp.status_code = 500
        for k, v in _response_headers().items():
            resp.headers[k] = v
        _record_api_metric("/api/v1/risk-events/<id>", 500, tenant_id)
        return resp
    finally:
        session.close()


# ---------------------------------------------------------------------------
# Risk-event investigation workflow
# ---------------------------------------------------------------------------


def _actor_from_context() -> str:
    """Best-effort authenticated principal for audit attribution."""
    user = get_current_user()
    for attr in ("username", "user_id", "id"):
        value = str(getattr(user, attr, "") or "").strip()
        if value:
            return value
    return "api"


def _risk_event_payload(event) -> Dict[str, Any]:
    evidence = event.evidence or {}
    try:
        from fraud_risk_engine import risk_priority

        priority = risk_priority(event.risk_level, evidence.get("rules_triggered") or [])
    except (ValueError, TypeError):
        priority = None
    return {
        "id": event.id,
        "tenant_id": event.tenant_id,
        "event_type": event.event_type,
        "risk_level": event.risk_level,
        "risk_score": str(event.risk_score),
        "priority": priority,
        "transaction_id": event.transaction_id,
        "description": event.description,
        "evidence": evidence,
        "status": event.status,
        "resolved_at": _iso(event.resolved_at),
        "resolution_note": event.resolution_note,
        "created_at": _iso(event.created_at),
        "updated_at": _iso(event.updated_at),
    }


@bp.post("/risk-events/<event_id>/investigation")
@require_auth(required_permission="write:transactions")
@rate_limit(max_requests_per_minute=60)
def start_risk_investigation(event_id: str):
    tenant_id, error = _tenant_id_from_context()
    if error is not None:
        return error

    rl_response = _apply_rate_limit(tenant_id, "/api/v1/risk-events/<id>/investigation")
    if rl_response is not None:
        return rl_response

    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict):
        payload = {}
    note = payload.get("note", "")
    if note and not isinstance(note, str):
        resp = jsonify({"error": "invalid_note", "message": "note must be a string."})
        resp.status_code = 400
        for k, v in _response_headers().items():
            resp.headers[k] = v
        return resp

    from event_store import EventStore
    from risk_indicators import InvalidInvestigationTransition, RiskEventNotFound, start_investigation

    event_store = EventStore()
    event_store._ensure_ready()
    session = event_store.Session()

    try:
        event = start_investigation(
            session,
            tenant_id=tenant_id,
            event_id=event_id,
            actor=_actor_from_context(),
            note=note,
        )
        session.commit()
        resp = jsonify(_risk_event_payload(event))
        resp.status_code = 200
        for k, v in _response_headers().items():
            resp.headers[k] = v
        _record_api_metric("/api/v1/risk-events/<id>/investigation", 200, tenant_id)
        return resp
    except RiskEventNotFound:
        session.rollback()
        resp = jsonify({"error": "not_found", "message": "Risk event not found."})
        resp.status_code = 404
        for k, v in _response_headers().items():
            resp.headers[k] = v
        _record_api_metric("/api/v1/risk-events/<id>/investigation", 404, tenant_id)
        return resp
    except InvalidInvestigationTransition as exc:
        session.rollback()
        resp = jsonify({"error": "invalid_transition", "message": str(exc)})
        resp.status_code = 409
        for k, v in _response_headers().items():
            resp.headers[k] = v
        _record_api_metric("/api/v1/risk-events/<id>/investigation", 409, tenant_id)
        return resp
    except Exception:
        session.rollback()
        resp = jsonify({"error": "investigation_failed", "message": "Failed to start investigation."})
        resp.status_code = 500
        for k, v in _response_headers().items():
            resp.headers[k] = v
        _record_api_metric("/api/v1/risk-events/<id>/investigation", 500, tenant_id)
        return resp
    finally:
        session.close()


@bp.post("/risk-events/<event_id>/resolution")
@require_auth(required_permission="write:transactions")
@rate_limit(max_requests_per_minute=60)
def resolve_risk_event(event_id: str):
    tenant_id, error = _tenant_id_from_context()
    if error is not None:
        return error

    rl_response = _apply_rate_limit(tenant_id, "/api/v1/risk-events/<id>/resolution")
    if rl_response is not None:
        return rl_response

    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict):
        payload = {}
    outcome = str(payload.get("outcome") or "").strip()
    note = payload.get("note", "")
    from risk_indicators import VALID_OUTCOMES

    if outcome not in VALID_OUTCOMES:
        resp = jsonify({
            "error": "invalid_outcome",
            "message": f"outcome must be one of: {', '.join(VALID_OUTCOMES)}.",
        })
        resp.status_code = 400
        for k, v in _response_headers().items():
            resp.headers[k] = v
        return resp
    if note and not isinstance(note, str):
        resp = jsonify({"error": "invalid_note", "message": "note must be a string."})
        resp.status_code = 400
        for k, v in _response_headers().items():
            resp.headers[k] = v
        return resp

    from event_store import EventStore
    from risk_indicators import InvalidInvestigationTransition, RiskEventNotFound, record_outcome

    event_store = EventStore()
    event_store._ensure_ready()
    session = event_store.Session()

    try:
        event = record_outcome(
            session,
            tenant_id=tenant_id,
            event_id=event_id,
            actor=_actor_from_context(),
            outcome=outcome,
            note=note,
        )
        session.commit()
        resp = jsonify(_risk_event_payload(event))
        resp.status_code = 200
        for k, v in _response_headers().items():
            resp.headers[k] = v
        _record_api_metric("/api/v1/risk-events/<id>/resolution", 200, tenant_id)
        return resp
    except RiskEventNotFound:
        session.rollback()
        resp = jsonify({"error": "not_found", "message": "Risk event not found."})
        resp.status_code = 404
        for k, v in _response_headers().items():
            resp.headers[k] = v
        _record_api_metric("/api/v1/risk-events/<id>/resolution", 404, tenant_id)
        return resp
    except InvalidInvestigationTransition as exc:
        session.rollback()
        resp = jsonify({"error": "invalid_transition", "message": str(exc)})
        resp.status_code = 409
        for k, v in _response_headers().items():
            resp.headers[k] = v
        _record_api_metric("/api/v1/risk-events/<id>/resolution", 409, tenant_id)
        return resp
    except ValueError as exc:
        session.rollback()
        resp = jsonify({"error": "invalid_request", "message": str(exc)})
        resp.status_code = 400
        for k, v in _response_headers().items():
            resp.headers[k] = v
        _record_api_metric("/api/v1/risk-events/<id>/resolution", 400, tenant_id)
        return resp
    except Exception:
        session.rollback()
        resp = jsonify({"error": "resolution_failed", "message": "Failed to record outcome."})
        resp.status_code = 500
        for k, v in _response_headers().items():
            resp.headers[k] = v
        _record_api_metric("/api/v1/risk-events/<id>/resolution", 500, tenant_id)
        return resp
    finally:
        session.close()


@bp.get("/risk-events/<event_id>/audit")
@require_auth(required_permission="read:transactions")
@rate_limit(max_requests_per_minute=120)
def risk_event_audit(event_id: str):
    tenant_id, error = _tenant_id_from_context()
    if error is not None:
        return error

    rl_response = _apply_rate_limit(tenant_id, "/api/v1/risk-events/<id>/audit")
    if rl_response is not None:
        return rl_response

    from event_store import EventStore
    from risk_indicators import RiskEventNotFound, investigation_audit_trail

    event_store = EventStore()
    event_store._ensure_ready()
    session = event_store.Session()

    try:
        entries = investigation_audit_trail(
            session, tenant_id=tenant_id, event_id=event_id
        )
        resp = jsonify({"event_id": event_id, "items": entries})
        resp.status_code = 200
        for k, v in _response_headers().items():
            resp.headers[k] = v
        _record_api_metric("/api/v1/risk-events/<id>/audit", 200, tenant_id)
        return resp
    except RiskEventNotFound:
        resp = jsonify({"error": "not_found", "message": "Risk event not found."})
        resp.status_code = 404
        for k, v in _response_headers().items():
            resp.headers[k] = v
        _record_api_metric("/api/v1/risk-events/<id>/audit", 404, tenant_id)
        return resp
    except Exception:
        session.rollback()
        resp = jsonify({"error": "audit_failed", "message": "Failed to fetch audit trail."})
        resp.status_code = 500
        for k, v in _response_headers().items():
            resp.headers[k] = v
        _record_api_metric("/api/v1/risk-events/<id>/audit", 500, tenant_id)
        return resp
    finally:
        session.close()


@bp.get("/risk-events/metrics")
@require_auth(required_permission="read:transactions")
@rate_limit(max_requests_per_minute=120)
def risk_event_metrics():
    tenant_id, error = _tenant_id_from_context()
    if error is not None:
        return error

    rl_response = _apply_rate_limit(tenant_id, "/api/v1/risk-events/metrics")
    if rl_response is not None:
        return rl_response

    from event_store import EventStore
    from risk_indicators import false_positive_metrics

    event_store = EventStore()
    event_store._ensure_ready()
    session = event_store.Session()

    try:
        metrics_payload = false_positive_metrics(session, tenant_id)
        resp = jsonify(metrics_payload)
        resp.status_code = 200
        for k, v in _response_headers().items():
            resp.headers[k] = v
        _record_api_metric("/api/v1/risk-events/metrics", 200, tenant_id)
        return resp
    except Exception:
        session.rollback()
        resp = jsonify({"error": "metrics_failed", "message": "Failed to compute risk metrics."})
        resp.status_code = 500
        for k, v in _response_headers().items():
            resp.headers[k] = v
        _record_api_metric("/api/v1/risk-events/metrics", 500, tenant_id)
        return resp
    finally:
        session.close()

    # ---------------------------------------------------------------------------
    # Alert center + escalation
    # ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------

@bp.get("/reports")
@require_auth(required_permission="read:reports")
@rate_limit(max_requests_per_minute=120)
def list_reports():
    tenant_id, error = _tenant_id_from_context()
    if error is not None:
        return error

    rl_response = _apply_rate_limit(tenant_id, "/api/v1/reports")
    if rl_response is not None:
        return rl_response

    from event_store import EventStore
    event_store = EventStore()
    event_store._ensure_ready()
    session = event_store.Session()

    try:
        page, per_page = _pagination_params()
        query = session.query(ReportExport).filter(ReportExport.tenant_id == tenant_id)
        report_type = request.args.get("report_type", "").strip()
        if report_type:
            query = query.filter(ReportExport.report_type == report_type)
        status = request.args.get("status", "").strip()
        if status:
            query = query.filter(ReportExport.status == status)
        fmt = request.args.get("format", "").strip()
        if fmt:
            query = query.filter(ReportExport.format == fmt)
        items, total = _paginate(query, page, per_page)
        results = []
        for r in items:
            results.append({
                "id": r.id,
                "tenant_id": r.tenant_id,
                "report_type": r.report_type,
                "format": r.format,
                "status": r.status,
                "record_count": r.record_count,
                "file_url": r.file_url,
                "expires_at": _iso(r.expires_at),
                "download_count": r.download_count,
                "filters": r.filters,
                "created_at": _iso(r.created_at),
                "completed_at": _iso(r.completed_at),
                "error_message": r.error_message,
            })
        resp = jsonify({
            "items": results,
            "meta": _meta_pagination(page, per_page, total),
        })
        resp.status_code = 200
        for k, v in _response_headers().items():
            resp.headers[k] = v
        _record_api_metric("/api/v1/reports", 200, tenant_id)
        return resp
    except Exception:
        session.rollback()
        resp = jsonify({"error": "list_failed", "message": "Failed to list reports."})
        resp.status_code = 500
        for k, v in _response_headers().items():
            resp.headers[k] = v
        _record_api_metric("/api/v1/reports", 500, tenant_id)
        return resp
    finally:
        session.close()


@bp.post("/reports")
@require_auth(required_permission="write:reports")
@rate_limit(max_requests_per_minute=30)
def create_report():
    tenant_id, error = _tenant_id_from_context()
    if error is not None:
        return error

    rl_response = _apply_rate_limit(tenant_id, "/api/v1/reports")
    if rl_response is not None:
        return rl_response

    payload = request.get_json(silent=True) or {}
    report_type = payload.get("report_type", "").strip()
    fmt = payload.get("format", "csv").strip()
    filters = payload.get("filters", {})
    if not report_type:
        resp = jsonify({"error": "missing_field", "message": "report_type is required."})
        resp.status_code = 400
        for k, v in _response_headers().items():
            resp.headers[k] = v
        return resp
    if fmt not in ("csv", "json", "pdf"):
        resp = jsonify({"error": "invalid_format", "message": "format must be csv, json, or pdf."})
        resp.status_code = 400
        for k, v in _response_headers().items():
            resp.headers[k] = v
        return resp

    from event_store import EventStore
    event_store = EventStore()
    event_store._ensure_ready()
    session = event_store.Session()

    try:
        report = ReportExport(
            tenant_id=tenant_id,
            report_type=report_type,
            format=fmt,
            status="queued",
            filters=filters if isinstance(filters, dict) else {},
        )
        session.add(report)
        session.commit()
        session.refresh(report)
        result = {
            "id": report.id,
            "tenant_id": report.tenant_id,
            "report_type": report.report_type,
            "format": report.format,
            "status": report.status,
            "record_count": report.record_count,
            "file_url": report.file_url,
            "expires_at": _iso(report.expires_at),
            "download_count": report.download_count,
            "filters": report.filters,
            "created_at": _iso(report.created_at),
            "completed_at": _iso(report.completed_at),
            "error_message": report.error_message,
        }
        resp = jsonify(result)
        resp.status_code = 201
        for k, v in _response_headers().items():
            resp.headers[k] = v
        _record_api_metric("/api/v1/reports", 201, tenant_id)
        return resp
    except Exception:
        session.rollback()
        resp = jsonify({"error": "create_failed", "message": "Failed to create report export."})
        resp.status_code = 500
        for k, v in _response_headers().items():
            resp.headers[k] = v
        _record_api_metric("/api/v1/reports", 500, tenant_id)
        return resp
    finally:
        session.close()


@bp.get("/reports/<report_id>")
@require_auth(required_permission="read:reports")
@rate_limit(max_requests_per_minute=120)
def get_report(report_id: str):
    tenant_id, error = _tenant_id_from_context()
    if error is not None:
        return error

    rl_response = _apply_rate_limit(tenant_id, "/api/v1/reports/<id>")
    if rl_response is not None:
        return rl_response

    from event_store import EventStore
    event_store = EventStore()
    event_store._ensure_ready()
    session = event_store.Session()

    try:
        report = session.query(ReportExport).filter(
            ReportExport.tenant_id == tenant_id,
            ReportExport.id == report_id,
        ).one_or_none()
        if report is None:
            resp = jsonify({"error": "not_found", "message": "Report not found."})
            resp.status_code = 404
            for k, v in _response_headers().items():
                resp.headers[k] = v
            return resp
        result = {
            "id": report.id,
            "tenant_id": report.tenant_id,
            "report_type": report.report_type,
            "format": report.format,
            "status": report.status,
            "record_count": report.record_count,
            "file_url": report.file_url,
            "expires_at": _iso(report.expires_at),
            "download_count": report.download_count,
            "filters": report.filters,
            "created_at": _iso(report.created_at),
            "completed_at": _iso(report.completed_at),
            "error_message": report.error_message,
        }
        resp = jsonify(result)
        resp.status_code = 200
        for k, v in _response_headers().items():
            resp.headers[k] = v
        _record_api_metric("/api/v1/reports/<id>", 200, tenant_id)
        return resp
    except Exception:
        session.rollback()
        resp = jsonify({"error": "fetch_failed", "message": "Failed to retrieve report."})
        resp.status_code = 500
        for k, v in _response_headers().items():
            resp.headers[k] = v
        _record_api_metric("/api/v1/reports/<id>", 500, tenant_id)
        return resp
    finally:
        session.close()


# ---------------------------------------------------------------------------
# Webhook configs
# ---------------------------------------------------------------------------

@bp.get("/webhooks")
@require_auth(required_permission="read:webhooks")
@rate_limit(max_requests_per_minute=120)
def list_webhooks():
    tenant_id, error = _tenant_id_from_context()
    if error is not None:
        return error

    rl_response = _apply_rate_limit(tenant_id, "/api/v1/webhooks")
    if rl_response is not None:
        return rl_response

    from event_store import EventStore
    event_store = EventStore()
    event_store._ensure_ready()
    session = event_store.Session()

    try:
        page, per_page = _pagination_params()
        query = session.query(WebhookConfig).filter(WebhookConfig.tenant_id == tenant_id)
        items, total = _paginate(query, page, per_page)
        results = []
        for w in items:
            results.append({
                "id": w.id,
                "tenant_id": w.tenant_id,
                "name": w.name,
                "url": w.url,
                "description": w.description,
                "secret_prefix": (w.signing_secret[:8] + "...") if w.signing_secret else None,
                "timeout_seconds": w.timeout_seconds,
                "created_at": _iso(w.created_at),
                "updated_at": _iso(w.updated_at),
            })
        resp = jsonify({
            "items": results,
            "meta": _meta_pagination(page, per_page, total),
        })
        resp.status_code = 200
        for k, v in _response_headers().items():
            resp.headers[k] = v
        _record_api_metric("/api/v1/webhooks", 200, tenant_id)
        return resp
    except Exception:
        session.rollback()
        resp = jsonify({"error": "list_failed", "message": "Failed to list webhooks."})
        resp.status_code = 500
        for k, v in _response_headers().items():
            resp.headers[k] = v
        _record_api_metric("/api/v1/webhooks", 500, tenant_id)
        return resp
    finally:
        session.close()


@bp.get("/webhooks/<webhook_id>")
@require_auth(required_permission="read:webhooks")
@rate_limit(max_requests_per_minute=120)
def get_webhook(webhook_id: str):
    tenant_id, error = _tenant_id_from_context()
    if error is not None:
        return error

    rl_response = _apply_rate_limit(tenant_id, "/api/v1/webhooks/<id>")
    if rl_response is not None:
        return rl_response

    from event_store import EventStore
    event_store = EventStore()
    event_store._ensure_ready()
    session = event_store.Session()

    try:
        webhook = session.query(WebhookConfig).filter(
            WebhookConfig.tenant_id == tenant_id,
            WebhookConfig.id == webhook_id,
        ).one_or_none()
        if webhook is None:
            resp = jsonify({"error": "not_found", "message": "Webhook not found."})
            resp.status_code = 404
            for k, v in _response_headers().items():
                resp.headers[k] = v
            return resp
        result = {
            "id": webhook.id,
            "tenant_id": webhook.tenant_id,
            "name": webhook.name,
            "url": webhook.url,
            "description": webhook.description,
            "secret_prefix": (webhook.signing_secret[:8] + "...") if webhook.signing_secret else None,
            "timeout_seconds": webhook.timeout_seconds,
            "created_at": _iso(webhook.created_at),
            "updated_at": _iso(webhook.updated_at),
        }
        resp = jsonify(result)
        resp.status_code = 200
        for k, v in _response_headers().items():
            resp.headers[k] = v
        _record_api_metric("/api/v1/webhooks/<id>", 200, tenant_id)
        return resp
    except Exception:
        session.rollback()
        resp = jsonify({"error": "fetch_failed", "message": "Failed to retrieve webhook."})
        resp.status_code = 500
        for k, v in _response_headers().items():
            resp.headers[k] = v
        _record_api_metric("/api/v1/webhooks/<id>", 500, tenant_id)
        return resp
    finally:
        session.close()


# ---------------------------------------------------------------------------
# Idempotency keys
# ---------------------------------------------------------------------------

@bp.get("/idempotency")
@require_auth(required_permission="read:transactions")
@rate_limit(max_requests_per_minute=120)
def list_idempotency_keys():
    tenant_id, error = _tenant_id_from_context()
    if error is not None:
        return error

    rl_response = _apply_rate_limit(tenant_id, "/api/v1/idempotency")
    if rl_response is not None:
        return rl_response

    from event_store import EventStore
    event_store = EventStore()
    event_store._ensure_ready()
    session = event_store.Session()

    try:
        page, per_page = _pagination_params()
        query = session.query(IdempotencyRecord).filter(IdempotencyRecord.tenant_id == tenant_id)
        items, total = _paginate(query, page, per_page)
        results = []
        for r in items:
            results.append({
                "id": r.id,
                "tenant_id": r.tenant_id,
                "provider": r.provider,
                "idempotency_key": r.idempotency_key,
                "external_reference": r.external_reference,
                "provider_transaction_id": r.provider_transaction_id,
                "created_at": _iso(r.created_at),
                "has_response": r.response is not None,
            })
        resp = jsonify({
            "items": results,
            "meta": _meta_pagination(page, per_page, total),
        })
        resp.status_code = 200
        for k, v in _response_headers().items():
            resp.headers[k] = v
        _record_api_metric("/api/v1/idempotency", 200, tenant_id)
        return resp
    except Exception:
        session.rollback()
        resp = jsonify({"error": "list_failed", "message": "Failed to list idempotency keys."})
        resp.status_code = 500
        for k, v in _response_headers().items():
            resp.headers[k] = v
        _record_api_metric("/api/v1/idempotency", 500, tenant_id)
        return resp
    finally:
        session.close()


# ---------------------------------------------------------------------------
# API metrics
# ---------------------------------------------------------------------------

@bp.get("/metrics")
@require_auth(required_permission="read:metrics")
@rate_limit(max_requests_per_minute=60)
def api_metrics():
    tenant_id, error = _tenant_id_from_context()
    if error is not None:
        return error

    rl_response = _apply_rate_limit(tenant_id, "/api/v1/metrics")
    if rl_response is not None:
        return rl_response

    try:
        from metrics import build_metrics_payload
        payload = build_metrics_payload()
    except Exception:
        payload = {}

    resp = jsonify({
        "tenant_id": tenant_id,
        "metrics": payload,
    })
    resp.status_code = 200
    for k, v in _response_headers().items():
        resp.headers[k] = v
    _record_api_metric("/api/v1/metrics", 200, tenant_id)
    return resp


# ---------------------------------------------------------------------------
# OIDC / SSO (Google, Microsoft)
# ---------------------------------------------------------------------------

SSO_STATE_COOKIE_NAME = "pesaguard_sso_state"
SSO_SESSION_COOKIE_NAME = "pesaguard_session"
SSO_STATE_TTL_SECONDS = 600
SSO_HANDOFF_TTL_SECONDS = 120

GOOGLE_AUTH_ENDPOINT = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_ENDPOINT = "https://oauth2.googleapis.com/token"
GOOGLE_JWKS_URI = "https://www.googleapis.com/oauth2/v3/certs"
GOOGLE_ISSUER = "https://accounts.google.com"
GOOGLE_SCOPES = "openid email profile"

MICROSOFT_AUTH_ENDPOINT = "https://login.microsoftonline.com/common/oauth2/v2.0/authorize"
MICROSOFT_TOKEN_ENDPOINT = "https://login.microsoftonline.com/common/oauth2/v2.0/token"
MICROSOFT_JWKS_URI = "https://login.microsoftonline.com/common/discovery/keys"
MICROSOFT_ISSUER_TEMPLATE = "https://login.microsoftonline.com/{tenant}/v2.0"
MICROSOFT_SCOPES = "openid email profile"

_sso_engine = None
_sso_session_local = None


def _ensure_sso_session_local():
    global _sso_engine, _sso_session_local
    if _sso_session_local is None:
        database_url = required_env("DATABASE_URL")
        _sso_engine = create_database_engine(database_url)
        _sso_session_local = sessionmaker(bind=_sso_engine, expire_on_commit=False)
    return _sso_session_local


def _sso_session() -> Any:
    return _ensure_sso_session_local()()


def _sso_base_url() -> str:
    base = os.getenv("PESAGUARD_BASE_URL", "").strip().rstrip("/")
    if not base:
        root = request.url_root.rstrip("/") if request.url_root else ""
        if root:
            return root
        raise RuntimeError("PESAGUARD_BASE_URL is not configured and request root is unavailable.")
    return base


def _set_state_cookie(response: Any, value: str, path: str) -> None:
    response.set_cookie(
        SSO_STATE_COOKIE_NAME,
        value,
        max_age=SSO_STATE_TTL_SECONDS,
        httponly=True,
        secure=True,
        samesite="Lax",
        path=path,
    )


def _clear_state_cookie(response: Any, path: str) -> None:
    response.set_cookie(
        SSO_STATE_COOKIE_NAME,
        "",
        max_age=0,
        httponly=True,
        secure=True,
        samesite="Strict",
        path=path,
    )


def _set_session_cookie(response: Any, value: str) -> None:
    response.set_cookie(
        SSO_SESSION_COOKIE_NAME,
        value,
        max_age=SSO_HANDOFF_TTL_SECONDS,
        httponly=True,
        secure=True,
        samesite="Strict",
        path="/api/v1/auth/sso/exchange",
    )


def _clear_session_cookie(response: Any) -> None:
    response.set_cookie(
        SSO_SESSION_COOKIE_NAME,
        "",
        max_age=0,
        httponly=True,
        secure=True,
        samesite="Strict",
        path="/api/v1/auth/sso/exchange",
    )


def _fetch_jwks(jwks_uri: str) -> Dict[str, Any]:
    try:
        response = requests.get(jwks_uri, headers={"Accept": "application/json"}, timeout=10)
        response.raise_for_status()
        return response.json()
    except (requests.RequestException, ValueError, json.JSONDecodeError) as exc:
        raise ValueError(f"Unable to fetch JWKS from {jwks_uri}: {exc}") from exc


def _get_signing_key(jwks: Dict[str, Any], kid: Optional[str]) -> RSAPublicKey:
    if not kid:
        raise ValueError("ID token is missing a key ID (kid) header.")
    keys = jwks.get("keys", [])
    if not isinstance(keys, list):
        raise ValueError("JWKS payload is malformed: missing keys list.")
    for jwk in keys:
        if isinstance(jwk, dict) and jwk.get("kid") == kid:
            return RSAAlgorithm.from_jwk(json.dumps(jwk))
    raise ValueError(f"No matching JWKS key found for kid={kid}.")


def _verify_oidc_id_token(
    id_token: str,
    *,
    client_id: str,
    issuer: str,
    jwks_uri: str,
    nonce: Optional[str] = None,
) -> Dict[str, Any]:
    try:
        header = jwt.get_unverified_header(id_token)
    except jwt.DecodeError as exc:
        raise ValueError(f"Unable to parse ID token header: {exc}") from exc

    if header.get("alg") != "RS256":
        raise ValueError("ID token must use the RS256 signing algorithm.")
    kid = header.get("kid")
    jwks = _fetch_jwks(jwks_uri)
    public_key = _get_signing_key(jwks, kid)

    try:
        claims = jwt.decode(
            id_token,
            public_key,
            algorithms=["RS256"],
            audience=client_id,
            issuer=issuer,
            options={"require": ["exp", "iat", "iss", "aud", "sub"]},
        )
    except jwt.ExpiredSignatureError:
        raise ValueError("ID token has expired.")
    except jwt.InvalidAudienceError:
        raise ValueError("ID token audience does not match the configured client ID.")
    except jwt.InvalidIssuerError:
        raise ValueError("ID token issuer does not match the configured provider.")
    except jwt.InvalidTokenError as exc:
        raise ValueError(f"ID token verification failed: {exc}") from exc

    if nonce is not None and claims.get("nonce") != nonce:
        raise ValueError("ID token nonce does not match the authorization request.")

    return claims


def _microsoft_issuer_from_id_token(id_token: str) -> str:
    try:
        claims = jwt.decode(
            id_token,
            options={
                "verify_signature": False,
                "verify_exp": False,
                "verify_iat": False,
                "verify_nbf": False,
                "verify_aud": False,
                "verify_iss": False,
            },
            algorithms=["RS256"],
        )
        tenant_id = claims.get("tid")
        if not isinstance(tenant_id, str):
            raise ValueError("Microsoft ID token is missing a tenant identifier.")
        normalized_tenant_id = str(uuid.UUID(tenant_id))
    except (jwt.InvalidTokenError, ValueError, AttributeError) as exc:
        raise ValueError("Microsoft ID token has an invalid tenant identifier.") from exc
    return MICROSOFT_ISSUER_TEMPLATE.format(tenant=normalized_tenant_id)


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _audit_sso_auth(
    tenant_id: str,
    action: str,
    outcome: str,
    *,
    user_id: Optional[str] = None,
    identifier: Optional[str] = None,
    reason: Optional[str] = None,
) -> None:
    session = _sso_session()
    try:
        _set_sso_tenant_context(session, tenant_id or "default")

        def hash_value(value: str) -> str:
            return hashlib.sha256(value.encode("utf-8")).hexdigest()

        details = {
            "authentication_method": "oidc",
            "identifier_hash": hash_value(identifier or ""),
            "outcome": outcome,
            "reason": reason or "unspecified",
            "source_ip_hash": hash_value(request.remote_addr or ""),
        }
        event_key = f"sso:{uuid.uuid4().hex}"
        session.add(
            AuditEvent(
                id=f"audit_{uuid.uuid4().hex}",
                tenant_id=str(tenant_id or "default"),
                event_key=event_key,
                event_type=action,
                aggregate_type="user_identity" if user_id else "authentication",
                aggregate_id=user_id or event_key,
                actor=user_id or "anonymous",
                payload_hash=hash_value(
                    json.dumps(details, sort_keys=True, separators=(",", ":"))
                ),
                details=details,
            )
        )
        session.commit()
    except Exception:
        session.rollback()
        logger.exception("SSO authentication audit persistence failed for action=%s", action)
    finally:
        session.close()


def _find_external_identity(
    session: Any,
    *,
    tenant_id: Optional[str],
    issuer: str,
    subject: str,
) -> Optional[ExternalIdentity]:
    if tenant_id is None and session.get_bind().dialect.name == "postgresql":
        identities = (
            session.execute(
                text(
                    "SELECT tenant_id, user_id, status "
                    "FROM public.pesaguard_sso_lookup_external_identity(:issuer, :subject)"
                ),
                {"issuer": issuer, "subject": subject},
            )
            .mappings()
            .all()
        )
        if len(identities) > 1:
            raise ValueError("This provider identity is linked to more than one PesaGuard account.")
        return identities[0] if identities else None

    query = session.query(ExternalIdentity).filter_by(issuer=issuer, subject=subject)
    if tenant_id:
        query = query.filter_by(tenant_id=tenant_id)
    identities = query.all()
    if len(identities) > 1:
        raise ValueError("This provider identity is linked to more than one PesaGuard account.")
    return identities[0] if identities else None


def _find_user_by_email(
    session: Any,
    *,
    email: str,
    tenant_id: Optional[str] = None,
) -> Optional[UserAccount]:
    normalized = (email or "").strip().lower()
    if not normalized:
        return None

    if tenant_id is None and session.get_bind().dialect.name == "postgresql":
        matches = (
            session.execute(
                text("SELECT tenant_id, user_id FROM public.pesaguard_sso_lookup_user_email(:email)"),
                {"email": normalized},
            )
            .mappings()
            .all()
        )
        if len(matches) > 1:
            raise ValueError("This email belongs to multiple PesaGuard workspaces.")
        if not matches:
            return None
        match = matches[0]
        _set_sso_tenant_context(session, match["tenant_id"])
        return session.get(UserAccount, match["user_id"])

    query = session.query(UserAccount).filter(func.lower(UserAccount.email) == normalized)
    if tenant_id:
        query = query.filter(UserAccount.tenant_id == tenant_id)
    return query.order_by(UserAccount.created_at.desc()).first()


def _set_sso_tenant_context(session: Any, tenant_id: str) -> None:
    from tenant_context import is_valid_tenant_id

    if not is_valid_tenant_id(tenant_id):
        raise ValueError("The SSO tenant context is invalid.")
    if session.get_bind().dialect.name == "postgresql":
        session.execute(
            text("SELECT set_config('app.tenant_id', :tenant_id, true)"),
            {"tenant_id": tenant_id.strip()},
        )


def _create_tenant_for_email(session: Any, email: str) -> TenantRecord:
    tenant_id = f"tenant_{uuid.uuid4().hex}"
    _set_sso_tenant_context(session, tenant_id)
    tenant = TenantRecord(
        tenant_id=tenant_id,
        platform_id="default",
        slug=f"workspace-{uuid.uuid4().hex[:16]}",
        name="New PesaGuard workspace",
        status="active",
        attributes={"onboarding_completed": False, "provisioned_by": "social_auth"},
    )
    session.add(tenant)
    session.flush()
    return tenant


def _create_user_account(
    session: Any,
    *,
    tenant_id: str,
    email: str,
    username: str,
    roles: Optional[List[str]] = None,
    attributes: Optional[Dict[str, Any]] = None,
) -> UserAccount:
    user = UserAccount(
        id=str(uuid.uuid4()),
        tenant_id=tenant_id,
        username=username or email,
        email=email,
        password_hash=None,
        password_salt=None,
        roles=roles or ["operator"],
        permissions=[],
        attributes=attributes or {},
        mfa_enabled=False,
        status="active",
        authorization_version=1,
    )
    session.add(user)
    session.flush()
    return user


def _link_external_identity(
    session: Any,
    *,
    user: UserAccount,
    tenant_id: str,
    issuer: str,
    subject: str,
    email: Optional[str],
    claims: Dict[str, Any],
    provider_name: str,
) -> ExternalIdentity:
    existing = _find_external_identity(
        session, tenant_id=tenant_id, issuer=issuer, subject=subject
    )
    if existing:
        existing.user_id = user.id
        existing.email = email or existing.email
        existing.claims = claims or {}
        existing.last_seen_at = _now_utc()
        existing.status = "active"
        session.flush()
        return existing

    provider = (
        session.query(OIDCProvider)
        .filter_by(tenant_id=tenant_id, provider_name=provider_name)
        .one_or_none()
    )
    external_identity = ExternalIdentity(
        id=str(uuid.uuid4()),
        tenant_id=tenant_id,
        user_id=user.id,
        provider_id=provider.id if provider else None,
        issuer=issuer,
        subject=subject,
        email=email,
        status="active",
        claims=claims or {},
    )
    session.add(external_identity)
    session.flush()
    return external_identity


def _resolve_or_create_sso_user(
    *,
    tenant_id: Optional[str],
    provider_name: str,
    issuer: str,
    subject: str,
    email: Optional[str],
    email_verified: bool,
    claims: Dict[str, Any],
    auto_provision: bool = True,
) -> UserAccount:
    session = _sso_session()
    try:
        normalized_email = (email or "").strip().lower()
        if email_verified is not True:
            raise ValueError("The identity provider did not verify this email address.")
        if (
            not normalized_email
            or len(normalized_email) > 254
            or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", normalized_email)
        ):
            raise ValueError("The identity provider did not return a valid email address.")
        if not isinstance(subject, str) or not subject.strip() or len(subject) > 512:
            raise ValueError("The identity provider returned an invalid subject identifier.")

        if session.get_bind().dialect.name == "postgresql":
            lock_keys = sorted({
                f"email:{normalized_email}",
                f"subject:{issuer}:{subject}",
            })
            for lock_key in lock_keys:
                session.execute(
                    text("SELECT pg_advisory_xact_lock(hashtext(:lock_key))"),
                    {"lock_key": lock_key},
                )

        external_identity = _find_external_identity(
            session, tenant_id=None, issuer=issuer, subject=subject
        )
        if external_identity and external_identity.user_id:
            _set_sso_tenant_context(session, external_identity.tenant_id)
            user = session.get(UserAccount, external_identity.user_id)
            if user is None or user.status != "active" or external_identity.status != "active":
                raise ValueError("This provider identity is not linked to an active PesaGuard account.")
            _link_external_identity(
                session,
                user=user,
                tenant_id=user.tenant_id,
                issuer=issuer,
                subject=subject,
                email=normalized_email,
                claims=claims,
                provider_name=provider_name,
            )
            session.commit()
            return user

        if session.get_bind().dialect.name == "postgresql":
            matching_users = (
                session.execute(
                    text(
                        "SELECT tenant_id, user_id "
                        "FROM public.pesaguard_sso_lookup_user_email(:email)"
                    ),
                    {"email": normalized_email},
                )
                .mappings()
                .all()
            )
        else:
            matching_users = (
                session.query(UserAccount)
                .filter(func.lower(UserAccount.email) == normalized_email)
                .all()
            )

        if len(matching_users) > 1:
            raise ValueError("This email belongs to multiple PesaGuard workspaces. Sign in to link the provider.")
        if matching_users:
            if session.get_bind().dialect.name == "postgresql":
                matching_user = matching_users[0]
                _set_sso_tenant_context(session, matching_user["tenant_id"])
                user = session.get(UserAccount, matching_user["user_id"])
                if user is None:
                    raise ValueError("This PesaGuard account is not available for sign-in.")
            else:
                user = matching_users[0]
            if user.status != "active":
                raise ValueError("This PesaGuard account is not available for sign-in.")
            _link_external_identity(
                session,
                user=user,
                tenant_id=user.tenant_id,
                issuer=issuer,
                subject=subject,
                email=normalized_email,
                claims=claims,
                provider_name=provider_name,
            )
            attributes = dict(user.attributes or {})
            attributes["email_verified"] = True
            user.attributes = attributes
            session.commit()
            return user

        if not auto_provision:
            raise ValueError("No PesaGuard account is linked to this identity. Choose sign up to create one.")

        tenant = _create_tenant_for_email(session, normalized_email)
        onboarding_data = {
            "organization_name": "",
            "organization_type": "",
            "contact_phone": "",
            "payment_source": "M-Pesa",
            "record_source": "Spreadsheet / CSV",
        }

        user = _create_user_account(
            session,
            tenant_id=tenant.tenant_id,
            email=normalized_email,
            username=normalized_email.split("@", 1)[0],
            roles=["org-admin"],
            attributes={
                "email_verified": True,
                "onboarding_completed": False,
                "onboarding": {
                    "required": True,
                    "current_step": "organization",
                    "data": onboarding_data,
                },
                "sso_provider": provider_name,
                "sso_issuer": issuer,
                "sso_subject": subject,
            },
        )
        tenant.owner_user_id = user.id
        _link_external_identity(
            session,
            user=user,
            tenant_id=tenant.tenant_id,
            issuer=issuer,
            subject=subject,
            email=normalized_email,
            claims=claims,
            provider_name=provider_name,
        )
        session.commit()
        return user
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def _create_sso_session_record(
    user: UserAccount,
    session_id: str,
    authentication_method: str = "oidc",
    handoff_expires_at: Optional[datetime] = None,
) -> None:
    session = _sso_session()
    try:
        _set_sso_tenant_context(session, user.tenant_id)
        now = _now_utc()
        absolute_expires_at = now + timedelta(
            days=max(1, int(os.getenv("PESAGUARD_SESSION_ABSOLUTE_TIMEOUT_DAYS", "30")))
        )
        session.add(
            UserSession(
                id=session_id,
                tenant_id=user.tenant_id,
                user_id=user.id,
                state="ACTIVE",
                active=True,
                issued_at=now,
                last_activity_at=now,
                expires_at=absolute_expires_at,
                absolute_expires_at=absolute_expires_at,
                authentication_method=authentication_method,
                mfa_verified=False,
                session_metadata={
                    "source": "sso-oidc",
                    "provider": "oidc",
                    "sso_handoff_expires_at": (
                        handoff_expires_at.isoformat() if handoff_expires_at else None
                    ),
                    "sso_handoff_consumed_at": None,
                },
            )
        )
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def _provider_config(provider: str) -> Dict[str, str]:
    if provider == "google":
        return {
            "auth_endpoint": GOOGLE_AUTH_ENDPOINT,
            "token_endpoint": GOOGLE_TOKEN_ENDPOINT,
            "jwks_uri": GOOGLE_JWKS_URI,
            "issuer": GOOGLE_ISSUER,
            "scopes": GOOGLE_SCOPES,
            "client_id_env": "GOOGLE_CLIENT_ID",
            "client_secret_env": "GOOGLE_CLIENT_SECRET",
            "callback_path": "/api/v1/auth/google/callback",
        }
    if provider == "microsoft":
        return {
            "auth_endpoint": MICROSOFT_AUTH_ENDPOINT,
            "token_endpoint": MICROSOFT_TOKEN_ENDPOINT,
            "jwks_uri": MICROSOFT_JWKS_URI,
            "issuer": MICROSOFT_ISSUER_TEMPLATE.format(tenant="common"),
            "scopes": MICROSOFT_SCOPES,
            "client_id_env": "MICROSOFT_CLIENT_ID",
            "client_secret_env": "MICROSOFT_CLIENT_SECRET",
            "callback_path": "/api/v1/auth/microsoft/callback",
        }
    raise ValueError(f"Unsupported SSO provider: {provider}")


def _sso_frontend_url(path: str, *, mode: str, error: Optional[str] = None) -> str:
    base_url = os.getenv("PESAGUARD_APP_BASE_URL", "https://app.pesaguard.co.ke").strip().rstrip("/")
    parsed = urlsplit(base_url)
    if (
        parsed.scheme not in {"https", "http"}
        or not parsed.netloc
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
        or (parsed.scheme != "https" and parsed.hostname not in {"localhost", "127.0.0.1"})
    ):
        raise RuntimeError("PESAGUARD_APP_BASE_URL must be a trusted HTTPS application origin.")
    query = {"mode": mode}
    if error:
        query["error"] = error
    return f"{base_url}{path}?{urlencode(query)}"


def _sso_error_redirect(error_code: str, *, mode: str = "signin", provider: Optional[str] = None):
    error_paths = {
        "account_link_failed": "/register" if mode == "register" else "/login",
        "email_not_verified": "/register" if mode == "register" else "/login",
        "invalid_state": "/register" if mode == "register" else "/login",
        "oauth_denied": "/register" if mode == "register" else "/login",
        "sso_not_configured": "/register" if mode == "register" else "/login",
        "social_auth_failed": "/register" if mode == "register" else "/login",
        "state_expired": "/register" if mode == "register" else "/login",
    }
    response = make_response(redirect(_sso_frontend_url(
        error_paths.get(error_code, "/register" if mode == "register" else "/login"),
        mode=mode,
        error=error_code,
    )))
    if provider in {"google", "microsoft"}:
        _clear_state_cookie(response, _provider_config(provider)["callback_path"])
    return response


def _sso_init(provider: str):
    config = _provider_config(provider)
    client_id = os.getenv(config["client_id_env"])
    if not client_id:
        mode = request.args.get("mode") if request.args.get("mode") in {"signin", "register"} else "signin"
        return _sso_error_redirect("sso_not_configured", mode=mode)

    mode = request.args.get("mode") if request.args.get("mode") in {"signin", "register"} else "signin"
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    code_verifier = secrets.token_urlsafe(64)
    code_challenge = base64.urlsafe_b64encode(
        hashlib.sha256(code_verifier.encode("ascii")).digest()
    ).rstrip(b"=").decode("ascii")

    state_payload = {
        "state": state,
        "nonce": nonce,
        "provider": provider,
        "mode": mode,
        "code_verifier": code_verifier,
        "ts": int(time.time()),
    }
    encrypted_state = encrypt_value(state_payload)

    callback_url = f"{_sso_base_url()}{config['callback_path']}"
    params = {
        "client_id": client_id,
        "redirect_uri": callback_url,
        "scope": config["scopes"],
        "response_type": "code",
        "state": state,
        "nonce": nonce,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
    }
    auth_url = f"{config['auth_endpoint']}?{urlencode(params)}"

    response = make_response(redirect(auth_url))
    cookie_path = config["callback_path"]
    _set_state_cookie(response, encrypted_state, cookie_path)
    return response


@bp.get("/auth/google")
def google_oauth_init():
    return _sso_init("google")


@bp.get("/auth/microsoft")
def microsoft_oauth_init():
    return _sso_init("microsoft")


def _sso_callback(provider: str):
    config = _provider_config(provider)
    cookie_state = request.cookies.get(SSO_STATE_COOKIE_NAME)
    state_payload = None
    if cookie_state:
        try:
            candidate = decrypt_value(cookie_state)
            if isinstance(candidate, dict) and candidate.get("provider") == provider:
                state_payload = candidate
        except ValueError:
            state_payload = None

    mode = state_payload.get("mode") if state_payload else "signin"
    if mode not in {"signin", "register"}:
        mode = "signin"

    def fail(error_code: str):
        return _sso_error_redirect(error_code, mode=mode, provider=provider)

    client_id = os.getenv(config["client_id_env"])
    client_secret = os.getenv(config["client_secret_env"])
    if not client_id or not client_secret:
        return fail("sso_not_configured")

    provider_error = request.args.get("error")
    if provider_error:
        return fail("oauth_denied" if provider_error == "access_denied" else "social_auth_failed")

    code = request.args.get("code")
    state = request.args.get("state")
    if not code or not state:
        return fail("invalid_state")
    if not isinstance(state_payload, dict):
        return fail("invalid_state")
    if state_payload.get("state") != state or state_payload.get("provider") != provider:
        return fail("invalid_state")

    issued_at = state_payload.get("ts")
    if (
        isinstance(issued_at, bool)
        or not isinstance(issued_at, (int, float))
        or time.time() - issued_at > SSO_STATE_TTL_SECONDS
        or issued_at > time.time() + 60
    ):
        return fail("state_expired")

    nonce = state_payload.get("nonce")
    code_verifier = state_payload.get("code_verifier")
    if not isinstance(nonce, str) or not isinstance(code_verifier, str):
        return fail("invalid_state")

    callback_url = f"{_sso_base_url()}{config['callback_path']}"
    try:
        token_response = requests.post(
            config["token_endpoint"],
            data={
                "client_id": client_id,
                "client_secret": client_secret,
                "code": code,
                "code_verifier": code_verifier,
                "grant_type": "authorization_code",
                "redirect_uri": callback_url,
            },
            timeout=15,
        )
        token_response.raise_for_status()
        token_data = token_response.json()
    except (requests.RequestException, ValueError):
        return fail("social_auth_failed")

    id_token = token_data.get("id_token") if isinstance(token_data, dict) else None
    if not isinstance(id_token, str) or not id_token:
        return fail("social_auth_failed")

    try:
        issuer = (
            _microsoft_issuer_from_id_token(id_token)
            if provider == "microsoft"
            else config["issuer"]
        )
        claims = _verify_oidc_id_token(
            id_token,
            client_id=client_id,
            issuer=issuer,
            jwks_uri=config["jwks_uri"],
            nonce=nonce,
        )
    except ValueError:
        return fail("social_auth_failed")

    email = claims.get("email")
    subject = claims.get("sub")
    if claims.get("email_verified") is not True:
        _audit_sso_auth(
            "default",
            "login.sso",
            "failure",
            identifier=email if isinstance(email, str) else None,
            reason="email_not_verified",
        )
        return fail("email_not_verified")

    try:
        user = _resolve_or_create_sso_user(
            tenant_id=None,
            provider_name=f"{provider}-oidc",
            issuer=issuer,
            subject=subject,
            email=email,
            email_verified=True,
            claims=claims,
            auto_provision=mode == "register",
        )
    except ValueError:
        _audit_sso_auth(
            "default",
            "login.sso",
            "failure",
            identifier=email if isinstance(email, str) else None,
            reason="account_link_failed",
        )
        return fail("account_link_failed")

    session_id = f"sso_{secrets.token_urlsafe(32)}"
    handoff_expires_at = _now_utc() + timedelta(seconds=SSO_HANDOFF_TTL_SECONDS)
    try:
        _create_sso_session_record(
            user,
            session_id,
            authentication_method="oidc",
            handoff_expires_at=handoff_expires_at,
        )
        _audit_sso_auth(
            user.tenant_id,
            "login.sso",
            "success",
            user_id=user.id,
            identifier=email if isinstance(email, str) else None,
        )
    except Exception:
        logger.exception("Unable to create the social-auth session.")
        _audit_sso_auth(
            user.tenant_id,
            "login.sso",
            "failure",
            user_id=user.id,
            identifier=email if isinstance(email, str) else None,
            reason="session_creation_failed",
        )
        return fail("social_auth_failed")

    response = make_response(redirect(_sso_frontend_url("/sso/callback", mode=mode)))
    _set_session_cookie(response, session_id)
    _clear_state_cookie(response, config["callback_path"])
    return response


@bp.get("/auth/google/callback")
def google_oauth_callback():
    return _sso_callback("google")


@bp.get("/auth/microsoft/callback")
def microsoft_oauth_callback():
    return _sso_callback("microsoft")


@bp.post("/auth/sso/exchange")
@rate_limit(max_requests_per_minute=20)
def exchange_sso_handoff():
    handoff_id = request.cookies.get(SSO_SESSION_COOKIE_NAME)

    def invalid_handoff():
        response = make_response(jsonify({
            "error": "invalid_sso_handoff",
            "message": "The social sign-in handoff is missing, expired, or already used.",
        }), 401)
        _clear_session_cookie(response)
        return response

    if not handoff_id or len(handoff_id) > 128:
        return invalid_handoff()

    session = _sso_session()
    try:
        handoff = (
            session.query(UserSession)
            .filter_by(id=handoff_id, active=True, state="ACTIVE")
            .with_for_update()
            .first()
        )
        if handoff is None:
            return invalid_handoff()
        metadata = dict(handoff.session_metadata or {})
        expires_at_value = metadata.get("sso_handoff_expires_at")
        consumed_at = metadata.get("sso_handoff_consumed_at")
        if metadata.get("source") != "sso-oidc" or consumed_at is not None:
            return invalid_handoff()
        try:
            expires_at = datetime.fromisoformat(expires_at_value)
        except (TypeError, ValueError):
            return invalid_handoff()
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
        if expires_at <= _now_utc():
            return invalid_handoff()

        user = session.get(UserAccount, handoff.user_id)
        tenant = session.get(TenantRecord, handoff.tenant_id)
        if (
            user is None
            or user.status != "active"
            or user.tenant_id != handoff.tenant_id
            or tenant is None
            or tenant.status != "active"
        ):
            return invalid_handoff()

        roles = list(user.roles or []) or ["operator"]
        device_id = f"sso-{uuid.uuid4().hex[:16]}"
        access_token = AuthRBAC.generate_token(
            user_id=user.id,
            username=user.username,
            tenant_id=user.tenant_id,
            roles=roles,
            session_id=handoff.id,
        )
        refresh_token = AuthRBAC.generate_refresh_token(
            user_id=user.id,
            username=user.username,
            tenant_id=user.tenant_id,
            roles=roles,
            session_id=handoff.id,
            device_id=device_id,
            user_agent=request.headers.get("User-Agent"),
            ip_address=request.remote_addr,
        )
        metadata["sso_handoff_consumed_at"] = _now_utc().isoformat()
        handoff.session_metadata = metadata
        session.commit()
    except Exception:
        session.rollback()
        logger.exception("Unable to exchange the social-auth handoff.")
        response = make_response(jsonify({
            "error": "sso_session_unavailable",
            "message": "The social sign-in session could not be completed. Please try again.",
        }), 503)
        _clear_session_cookie(response)
        return response
    finally:
        session.close()

    response = make_response(jsonify({
        "token": access_token,
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "Bearer",
        "session_id": handoff_id,
        "user": {
            "id": user.id,
            "username": user.username,
            "tenant_id": user.tenant_id,
            "roles": roles,
            "permissions": list(user.permissions or []),
        },
        "user_id": user.id,
        "username": user.username,
        "tenant_id": user.tenant_id,
        "tenant_name": tenant.name,
        "roles": roles,
        "permissions": list(user.permissions or []),
        "expires_in": AuthRBAC.ACCESS_TOKEN_TTL_MINUTES * 60,
        "device_id": device_id,
    }), 200)
    _clear_session_cookie(response)
    return response
