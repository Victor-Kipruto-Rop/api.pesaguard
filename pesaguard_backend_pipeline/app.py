"""Robust M-Pesa webhook ingestion gateway for PesaGuard with rate limiting and verification."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

import redis
from flask import Flask, Response, abort, jsonify, request, g
from werkzeug.exceptions import HTTPException

from observability import init_opentelemetry, init_sentry, trace_span

from background_tasks import enqueue_transaction_outbox_drain
from event_store import EventStore, ProcessResult, provider_account_id
from health import build_health_payload, sanitize_health_payload
from idempotency import derive_idempotency_key
from logging_utils import bind_observability_context, clear_observability_context, configure_logging, get_correlation_id, get_observability_context, set_correlation_id
from metrics import build_metrics_payload, record_http_request, record_business_metric, record_pipeline_event, record_security_event
from prometheus_auth import prometheus_token_matches
from request_context import RequestContextService
from rate_limiter import RateLimiter
from security_helpers import (
    get_client_ip,
    is_allowed_source,
    is_payload_within_limit,
    sanitize_error_message,
)
from shared.daraja.validator import validate_daraja_callback
from tenant_settings import TenantSettingsStore
from validators import validate_daraja_payload
from ingestion import IngestionError, IngestionService
from auth_rbac import AuthRBAC, get_current_user, require_auth
from transaction_routes import create_transaction_blueprint
from ledger_routes import create_ledger_blueprint
from transformation_routes import create_transformation_blueprint
from api_routes import bp as api_v1_bp
from alert_api_routes import bp as alert_bp

configure_logging()
logger = logging.getLogger("pesaguard.webhook")

app = Flask(__name__)
init_opentelemetry(app=app)
init_sentry(service="webhook", provider="mpesa")
app.config["MAX_CONTENT_LENGTH"] = int(os.getenv("PESAGUARD_WEBHOOK_MAX_BODY_BYTES", "1048576"))

event_store = EventStore()
app.extensions["pesaguard_event_store"] = event_store
ingestion_service = IngestionService(event_store)
webhook_rate_limiter = RateLimiter()
webhook_rate_limiter.set_limits(int(os.getenv("PESAGUARD_WEBHOOK_RATE_LIMIT_PER_MINUTE", "30")))


def _transaction_read_session():
    event_store._ensure_ready()
    return event_store.Session()


def _daraja_tenant_for_payload(payload: Optional[dict[str, Any]]) -> Optional[str]:
    shortcode = (
        payload.get("BusinessShortCode") or payload.get("ShortCode")
        if payload is not None
        else None
    )
    normalized = str(shortcode or "").strip()
    configured_shortcode = os.getenv("DARAJA_BUSINESS_SHORT_CODE", "").strip()
    if not normalized:
        normalized = configured_shortcode
    if not normalized.isdigit() or len(normalized) > 32:
        return None

    try:
        from models import ProviderShortcodeRoute

        event_store._ensure_ready()
        with event_store.Session() as session:
            route = session.query(ProviderShortcodeRoute).filter_by(shortcode=normalized).one_or_none()
            if route is not None:
                return route.tenant_id if route.enabled else None
    except Exception:
        logger.exception("Daraja shortcode routing lookup failed")
        return None

    # Preserve a single-tenant deployment only when its exact shortcode is
    # explicitly configured; never use TENANT_ID as a catch-all.
    legacy_tenant = os.getenv("TENANT_ID", "").strip()
    if configured_shortcode == normalized and legacy_tenant:
        return legacy_tenant
    return None


def _record_mpesa_callback_delivery(payload: dict[str, Any], tenant_id: str) -> None:
    shortcode = str(payload.get("BusinessShortCode") or payload.get("ShortCode") or "").strip()
    if not shortcode.isdigit():
        return

    try:
        from models import PaymentProvider, ProviderShortcodeRoute

        event_store._ensure_ready()
        with event_store.Session() as session:
            route = session.query(ProviderShortcodeRoute).filter_by(
                shortcode=shortcode,
                tenant_id=tenant_id,
                enabled=True,
            ).one_or_none()
            if route is None:
                return

            provider = session.query(PaymentProvider).filter_by(
                id=route.provider_id,
                tenant_id=tenant_id,
                provider_type="mpesa",
                status="active",
            ).first()
            if provider is None:
                return

            details = dict(provider.health_details or {})
            details.update({
                "callback_status": "received",
                "callback_received_at": datetime.now(timezone.utc).isoformat(),
                "reason_code": "callback_received",
            })
            provider.health_status = "healthy"
            provider.health_details = details
            session.commit()
    except Exception:
        logger.exception("Unable to record M-Pesa callback delivery for tenant=%s", tenant_id)


def _transformation_read_session():
    event_store._ensure_ready()
    return event_store.Session()


def _verification_gate_response(tenant_id: str, operation: str):
    from organization_verification_service import tenant_verification_status
    from tenant_context import tenant_scope

    try:
        with tenant_scope(tenant_id):
            with _transaction_read_session() as session:
                status = tenant_verification_status(session, tenant_id)
    except Exception:
        logger.exception(
            "Organization verification status could not be loaded",
            extra={"tenant_id": tenant_id, "operation": operation},
        )
        return jsonify({
            "error": "verification_status_unavailable",
            "message": "Financial processing is temporarily unavailable. Retry shortly.",
        }), 503
    if status is None:
        return None
    return jsonify({
        "error": "organization_verification_required",
        "message": "Complete organization verification before starting live financial processing.",
        "verification_status": status,
    }), 503


app.register_blueprint(
    create_transaction_blueprint(event_store, _transaction_read_session)
)

app.register_blueprint(
    create_ledger_blueprint(
        lambda: _transaction_read_session(),
        lambda: event_store.Session(),
    )
)

app.register_blueprint(
    create_transformation_blueprint(_transformation_read_session)
)

app.register_blueprint(api_v1_bp)
app.register_blueprint(alert_bp)


tenant_store = TenantSettingsStore()


def _require_admin() -> None:
    """Enforce admin token authentication on sensitive configuration endpoints."""
    token = request.headers.get("X-Admin-Token")
    admin_api_token = os.getenv("PESAGUARD_ADMIN_API_TOKEN")
    if not admin_api_token or token != admin_api_token:
        record_security_event()
        logger.warning(
            "Admin API token authentication failed",
            extra={"source_ip": get_client_ip(request)},
        )
        abort(403)


@app.route("/admin/tenant/<tenant_id>", methods=["GET"])
def admin_get_tenant(tenant_id: str):
    _require_admin()
    return jsonify(tenant_store.get(tenant_id)), 200


@app.route("/admin/tenant/<tenant_id>", methods=["POST"])
def admin_update_tenant(tenant_id: str):
    _require_admin()
    payload = request.get_json(silent=True) or {}
    updated = tenant_store.update(tenant_id, payload)
    return jsonify(updated), 200


@app.route("/admin/tenant/<tenant_id>/residency", methods=["GET"])
def admin_get_residency(tenant_id: str):
    _require_admin()
    return jsonify(tenant_store.get_residency_context(tenant_id)), 200


@app.route("/admin/tenant/<tenant_id>/locale", methods=["POST"])
def admin_set_locale(tenant_id: str):
    _require_admin()
    payload = request.get_json(silent=True) or {}
    preferred = payload.get("preferred_locale")
    if not preferred:
        return jsonify({"error": "preferred_locale required"}), 400
    updated = tenant_store.update(tenant_id, {"preferred_locale": preferred})
    return jsonify(updated), 200


@app.route("/tenant/current", methods=["GET"])
@require_auth("read:settings")
def public_get_current_tenant():
    """Public, read-only endpoint returning limited tenant preferences for the current runtime tenant."""
    tenant_id = get_current_user().tenant_id
    settings = tenant_store.get(tenant_id)
    public = {
        "tenant_id": tenant_id,
        "preferred_locale": settings.get("preferred_locale"),
        "deployment_region": settings.get("deployment_region"),
    }
    return jsonify(public), 200


@app.route("/tenant/current/locale", methods=["GET"])
@require_auth("read:settings")
def public_get_current_locale():
    """Return tenant default, optional user override, and effective locale."""
    current_user = get_current_user()
    tenant_id = current_user.tenant_id
    user_id = current_user.user_id
    settings = tenant_store.get(tenant_id)
    user_locale = None
    if user_id:
        overrides = settings.get("user_locale_overrides") or {}
        if isinstance(overrides, dict):
            user_locale = overrides.get(user_id) or overrides.get(str(user_id))
    effective = tenant_store.resolve_locale(tenant_id, user_id)
    return jsonify({
        "tenant_id": tenant_id,
        "preferred_locale": settings.get("preferred_locale"),
        "user_locale": user_locale,
        "effective_locale": effective,
    }), 200


@app.route("/tenant/current/locale", methods=["POST"])
@require_auth("write:settings")
def public_set_current_tenant_locale():
    """Persist the current tenant's preferred locale through the public tenant endpoint."""
    payload = request.get_json(silent=True) or {}
    preferred = payload.get("preferred_locale")
    if not preferred:
        return jsonify({"error": "preferred_locale required"}), 400

    tenant_id = get_current_user().tenant_id
    updated = tenant_store.update(tenant_id, {"preferred_locale": preferred})
    return jsonify({"tenant_id": tenant_id, "preferred_locale": updated.get("preferred_locale")}), 200


@app.route("/tenant/current/user-locale", methods=["POST"])
@require_auth("write:settings")
def public_set_user_locale():
    """Persist a per-user locale override for the current tenant."""
    payload = request.get_json(silent=True) or {}
    user_id = payload.get("user_id")
    preferred = payload.get("preferred_locale")
    if not user_id:
        return jsonify({"error": "user_id required"}), 400

    current_user = get_current_user()
    if str(user_id) != current_user.user_id and not AuthRBAC.check_permission(current_user, "manage:users"):
        return jsonify({"error": "user_access_denied"}), 403
    tenant_id = current_user.tenant_id
    existing = tenant_store.get(tenant_id)
    overrides = dict(existing.get("user_locale_overrides") or {})
    if preferred is None or preferred == "":
        overrides.pop(str(user_id), None)
    else:
        overrides[str(user_id)] = preferred
    tenant_store.update(tenant_id, {"user_locale_overrides": overrides})
    effective = tenant_store.resolve_locale(tenant_id, str(user_id))
    return jsonify({
        "tenant_id": tenant_id,
        "user_id": str(user_id),
        "user_locale": overrides.get(str(user_id)),
        "effective_locale": effective,
    }), 200


@app.errorhandler(413)
def handle_request_too_large(_error):
    return jsonify({"ResultCode": 1, "ResultDesc": "Request body too large"}), 413


@app.errorhandler(400)
def handle_bad_request(_error):
    return jsonify({"ResultCode": 1, "ResultDesc": "Invalid request"}), 400


@app.errorhandler(Exception)
def handle_internal_error(error):
    if isinstance(error, HTTPException):
        return error

    logger.exception("Unhandled exception in webhook receiver", exc_info=error)
    return jsonify({"ResultCode": 1, "ResultDesc": "Internal server error"}), 500


@app.before_request
def setup_request_context():
    """Set up a fresh per-request context including correlation ID for tracing."""
    clear_observability_context()
    context = RequestContextService.create(
        request.headers,
        trusted_tenant_id=os.getenv("TENANT_ID", ""),
    )
    set_correlation_id(context.correlation_id)
    bind_observability_context(**context.as_dict())
    g.request_started = __import__("time").perf_counter()


@app.after_request
def add_correlation_id_header(response):
    """Add correlation ID to response headers for client tracing."""
    correlation_id = get_correlation_id()
    response.headers["X-Correlation-ID"] = correlation_id
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault(
        "Permissions-Policy",
        "camera=(), microphone=(), geolocation=(), payment=()",
    )
    if request.is_secure:
        response.headers.setdefault("Strict-Transport-Security", "max-age=15552000")
    if request.path.startswith("/auth/"):
        cache_control = response.headers.get("Cache-Control")
        if cache_control:
            directives = {value.strip().lower() for value in cache_control.split(",")}
            if "no-store" not in directives:
                response.headers["Cache-Control"] = f"{cache_control}, no-store"
        else:
            response.headers["Cache-Control"] = "no-store"
        response.headers.setdefault("Pragma", "no-cache")
    context = get_observability_context()
    for header, key in (("X-Request-ID", "request_id"), ("X-Trace-ID", "trace_id")):
        if context.get(key):
            response.headers[header] = context[key]
    record_http_request(
        (__import__("time").perf_counter() - getattr(g, "request_started", __import__("time").perf_counter())) * 1000,
        status_code=response.status_code,
        timeout=response.status_code == 504,
    )
    return response




@app.teardown_request
def clear_request_context(_error=None):
    clear_observability_context()


@app.before_request
def enforce_webhook_security():
    if request.method == "OPTIONS":
        return None

    is_webhook_request = (
        request.path in {
            "/webhook",
            "/webhook/",
            "/webhook/confirmation",
            "/webhook/validation",
            "/webhook/mpesa/confirmation",
            "/webhook/mpesa/validation",
        }
        or request.path.startswith("/daraja")
        or request.path.startswith("/webhook/")
        or request.headers.get("X-Daraja-Shared-Secret") is not None
        or request.headers.get("X-PesaGuard-Signature") is not None
    )

    if not is_payload_within_limit(
        request,
        max_body_bytes=int(os.getenv("PESAGUARD_WEBHOOK_MAX_BODY_BYTES", "1048576"))
        if is_webhook_request
        else None,
    ):
        return jsonify({"ResultCode": 1, "ResultDesc": "Request body too large"}), 413

    if is_webhook_request:
        client_ip = get_client_ip(request)
        if not is_allowed_source(client_ip, request):
            record_security_event()
            logger.warning("Webhook request rejected: forbidden source IP", extra={"source_ip": client_ip})
            return jsonify({"ResultCode": 1, "ResultDesc": "Forbidden source"}), 403

        allowed, status = webhook_rate_limiter.is_allowed(
            client_ip,
            request.path,
        )
        if not allowed:
            record_security_event()
            logger.warning("Webhook request rejected: rate limit exceeded", extra={"source_ip": client_ip})
            response = jsonify({"ResultCode": 1, "ResultDesc": "Rate limit exceeded"})
            response.status_code = 429
            response.headers["Retry-After"] = str(status.get("retry_after", 60))
            return response

        requires_signature = request.path in {
            "/webhook/confirmation",
            "/webhook/validation",
            "/webhook/mpesa/confirmation",
            "/webhook/mpesa/validation",
        }
        if requires_signature:
            daraja_signature = request.headers.get("X-Daraja-Signature")
            try:
                _verify_daraja_signature(request.data, daraja_signature)
            except RuntimeError:
                record_security_event()
                logger.error("Webhook signature verification is unavailable: signing secret is not configured")
                return jsonify({"ResultCode": 1, "ResultDesc": "Webhook authentication unavailable"}), 503
            except ValueError:
                record_security_event()
                logger.warning("Webhook signature verification failed")
                return jsonify({"ResultCode": 1, "ResultDesc": "Invalid signature"}), 403
            g.daraja_signature_verified = True


@require_auth("read:metrics")
def _authenticated_metrics():
    return Response(build_metrics_payload(), mimetype="text/plain; version=0.0.4")


@app.route("/metrics", methods=["GET"])
def metrics():
    if prometheus_token_matches(request):
        return Response(build_metrics_payload(), mimetype="text/plain; version=0.0.4")
    return _authenticated_metrics()


def _verify_daraja_signature(request_body: bytes, signature: Optional[str]) -> None:
    """Verify the callback HMAC with a dedicated signing secret."""
    signing_secret = os.getenv("DARAJA_WEBHOOK_SIGNING_SECRET", "").strip()
    if not signing_secret:
        raise RuntimeError("webhook signing is not configured")
    if not signature or not validate_daraja_callback(request_body, signature, signing_secret):
        raise ValueError("Signature mismatch")


def _reject_json_constant(value: str):
    raise ValueError(f"non-finite JSON number: {value}")


def _unique_json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _webhook_json_object() -> Optional[Dict[str, Any]]:
    if not request.is_json:
        return None
    try:
        payload = json.loads(
            request.get_data(cache=True),
            parse_constant=_reject_json_constant,
            object_pairs_hook=_unique_json_object,
        )
    except ValueError:
        return None
    return payload if isinstance(payload, dict) else None


@app.route("/health", methods=["GET"])
def health():
    payload = build_health_payload()
    status_code = 200 if payload.get("status") == "ok" else 503
    return (
        jsonify(sanitize_health_payload(payload)),
        status_code,
        {"Cache-Control": "no-store"},
    )


@app.route("/live", methods=["GET"])
def liveness():
    return jsonify({"status": "ok"}), 200, {"Cache-Control": "no-store"}


@app.route("/startup", methods=["GET"])
def startup():
    return jsonify({"status": "ok"}), 200, {"Cache-Control": "no-store"}


@app.route("/webhook/confirmation", methods=["POST"])
@app.route("/webhook/mpesa/confirmation", methods=["POST"])
def mpesa_confirmation():
    """Handles C2B confirmation callbacks from Daraja with strict idempotency and atomicity safeguards."""
    started = time.perf_counter()
    payload = _webhook_json_object()
    tenant_id = _daraja_tenant_for_payload(payload)

    if not tenant_id:
        logger.warning("M-Pesa confirmation rejected because its shortcode has no tenant route")
        return jsonify({"ResultCode": 1, "ResultDesc": "Business shortcode is not configured"}), 404

    gate_response = _verification_gate_response(tenant_id, "mpesa_callback")
    if gate_response is not None:
        response, status_code = gate_response
        return jsonify({
            "ResultCode": 1,
            "ResultDesc": "Organization verification is required before transaction ingestion",
            "error": response.get_json().get("error"),
        }), status_code

    if not isinstance(payload, dict) or not payload:
        record_pipeline_event("entered", tenant_id=tenant_id or "default")
        record_pipeline_event("dead_lettered", tenant_id=tenant_id or "default", duration_ms=(time.perf_counter() - started) * 1000)
        logger.warning("Empty or invalid JSON object received")
        raw_digest = hashlib.sha256(request.get_data(cache=True)).hexdigest()
        persisted = event_store.write_dead_letter(
            {"raw_body_sha256": raw_digest},
            reason="invalid_json",
            error_detail="empty_or_invalid_json",
            tenant_id=tenant_id,
        )
        if not persisted:
            return jsonify({"ResultCode": 1, "ResultDesc": "Temporary persistence error; please retry"}), 503
        return jsonify({"ResultCode": 1, "ResultDesc": "Invalid payload"}), 400

    if not is_payload_within_limit(request):
        return jsonify({"ResultCode": 1, "ResultDesc": "Request body too large"}), 413

    try:
        record_pipeline_event("entered", tenant_id=tenant_id)
        ingestion = ingestion_service.ingest(
            "mpesa",
            payload,
            tenant_id=tenant_id,
            source_ip=get_client_ip(request),
            signature_verified=bool(getattr(g, "daraja_signature_verified", False)),
        )
    except IngestionError as error:
        record_pipeline_event("failed", tenant_id=tenant_id, duration_ms=(time.perf_counter() - started) * 1000)
        logger.warning("M-Pesa payload validation failed: %s", sanitize_error_message(error))
        persisted = event_store.write_dead_letter(
            payload,
            reason="validation_failed",
            error_detail=str(error),
            tenant_id=tenant_id,
        )
        if not persisted:
            return jsonify({"ResultCode": 1, "ResultDesc": "Temporary persistence error; please retry"}), 503
        return jsonify({"ResultCode": 1, "ResultDesc": sanitize_error_message(error)}), 400

    trans_id = ingestion.envelope.external_reference
    idempotency_key = ingestion.envelope.idempotency_key

    if ingestion.result == ProcessResult.CONFLICT:
        event_store.write_dead_letter(
            payload,
            reason="duplicate_conflict",
            error_detail="provider transaction identity was reused with different content",
            tenant_id=tenant_id,
        )
        logger.warning(
            "Conflicting transaction replay rejected",
            extra={"tenant_id": tenant_id, "trans_id": trans_id, "idempotency_key": idempotency_key},
        )
        return jsonify({"ResultCode": 1, "ResultDesc": "Conflicting transaction replay"}), 409

    if ingestion.result == ProcessResult.QUARANTINED:
        _record_mpesa_callback_delivery(payload, tenant_id)
        record_pipeline_event(
            "dead_lettered",
            tenant_id=tenant_id,
            duration_ms=(time.perf_counter() - started) * 1000,
        )
        logger.warning(
            "M-Pesa callback durably quarantined for data-quality remediation",
            extra={"tenant_id": tenant_id, "trans_id": trans_id},
        )
        return jsonify({"ResultCode": 0, "ResultDesc": "Accepted for data-quality review"}), 200

    if ingestion.result == ProcessResult.DUPLICATE:
        _record_mpesa_callback_delivery(payload, tenant_id)
        record_pipeline_event("duplicate", tenant_id=tenant_id, duration_ms=(time.perf_counter() - started) * 1000)
        record_business_metric("duplicates")
        logger.info(
            "Duplicate transaction (pre-check)",
            extra={"tenant_id": tenant_id, "trans_id": trans_id, "idempotency_key": idempotency_key},
        )
        return jsonify({"ResultCode": 0, "ResultDesc": "Accepted (duplicate ignored)"}), 200

    result = ingestion.result

    if result == ProcessResult.DUPLICATE:
        _record_mpesa_callback_delivery(payload, tenant_id)
        record_pipeline_event("duplicate", tenant_id=tenant_id, duration_ms=(time.perf_counter() - started) * 1000)
        record_business_metric("duplicates")
        logger.info(
            "Duplicate transaction (caught at write time)",
            extra={"tenant_id": tenant_id, "trans_id": trans_id, "idempotency_key": idempotency_key},
        )
        return jsonify({"ResultCode": 0, "ResultDesc": "Accepted (duplicate ignored)"}), 200

    if result == ProcessResult.ERROR:
        record_pipeline_event("failed", tenant_id=tenant_id, duration_ms=(time.perf_counter() - started) * 1000)
        logger.error(
            "Failed to record transaction, requesting Daraja retry",
            extra={"tenant_id": tenant_id, "trans_id": trans_id, "idempotency_key": idempotency_key},
        )
        return jsonify({"ResultCode": 1, "ResultDesc": "Temporary processing error, please retry"}), 500

    _record_mpesa_callback_delivery(payload, tenant_id)
    record_business_metric("transactions_received")
    record_pipeline_event("succeeded", tenant_id=tenant_id, duration_ms=(time.perf_counter() - started) * 1000)

    # Best-effort Redis cache warm: maintain both the canonical idempotency key and
    # the legacy trans-id key expected by older callers and tests.
    try:
        redis_conn = redis.from_url(os.getenv("REDIS_URL", "redis://localhost:6379/0"), socket_connect_timeout=2)
        cache_key = f"processed:{idempotency_key}"
        legacy_cache_key = f"processed_trans_id:{trans_id}"
        redis_conn.set(cache_key, "1", ex=86400)
        redis_conn.set(legacy_cache_key, "1", ex=86400)
    except Exception:
        pass

    queued = enqueue_transaction_outbox_drain()
    logger.info(
        "Transaction outbox delivery scheduled",
        extra={"trans_id": trans_id, "delivery_status": queued.get("status")},
    )

    return jsonify({"ResultCode": 0, "ResultDesc": "Accepted"}), 200


@app.route("/api/v1/ingest/safaricom", methods=["POST"])
@require_auth("write:transactions")
def ingest_safaricom_api_transaction():
    """Accept a Safaricom API response through its provider adapter boundary."""
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "invalid_request", "message": "JSON object payload is required"}), 400
    tenant_id = str(get_current_user().tenant_id or "").strip()
    gate_response = _verification_gate_response(tenant_id, "safaricom_api_ingestion")
    if gate_response is not None:
        return gate_response
    try:
        ingestion = ingestion_service.ingest("safaricom-api", payload, tenant_id=tenant_id)
    except IngestionError as exc:
        return jsonify({"error": "invalid_provider_payload", "message": str(exc)}), 400
    if ingestion.result == ProcessResult.CONFLICT:
        return jsonify({"error": "idempotency_conflict", "message": "The transaction identity was reused with different content."}), 409
    if ingestion.result == ProcessResult.QUARANTINED:
        return jsonify({
            "status": "quarantined",
            "provider": ingestion.envelope.canonical.provider,
            "transaction_id": ingestion.envelope.canonical.transaction_id,
        }), 202
    if ingestion.result == ProcessResult.ERROR:
        return jsonify({"error": "transaction_not_persisted"}), 500
    if ingestion.result == ProcessResult.STORED:
        enqueue_transaction_outbox_drain()
    return jsonify({
        "status": "accepted",
        "duplicate": ingestion.result == ProcessResult.DUPLICATE,
        "provider": ingestion.envelope.canonical.provider,
        "transaction_id": ingestion.envelope.canonical.transaction_id,
        "idempotency_key": ingestion.envelope.idempotency_key,
    }), 200


@app.route("/webhook/validation", methods=["POST"])
@app.route("/webhook/mpesa/validation", methods=["POST"])
def mpesa_validation():
    """Handles C2B validation callbacks (pre-confirmation)."""
    payload = _webhook_json_object()
    if not isinstance(payload, dict) or not payload:
        return jsonify({"ResultCode": 1, "ResultDesc": "Invalid payload"}), 400
    tenant_id = _daraja_tenant_for_payload(payload)
    if not tenant_id:
        logger.warning("M-Pesa validation rejected because its shortcode has no tenant route")
        return jsonify({"ResultCode": 1, "ResultDesc": "Business shortcode is not configured"}), 404
    is_valid, error = validate_daraja_payload(payload)
    if not is_valid:
        logger.warning("Validation callback rejected: %s", error)
        return jsonify({"ResultCode": 1, "ResultDesc": sanitize_error_message(error)}), 400
    logger.info("Validation request for: %s", payload.get("TransID", "unknown"))
    _record_mpesa_callback_delivery(payload, tenant_id)
    return jsonify({"ResultCode": 0, "ResultDesc": "Accepted"}), 200


@app.route("/ops/alerts", methods=["POST"])
def ops_alerts():
    """Receive Alertmanager webhook deliveries and account for them in telemetry.

    This endpoint closes the alerting loop: Prometheus rules -> Alertmanager
    routing -> PesaGuard webhook receiver. Every delivered alert is counted in
    business telemetry so the operational smoke test can verify end-to-end
    notification delivery without provider credentials.
    """
    secret_file = os.getenv("PESAGUARD_ALERTMANAGER_WEBHOOK_SECRET_FILE", "").strip()
    try:
        if secret_file:
            secret = Path(secret_file).read_text(encoding="utf-8").strip()
        else:
            secret = os.getenv("PESAGUARD_ALERTMANAGER_WEBHOOK_SECRET", "").strip()
    except (OSError, UnicodeError):
        record_security_event()
        logger.error("Alertmanager webhook authentication is unavailable: secret file could not be read")
        return jsonify({"error": "alertmanager_authentication_unavailable"}), 503

    if len(secret.encode("utf-8")) < 32:
        record_security_event()
        logger.error("Alertmanager webhook authentication is unavailable: secret is not configured")
        return jsonify({"error": "alertmanager_auth_not_configured"}), 503

    authorization = request.headers.get("Authorization", "")
    bearer_secret = (
        authorization[7:]
        if authorization[:7].lower() == "bearer "
        else ""
    )
    header_secret = request.headers.get("X-Alertmanager-Secret", "")
    if not (
        hmac.compare_digest(bearer_secret, secret)
        or hmac.compare_digest(header_secret, secret)
    ):
        record_security_event()
        logger.warning("Alertmanager webhook rejected: secret mismatch")
        return jsonify({"error": "invalid_alertmanager_secret"}), 401
    payload = request.get_json(silent=True) or {}
    alerts = payload.get("alerts") or []
    for alert in alerts:
        labels = alert.get("labels") or {}
        logger.warning(
            "Alertmanager alert delivered: alert=%s severity=%s status=%s",
            labels.get("alertname"),
            labels.get("severity"),
            alert.get("status") or payload.get("status"),
            extra={"alertname": labels.get("alertname"), "severity": labels.get("severity")},
        )
        record_business_metric("alertmanager_deliveries")
        if str(labels.get("severity")) == "critical":
            record_business_metric("alertmanager_critical_deliveries")
    return jsonify({"status": "accepted", "alerts": len(alerts)}), 200


if __name__ == "__main__":
    port = int(os.getenv("PORT", 5000))
    app.run(host=os.getenv("PESAGUARD_BIND_HOST", "127.0.0.1"), port=port)
