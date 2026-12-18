"""Robust M-Pesa webhook ingestion gateway for PesaGuard with rate limiting and verification."""

from __future__ import annotations

import hmac
import logging
import os
import re
import time
import uuid
from datetime import datetime
from typing import Any, Dict, Optional

import redis  # noqa: F401
from auth_rbac import AuthRBAC, get_current_user, require_auth
from pesaguard.workers.transactions.outbox_queue import (
    enqueue_transaction_outbox_drain,
)
from daraja_tenant_routing import (
    DarajaTenantResolutionError,
    resolve_daraja_integration,
)
from environment import (
    runtime_environment,
    validate_daraja_callback_environment,
    validate_mpesa_credentials_environment,
    validate_payload_encryption_environment,
    validate_trusted_proxy_environment,
)
from event_store import EventStore, ProcessResult
from flask import Flask, Response, abort, g, jsonify, request
from health import build_health_payload, sanitize_health_payload
from pesaguard.modules.transactions.application.mpesa_callback_inbox import (
    MpesaCallbackInbox,
)
from ingestion import IngestionError, IngestionService
from pesaguard.workers.mpesa.callback_queue import enqueue_mpesa_callback_drain
from logging_utils import (
    bind_observability_context,
    clear_observability_context,
    configure_logging,
    get_correlation_id,
    get_observability_context,
    set_correlation_id,
)
from metrics import (
    build_metrics_payload,
    record_business_metric,
    record_http_request,
    record_pipeline_event,
    record_security_event,
)
from mpesa_configuration import MpesaConfigurationError, MpesaConfigurationService
from mpesa_integration_service import MpesaIntegrationService
from mpesa_operation_service import MpesaOperationService
from mpesa_operation_webhooks import create_mpesa_operation_webhook_blueprint
from mpesa_stk_service import MpesaStkService
from observability import (
    build_traceparent,
    init_opentelemetry,
    init_sentry,
    new_span_id,
    new_trace_id,
    trace_span,
)
from otel_tracing import extract_trace_context
from prometheus_auth import prometheus_token_matches
from rate_limiter import RateLimiter
from security_helpers import (
    get_client_ip,
    is_allowed_source,
    is_payload_within_limit,
    sanitize_error_message,
)
from sqlalchemy.exc import SQLAlchemyError
from tenant_settings import TenantSettingsStore
from transaction_routes import create_transaction_blueprint
from validators import validate_daraja_payload
from werkzeug.exceptions import HTTPException

configure_logging()
logger = logging.getLogger("pesaguard.webhook")

def validate_webhook_startup_environment() -> None:
    """Validate webhook runtime configuration before creating the Flask app."""
    environment = runtime_environment()
    deployed = environment in {"production", "staging"}
    validate_daraja_callback_environment(
        required=deployed,
        production=environment == "production",
    )
    validate_trusted_proxy_environment(required=deployed)
    validate_mpesa_credentials_environment(required=deployed)
    validate_payload_encryption_environment(required=deployed)


validate_webhook_startup_environment()

app = Flask(__name__)
init_opentelemetry(app=app)
init_sentry(service="webhook", provider="mpesa")
app.config["MAX_CONTENT_LENGTH"] = max(
    int(os.getenv("PESAGUARD_WEBHOOK_MAX_BODY_BYTES", "1048576")),
    6 * 1024 * 1024,
)

event_store = EventStore()
ingestion_service = IngestionService(event_store)
webhook_rate_limiter = RateLimiter()
webhook_rate_limiter.set_limits(int(os.getenv("PESAGUARD_WEBHOOK_RATE_LIMIT_PER_MINUTE", "30")))


def _mpesa_session_factory():
    event_store._ensure_ready()
    return event_store.Session()


mpesa_configuration = MpesaConfigurationService(_mpesa_session_factory)
mpesa_integration_registry = MpesaIntegrationService(
    _mpesa_session_factory, mpesa_configuration
)
mpesa_stk_service = MpesaStkService(
    _mpesa_session_factory,
    mpesa_configuration,
    ingestion_service,
)
mpesa_callback_inbox = MpesaCallbackInbox(_mpesa_session_factory, ingestion_service)
mpesa_operation_service = MpesaOperationService(
    _mpesa_session_factory,
    ingestion_service,
)
app.register_blueprint(
    create_mpesa_operation_webhook_blueprint(mpesa_operation_service)
)


def _transaction_read_session():
    event_store._ensure_ready()
    return event_store.Session()


app.register_blueprint(
    create_transaction_blueprint(event_store, _transaction_read_session)
)


tenant_store = TenantSettingsStore()


def _require_admin() -> None:
    """Enforce admin token authentication on sensitive configuration endpoints."""
    token = request.headers.get("X-Admin-Token")
    admin_api_token = os.getenv("PESAGUARD_ADMIN_API_TOKEN")
    if not admin_api_token or not token or not hmac.compare_digest(token, admin_api_token):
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
    def valid_context_id(value: str) -> str:
        normalized = value.strip()
        return normalized if len(normalized) <= 128 and re.fullmatch(r"[A-Za-z0-9._:-]+", normalized) else ""

    request_id = valid_context_id(request.headers.get("X-Request-ID", "")) or str(uuid.uuid4())
    correlation_id = valid_context_id(request.headers.get("X-Correlation-ID", "")) or request_id
    incoming_trace = extract_trace_context({"traceparent": request.headers.get("traceparent", "")})
    header_trace_id = request.headers.get("X-Trace-ID", "").strip()
    valid_header_trace = len(header_trace_id) == 32 and all(char in "0123456789abcdef" for char in header_trace_id)
    trace_id = (incoming_trace or {}).get("trace_id") or (header_trace_id if valid_header_trace else new_trace_id())
    span_id = (incoming_trace or {}).get("span_id") or new_span_id()
    traceparent = build_traceparent(trace_id, span_id)
    set_correlation_id(correlation_id)
    bind_observability_context(
        request_id=request_id,
        correlation_id=correlation_id,
        trace_id=trace_id,
        span_id=span_id,
        traceparent=traceparent,
        # A caller-controlled tenant header must never establish webhook ownership.
        tenant_id=(
            ""
            if request.path.startswith("/webhook/mpesa/")
            else request.headers.get("X-Tenant-ID") or os.getenv("TENANT_ID", "")
        ),
    )
    g.request_started = __import__("time").perf_counter()


@app.after_request
def add_correlation_id_header(response):
    """Add correlation and baseline browser security headers to every API response."""
    correlation_id = get_correlation_id()
    response.headers["X-Correlation-ID"] = correlation_id
    context = get_observability_context()
    for header, key in (("X-Request-ID", "request_id"), ("X-Trace-ID", "trace_id")):
        if context.get(key):
            response.headers[header] = context[key]

    # These headers are safe defaults for JSON APIs and reduce MIME sniffing,
    # framing, referrer leakage, and unnecessary browser capabilities.
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault(
        "Permissions-Policy",
        "camera=(), microphone=(), geolocation=(), payment=()",
    )
    if request.is_secure or request.headers.get("X-Forwarded-Proto", "").lower() == "https":
        response.headers.setdefault("Strict-Transport-Security", "max-age=15552000")

    refresh_cookie_name = (
        os.getenv("PESAGUARD_REFRESH_COOKIE_NAME", "pesaguard_refresh_token").strip()
        or "pesaguard_refresh_token"
    )
    if (
        request.path == "/auth"
        or request.path.startswith(("/auth/", "/admin/"))
        or request.headers.get("Authorization", "").lower().startswith("bearer ")
        or refresh_cookie_name in request.cookies
    ):
        if response.cache_control.private:
            response.cache_control.no_store = True
        else:
            response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"

    record_http_request(
        (time.perf_counter() - getattr(g, "request_started", time.perf_counter())) * 1000,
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
        request.path in {"/webhook", "/webhook/", "/webhook/mpesa/confirmation", "/webhook/mpesa/validation"}
        or request.path.startswith("/daraja")
        or request.path.startswith("/webhook/")
        or request.headers.get("X-Daraja-Shared-Secret") is not None
        or request.headers.get("X-PesaGuard-Signature") is not None
    )

    is_onboarding_evidence_upload = (
        request.method == "POST"
        and request.path.rstrip("/") == "/auth/onboarding/verification-documents"
    )
    max_body_bytes = (
        int(os.getenv("PESAGUARD_WEBHOOK_MAX_BODY_BYTES", "1048576"))
        if is_webhook_request
        else 6 * 1024 * 1024
        if is_onboarding_evidence_upload
        else None
    )
    if not is_payload_within_limit(request, max_body_bytes=max_body_bytes):
        return jsonify({"ResultCode": 1, "ResultDesc": "Request body too large"}), 413

    if is_webhook_request:
        client_ip = get_client_ip(request)
        is_daraja_callback = request.path in {
            "/webhook/mpesa/confirmation",
            "/webhook/mpesa/validation",
        } or bool(re.fullmatch(
            r"/webhook/mpesa/(?:sandbox|production)/(?:confirmation|validation)",
            request.path,
        )) or bool(re.fullmatch(
            r"/webhook/mpesa/(?:sandbox|production)/stk-push",
            request.path,
        ))
        if not is_allowed_source(
            client_ip,
            request,
            require_shared_secret=not is_daraja_callback,
        ):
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

@require_auth("read:metrics")
def _authenticated_metrics():
    return Response(build_metrics_payload(), mimetype="text/plain; version=0.0.4")


@app.route("/metrics", methods=["GET"])
def metrics():
    if prometheus_token_matches(request):
        return Response(build_metrics_payload(), mimetype="text/plain; version=0.0.4")
    return _authenticated_metrics()


@app.route("/livez", methods=["GET"])
def livez():
    """Process liveness only; dependency readiness is reported separately by /health."""
    return jsonify({"status": "alive"}), 200


@app.route("/public/platform-config", methods=["GET"])
def public_platform_config():
    """Return only public PesaGuard ecosystem URLs and safe API metadata."""
    return jsonify({
        "product_name": "PesaGuard",
        "api_version": "v1",
        "public_website_url": "https://www.pesaguard.co.ke",
        "dashboard_url": "https://app.pesaguard.co.ke",
        "documentation_url": "https://docs.pesaguard.co.ke",
        "status_url": "https://status.pesaguard.co.ke",
        "developer_platform_url": "https://developers.pesaguard.co.ke",
        "api_documentation_url": "https://docs.pesaguard.co.ke/api/",
        "support_url": "https://www.pesaguard.co.ke/contact",
    }), 200


@app.route("/health", methods=["GET"])
def health():
    payload = sanitize_health_payload(build_health_payload())
    status_code = 200 if payload.get("status") == "ok" else 503
    return jsonify(payload), status_code


@app.route("/webhook/mpesa/confirmation", defaults={"environment": None}, methods=["POST"])
@app.route("/webhook/mpesa/<environment>/confirmation", methods=["POST"])
def mpesa_confirmation(environment=None):
    """Durably accepts authenticated C2B callbacks for asynchronous ingestion."""
    started = time.perf_counter()
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or not payload:
        record_pipeline_event("entered", tenant_id="unresolved")
        record_pipeline_event("dead_lettered", tenant_id="unresolved", duration_ms=(time.perf_counter() - started) * 1000)
        logger.warning("Empty or invalid JSON object received")
        return jsonify({"ResultCode": 1, "ResultDesc": "Invalid payload"}), 400

    if not is_payload_within_limit(request):
        return jsonify({"ResultCode": 1, "ResultDesc": "Request body too large"}), 413

    if environment is None and runtime_environment() in {"staging", "production"}:
        return jsonify({
            "ResultCode": 1,
            "ResultDesc": "Environment-specific callback endpoint required",
        }), 410

    valid_payload, _validation_error = validate_daraja_payload(payload)
    trans_time = payload.get("TransTime")
    valid_time = (
        isinstance(trans_time, str)
        and re.fullmatch(r"[0-9]{14}", trans_time) is not None
    )
    if valid_time:
        try:
            datetime.strptime(trans_time, "%Y%m%d%H%M%S")
        except ValueError:
            valid_time = False
    if (
        not valid_payload
        or not valid_time
        or "Result" in payload
        or "Body" in payload
    ):
        return jsonify({"ResultCode": 1, "ResultDesc": "Invalid callback payload"}), 400

    shortcode = payload.get("BusinessShortCode") or payload.get("business_short_code")
    if environment is None:
        shared_secret = os.getenv("DARAJA_SHARED_SECRET", "").strip()
        provided_secret = request.headers.get("X-Daraja-Shared-Secret", "")
        if not shared_secret or not hmac.compare_digest(provided_secret, shared_secret):
            record_security_event()
            return jsonify({"ResultCode": 1, "ResultDesc": "Callback authentication failed"}), 403
    try:
        event_store._ensure_ready()
        tenant_id, organization_id, integration_id, source_environment = (
            resolve_daraja_integration(event_store.Session, shortcode, environment)
        )
    except DarajaTenantResolutionError as error:
        record_security_event()
        logger.warning(
            "Daraja callback rejected because shortcode routing failed",
            extra={"shortcode": str(shortcode or "")[:32], "routing_error": type(error).__name__},
        )
        return jsonify({"ResultCode": 1, "ResultDesc": "Unregistered or ambiguous M-Pesa shortcode"}), 403

    if environment is not None:
        try:
            token_valid = mpesa_configuration.verify_callback_token(
                tenant_id,
                organization_id,
                integration_id,
                request.args.get("token"),
            )
        except MpesaConfigurationError:
            logger.error("M-Pesa callback authentication is unavailable.")
            return jsonify({"ResultCode": 1, "ResultDesc": "Callback authentication unavailable"}), 503
        except SQLAlchemyError as error:
            logger.error(
                "M-Pesa callback authentication lookup failed (error_type=%s).",
                type(error).__name__,
            )
            return jsonify({"ResultCode": 1, "ResultDesc": "Temporary processing error"}), 503
        if token_valid is not True:
            record_security_event()
            return jsonify({"ResultCode": 1, "ResultDesc": "Callback authentication failed"}), 403

    callback_environment = source_environment
    callback_payload = dict(payload)
    observability_context = get_observability_context()
    if observability_context.get("traceparent"):
        callback_payload["traceparent"] = observability_context["traceparent"]
    if observability_context.get("correlation_id"):
        callback_payload["correlation_id"] = observability_context["correlation_id"]
    try:
        receipt = mpesa_callback_inbox.accept_confirmation(
            tenant_id=tenant_id,
            organization_id=organization_id,
            integration_id=integration_id,
            environment=callback_environment,
            shortcode=str(shortcode or ""),
            payload=callback_payload,
        )
    except ValueError as error:
        logger.warning(
            "Daraja callback payload could not be persisted (error_type=%s)",
            type(error).__name__,
        )
        return jsonify({"ResultCode": 1, "ResultDesc": "Invalid callback payload"}), 400
    except PermissionError:
        record_security_event()
        return jsonify({"ResultCode": 1, "ResultDesc": "M-Pesa source is disabled"}), 403
    except (RuntimeError, SQLAlchemyError) as error:
        logger.error(
            "Daraja callback persistence failed (error_type=%s).",
            type(error).__name__,
        )
        return jsonify({"ResultCode": 1, "ResultDesc": "Temporary processing error"}), 503

    mpesa_configuration.mark_callback_received_for_tenant(
        tenant_id,
        shortcode,
        source_environment,
        organization_id=organization_id,
        verified_new_integration_id=integration_id if receipt.created else None,
    )
    mpesa_integration_registry.record_callback(
        tenant_id,
        integration_id,
        "C2B",
        "confirmation",
        organization_id=organization_id,
    )

    queued = (
        enqueue_mpesa_callback_drain()
        if receipt.status in {"pending", "processing", "retrying"}
        else {"status": "not_required"}
    )
    logger.info(
        "M-Pesa callback persisted for asynchronous processing",
        extra={
            "callback_event_id": receipt.event_id,
            "callback_status": receipt.status,
            "callback_created": receipt.created,
            "queue_status": queued.get("status"),
            "duration_ms": (time.perf_counter() - started) * 1000,
        },
    )
    record_pipeline_event("entered", tenant_id=tenant_id)
    description = (
        "Accepted for durable processing"
        if receipt.created
        else "Accepted (duplicate callback ignored)"
    )
    return jsonify({"ResultCode": 0, "ResultDesc": description}), 200


@app.route("/api/v1/ingest/safaricom", methods=["POST"])
@require_auth("write:transactions")
def ingest_safaricom_api_transaction():
    """Accept a Safaricom API response through its provider adapter boundary."""
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "invalid_request", "message": "JSON object payload is required"}), 400
    principal = get_current_user()
    tenant_id = str(principal.tenant_id or "").strip()
    organization_id = str(getattr(principal, "organization_id", "") or "").strip()
    if not organization_id:
        return jsonify({
            "error": "organization_scope_required",
            "message": "An active organization scope is required to record transactions.",
        }), 403
    try:
        ingestion = ingestion_service.ingest(
            "safaricom-api",
            payload,
            tenant_id=tenant_id,
            organization_id=organization_id,
        )
    except IngestionError as exc:
        return jsonify({"error": "invalid_provider_payload", "message": str(exc)}), 400
    if ingestion.result == ProcessResult.CONFLICT:
        return jsonify({
            "error": "conflicting_transaction_replay",
            "message": "The provider transaction ID already exists with different canonical facts; the event was quarantined for review.",
        }), 409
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


@app.route("/webhook/mpesa/<environment>/stk-push", methods=["POST"])
def mpesa_stk_push_callback(environment: str):
    """Authenticate and ingest an environment-bound, correlated STK callback."""
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or not payload:
        record_security_event()
        return jsonify({"ResultCode": 1, "ResultDesc": "Invalid callback"}), 400
    try:
        result, status_code = mpesa_stk_service.ingest_callback(
            environment,
            request.args.get("token"),
            payload,
        )
    except SQLAlchemyError as error:
        logger.error(
            "STK callback persistence failed (error_type=%s).",
            type(error).__name__,
        )
        return jsonify({"ResultCode": 1, "ResultDesc": "Temporary processing error"}), 500
    except MpesaConfigurationError:
        logger.error("STK callback verification is not configured.")
        return jsonify({"ResultCode": 1, "ResultDesc": "Callback verification unavailable"}), 503
    if status_code in {400, 403, 404, 409}:
        record_security_event()
        logger.warning(
            "STK callback rejected",
            extra={"environment": environment, "response_code": result.get("ResultCode")},
        )
    return jsonify(result), status_code


@app.route("/webhook/mpesa/validation", defaults={"environment": None}, methods=["POST"])
@app.route("/webhook/mpesa/<environment>/validation", methods=["POST"])
def mpesa_validation(environment=None):
    """Handles C2B validation callbacks (pre-confirmation)."""
    payload = request.get_json(silent=True)
    if not payload:
        return jsonify({"ResultCode": 1, "ResultDesc": "Invalid payload"}), 400
    is_valid, error = validate_daraja_payload(payload)
    if not is_valid:
        logger.warning("Validation callback rejected: %s", error)
        return jsonify({"ResultCode": 1, "ResultDesc": sanitize_error_message(error)}), 400
    if environment is None and runtime_environment() in {"staging", "production"}:
        return jsonify({
            "ResultCode": 1,
            "ResultDesc": "Environment-specific callback endpoint required",
        }), 410
    if environment is None:
        shared_secret = os.getenv("DARAJA_SHARED_SECRET", "").strip()
        provided_secret = request.headers.get("X-Daraja-Shared-Secret", "")
        if not shared_secret or not hmac.compare_digest(provided_secret, shared_secret):
            record_security_event()
            return jsonify({"ResultCode": 1, "ResultDesc": "Callback authentication failed"}), 403
    shortcode = payload.get("BusinessShortCode") or payload.get("business_short_code")
    try:
        event_store._ensure_ready()
        tenant_id, organization_id, integration_id, source_environment = (
            resolve_daraja_integration(event_store.Session, shortcode, environment)
        )
    except DarajaTenantResolutionError:
        record_security_event()
        return jsonify({"ResultCode": 1, "ResultDesc": "Unregistered M-Pesa account"}), 403
    if environment is not None:
        try:
            token_valid = mpesa_configuration.verify_callback_token(
                tenant_id,
                organization_id,
                integration_id,
                request.args.get("token"),
            )
        except MpesaConfigurationError:
            logger.error("M-Pesa callback authentication is unavailable.")
            return jsonify({"ResultCode": 1, "ResultDesc": "Callback authentication unavailable"}), 503
        except SQLAlchemyError as error:
            logger.error(
                "M-Pesa callback authentication lookup failed (error_type=%s).",
                type(error).__name__,
            )
            return jsonify({"ResultCode": 1, "ResultDesc": "Temporary processing error"}), 503
        if token_valid is not True:
            record_security_event()
            return jsonify({"ResultCode": 1, "ResultDesc": "Callback authentication failed"}), 403
    mpesa_integration_registry.record_callback(
        tenant_id,
        integration_id,
        "C2B",
        "validation",
        organization_id=organization_id,
    )
    logger.info("Validation request for: %s", payload.get("TransID", "unknown"))
    return jsonify({"ResultCode": 0, "ResultDesc": "Accepted"}), 200


@app.route("/ops/alerts", methods=["POST"])
def ops_alerts():
    """Receive Alertmanager webhook deliveries and account for them in telemetry.

    This endpoint closes the alerting loop: Prometheus rules -> Alertmanager
    routing -> PesaGuard webhook receiver. Every delivered alert is counted in
    business telemetry so the operational smoke test can verify end-to-end
    notification delivery without provider credentials.
    """
    import hmac as hmac_lib

    secret = os.getenv("PESAGUARD_ALERTMANAGER_WEBHOOK_SECRET", "").strip()
    if not secret and runtime_environment() in {"staging", "production"}:
        record_security_event()
        logger.error("Alertmanager webhook rejected: receiver authentication is not configured")
        return jsonify({"error": "alertmanager_auth_not_configured"}), 503
    if secret:
        provided = request.headers.get("X-Alertmanager-Secret", "")
        if not provided:
            authorization = request.headers.get("Authorization", "")
            if authorization.lower().startswith("bearer "):
                provided = authorization[7:].strip()
        if not hmac_lib.compare_digest(provided, secret):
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
