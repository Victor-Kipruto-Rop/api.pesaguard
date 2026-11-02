"""Enterprise-grade, highly optimized, production-ready PesaGuard dashboard API service."""

from __future__ import annotations

from environment import required_env, runtime_environment

import boto3
import botocore
import csv
import hashlib
import hmac
import io
import ipaddress
import json
import logging
import math
import os
import threading
import time
import uuid
from functools import wraps
from pathlib import Path
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from collections import Counter
import re
import secrets
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from flask import Flask, Response, g, has_request_context, jsonify, request, send_file
from werkzeug.exceptions import BadRequest, HTTPException

from api_governance import (
    ApiContractService,
    ApiDeprecationService,
    ApiVersioningService,
    OpenAPISpecService,
    standardize_error_response,
)
from action_audit import ACTION_RECONCILIATION_CONFIG_UPDATED, ActionAuditRecord, AuditOutboxEntry, Base as AuditBase, persist_audit_event
from auth_rbac import AuthenticationUnavailable, AuthRBAC, TENANT_ID_PATTERN, assert_auth_configuration, auth_required, configure_revocation_store, developer_scope_tenant_id, get_current_user, parse_bearer_token, require_auth
from batch_ingestion import MAX_IMPORT_BYTES, BatchImportError, BatchImportService
from data_catalog import CatalogError, load_catalog
from event_store import EventStore
from financial_sources import (
    CONFIGURABLE_FINANCIAL_SOURCE_IDS,
    FINANCIAL_SOURCE_ROLES,
    RECONCILIATION_METHOD_SOURCE_ROLES,
    SUPPORTED_FINANCIAL_SOURCES,
    SUPPORTED_FINANCIAL_SOURCE_IDS,
    SUPPORTED_TRANSACTION_PROVIDER_IDS,
)
from reconciliation_configuration import (
    evaluate_configuration_test,
    fetch_source_transactions,
    protect_reconciliation_configuration,
    unprotect_reconciliation_configuration,
    validate_reconciliation_configuration as _validate_reconciliation_configuration,
)
from service_registry import SERVICE_CATALOG
from shared.daraja.circuit_breaker import CircuitBreaker, CircuitOpenError
from export_routes import bp as export_bp, sanitize_csv_cell
from ingestion import IngestionService
from health import build_health_payload, sanitize_health_payload
from public_status import create_public_status_blueprint
from logging_utils import (
    bind_observability_context,
    clear_observability_context,
    configure_logging,
    get_correlation_id,
    get_observability_context,
    set_correlation_id,
)
from metrics import build_metrics_payload, record_security_event
from prometheus_auth import prometheus_token_matches
from models import (
    Base,
    DeadLetter,
    Discrepancy,
    DiscrepancyFilterPreset,
    ImportJob,
    LineageRecord,
    MerchantMetric,
    Organization,
    OrganizationMembership,
    OrganizationVerificationCase,
    OrganizationVerificationCheck,
    PaymentProvider,
    ProviderShortcodeRoute,
    ReconciliationConfiguration,
    ReconciliationMatch,
    Transaction,
    UserAccount,
)
from provider_management_service import ProviderManagementService, ProviderShortcodeConflict
from rate_limiter import RateLimiter, redis_rate_limiting_enabled
from runtime_config import RuntimeConfig
from security_helpers import get_client_ip, is_allowed_source, is_payload_within_limit
from request_context import RequestContextService
from version_service import VersionService
from sqlalchemy import func, or_, text
from sqlalchemy.exc import DBAPIError, DisconnectionError, IntegrityError, InterfaceError, InvalidRequestError, OperationalError, SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker, selectinload, joinedload, with_loader_criteria
from sqlalchemy.sql.selectable import SelectBase
from sqlalchemy.sql.elements import TextClause
from .pagination import paginate_query, cursor_paginate_query
from tenant_org_routes import bp as tenant_org_bp
from tenant_settings import TenantSettingsStore
from organization_verification_service import (
    create_case,
    get_case,
    get_case_checks,
    tenant_dashboard_access_status,
    tenant_verification_status,
)
from transaction_routes import create_transaction_blueprint
from ledger_routes import create_ledger_blueprint
from database_service import create_database_engine

configure_logging()
logger = logging.getLogger("pesaguard.dashboard")
api_versioning_service = ApiVersioningService()
api_deprecation_service = ApiDeprecationService()
api_contract_service = ApiContractService()
openapi_spec_service = OpenAPISpecService()


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        value = int(raw)
    except ValueError:
        logger.warning("Invalid integer for %s; using default %s", name, default)
        return default
    if value < 0:
        logger.warning("Negative value for %s; using default %s", name, default)
        return default
    return value

app = Flask(__name__)
app.register_blueprint(tenant_org_bp)
# Directory for tenant-scoped verification document uploads. Override with
# PESAGUARD_VERIFICATION_DOCUMENT_UPLOAD_DIR. In production this should point
# to an encrypted, version-controlled audit vault (e.g. an S3 bucket with
# Object Lock enabled).
VERIFICATION_DOCUMENT_UPLOAD_DIR = Path(
    os.getenv("PESAGUARD_VERIFICATION_DOCUMENT_UPLOAD_DIR", "uploads/verification-documents")
)
VERIFICATION_DOCUMENT_UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
MAX_VERIFICATION_DOCUMENT_BYTES = 5 * 1024 * 1024
ALLOWED_VERIFICATION_DOCUMENT_MIME_TYPES = {
    "application/pdf",
    "image/jpeg",
    "image/png",
    "image/jpg",
}
runtime_config = RuntimeConfig.from_env()
PUBLIC_API_URL = runtime_config.public_api_url
DEFAULT_CORS_ALLOWED_ORIGINS = ",".join((
    PUBLIC_API_URL,
    "https://app.pesaguard.co.ke",
    "https://dashboard.pesaguard.victorkipruto.com",
    "https://docs.pesaguard.co.ke",
    "https://developers.pesaguard.co.ke",
    "https://pesaguard.co.ke",
    "https://public.pesaguard.victorkipruto.com",
    "https://status.pesaguard.co.ke",
    "https://status.pesaguard.victorkipruto.com",
))
DEFAULT_CORS_ALLOWED_HEADERS = (
    "Authorization, Content-Type, Idempotency-Key, traceparent, "
    "X-Correlation-ID, X-Request-ID"
)
DEFAULT_CORS_EXPOSED_HEADERS = (
    "Retry-After, X-Correlation-ID, X-RateLimit-Limit, "
    "X-RateLimit-Remaining, X-RateLimit-Reset, X-Request-ID, "
    "X-API-Version, Deprecation, Sunset"
)
assert_auth_configuration()
app.config["MAX_CONTENT_LENGTH"] = runtime_config.api_body_limit
app.config["PESAGUARD_WEBHOOK_MAX_BODY_BYTES"] = runtime_config.webhook_body_limit
app.config["JSON_SORT_KEYS"] = False

app.register_blueprint(export_bp)
app.register_blueprint(export_bp, name="export_routes_api_v1", url_prefix="/api/v1")
settings_store = TenantSettingsStore()

def create_app() -> Flask:
    """Return the canonical dashboard application.

    Routes and extensions are registered once at module load for compatibility
    with existing WSGI deployments; callers should use this factory entry point.
    """
    return app

api_rate_limiter = RateLimiter()
api_rate_limiter.set_limits(runtime_config.api_rate_limit_per_minute)

_environment = runtime_environment()
_internal_service_rate_limits = {
    "resolve": ("PESAGUARD_INTERNAL_TENANT_RESOLVE_LIMIT_PER_MINUTE", 120),
    "sync": ("PESAGUARD_INTERNAL_KEY_SYNC_LIMIT_PER_MINUTE", 600),
    "revoke": ("PESAGUARD_INTERNAL_KEY_LIFECYCLE_LIMIT_PER_MINUTE", 120),
    "suspend": ("PESAGUARD_INTERNAL_KEY_LIFECYCLE_LIMIT_PER_MINUTE", 120),
}


def _internal_limit_value(operation: str) -> int:
    setting, default = _internal_service_rate_limits[operation]
    raw_value = os.getenv(setting, str(default))
    try:
        value = int(raw_value)
    except ValueError as error:
        raise RuntimeError(f"{setting} must be a positive integer") from error
    if not 1 <= value <= 100_000:
        raise RuntimeError(f"{setting} must be between 1 and 100000")
    return value


internal_service_rate_limiters: dict[str, RateLimiter] = {}
for _operation in _internal_service_rate_limits:
    _internal_limiter = RateLimiter(fail_closed=True)
    _internal_limiter.set_limits(_internal_limit_value(_operation))
    internal_service_rate_limiters[_operation] = _internal_limiter


def _internal_service_rate_limit_response(operation: str, service_claims):
    if _environment in {"prod", "production"} and not redis_rate_limiting_enabled():
        logger.error("Distributed rate limiting is not configured for internal operation %s", operation)
        return jsonify({
            "error": "rate_limiter_unavailable",
            "message": "Internal service protection is temporarily unavailable.",
        }), 503

    subject = (
        service_claims.get("sub")
        if isinstance(service_claims, dict)
        else "svc-developer-platform-hmac"
    )
    allowed, status = internal_service_rate_limiters[operation].is_allowed(
        f"service:{subject}",
        f"internal_v1_{operation}",
    )
    if status.get("unavailable"):
        logger.error("Distributed rate limiter unavailable for internal operation %s", operation)
        return jsonify({
            "error": "rate_limiter_unavailable",
            "message": "Internal service protection is temporarily unavailable.",
        }), 503
    if not allowed:
        record_security_event()
        retry_after = max(1, int(status.get("retry_after", 1)))
        response = jsonify({
            "error": "rate_limit_exceeded",
            "message": "Internal service request rate exceeded.",
        })
        response.status_code = 429
        response.headers["Retry-After"] = str(retry_after)
        return response
    return None


if not os.getenv("DATABASE_URL") and _environment not in {"development", "dev", "test", "testing"}:
    raise RuntimeError("DATABASE_URL must be configured outside development and test environments")
DATABASE_URL = required_env("DATABASE_URL")
READ_REPLICA_DATABASE_URL = os.getenv("READ_REPLICA_DATABASE_URL")

engine = None

def _create_engine(database_url: str, **kwargs):
    return create_database_engine(database_url, **kwargs)


if DATABASE_URL.startswith("sqlite"):
    primary_engine = _create_engine(DATABASE_URL)
else:
    primary_engine = _create_engine(
        DATABASE_URL,
        pool_pre_ping=True,
        pool_size=_env_int("DB_POOL_SIZE", 20),
        max_overflow=_env_int("DB_MAX_OVERFLOW", 10),
    )

engine = primary_engine

if READ_REPLICA_DATABASE_URL and READ_REPLICA_DATABASE_URL.startswith("sqlite"):
    replica_engine = _create_engine(READ_REPLICA_DATABASE_URL)
elif READ_REPLICA_DATABASE_URL:
    replica_engine = _create_engine(
        READ_REPLICA_DATABASE_URL,
        pool_pre_ping=True,
        pool_size=_env_int("DB_POOL_SIZE", 20),
        max_overflow=_env_int("DB_MAX_OVERFLOW", 10),
        connect_args={"connect_timeout": 5} if "postgresql" in READ_REPLICA_DATABASE_URL else {},
    )
else:
    replica_engine = None

def _api_auth_required() -> bool:
    """Resolve auth requirement dynamically to honor test and deployment env overrides.

    When the API requires authentication and the current request context does not
    satisfy it, this function records a security event so auth denials remain
    observable in the same way as other security decision paths.
    """
    required = auth_required()
    if required and not _current_api_auth_satisfied():
        try:
            from metrics import record_security_event

            record_security_event()
        except Exception:
            logger.debug("Unable to record dashboard API auth security event", exc_info=True)
        return False
    return required


def _current_api_auth_satisfied() -> bool:
    """Return True when the current request context appears to be authenticated.

    This is a lightweight heuristic used only to decide whether to emit a
    security event when authentication is required. It is intentionally
    conservative: if we cannot determine auth state, we assume it is not
    satisfied for security-event purposes.
    """
    from flask import has_request_context, request

    if not has_request_context():
        return False
    bearer = request.headers.get("Authorization", "")
    if not bearer.lower().startswith("bearer "):
        return False
    token = bearer.split(None, 1)[1] if len(bearer.split(None, 1)) > 1 else ""
    if not token:
        return False
    try:
        import jwt

        jwt.decode(token, options={"verify_signature": False, "verify_exp": False, "verify_iat": False})
        return True
    except Exception:
        return False


SLA_WINDOW_MINUTES = _env_int("PESAGUARD_SLA_WINDOW_MINUTES", 30)


class _ReplicaHealth:
    def __init__(self, cooldown_seconds: int = 10):
        self._lock = threading.Lock()
        self._cooldown_seconds = cooldown_seconds
        self._unhealthy_until = 0.0
        self._checked = False

    def mark_failure(self) -> None:
        with self._lock:
            self._unhealthy_until = time.monotonic() + self._cooldown_seconds
            self._checked = True

    def mark_success(self) -> None:
        with self._lock:
            self._unhealthy_until = 0.0
            self._checked = True

    def is_available(self, replica) -> bool:
        if replica is None:
            return False
        with self._lock:
            if self._checked and self._unhealthy_until == 0.0:
                return True
            if time.monotonic() < self._unhealthy_until:
                return False
        try:
            with replica.connect() as connection:
                connection.execute(text("SELECT 1"))
        except SQLAlchemyError:
            self.mark_failure()
            return False
        self.mark_success()
        return True


_replica_health = _ReplicaHealth(_env_int("PESAGUARD_REPLICA_COOLDOWN_SECONDS", 10))


class _ReadOnlySession(Session):
    @staticmethod
    def _is_read_statement(statement) -> bool:
        if isinstance(statement, SelectBase):
            return True
        if isinstance(statement, TextClause):
            return bool(re.match(r"^select\b", statement.text.strip(), re.IGNORECASE))
        return False

    def execute(self, statement, params=None, *, execution_options=None, bind_arguments=None, **kwargs):
        if not self._is_read_statement(statement):
            raise InvalidRequestError("Read-only sessions only support SELECT statements")
        read_options = {**(execution_options or {}), "autoflush": False}
        return super().execute(
            statement,
            params,
            execution_options=read_options,
            bind_arguments=bind_arguments,
            **kwargs,
        )

    def flush(self, objects=None):
        raise InvalidRequestError("Read-only sessions cannot flush changes")

    def commit(self):
        raise InvalidRequestError("Read-only sessions cannot commit changes")


class _ReplicaFallbackSession(_ReadOnlySession):
    """Retry a failed read-replica operation against the primary database."""

    def __init__(self, *args, fallback_bind=None, **kwargs):
        self._fallback_bind = fallback_bind
        self._using_fallback = False
        super().__init__(*args, **kwargs)

    def get_bind(self, mapper=None, clause=None, **kwargs):
        if self._using_fallback and self._fallback_bind is not None:
            return self._fallback_bind
        return super().get_bind(mapper=mapper, clause=clause, **kwargs)

    @staticmethod
    def _is_availability_error(error: SQLAlchemyError) -> bool:
        return isinstance(error, (DBAPIError, DisconnectionError, InterfaceError, OperationalError)) and (
            not isinstance(error, DBAPIError) or error.connection_invalidated
        )

    def execute(self, statement, params=None, *, execution_options=None, bind_arguments=None, **kwargs):
        try:
            result = super().execute(
                statement,
                params,
                execution_options=execution_options,
                bind_arguments=bind_arguments,
                **kwargs,
            )
            _replica_health.mark_success()
            return result
        except SQLAlchemyError as error:
            if not self._is_availability_error(error) or self._fallback_bind is None or self._using_fallback:
                raise
            _replica_health.mark_failure()
            logger.warning("Read replica operation failed; retrying against primary database", exc_info=True)
            self.rollback()
            self._using_fallback = True
            return super().execute(
                statement,
                params,
                execution_options=execution_options,
                bind_arguments=bind_arguments,
                **kwargs,
            )

    def get(self, entity, ident, **kwargs):
        try:
            return super().get(entity, ident, **kwargs)
        except SQLAlchemyError as error:
            if not self._is_availability_error(error) or self._fallback_bind is None or self._using_fallback:
                raise
            logger.warning("Read replica lookup failed; retrying against primary database", exc_info=True)
            self.rollback()
            self._using_fallback = True
            return super().get(entity, ident, **kwargs)

    def connection(self, bind_arguments=None, execution_options=None):
        try:
            connection = super().connection(bind_arguments=bind_arguments, execution_options=execution_options)
            _replica_health.mark_success()
            return connection
        except SQLAlchemyError as error:
            if not self._is_availability_error(error) or self._fallback_bind is None or self._using_fallback:
                raise
            _replica_health.mark_failure()
            logger.warning("Read replica connection failed; retrying against primary database", exc_info=True)
            self.rollback()
            self._using_fallback = True
            return super().connection(bind_arguments=bind_arguments, execution_options=execution_options)


def _resolve_engine(read_only: Optional[bool] = None):
    """Dynamically route database queries between primary and read-replica engines."""
    if read_only is True:
        return replica_engine if _replica_health.is_available(replica_engine) else primary_engine
    if read_only is False:
        return primary_engine

    if has_request_context():
        primary_read_requested = request.headers.get("X-PesaGuard-Read-From-Primary") == "1"
        try:
            primary_read_requested = primary_read_requested or float(request.cookies.get("pesaguard_primary_read_until", "0")) > time.time()
        except (TypeError, ValueError):
            primary_read_requested = True
        if (
            request.method in {"GET", "HEAD", "OPTIONS"}
            and not primary_read_requested
            and os.getenv("PESAGUARD_READ_FROM_REPLICA", "0") == "1"
        ):
            return replica_engine if _replica_health.is_available(replica_engine) else primary_engine

    return primary_engine


class _SessionLocalCompat:
    """Compatibility session factory for read/write routing and legacy callers."""

    def __call__(self, read_only: Optional[bool] = None, **kwargs):
        # SQLAlchemy 2.x does not accept a read_only argument on session creation.
        # Older code paths still pass this flag, so we silently consume it while
        # preserving the active engine routing policy for read-only workloads.
        kwargs.pop("read_only", None)
        engine_target = _resolve_engine(read_only=read_only)
        factory_kwargs = {"bind": engine_target, "expire_on_commit": False, **kwargs}
        if read_only is True:
            factory_kwargs["class_"] = _ReplicaFallbackSession if engine_target is replica_engine else _ReadOnlySession
            if engine_target is replica_engine:
                factory_kwargs["fallback_bind"] = primary_engine
        factory = sessionmaker(**factory_kwargs)
        session = factory()
        _bind_developer_key_query_scope(session)
        return session


SessionLocal = _SessionLocalCompat()
configure_revocation_store(primary_engine, sessionmaker(bind=primary_engine, expire_on_commit=False))
provider_management = ProviderManagementService(SessionLocal)
transaction_event_store = EventStore(database_url=DATABASE_URL)
batch_import_service = BatchImportService(IngestionService(transaction_event_store))
data_catalog = load_catalog()
from pesaguard_backend_pipeline.communications.routes import create_webhook_blueprint
from pesaguard_backend_pipeline.communications.product_routes import create_product_blueprint
from pesaguard_backend_pipeline.communications.operations_routes import create_operations_blueprint

app.register_blueprint(
    create_webhook_blueprint(
        SessionLocal,
        require_auth_fn=require_auth,
        current_user_fn=get_current_user,
    )
)
app.register_blueprint(
    create_product_blueprint(
        SessionLocal,
        require_auth_fn=require_auth,
        current_user_fn=get_current_user,
    )
)
app.register_blueprint(
    create_operations_blueprint(
        SessionLocal,
        require_auth_fn=require_auth,
        current_user_fn=get_current_user,
    )
)
app.register_blueprint(
    create_public_status_blueprint(SessionLocal, build_health_payload)
)


def _open_session(read_only: Optional[bool] = None):
    """Return a SQLAlchemy session using the active read/write routing policy."""
    try:
        return SessionLocal(read_only=read_only)
    except TypeError:
        return SessionLocal()


app.register_blueprint(
    create_transaction_blueprint(
        transaction_event_store,
        lambda: _open_session(read_only=True),
        lambda: _open_session(read_only=False),
    )
)

app.register_blueprint(
    create_ledger_blueprint(
        lambda: _open_session(read_only=True),
        lambda: _open_session(read_only=False),
    )
)


def _bind_developer_key_query_scope(session: Session) -> None:
    """Attach project/environment tenant filtering only to this API-key request's session."""
    if not has_request_context():
        return
    user = getattr(g, "user", None)
    if user is None or getattr(user, "principal_type", "") != "developer_api_key":
        return

    from sqlalchemy import event
    from sqlalchemy.orm import with_loader_criteria

    tenant_id = user.tenant_id
    scoped_models = [
        mapper.class_ for mapper in Base.registry.mappers
        if hasattr(mapper.class_, "tenant_id")
    ]

    @event.listens_for(session, "do_orm_execute")
    def apply_tenant_scope(execute_state):
        statement = execute_state.statement
        for model in scoped_models:
            statement = statement.options(
                with_loader_criteria(
                    model,
                    lambda entity, tenant_id=tenant_id: entity.tenant_id == tenant_id,
                    include_aliases=True,
                )
            )
        execute_state.statement = statement


def _current_tenant_id() -> Optional[str]:
    """Retrieve the active tenant ID from the verified security context."""
    user = get_current_user()
    if user:
        return getattr(user, "tenant_id", None)
    if _api_auth_required():
        return None
    return runtime_config.tenant_id


def _verification_gate_response(tenant_id: str):
    """Block financial data operations until existing tenant organizations are verified."""
    from tenant_context import tenant_scope

    with tenant_scope(tenant_id):
        session = _open_session(read_only=True)
        try:
            status = tenant_verification_status(session, tenant_id)
        finally:
            session.close()
    if status is None:
        return None
    return jsonify({
        "error": "organization_verification_required",
        "message": "Complete organization verification before starting live financial processing.",
        "verification_status": status,
    }), 403


def _dashboard_approval_gate_response(tenant_id: str, user_id: str):
    from tenant_context import tenant_scope

    with tenant_scope(tenant_id):
        session = _open_session(read_only=True)
        try:
            status = tenant_dashboard_access_status(session, tenant_id, user_id)
        finally:
            session.close()
    if status is None:
        return None
    return jsonify({
        "error": "organization_approval_required",
        "message": "An approved organization membership is required to access the tenant dashboard.",
        "verification_status": status,
    }), 403


def require_dashboard_approval(view_func):
    """Require an approved organization membership before serving dashboard data.

    Applied only to dashboard-data routes (opt-in) so that administrative and
    operations API routes remain governed by RBAC alone rather than being blocked
    by the organization-approval gate.
    """

    @wraps(view_func)
    def decorated(*args, **kwargs):
        user = getattr(g, "user", None)
        if user is not None:
            tenant_id = getattr(user, "tenant_id", None)
            user_id = getattr(user, "user_id", None)
            if tenant_id and user_id:
                gate_response = _dashboard_approval_gate_response(tenant_id, user_id)
                if gate_response is not None:
                    return gate_response
        return view_func(*args, **kwargs)

    return decorated


def _json_object():
    """Return a strict JSON object or a client-error response tuple."""
    if not request.is_json:
        return None, (jsonify({"error": "invalid_json", "message": "Content-Type must be application/json."}), 415)
    try:
        payload = request.get_json(silent=False)
    except BadRequest:
        return None, (jsonify({"error": "invalid_json", "message": "Request body must contain valid JSON."}), 400)
    if not isinstance(payload, dict):
        return None, (jsonify({"error": "invalid_json", "message": "Request body must be a JSON object."}), 400)
    return payload, None


def _validate_fields(payload: Dict[str, Any], schema: Dict[str, tuple[type, bool]]):
    for field, (expected_type, required) in schema.items():
        if field not in payload:
            if required:
                return jsonify({"error": "invalid_request", "message": f"{field} is required."}), 400
            continue
        if not isinstance(payload[field], expected_type):
            return jsonify({"error": "invalid_request", "message": f"{field} must be of type {expected_type.__name__}."}), 400
    return None


def _request_is_https() -> bool:
    if request.is_secure:
        return True
    if os.getenv("PESAGUARD_TRUST_PROXY_HEADERS", "0") != "1":
        return False
    forwarded_proto = request.headers.get("X-Forwarded-Proto", "").split(",", 1)[0].strip().lower()
    return forwarded_proto == "https"


def _bearer_token(header: str) -> Optional[str]:
    return parse_bearer_token(header)


def _query_int(name: str, default: int, minimum: int, maximum: int):
    raw = request.args.get(name)
    if raw is None or raw == "":
        return default, None
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return None, (jsonify({"error": "invalid_parameter", "message": f"{name} must be an integer."}), 400)
    if value < minimum or value > maximum:
        return None, (jsonify({"error": "invalid_parameter", "message": f"{name} must be between {minimum} and {maximum}."}), 400)
    return value, None


def _validate_filter(name: str, value: str, allowed: set[str]):
    if value and value not in allowed:
        return jsonify({"error": "invalid_parameter", "message": f"Unsupported {name} filter."}), 400
    return None


_LOCALE_PATTERN = re.compile(r"^[A-Za-z]{2,8}(?:-[A-Za-z0-9]{1,8})*$")
_PROVIDER_ID_PATTERN = re.compile(r"^provider_[0-9a-f]{12}$")
_PROVIDER_TYPES = {"payment", *SUPPORTED_FINANCIAL_SOURCE_IDS, *SUPPORTED_TRANSACTION_PROVIDER_IDS}
_PROVIDER_TYPES.update({"accounting-erp", "sacco", "custom-api"})
_PROVIDER_STATUSES = {"active", "inactive", "disabled", "maintenance"}
_CONNECTION_STATUSES = {"unknown", "connected", "disconnected", "error"}
_HEALTH_STATUSES = {"unknown", "healthy", "degraded", "unhealthy"}
_SETTING_FIELDS = {
    "preferred_locale", "deployment_region", "data_residency", "region",
    "locale", "user_locale_overrides", "notification_thresholds",
}
_PROVIDER_CONFIG_MAX_BYTES = 32768
_ALLOWED_PROVIDER_CONFIG_KEYS = {
    "credentials": {
        "api_key", "access_token", "account_id", "client_id", "client_key",
        "client_secret", "consumer_key", "consumer_secret", "password",
        "private_key", "secret", "token", "username",
    },
    "api_configuration": {
        "base_url", "endpoint", "host", "port", "timeout", "verify_tls",
        "api_version", "region", "sandbox", "currency", "auth_method",
        "endpoint_base_url", "software_platform", "company_id", "register_callbacks",
    },
    "account_configuration": {
        "account_id", "account_name", "country", "currency", "paybill",
        "shortcode", "shortcode_type", "till_number", "merchant_id",
        "business_identifier_name", "account_holder_name", "bank_institution",
        "bank_account_number", "iban", "terminal_vendor", "terminal_id",
        "branch_id", "software_platform", "company_id", "platform_name",
        "institution_code", "member_group_reference", "statement_format",
        "mapping_mode", "auth_method", "endpoint_base_url",
    },
    "metadata": {"description", "environment", "owner", "tags"},
    "webhook_configuration": {"url", "events", "timeout", "verify_tls", "secret", "signing_secret"},
}


def _validate_locale(value: Any, field: str = "preferred_locale"):
    if (
        not isinstance(value, str)
        or len(value) > 35
        or value != value.strip()
        or not _LOCALE_PATTERN.fullmatch(value)
    ):
        return jsonify({"error": "invalid_request", "message": f"{field} must be a valid locale."}), 400
    return None


def _daraja_callback_urls() -> Optional[Dict[str, str]]:
    try:
        parts = urlsplit(PUBLIC_API_URL.strip())
        port = parts.port
    except (AttributeError, ValueError):
        return None
    hostname = (parts.hostname or "").lower().rstrip(".")
    if (
        parts.scheme != "https"
        or not hostname
        or parts.username
        or parts.password
        or parts.query
        or parts.fragment
        or (port is not None and port != 443)
        or hostname == "localhost"
        or hostname.endswith((".localhost", ".local", ".internal", ".lan", ".test"))
    ):
        return None
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        if "." not in hostname:
            return None
    else:
        if not address.is_global:
            return None

    base_url = PUBLIC_API_URL.rstrip("/")
    return {
        "confirmation": f"{base_url}/webhook/confirmation",
        "validation": f"{base_url}/webhook/validation",
    }


class _DarajaConnectionCheckFailure(RuntimeError):
    def __init__(self, reason_code: str):
        self.reason_code = reason_code
        super().__init__(reason_code)


def _run_daraja_connection_check(
    *,
    base_url: str,
    consumer_key: str,
    consumer_secret: str,
    shortcode: str,
    callback_urls: Dict[str, str],
) -> Optional[str]:
    import requests

    try:
        response = requests.get(
            f"{base_url}/oauth/v1/generate?grant_type=client_credentials",
            auth=(consumer_key, consumer_secret),
            timeout=(3, 8),
        )
    except requests.Timeout as exc:
        raise _DarajaConnectionCheckFailure("provider_timeout") from exc
    except requests.RequestException as exc:
        raise _DarajaConnectionCheckFailure("provider_unavailable") from exc

    if response.status_code in {401, 403}:
        return "credentials_rejected"
    if response.status_code != 200:
        raise _DarajaConnectionCheckFailure("provider_unavailable")
    try:
        token_response = response.json()
    except ValueError as exc:
        raise _DarajaConnectionCheckFailure("invalid_provider_response") from exc
    if (
        not isinstance(token_response, dict)
        or not isinstance(token_response.get("access_token"), str)
        or not token_response["access_token"].strip()
    ):
        raise _DarajaConnectionCheckFailure("invalid_provider_response")
    access_token = token_response["access_token"].strip()

    try:
        registration_response = requests.post(
            f"{base_url}/mpesa/c2b/v1/registerurl",
            headers={"Authorization": f"Bearer {access_token}"},
            json={
                "ShortCode": shortcode,
                "ResponseType": "Completed",
                "ConfirmationURL": callback_urls["confirmation"],
                "ValidationURL": callback_urls["validation"],
            },
            timeout=(3, 8),
        )
    except requests.Timeout as exc:
        raise _DarajaConnectionCheckFailure("provider_timeout") from exc
    except requests.RequestException as exc:
        raise _DarajaConnectionCheckFailure("provider_unavailable") from exc

    if registration_response.status_code not in {200, 201}:
        if registration_response.status_code in {400, 401, 403}:
            return "shortcode_registration_rejected"
        raise _DarajaConnectionCheckFailure("provider_unavailable")
    try:
        registration_result = registration_response.json()
    except ValueError as exc:
        raise _DarajaConnectionCheckFailure("invalid_provider_response") from exc
    if not isinstance(registration_result, dict):
        raise _DarajaConnectionCheckFailure("invalid_provider_response")
    if str(registration_result.get("ResponseCode", "")).strip() != "0":
        return "shortcode_registration_rejected"
    return None


_DARAJA_CONNECTION_BREAKERS = {
    "sandbox": CircuitBreaker(),
    "production": CircuitBreaker(),
}


def _proxy_daraja_callback(path: str):
    receiver_url = os.getenv("PESAGUARD_WEBHOOK_RECEIVER_URL", "").strip().rstrip("/")
    if not receiver_url:
        logger.error("Daraja callback receiver URL is not configured")
        return jsonify({"ResultCode": 1, "ResultDesc": "Callback service unavailable"}), 503

    signing_secret = os.getenv("DARAJA_WEBHOOK_SIGNING_SECRET", "").strip()
    if not signing_secret:
        logger.error("Daraja callback proxy signing is not configured")
        return jsonify({"ResultCode": 1, "ResultDesc": "Callback service unavailable"}), 503

    import requests

    body = request.get_data(cache=True)
    client_ip = get_client_ip(request)
    headers = {
        "Content-Type": request.content_type or "application/json",
        "X-Daraja-Signature": hmac.new(
            signing_secret.encode("utf-8"),
            body,
            hashlib.sha256,
        ).hexdigest(),
        "X-Forwarded-For": client_ip,
    }
    try:
        response = requests.post(
            f"{receiver_url}{path}",
            data=body,
            headers=headers,
            timeout=(2, 8),
        )
    except requests.RequestException:
        logger.exception("Daraja callback receiver unavailable", extra={"path": path})
        return jsonify({"ResultCode": 1, "ResultDesc": "Callback service unavailable"}), 503

    content_type = response.headers.get("Content-Type", "application/json")
    return Response(response.content, status=response.status_code, content_type=content_type)


@app.route("/webhook/confirmation", methods=["POST"])
def daraja_confirmation_proxy():
    return _proxy_daraja_callback("/webhook/confirmation")


@app.route("/webhook/validation", methods=["POST"])
def daraja_validation_proxy():
    return _proxy_daraja_callback("/webhook/validation")


def _public_provider(provider: Dict[str, Any]) -> Dict[str, Any]:
    result = dict(provider)
    for field in ("credentials", "webhook_configuration", "api_configuration", "account_configuration"):
        if field in result:
            result[field] = {"configured": bool(result[field])}
    return result


def _validate_locale_overrides(value: Any):
    if not isinstance(value, dict) or len(value) > 100:
        return jsonify({"error": "invalid_request", "message": "user_locale_overrides must be an object with at most 100 entries."}), 400
    for user_id, locale in value.items():
        if not isinstance(user_id, str) or not user_id.strip() or len(user_id) > 128:
            return jsonify({"error": "invalid_request", "message": "Locale override user IDs are invalid."}), 400
        error = _validate_locale(locale, "user_locale_overrides")
        if error:
            return error
    return None


def _validate_provider_payload(payload: Dict[str, Any], partial: bool = False):
    normalized_payload = dict(payload)
    try:
        if len(json.dumps(payload, separators=(",", ":"), allow_nan=False).encode("utf-8")) > _PROVIDER_CONFIG_MAX_BYTES:
            return (jsonify({"error": "invalid_request", "message": "Provider configuration is too large."}), 400), None
    except (TypeError, ValueError, OverflowError):
        return (jsonify({"error": "invalid_request", "message": "Provider configuration contains invalid values."}), 400), None
    required = {"name", "provider_type"} if not partial else set()
    allowed = {"name", "provider_type", "status", "credentials", "api_configuration", "account_configuration", "metadata", "supported_currencies", "capabilities", "webhook_configuration"}
    unknown = set(payload) - allowed
    if unknown:
        return (jsonify({"error": "invalid_request", "message": "Unsupported provider field."}), 400), None
    for field in required:
        if field not in payload:
            return (jsonify({"error": "invalid_request", "message": f"{field} is required."}), 400), None
    for field in {"name", "provider_type"} & set(payload):
        if not isinstance(payload[field], str) or not payload[field].strip() or len(payload[field]) > 128:
            return (jsonify({"error": "invalid_request", "message": f"{field} must be a non-empty string of 128 characters or fewer."}), 400), None
        normalized_payload[field] = payload[field].strip()
        if field == "provider_type":
            normalized_payload[field] = normalized_payload[field].lower()
    for field in {"credentials", "api_configuration", "account_configuration", "metadata", "webhook_configuration"} & set(payload):
        if not isinstance(payload[field], dict):
            return (jsonify({"error": "invalid_request", "message": f"{field} must be an object."}), 400), None
        allowed_keys = _ALLOWED_PROVIDER_CONFIG_KEYS[field]
        if any(key not in allowed_keys for key in payload[field]):
            return (jsonify({"error": "invalid_request", "message": f"Unsupported {field} option."}), 400), None
        if not _valid_nested_mapping(payload[field], allowed_keys=allowed_keys):
            return (jsonify({"error": "invalid_request", "message": f"{field} is too large, deeply nested, or contains invalid values."}), 400), None
    account_configuration = normalized_payload.get("account_configuration")
    if account_configuration and "shortcode_type" in account_configuration and account_configuration["shortcode_type"] not in {"paybill", "till"}:
        return (jsonify({"error": "invalid_request", "message": "shortcode_type must be paybill or till."}), 400), None
    api_configuration = normalized_payload.get("api_configuration")
    if api_configuration and "sandbox" in api_configuration and not isinstance(api_configuration["sandbox"], bool):
        return (jsonify({"error": "invalid_request", "message": "sandbox must be a boolean."}), 400), None
    if api_configuration and "register_callbacks" in api_configuration and not isinstance(
        api_configuration["register_callbacks"], bool
    ):
        return (jsonify({
            "error": "invalid_request",
            "message": "register_callbacks must be a boolean.",
        }), 400), None
    for field in {"supported_currencies", "capabilities"} & set(payload):
        if not isinstance(payload[field], list) or len(payload[field]) > 100:
            return (jsonify({"error": "invalid_request", "message": f"{field} must be a list of short strings."}), 400), None
        normalized = []
        for item in payload[field]:
            if not isinstance(item, str):
                return (jsonify({"error": "invalid_request", "message": f"{field} must be a list of short strings."}), 400), None
            item = item.strip()
            if not item or len(item) > 32:
                return (jsonify({"error": "invalid_request", "message": f"{field} contains invalid values."}), 400), None
            normalized.append(item.upper() if field == "supported_currencies" else item.lower())
        if len(set(normalized)) != len(normalized) or any(not item for item in normalized):
            return (jsonify({"error": "invalid_request", "message": f"{field} contains invalid or duplicate values."}), 400), None
        normalized_payload[field] = normalized
    if "provider_type" in normalized_payload and normalized_payload["provider_type"] not in _PROVIDER_TYPES:
        return (jsonify({"error": "invalid_request", "message": "Unsupported provider type."}), 400), None
    provider_type = normalized_payload.get("provider_type")
    if (
        provider_type in {"mpesa", "safaricom-api"}
        and set(normalized_payload.get("credentials", {})) & {"consumer_key", "consumer_secret"}
    ):
        return (jsonify({
            "error": "invalid_configuration",
            "message": "Daraja consumer credentials are managed by PesaGuard and must not be supplied per tenant.",
        }), 400), None
    config_error = _validate_source_configuration(
        provider_type,
        normalized_payload.get("account_configuration", {}),
        normalized_payload.get("api_configuration", {}),
        require_complete=not partial,
    )
    if config_error:
        return (jsonify({"error": "invalid_configuration", "message": config_error}), 400), None
    if normalized_payload.get("provider_type") == "custom-api" and api_configuration:
        auth_method = api_configuration.get("auth_method")
        credential_fields = {
            "bearer_token": ("access_token",),
            "api_key": ("api_key",),
            "oauth2": ("client_id", "client_secret"),
        }.get(auth_method)
        credentials = normalized_payload.get("credentials", {})
        if not credential_fields or any(
            not isinstance(credentials.get(field), str)
            or not credentials[field].strip()
            or len(credentials[field]) > 4096
            for field in credential_fields
        ):
            return (jsonify({
                "error": "invalid_configuration",
                "message": "Custom API credentials must match the selected authentication method.",
            }), 400), None
    if provider_type not in CONFIGURABLE_FINANCIAL_SOURCE_IDS:
        return None, normalized_payload
    if "status" in payload:
        if not isinstance(payload["status"], str):
            return (jsonify({"error": "invalid_request", "message": "Provider status must be a string."}), 400), None
        normalized_status = payload["status"].strip().lower()
        if normalized_status not in _PROVIDER_STATUSES:
            return (jsonify({"error": "invalid_request", "message": "Unsupported provider status."}), 400), None
        normalized_payload["status"] = normalized_status
    return None, normalized_payload


def _validate_source_configuration(
    provider_type: Optional[str],
    account: Dict[str, Any],
    api: Dict[str, Any],
    *,
    require_complete: bool = False,
) -> Optional[str]:
    if not provider_type:
        return None

    def required(values: Dict[str, Any], fields: tuple[str, ...]) -> bool:
        return all(
            isinstance(values.get(field), str)
            and bool(values[field].strip())
            and len(values[field]) <= 256
            for field in fields
        )

    if provider_type == "mpesa" and (account or require_complete):
        if not required(account, ("shortcode", "shortcode_type", "business_identifier_name")):
            return "M-Pesa setup requires a business name, shortcode, and shortcode type."
        if len(account["business_identifier_name"].strip()) > 128:
            return "M-Pesa business identifier name must be 128 characters or fewer."
        shortcode = account["shortcode"]
        if (
            not shortcode.isascii()
            or not shortcode.isdecimal()
            or len(shortcode) not in {5, 6, 7}
            or account["shortcode_type"] not in {"paybill", "till"}
        ):
            return "M-Pesa shortcode must contain 5 to 7 digits and use paybill or till."

    if provider_type in {"bank", "equity", "kcb", "absa"} and account:
        if not required(account, ("bank_institution", "account_holder_name", "currency")):
            return "Bank setup requires an institution, account holder name, and currency."
        if not required(account, ("bank_account_number",)) and not required(account, ("iban",)):
            return "Bank setup requires an account number or IBAN."
        if account["currency"].upper() not in {"KES", "USD", "EUR", "GBP"}:
            return "Bank currency must be KES, USD, EUR, or GBP."

    if provider_type == "pos" and account and not required(
        account, ("terminal_vendor", "terminal_id", "branch_id")
    ):
        return "POS setup requires a vendor, terminal ID, and branch identifier."

    if provider_type == "accounting-erp" and (account or api):
        combined = {**account, **api}
        if not required(combined, ("software_platform", "company_id")):
            return "Accounting setup requires a software platform and company identifier."

    if provider_type == "sacco" and account and not required(
        account, ("platform_name", "institution_code", "member_group_reference")
    ):
        return "SACCO setup requires a platform, institution code, and member/group reference."

    if provider_type == "csv" and account:
        if account.get("statement_format") not in {"csv", "xlsx", "ofx", "pdf"}:
            return "Statement format must be CSV, XLSX, OFX, or PDF."
        if account.get("mapping_mode") not in {"auto_detect", "custom_schema"}:
            return "Column mapping must use auto-detect or a custom schema."

    if provider_type == "custom-api" and (account or api):
        combined = {**account, **api}
        endpoint = combined.get("endpoint_base_url")
        auth_method = combined.get("auth_method")
        if not isinstance(endpoint, str) or not endpoint.strip() or auth_method not in {
            "bearer_token", "api_key", "oauth2",
        }:
            return "Custom API setup requires an HTTPS endpoint and supported authentication method."
        try:
            parsed = urlsplit(endpoint.strip())
            hostname = parsed.hostname
            if (
                parsed.scheme != "https"
                or not hostname
                or parsed.username is not None
                or parsed.password is not None
                or parsed.port not in {None, 443}
                or parsed.query
                or parsed.fragment
            ):
                return "Custom API endpoint must be a valid HTTPS base URL without credentials, query, or fragment."
            try:
                address = ipaddress.ip_address(hostname)
            except ValueError:
                address = None
            normalized_hostname = hostname.lower().rstrip(".")
            if (
                (address is not None and not address.is_global)
                or normalized_hostname == "localhost"
                or normalized_hostname.endswith(".localhost")
                or normalized_hostname.endswith((".local", ".internal", ".lan", ".test"))
                or "." not in normalized_hostname
            ):
                return "Custom API endpoint cannot target a private or reserved address."
        except ValueError:
            return "Custom API endpoint is invalid."

    return None


def _valid_nested_mapping(value: Any, depth: int = 0, allowed_keys: Optional[set[str]] = None) -> bool:
    if depth == 0:
        try:
            if len(json.dumps(value, separators=(",", ":"), allow_nan=False).encode("utf-8")) > _PROVIDER_CONFIG_MAX_BYTES:
                return False
        except (TypeError, ValueError, OverflowError):
            return False
    if depth > 4:
        return False
    if isinstance(value, dict):
        if len(value) > 50 or any(not isinstance(key, str) or len(key) > 64 for key in value):
            return False
        if depth > 0:
            return False
        if allowed_keys is not None and any(key not in allowed_keys for key in value):
            return False
        return all(_valid_nested_mapping(item, depth + 1) for item in value.values())
    if isinstance(value, list):
        return len(value) <= 100 and all(_valid_nested_mapping(item, depth + 1) for item in value)
    if isinstance(value, float) and not math.isfinite(value):
        return False
    if isinstance(value, (str, int, float, bool)) or value is None:
        return len(value) <= 4096 if isinstance(value, str) else True
    return False


def _validate_provider_id(provider_id: str):
    if not isinstance(provider_id, str) or not _PROVIDER_ID_PATTERN.fullmatch(provider_id):
        return jsonify({"error": "invalid_request", "message": "Invalid provider ID."}), 400
    return None


def _load_tenant_user(user_id: str, tenant_id: str) -> Optional[UserAccount]:
    session = SessionLocal(read_only=False)
    try:
        return session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).first()
    finally:
        session.close()


def _tenant_scoped_get(session, model, record_id: str, tenant_id: Optional[str]):
    """Fetch a database record ensuring absolute tenant isolation (IDOR protection)."""
    if not tenant_id:
        logger.warning("Tenant-scoped lookup rejected without tenant context: record=%s", record_id)
        return None
    return session.query(model).filter(model.id == record_id, model.tenant_id == tenant_id).one_or_none()


@app.route("/tenant/current", methods=["GET"])
@require_auth("read:settings")
def current_tenant_configuration():
    tenant_id = _current_tenant_id()
    if not tenant_id:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    settings = settings_store.get(tenant_id)
    return jsonify({
        "tenant_id": tenant_id,
        "preferred_locale": settings.get("preferred_locale"),
        "deployment_region": settings.get("deployment_region"),
    }), 200


@app.route("/tenant/current/locale", methods=["GET"])
@require_auth("read:settings")
def current_tenant_locale():
    tenant_id = _current_tenant_id()
    if not tenant_id:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    settings = settings_store.get(tenant_id)

    user_id = request.args.get("user_id")
    if user_id is not None:
        if not isinstance(user_id, str):
            return jsonify({"error": "invalid_parameter", "message": "user_id is invalid."}), 400
        user_id = user_id.strip()
        if not user_id or len(user_id) > 128:
            return jsonify({"error": "invalid_parameter", "message": "user_id is invalid."}), 400
        current_user = get_current_user()
        if current_user is None:
            return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
        if user_id != current_user.user_id and not AuthRBAC.check_permission(current_user, "manage:users"):
            return jsonify({"error": "forbidden", "message": "You may only inspect your own locale."}), 403
        if _load_tenant_user(user_id, tenant_id) is None:
            return jsonify({"error": "not_found", "message": "User not found for this tenant."}), 404
    user_locale = None
    overrides = settings.get("user_locale_overrides") or {}
    if user_id and isinstance(overrides, dict):
        user_locale = overrides.get(str(user_id))
    return jsonify({
        "tenant_id": tenant_id,
        "preferred_locale": settings.get("preferred_locale"),
        "user_locale": user_locale,
        "effective_locale": settings_store.resolve_locale(tenant_id, user_id),
    }), 200


@app.route("/tenant/current/locale", methods=["POST"])
@require_auth("write:settings")
def update_current_tenant_locale():
    tenant_id = _current_tenant_id()
    if not tenant_id:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    payload, error = _json_object()
    if error:
        return error
    error = _validate_fields(payload, {"preferred_locale": (str, True)})
    if error:
        return error
    error = _validate_locale(payload["preferred_locale"])
    if error:
        return error
    settings_store.update(tenant_id, {"preferred_locale": payload["preferred_locale"].strip()})
    return jsonify({"tenant_id": tenant_id, "preferred_locale": settings_store.get(tenant_id).get("preferred_locale")}), 200


@app.route("/tenant/current/user-locale", methods=["POST"])
@require_auth("write:settings")
def current_user_locale():
    tenant_id = _current_tenant_id()
    if not tenant_id:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    payload, error = _json_object()
    if error:
        return error
    error = _validate_fields(payload, {"user_id": (str, True)})
    if error:
        return error
    user_id = payload.get("user_id")
    if not isinstance(user_id, str):
        return jsonify({"error": "invalid_request", "message": "user_id is required."}), 400
    user_id = user_id.strip()
    if not user_id or len(user_id) > 128:
        return jsonify({"error": "invalid_request", "message": "user_id is invalid."}), 400
    current_user = get_current_user()
    if user_id != current_user.user_id and not AuthRBAC.check_permission(current_user, "manage:users"):
        return jsonify({"error": "forbidden", "message": "You may only update your own locale."}), 403
    if _load_tenant_user(user_id, tenant_id) is None:
        return jsonify({"error": "not_found", "message": "User not found for this tenant."}), 404

    settings = settings_store.get(tenant_id)
    overrides = dict(settings.get("user_locale_overrides") or {})
    preferred_locale = payload.get("preferred_locale")
    if preferred_locale is None or preferred_locale == "":
        overrides.pop(user_id, None)
    elif isinstance(preferred_locale, str):
        error = _validate_locale(preferred_locale)
        if error:
            return error
        overrides[user_id] = preferred_locale.strip()
    else:
        return jsonify({"error": "invalid_request", "message": "preferred_locale must be a string."}), 400

    settings = settings_store.update(tenant_id, {"user_locale_overrides": overrides})
    return jsonify({
        "tenant_id": tenant_id,
        "user_id": user_id,
        "user_locale": overrides.get(user_id),
        "effective_locale": settings_store.resolve_locale(tenant_id, user_id),
    }), 200


@app.route("/providers", methods=["GET"])
@require_auth("read:providers")
def list_providers():
    tenant_id = _current_tenant_id()
    if not tenant_id:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    return jsonify({
        "providers": [_public_provider(provider) for provider in provider_management.list(tenant_id)],
        "supported_sources": [
            dict(source) for source in SUPPORTED_FINANCIAL_SOURCES
            if not source.get("configuration_only")
        ],
        "services": [dict(service) for service in SERVICE_CATALOG],
        "callback_endpoints": {
            "mpesa_confirmation": f"{PUBLIC_API_URL}/webhook/confirmation",
            "mpesa_validation": f"{PUBLIC_API_URL}/webhook/validation",
        },
        "callback_tenant_routing": "deployment_tenant",
    }), 200


def _public_reconciliation_configuration(record: ReconciliationConfiguration) -> Dict[str, Any]:
    configuration = unprotect_reconciliation_configuration(record.configuration)
    return {
        "id": record.id,
        "version": record.version,
        "configuration": configuration,
        "test_result": configuration.get("_test_result"),
        "is_active": record.is_active,
        "created_at": record.created_at.isoformat(),
    }


def _reconciliation_configuration_save_response(
    tenant_id: str,
    record: ReconciliationConfiguration,
):
    configuration = unprotect_reconciliation_configuration(record.configuration)
    worker_status = "not_requested"
    if configuration.get("fraud_guardrails", {}).get("isolation_forest_enabled"):
        try:
            from anomaly_detection_job import enqueue_tenant_anomaly_detection

            result = enqueue_tenant_anomaly_detection(
                tenant_id,
                f"reconciliation-config-{record.version}",
            )
            worker_status = (
                result["status"]
                if result.get("status") in {"queued", "completed"}
                else "unavailable"
            )
            if worker_status == "unavailable":
                logger.error(
                    "Isolation-forest scan enqueue returned an invalid status for reconciliation config tenant=%s version=%s",
                    tenant_id,
                    record.version,
                )
        except (ImportError, RuntimeError, ValueError):
            logger.exception(
                "Isolation-forest scan could not be queued for reconciliation config tenant=%s version=%s",
                tenant_id,
                record.version,
            )
            worker_status = "unavailable"
    return jsonify({
        "configuration": _public_reconciliation_configuration(record),
        "isolation_forest_scan_status": worker_status,
    }), 200


@app.route("/api/v1/reconciliation/configurations/active", methods=["GET"])
@require_auth("read:settings")
def get_active_reconciliation_configuration():
    tenant_id = _current_tenant_id()
    if not tenant_id:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    session = _open_session(read_only=True)
    try:
        record = session.query(ReconciliationConfiguration).filter_by(
            tenant_id=tenant_id,
            is_active=True,
        ).one_or_none()
        if record is None:
            return jsonify({"error": "not_found", "message": "No active reconciliation configuration exists."}), 404
        return jsonify({"configuration": _public_reconciliation_configuration(record)}), 200
    finally:
        session.close()


def _workspace_reconciliation_tenant(workspace_id: str) -> Optional[str]:
    tenant_id = _current_tenant_id()
    if not tenant_id:
        return None
    if workspace_id != tenant_id:
        return ""
    return tenant_id


@app.route(
    "/api/v1/workspaces/<workspace_id>/reconciliation/config",
    methods=["GET"],
)
@require_auth("read:settings")
def get_workspace_reconciliation_configuration(workspace_id: str):
    tenant_id = _workspace_reconciliation_tenant(workspace_id)
    if tenant_id is None:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated workspace context is required."}), 403
    if not tenant_id:
        return jsonify({"error": "not_found", "message": "Workspace configuration was not found."}), 404
    session = _open_session(read_only=True)
    try:
        record = session.query(ReconciliationConfiguration).filter_by(
            tenant_id=tenant_id,
        ).order_by(ReconciliationConfiguration.version.desc()).first()
        if record is None:
            return jsonify({"error": "not_found", "message": "No reconciliation configuration exists."}), 404
        return jsonify({"configuration": _public_reconciliation_configuration(record)}), 200
    except Exception:
        logger.exception("Workspace reconciliation configuration load failed")
        return jsonify({
            "error": "configuration_load_failed",
            "message": "Reconciliation configuration could not be loaded.",
        }), 500
    finally:
        session.close()


@app.route(
    "/api/v1/workspaces/<workspace_id>/reconciliation/config",
    methods=["POST"],
)
@require_auth("write:settings")
def save_workspace_reconciliation_configuration(workspace_id: str):
    tenant_id = _workspace_reconciliation_tenant(workspace_id)
    if tenant_id is None:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated workspace context is required."}), 403
    if not tenant_id:
        return jsonify({"error": "not_found", "message": "Workspace configuration was not found."}), 404
    payload, error = _json_object()
    if error:
        return error
    configuration = _validate_reconciliation_configuration(payload)
    if configuration is None:
        return jsonify({
            "error": "invalid_request",
            "message": "Reconciliation configuration is incomplete or contains unsupported values.",
        }), 400
    idempotency_key = request.headers.get("Idempotency-Key", "").strip()
    if not idempotency_key or len(idempotency_key) > 255 or not idempotency_key.isascii():
        return jsonify({
            "error": "invalid_request",
            "message": "A valid Idempotency-Key header is required.",
        }), 400
    request_hash = hashlib.sha256(
        json.dumps(configuration, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    ).hexdigest()
    current_user = get_current_user()
    session = _open_session(read_only=False)
    try:
        prior = session.query(ReconciliationConfiguration).filter_by(
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
        ).one_or_none()
        if prior is not None:
            if prior.request_sha256 != request_hash:
                return jsonify({
                    "error": "idempotency_conflict",
                    "message": "Idempotency-Key was already used for a different configuration.",
                }), 409
            return _reconciliation_configuration_save_response(tenant_id, prior)

        records = session.query(ReconciliationConfiguration).filter_by(
            tenant_id=tenant_id,
        ).order_by(ReconciliationConfiguration.version.desc()).with_for_update().all()
        version = records[0].version + 1 if records else 1
        for record in records:
            if record.is_active:
                record.is_active = False
        stored_configuration = protect_reconciliation_configuration(configuration)
        new_record = ReconciliationConfiguration(
            tenant_id=tenant_id,
            version=version,
            configuration=stored_configuration,
            is_active=True,
            idempotency_key=idempotency_key,
            request_sha256=request_hash,
            created_by=str(current_user.user_id),
        )
        session.add(new_record)
        persist_audit_event(session, ActionAuditRecord(
            tenant_id=tenant_id,
            actor=str(current_user.user_id),
            actor_type="user",
            actor_id=str(current_user.user_id),
            action=ACTION_RECONCILIATION_CONFIG_UPDATED,
            category="configuration",
            resource_type="reconciliation_configuration",
            resource_id=f"{tenant_id}:{version}",
            outcome="success",
            details={
                "version": version,
                "name": configuration["name"],
                "matching_passes": [
                    item["id"] for item in configuration["matching_passes"] if item["enabled"]
                ],
                "exception_routing": configuration["exception_routing"],
            },
        ))
        session.commit()
        return _reconciliation_configuration_save_response(tenant_id, new_record)
    except IntegrityError:
        session.rollback()
        prior = session.query(ReconciliationConfiguration).filter_by(
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
        ).one_or_none()
        if prior is not None and prior.request_sha256 == request_hash:
            return _reconciliation_configuration_save_response(tenant_id, prior)
        return jsonify({
            "error": "configuration_conflict",
            "message": "A reconciliation configuration was saved concurrently. Reload and try again.",
        }), 409
    except Exception:
        session.rollback()
        logger.exception("Workspace reconciliation configuration save failed")
        return jsonify({
            "error": "configuration_save_failed",
            "message": "Reconciliation configuration could not be saved.",
        }), 500
    finally:
        session.close()


@app.route("/api/v1/reconciliation/configurations", methods=["POST"])
@require_auth("write:settings")
def create_reconciliation_configuration():
    tenant_id = _current_tenant_id()
    if not tenant_id:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    payload, error = _json_object()
    if error:
        return error
    configuration = _validate_reconciliation_configuration(payload)
    if configuration is None:
        return jsonify({
            "error": "invalid_request",
            "message": "Reconciliation configuration is incomplete or contains unsupported values.",
        }), 400
    idempotency_key = request.headers.get("Idempotency-Key", "").strip()
    if not idempotency_key or len(idempotency_key) > 255 or not idempotency_key.isascii():
        return jsonify({
            "error": "invalid_request",
            "message": "A valid Idempotency-Key header is required.",
        }), 400
    request_hash = hashlib.sha256(
        json.dumps(configuration, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    ).hexdigest()

    current_user = get_current_user()
    session = _open_session(read_only=False)
    try:
        prior = session.query(ReconciliationConfiguration).filter_by(
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
        ).one_or_none()
        if prior is not None:
            if prior.request_sha256 != request_hash:
                return jsonify({
                    "error": "idempotency_conflict",
                    "message": "Idempotency-Key was already used for a different configuration.",
                }), 409
            return jsonify({"configuration": _public_reconciliation_configuration(prior)}), 201
        source_ids = {
            source_id
            for workflow in configuration.get("workflows", [{
                "primary_source_id": configuration["primary_source_id"],
                "comparison_source_id": configuration["comparison_source_id"],
            }])
            for source_id in (workflow["primary_source_id"], workflow["comparison_source_id"])
        }
        source_transactions = {
            source_id: fetch_source_transactions(session, tenant_id, source_id)
            for source_id in source_ids
        }
        test_result = evaluate_configuration_test(
            configuration,
            source_transactions=source_transactions,
        )
        if test_result["status"] != "passed":
            return jsonify({
                "error": "reconciliation_test_failed",
                "message": (
                    "Configuration was not activated because no real matching source records "
                    "were found. Import or ingest records for both selected sources, then retry."
                ),
                "test_result": test_result,
            }), 409
        records = session.query(ReconciliationConfiguration).filter_by(
            tenant_id=tenant_id,
        ).order_by(ReconciliationConfiguration.version.desc()).with_for_update().all()
        version = records[0].version + 1 if records else 1
        for record in records:
            if record.is_active:
                record.is_active = False
        new_record = ReconciliationConfiguration(
            tenant_id=tenant_id,
            version=version,
            configuration={**configuration, "_test_result": test_result},
            is_active=True,
            idempotency_key=idempotency_key,
            request_sha256=request_hash,
            created_by=str(current_user.user_id),
        )
        session.add(new_record)
        persist_audit_event(session, ActionAuditRecord(
            tenant_id=tenant_id,
            actor=str(current_user.user_id),
            actor_type="user",
            actor_id=str(current_user.user_id),
            action="configuration.updated",
            category="configuration",
            resource_type="reconciliation_configuration",
            resource_id=f"{tenant_id}:{version}",
            outcome="success",
            details={
                "version": version,
                "name": configuration["name"],
                "test_result": test_result,
                "selected_source_ids": sorted({
                    configuration["primary_source_id"],
                    configuration["comparison_source_id"],
                }),
            },
        ))
        session.commit()
        return jsonify({"configuration": _public_reconciliation_configuration(new_record)}), 201
    except IntegrityError:
        session.rollback()
        prior = session.query(ReconciliationConfiguration).filter_by(
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
        ).one_or_none()
        if prior is not None and prior.request_sha256 == request_hash:
            return jsonify({"configuration": _public_reconciliation_configuration(prior)}), 201
        return jsonify({
            "error": "configuration_conflict",
            "message": "A reconciliation configuration was saved concurrently. Reload and try again.",
        }), 409
    except Exception:
        session.rollback()
        logger.exception("Tenant reconciliation configuration save failed")
        return jsonify({
            "error": "configuration_save_failed",
            "message": "Reconciliation configuration could not be saved.",
        }), 500
    finally:
        session.close()


@app.route("/providers", methods=["POST"])
@require_auth("manage:providers")
def providers():
    tenant_id = _current_tenant_id()
    if not tenant_id:
        return jsonify({
            "error": "tenant_context_required",
            "message": "Authenticated tenant context is required.",
        }), 403

    payload, error = _json_object()
    if error:
        return error
    provider_type = str(payload.get("provider_type", "")).strip().lower()
    if provider_type and provider_type not in _PROVIDER_TYPES:
        return jsonify({"error": "invalid_request", "message": "Unsupported provider type."}), 400
    error, payload = _validate_provider_payload(payload)
    if error:
        return error
    if payload["provider_type"] not in CONFIGURABLE_FINANCIAL_SOURCE_IDS:
        return jsonify({
            "error": "source_coming_soon",
            "message": "This financial source is not supported for live onboarding yet.",
        }), 409
    if payload.get("status") == "active":
        return jsonify({
            "error": "verified_check_required",
            "message": "A provider cannot be active until a supported live verification succeeds.",
        }), 409
    generated_webhook_secret = None
    if payload.get("provider_type") == "custom-api":
        generated_webhook_secret = secrets.token_urlsafe(32)
        webhook_configuration = dict(payload.get("webhook_configuration") or {})
        webhook_configuration["signing_secret"] = generated_webhook_secret
        payload["webhook_configuration"] = webhook_configuration
    try:
        current_user = get_current_user()
        provider = provider_management.register(
            tenant_id,
            payload.get("name"),
            payload.get("provider_type", "payment"),
            actor_id=str(current_user.user_id),
            credentials=payload.get("credentials"),
            api_configuration=payload.get("api_configuration"),
            account_configuration=payload.get("account_configuration"),
            metadata=payload.get("metadata"),
            supported_currencies=payload.get("supported_currencies"),
            capabilities=payload.get("capabilities"),
            webhook_configuration=payload.get("webhook_configuration"),
            status=payload.get("status"),
        )
    except ProviderShortcodeConflict:
        return jsonify({
            "error": "shortcode_already_reserved",
            "message": "This business shortcode is already registered or reserved.",
        }), 409
    except ValueError as error:
        logger.info("Provider registration rejected: %s", error)
        return jsonify({"error": "invalid_request", "message": "Invalid provider configuration."}), 400
    except Exception:
        logger.exception("Provider registration failed")
        return jsonify({"error": "provider_operation_failed", "message": "Provider registration failed."}), 500
    response = _public_provider(provider)
    if generated_webhook_secret:
        response["webhook_signing_secret_once"] = generated_webhook_secret
    return jsonify(response), 201


@app.route("/providers/<provider_id>", methods=["GET"])
@require_auth("read:providers")
def get_provider(provider_id: str):
    error = _validate_provider_id(provider_id)
    if error:
        return error
    tenant_id = _current_tenant_id()
    if not tenant_id:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    provider = provider_management.get(tenant_id, provider_id)
    if provider is None:
        return jsonify({"error": "not_found", "message": "Provider not found."}), 404
    return jsonify(_public_provider(provider)), 200


@app.route("/providers/<provider_id>", methods=["PATCH"])
@require_auth("manage:providers")
def provider_detail(provider_id: str):
    error = _validate_provider_id(provider_id)
    if error:
        return error
    tenant_id = _current_tenant_id()
    if not tenant_id:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    payload, error = _json_object()
    if error:
        return error
    error, payload = _validate_provider_payload(payload, partial=True)
    if error:
        return error
    if {"account_configuration", "api_configuration", "credentials"} & set(payload):
        existing_provider = provider_management.get(tenant_id, provider_id)
        if existing_provider is None:
            return jsonify({"error": "not_found", "message": "Provider not found."}), 404
        if existing_provider["provider_type"] not in CONFIGURABLE_FINANCIAL_SOURCE_IDS:
            return jsonify({
                "error": "source_coming_soon",
                "message": "Only M-Pesa and generic payment providers can be configured right now; this financial source is coming soon.",
            }), 409
    if payload.get("status") == "active":
        return jsonify({
            "error": "verified_check_required",
            "message": "A provider cannot be active until a supported live verification succeeds.",
        }), 409
    if "account_configuration" in payload or "api_configuration" in payload:
        existing_provider = provider_management.get(tenant_id, provider_id)
        if existing_provider is None:
            return jsonify({"error": "not_found", "message": "Provider not found."}), 404
        config_error = _validate_source_configuration(
            payload.get("provider_type", existing_provider["provider_type"]),
            payload.get("account_configuration", {}),
            payload.get("api_configuration", {}),
        )
        if config_error:
            return jsonify({"error": "invalid_configuration", "message": config_error}), 400
    try:
        current_user = get_current_user()
        provider = provider_management.update(
            tenant_id,
            provider_id,
            payload,
            actor_id=str(current_user.user_id),
        )
    except Exception:
        logger.exception("Provider update failed: %s", provider_id)
        return jsonify({"error": "provider_operation_failed", "message": "Provider update failed."}), 500
    if provider is None:
        return jsonify({"error": "not_found", "message": "Provider not found."}), 404
    return jsonify(_public_provider(provider)), 200


@app.route("/providers/<provider_id>/connection", methods=["POST"])
@require_auth("manage:providers")
def provider_connection(provider_id: str):
    error = _validate_provider_id(provider_id)
    if error:
        return error
    tenant_id = _current_tenant_id()
    if not tenant_id:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    payload, error = _json_object()
    if error:
        return error
    error = _validate_fields(payload, {"status": (str, True), "details": (dict, False)})
    if error:
        return error
    if payload["status"] not in _CONNECTION_STATUSES:
        return jsonify({"error": "invalid_request", "message": "Unsupported connection status."}), 400
    status = str(payload.get("status") or "unknown")
    if status == "connected":
        return jsonify({
            "error": "verified_check_required",
            "message": "A provider can only be marked connected by a supported live connection test.",
        }), 409
    try:
        provider = provider_management.update_connection(tenant_id, provider_id, status, payload.get("details"))
    except Exception:
        logger.exception("Provider connection update failed: %s", provider_id)
        return jsonify({"error": "provider_operation_failed", "message": "Provider connection update failed."}), 500
    if provider is None:
        return jsonify({"error": "not_found", "message": "Provider not found."}), 404
    return jsonify(_public_provider(provider)), 200


@app.route("/providers/<provider_id>/test-connection", methods=["POST"])
@require_auth("manage:providers")
def test_provider_connection(provider_id: str):
    error = _validate_provider_id(provider_id)
    if error:
        return error
    tenant_id = _current_tenant_id()
    if not tenant_id:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    payload, error = _json_object()
    if error:
        return error
    if payload:
        return jsonify({"error": "invalid_request", "message": "Connection tests do not accept credentials or configuration in the request body."}), 400

    provider = provider_management.get(tenant_id, provider_id)
    if provider is None:
        return jsonify({"error": "not_found", "message": "Provider not found."}), 404
    if provider["provider_type"] != "mpesa":
        return jsonify({
            "error": "connection_test_unavailable",
            "message": "A direct connection test is not implemented for this source; its status remains unchanged.",
        }), 409

    try:
        configuration = provider_management.get_decrypted_configuration(tenant_id, provider_id)
    except Exception:
        logger.exception("Unable to decrypt provider credentials for connection test: %s", provider_id)
        return jsonify({"error": "provider_configuration_unavailable", "message": "Provider configuration is unavailable."}), 503
    if configuration is None:
        return jsonify({"error": "not_found", "message": "Provider not found."}), 404

    api_configuration = configuration.get("api_configuration") or {}
    consumer_key = os.getenv("DARAJA_CONSUMER_KEY", "").strip()
    consumer_secret = os.getenv("DARAJA_CONSUMER_SECRET", "").strip()
    shortcode = (configuration.get("account_configuration") or {}).get("shortcode")
    if api_configuration.get("register_callbacks") is not True:
        return jsonify({
            "error": "callback_registration_consent_required",
            "message": "Confirm that PesaGuard may register its Daraja callback URLs before testing this shortcode.",
        }), 409
    callback_urls = _daraja_callback_urls()
    if callback_urls is None:
        return jsonify({
            "error": "public_callback_url_required",
            "message": "Daraja callback registration requires a public HTTPS API URL.",
        }), 409
    is_sandbox = api_configuration.get("sandbox", True)
    now = datetime.now(timezone.utc).isoformat()
    environment = "sandbox" if is_sandbox is True else "production" if is_sandbox is False else None
    reason_code = None
    if (
        not isinstance(consumer_key, str)
        or not consumer_key.strip()
        or not isinstance(consumer_secret, str)
        or not consumer_secret.strip()
        or not isinstance(shortcode, str)
        or not shortcode.isascii()
        or not shortcode.isdigit()
        or len(shortcode) not in {5, 6, 7}
        or environment is None
    ):
        reason_code = "credentials_or_environment_missing"
    else:
        base_url = "https://sandbox.safaricom.co.ke" if environment == "sandbox" else "https://api.safaricom.co.ke"
        try:
            reason_code = _DARAJA_CONNECTION_BREAKERS[environment].call(
                lambda: _run_daraja_connection_check(
                    base_url=base_url,
                    consumer_key=consumer_key.strip(),
                    consumer_secret=consumer_secret.strip(),
                    shortcode=shortcode,
                    callback_urls=callback_urls,
                )
            )
        except CircuitOpenError:
            reason_code = "provider_circuit_open"
        except _DarajaConnectionCheckFailure as exc:
            reason_code = exc.reason_code

    connected = reason_code is None
    if reason_code is not None:
        logger.warning(
            "Daraja provider verification did not complete",
            extra={"provider_id": provider_id, "reason_code": reason_code, "environment": environment},
        )
    connection_status = "connected" if connected else "error"
    health_status = "degraded" if connected or reason_code in {
        "provider_timeout",
        "provider_unavailable",
        "provider_circuit_open",
    } else "unhealthy"
    details = {
        "check": "daraja_c2b_register_url",
        "environment": environment,
        "reason_code": reason_code or "callback_delivery_pending",
        "callback_status": "registered" if connected else "not_registered",
        "checked_at": now,
    }
    try:
        if connected:
            updated = provider_management.activate_verified_mpesa(
                tenant_id,
                provider_id,
                shortcode,
                environment,
                actor_id=str(get_current_user().user_id),
            )
        else:
            updated = provider_management.update_connection(
                tenant_id,
                provider_id,
                connection_status,
                {**details, "reason_code": reason_code},
                health_status=health_status,
                actor_id=str(get_current_user().user_id),
                audit_action="provider.connection_test",
                outcome="failure",
            )
    except ProviderShortcodeConflict:
        return jsonify({
            "error": "shortcode_already_routed",
            "message": "This business shortcode is already routed to another provider.",
        }), 409
    except LookupError:
        return jsonify({"error": "not_found", "message": "Provider not found."}), 404
    except Exception:
        logger.exception("Unable to save provider connection test result: %s", provider_id)
        return jsonify({"error": "provider_operation_failed", "message": "Connection test result could not be saved."}), 500
    if updated is None:
        return jsonify({"error": "not_found", "message": "Provider not found."}), 404
    return jsonify(_public_provider(updated)), 200


@app.route("/providers/<provider_id>/health", methods=["POST"])
@require_auth("manage:providers")
def provider_health(provider_id: str):
    error = _validate_provider_id(provider_id)
    if error:
        return error
    tenant_id = _current_tenant_id()
    if not tenant_id:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    payload, error = _json_object()
    if error:
        return error
    error = _validate_fields(payload, {"status": (str, True), "details": (dict, False)})
    if error:
        return error
    if payload["status"] not in _HEALTH_STATUSES:
        return jsonify({"error": "invalid_request", "message": "Unsupported health status."}), 400
    status = str(payload.get("status") or "unknown")
    if status == "healthy":
        return jsonify({
            "error": "verified_check_required",
            "message": "A provider can only be marked healthy by a supported live health check.",
        }), 409
    try:
        provider = provider_management.update_health(tenant_id, provider_id, status, payload.get("details"))
    except Exception:
        logger.exception("Provider health update failed: %s", provider_id)
        return jsonify({"error": "provider_operation_failed", "message": "Provider health update failed."}), 500
    if provider is None:
        return jsonify({"error": "not_found", "message": "Provider not found."}), 404
    return jsonify(_public_provider(provider)), 200


@app.before_request
def establish_correlation_context():
    clear_observability_context()
    context = RequestContextService.create(request.headers)
    set_correlation_id(context.correlation_id)
    bind_observability_context(**context.as_dict())


@app.before_request
def enforce_supported_api_version():
    try:
        api_versioning_service.validate_path(request.path)
    except ValueError as exc:
        return jsonify({"error": "unsupported_api_version", "message": str(exc)}), 400


def _error_instance_path() -> str:
    """Return a non-identifying RFC 9457 ``instance`` value for error bodies.

    Echoing ``request.path`` verbatim would leak caller-supplied resource and
    tenant identifiers (e.g. ``/v1/customers/tenant-b/transactions/tx-b-secret``)
    into error responses -- an information-exposure / existence-oracle risk on a
    financial API (PesaGuard Rule #18). When a route matched, use its URL rule
    template (placeholders such as ``<tenant_id>``/``<trans_id>``) so the error
    identifies *which endpoint* failed without disclosing *which resource* was
    requested. Fall back to the raw path only when no rule matched (e.g. 404s).
    """
    try:
        url_rule = getattr(request, "url_rule", None)
    except RuntimeError:  # outside request context (defensive)
        return ""
    if url_rule is not None and getattr(url_rule, "rule", None):
        return str(url_rule.rule)
    return request.path


@app.after_request
def inject_correlation_id(response: Response) -> Response:
    response.headers["X-Correlation-ID"] = get_correlation_id()
    context = get_observability_context()
    if context.get("request_id"):
        response.headers["X-Request-ID"] = context["request_id"]
    response = standardize_error_response(
        response,
        instance=_error_instance_path(),
        request_id=context.get("request_id"),
        json_dumps=app.json.dumps,
    )
    api_versioning_service.apply_response_headers(response.headers, request.path)
    response_version = api_versioning_service.version_for_path(request.path)
    api_deprecation_service.apply_response_headers(response.headers, response_version)
    if context.get("trace_id"):
        response.headers["X-Trace-ID"] = context["trace_id"]
    if context.get("traceparent"):
        response.headers["traceparent"] = context["traceparent"]
    if request.method in {"POST", "PUT", "PATCH", "DELETE"} and response.status_code < 400:
        try:
            consistency_seconds = max(0, int(os.getenv("PESAGUARD_READ_AFTER_WRITE_SECONDS", "5")))
        except ValueError:
            consistency_seconds = 5
        if consistency_seconds:
            response.set_cookie(
                "pesaguard_primary_read_until",
                str(time.time() + consistency_seconds),
                max_age=consistency_seconds,
                httponly=True,
                samesite="Lax",
                secure=request.is_secure,
            )
    return response


@app.teardown_request
def clear_dashboard_observability_context(_error=None):
    for tenant_scope_context in reversed(getattr(g, "_pesaguard_tenant_scopes", [])):
        tenant_scope_context.__exit__(None, None, None)
    g.pop("_pesaguard_tenant_scopes", None)
    clear_observability_context()


def _retain_request_tenant_scope(tenant_id: str) -> None:
    """Keep authenticated internal-service scope active through request teardown."""
    from tenant_context import tenant_scope

    scope_context = tenant_scope(tenant_id)
    scope_context.__enter__()
    scopes = getattr(g, "_pesaguard_tenant_scopes", None)
    if scopes is None:
        scopes = []
        g._pesaguard_tenant_scopes = scopes
    scopes.append(scope_context)


def _ensure_test_tables() -> None:
    """Initialize tables once for explicitly configured in-memory test databases."""
    if os.getenv("USE_IN_MEMORY_TEST_DB") != "true":
        return

    try:
        Base.metadata.create_all(primary_engine)
        AuditBase.metadata.create_all(primary_engine)
    except Exception:
        logger.exception("Unable to initialize test database tables")


_ensure_test_tables()


@app.before_request
def enforce_api_security():
    """Enforce payload size checks, strict IP security, distributed rate limiting, and RBAC."""
    if request.method == "OPTIONS":
        allowed_origins = {
            origin.strip() for origin in os.getenv(
                "PESAGUARD_CORS_ALLOWED_ORIGINS", DEFAULT_CORS_ALLOWED_ORIGINS
            ).split(",")
            if origin.strip() and origin.strip() != "*"
        }
        origin = request.headers.get("Origin")
        if origin and origin not in allowed_origins:
            return jsonify({"error": "cors_origin_denied", "message": "Origin is not allowed."}), 403
        return None

    if request.path.startswith("/health"):
        return None

    if request.path.startswith(("/openapi", "/docs")):
        if app.testing or os.getenv("PESAGUARD_PUBLIC_API_DOCS", "0") == "1":
            return None
        if not _api_auth_required():
            return jsonify({"error": "not_found", "message": "Documentation is disabled."}), 404

    is_webhook_request = (
        request.path in {"/webhook", "/webhook/", "/webhook/mpesa/confirmation", "/webhook/mpesa/validation"}
        or request.path.startswith("/webhook/")
    )
    body_limit = runtime_config.webhook_body_limit if is_webhook_request else runtime_config.api_body_limit
    if not is_payload_within_limit(request, max_body_bytes=body_limit):
        return jsonify({"error": "request_too_large", "message": "Payload exceeds maximum allowed size."}), 413

    client_ip = get_client_ip(request)
    if is_webhook_request and not is_allowed_source(client_ip, request):
        record_security_event()
        logger.warning("Rejected API request from unauthorized source IP: %s", client_ip)
        return jsonify({"error": "forbidden_source", "message": "Access denied from this source."}), 403

    client_identity = client_ip
    auth_header = request.headers.get("Authorization", "")
    token = _bearer_token(auth_header)
    api_key = request.headers.get("X-API-Key", "").strip()
    if token and token.startswith("pgk_"):
        if api_key:
            return jsonify({"error": "ambiguous_authentication", "message": "Use either bearer or API-key authentication, not both."}), 400
        api_key = token
        token = None
    user = getattr(g, "user", None)
    if token and user is None:
        try:
            user = AuthRBAC.verify_token(token)
        except AuthenticationUnavailable:
            record_security_event()
            return jsonify({
                "error": "authentication_unavailable",
                "message": "Authentication state is temporarily unavailable.",
            }), 503
    if token and api_key:
        return jsonify({"error": "ambiguous_authentication", "message": "Use either bearer or API-key authentication, not both."}), 400
    if api_key and user is None:
        try:
            user = AuthRBAC.verify_api_key(api_key)
        except AuthenticationUnavailable:
            record_security_event()
            return jsonify({
                "error": "authentication_unavailable",
                "message": "API-key authentication state is temporarily unavailable.",
            }), 503
        if user is None:
            record_security_event()
            return jsonify({"error": "authentication_failed", "message": "API key is invalid, expired, or revoked."}), 401
        g.developer_api_key = getattr(user, "principal_type", "") == "developer_api_key"
        if g.developer_api_key:
            if user.api_key_ip_allowlist:
                try:
                    client_ip = ipaddress.ip_address(get_client_ip(request))
                    permitted = any(
                        client_ip in ipaddress.ip_network(network, strict=False)
                        for network in user.api_key_ip_allowlist
                    )
                except ValueError:
                    permitted = False
                if not permitted:
                    record_security_event()
                    return jsonify({"error": "ip_not_allowed", "message": "This API key is not allowed from this IP address."}), 403
            allowed_endpoints = {
                "list_providers", "providers", "get_provider", "provider_detail",
                "provider_connection", "provider_health", "get_settings", "update_settings",
                "create_import", "get_import", "merchant_metrics", "transaction_lineage",
                "catalog_datasets", "catalog_dataset", "operations_outbox",
                "replay_dead_letter", "discrepancies", "activity_feed", "assignment_queue",
                "resolve_discrepancy", "bulk_resolve_discrepancies", "save_notes",
                "assign_discrepancy", "analytics_sla_metrics", "analytics_resolution_times",
                "analytics_operator_stats", "export_discrepancies_csv",
                "analytics_incident_trends", "reconciliation_report",
                "bulk_assign_incidents", "search_incidents",
            }
            if request.endpoint not in allowed_endpoints:
                record_security_event()
                return jsonify({
                    "error": "project_environment_scope_required",
                    "message": "This endpoint is not enabled for project/environment-scoped API keys.",
                }), 403
            requested_tenants = [
                request.headers.get("X-Tenant-ID"),
                request.args.get("tenant"),
                request.args.get("tenant_id"),
                (request.view_args or {}).get("tenant_id"),
                (request.get_json(silent=True) or {}).get("tenant_id")
                if request.is_json else None,
                request.form.get("tenant_id"),
            ]
            if any(value and value != user.tenant_id for value in requested_tenants):
                record_security_event()
                return jsonify({"error": "tenant_access_denied", "message": "The API key is bound to another tenant scope."}), 403
            g.user = user
    internal_key_sync = request.path == "/internal/v1/developer-api-keys/sync"
    internal_tenant_resolve = request.path == "/internal/v1/tenants/resolve"
    internal_key_lifecycle = bool(
        re.fullmatch(r"/internal/v1/keys/[^/]+/(?:revoke|suspend)", request.path)
    )
    if (
        _api_auth_required()
        and not request.path.startswith("/public/status")
        and not internal_key_sync
        and not internal_tenant_resolve
        and not internal_key_lifecycle
    ):
        if not token and not api_key:
            record_security_event()
            return jsonify({"error": "authentication_failed", "message": "Bearer or API-key authentication is required."}), 401
        if not user:
            record_security_event()
            return jsonify({"error": "authentication_failed", "message": "Valid bearer or API-key authentication is required."}), 401
        g.user = user
    elif user is not None:
        g.user = user
    if user:
        client_identity = user.user_id

    allowed, status = api_rate_limiter.is_allowed(client_identity, request.path)
    if not allowed:
        record_security_event()
        logger.warning("API rate limit exceeded for identity: %s on path: %s", client_identity, request.path)
        response = jsonify({"error": "rate_limit_exceeded", "message": "Too many requests. Please slow down."})
        response.status_code = 429
        response.headers["Retry-After"] = str(status.get("retry_after", 60))
        return response

class _InvalidDeveloperApiKeySyncPayload(ValueError):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


@app.get("/internal/v1/tenants/resolve")
def resolve_developer_platform_tenant():
    """Resolve the canonical Core tenant ID for a signed Developer Platform request."""
    raw_body = request.get_data(cache=True)
    signed_target = request.path.encode("ascii")
    if request.query_string:
        signed_target += b"?" + request.query_string
    from internal_service_auth import ServiceAuthError, authenticate_internal_request

    try:
        service_jwt_claims = authenticate_internal_request(
            method="GET",
            raw_target=signed_target,
            raw_body=raw_body,
            required_scope="service:tenant:read",
            operation="resolve",
        )
    except ServiceAuthError as error:
        return jsonify({"error": error.code, "message": error.message}), error.status_code

    limit_response = _internal_service_rate_limit_response("resolve", service_jwt_claims)
    if limit_response is not None:
        return limit_response

    required_fields = {"organization_id", "project_id", "environment_id"}
    if (
        set(request.args.keys()) != required_fields
        or any(len(request.args.getlist(field)) != 1 for field in required_fields)
        or raw_body
    ):
        return jsonify({
            "error": "invalid_request",
            "message": "Exactly one organization_id, project_id, and environment_id are required.",
        }), 400

    try:
        organization_id, project_id, environment_id = (
            str(uuid.UUID(request.args[field]))
            for field in ("organization_id", "project_id", "environment_id")
        )
        tenant_id = developer_scope_tenant_id(
            organization_id, project_id, environment_id
        )
    except (AttributeError, TypeError, ValueError):
        return jsonify({
            "error": "invalid_request",
            "message": "Organization, project, and environment IDs must be valid UUIDs.",
        }), 400

    return jsonify({"tenant_id": tenant_id}), 200


def _validated_internal_idempotency_key() -> Optional[str]:
    value = request.headers.get("Idempotency-Key", "")
    if (
        not value
        or len(value) > 255
        or not value.isascii()
        or value.strip() != value
        or any(ord(character) < 33 or ord(character) > 126 for character in value)
    ):
        return None
    return value


@app.post("/internal/v1/developer-api-keys/sync")
def sync_developer_api_key():
    """Synchronize a Developer Platform key using the mutually configured HMAC secret."""
    raw_body = request.get_data(cache=True)
    from internal_service_auth import (
        ServiceAuthError,
        authenticate_internal_request,
        consume_service_jwt_replay,
    )

    try:
        service_jwt_claims = authenticate_internal_request(
            method="POST",
            raw_target=b"/internal/v1/developer-api-keys/sync",
            raw_body=raw_body,
            required_scope="service:sync",
            operation="sync",
        )
    except ServiceAuthError as error:
        return jsonify({"error": error.code, "message": error.message}), error.status_code

    limit_response = _internal_service_rate_limit_response("sync", service_jwt_claims)
    if limit_response is not None:
        return limit_response

    idempotency_key = _validated_internal_idempotency_key()
    if idempotency_key is None:
        return jsonify({
            "error": "invalid_idempotency_key",
            "message": "A valid Idempotency-Key header is required.",
        }), 400

    try:
        payload = request.get_json(force=True)
        key_id = str(uuid.UUID(payload["key_id"]))
        tenant_id = payload["tenant_id"]
        organization_id = str(uuid.UUID(payload["organization_id"]))
        project_id = str(uuid.UUID(payload["project_id"]))
        environment_id = str(uuid.UUID(payload["environment_id"]))
        source_version = payload["source_version"]
        key_hash = payload.get("key_hash")
        key_prefix = payload["key_prefix"]
        scopes = payload["scopes"]
        ip_allowlist = payload["ip_allowlist"]
        status = payload["status"]
        expires_at = payload.get("expires_at")
        if isinstance(source_version, bool) or not isinstance(source_version, int) or source_version < 0:
            raise _InvalidDeveloperApiKeySyncPayload("invalid_source_version")
        if not isinstance(tenant_id, str) or not TENANT_ID_PATTERN.fullmatch(tenant_id):
            raise _InvalidDeveloperApiKeySyncPayload("invalid_tenant_id")
        if not isinstance(key_prefix, str) or not key_prefix.startswith("pgk_") or len(key_prefix) > 32:
            raise _InvalidDeveloperApiKeySyncPayload("invalid_key_prefix")
        if not isinstance(scopes, list) or not all(isinstance(scope, str) for scope in scopes):
            raise _InvalidDeveloperApiKeySyncPayload("invalid_scopes")
        if not isinstance(ip_allowlist, list) or not all(isinstance(item, str) for item in ip_allowlist):
            raise _InvalidDeveloperApiKeySyncPayload("invalid_ip_allowlist")
        for network in ip_allowlist:
            try:
                ipaddress.ip_network(network, strict=False)
            except ValueError:
                raise _InvalidDeveloperApiKeySyncPayload("invalid_ip_allowlist") from None
        if status not in {"ACTIVE", "SUSPENDED", "REVOKED", "COMPROMISED", "EXPIRED"}:
            raise _InvalidDeveloperApiKeySyncPayload("invalid_status")
        if key_hash is not None and (
            not isinstance(key_hash, str) or len(key_hash) != 64
            or any(character not in "0123456789abcdef" for character in key_hash)
        ):
            raise _InvalidDeveloperApiKeySyncPayload("invalid_key_digest")
        if expires_at is not None:
            if not isinstance(expires_at, str):
                raise _InvalidDeveloperApiKeySyncPayload("invalid_expiry")
            try:
                expires_at = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
            except ValueError:
                raise _InvalidDeveloperApiKeySyncPayload("invalid_expiry") from None
            if expires_at.tzinfo is None:
                raise _InvalidDeveloperApiKeySyncPayload("invalid_expiry")
            expires_at = expires_at.astimezone(timezone.utc)
        try:
            normalized_scopes = AuthRBAC.normalize_machine_scopes(scopes)
        except (TypeError, ValueError):
            raise _InvalidDeveloperApiKeySyncPayload("invalid_scopes") from None
    except (KeyError, TypeError, ValueError, json.JSONDecodeError) as error:
        reason = getattr(error, "reason", "invalid_payload_fields")
        return jsonify({
            "error": "invalid_sync_payload",
            "message": "The synchronization payload is invalid.",
            "reason": reason,
        }), 400
    if tenant_id != developer_scope_tenant_id(organization_id, project_id, environment_id):
        return jsonify({"error": "invalid_tenant_scope", "message": "Tenant scope does not match project/environment binding."}), 400

    try:
        consume_service_jwt_replay(service_jwt_claims)
    except ServiceAuthError as error:
        return jsonify({"error": error.code, "message": error.message}), error.status_code

    _retain_request_tenant_scope(tenant_id)
    requested_status = status
    now = datetime.now(timezone.utc)
    if status == "ACTIVE" and expires_at is not None and expires_at <= now:
        status = "EXPIRED"
    canonical_request = json.dumps(
        {
            "key_id": key_id,
            "tenant_id": tenant_id,
            "organization_id": organization_id,
            "project_id": project_id,
            "environment_id": environment_id,
            "source_version": source_version,
            "key_hash": key_hash,
            "key_prefix": key_prefix,
            "scopes": normalized_scopes,
            "ip_allowlist": sorted(ip_allowlist),
            "status": requested_status,
            "expires_at": expires_at.isoformat() if expires_at is not None else None,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    request_hash = hashlib.sha256(canonical_request.encode("utf-8")).hexdigest()
    service_subject = (
        service_jwt_claims.get("sub")
        if service_jwt_claims is not None
        else "svc-developer-platform"
    )
    session = _open_session(read_only=False)
    try:
        from models import ApiKeyLifecycleIdempotencyRecord, ApiKeyRecord

        session.query(ApiKeyLifecycleIdempotencyRecord).filter(
            ApiKeyLifecycleIdempotencyRecord.expires_at <= now
        ).delete(synchronize_session=False)
        session.commit()
        prior_request = (
            session.query(ApiKeyLifecycleIdempotencyRecord)
            .filter_by(
                service_subject=service_subject,
                operation="sync",
                key_id=key_id,
                idempotency_key=idempotency_key,
            )
            .first()
        )
        if prior_request is not None:
            if prior_request.request_hash != request_hash:
                return jsonify({
                    "error": "idempotency_key_reused",
                    "message": "Idempotency-Key was already used for a different request.",
                }), 409
            return jsonify(prior_request.response), 200

        record = session.query(ApiKeyRecord).filter_by(id=key_id).with_for_update().first()
        if record is not None and record.tenant_id != tenant_id:
            return jsonify({"error": "tenant_mismatch", "message": "Key identity is already bound to another tenant."}), 409
        if record is not None and record.source_version >= source_version:
            return jsonify({"status": "unchanged", "source_version": record.source_version}), 200

        existing_status = (record.api_metadata or {}).get("source_status") if record is not None else None
        terminal_statuses = {"REVOKED", "COMPROMISED", "EXPIRED"}
        if existing_status in terminal_statuses and status != existing_status:
            return jsonify({"error": "terminal_key_state", "message": "A terminal API key cannot be changed or reactivated."}), 409
        if record is None:
            if key_hash is None and status == "ACTIVE":
                return jsonify({"error": "missing_key_digest", "message": "Initial active-key synchronization requires its digest."}), 400
            record = ApiKeyRecord(
                id=key_id,
                tenant_id=tenant_id,
                key_hash=key_hash or hashlib.sha256(f"revoked:{key_id}".encode("utf-8")).hexdigest(),
                key_prefix=key_prefix,
                role="admin",
                scopes=normalized_scopes,
                expires_at=expires_at,
                active=False,
                api_metadata={},
            )
            session.add(record)
        elif key_hash is not None:
            record.key_hash = key_hash

        record.key_prefix = key_prefix
        record.role = "admin"
        record.scopes = normalized_scopes
        record.expires_at = expires_at
        record.active = status == "ACTIVE"
        record.revoked_at = now if status in terminal_statuses else None
        record.source_version = source_version
        record.api_metadata = {
            **(record.api_metadata or {}),
            "source": "developer-platform",
            "source_status": status,
            "organization_id": organization_id,
            "project_id": project_id,
            "environment_id": environment_id,
            "source_version": source_version,
            "ip_allowlist": ip_allowlist,
        }
        response_body = {"status": "synchronized", "source_version": source_version}
        session.add(ApiKeyLifecycleIdempotencyRecord(
            id=str(uuid.uuid4()),
            service_subject=service_subject,
            operation="sync",
            key_id=key_id,
            idempotency_key=idempotency_key,
            request_hash=request_hash,
            response=response_body,
            created_at=now,
            expires_at=now + timedelta(hours=24),
        ))
        try:
            session.commit()
        except IntegrityError:
            session.rollback()
            raced_request = (
                session.query(ApiKeyLifecycleIdempotencyRecord)
                .filter_by(
                    service_subject=service_subject,
                    operation="sync",
                    key_id=key_id,
                    idempotency_key=idempotency_key,
                )
                .first()
            )
            if raced_request is None:
                raise
            if raced_request.request_hash != request_hash:
                return jsonify({
                    "error": "idempotency_key_reused",
                    "message": "Idempotency-Key was already used for a different request.",
                }), 409
            return jsonify(raced_request.response), 200
        return jsonify(response_body), 200
    except Exception:
        session.rollback()
        logger.exception("Developer API-key synchronization failed for key id %s", key_id)
        return jsonify({"error": "key_sync_failed", "message": "The key could not be synchronized."}), 503
    finally:
        session.close()


def _apply_developer_api_key_lifecycle(key_id: str, operation: str):
    raw_body = request.get_data(cache=True)
    try:
        raw_target = request.path.encode("ascii")
    except UnicodeEncodeError:
        return jsonify({
            "error": "invalid_request",
            "message": "The key lifecycle request target is invalid.",
        }), 400
    if request.query_string:
        raw_target += b"?" + request.query_string

    from internal_service_auth import (
        SERVICE_JWT_SUBJECT,
        ServiceAuthError,
        authenticate_internal_request,
        consume_service_jwt_replay,
    )

    required_scope = f"service:key:{operation}"
    try:
        service_jwt_claims = authenticate_internal_request(
            method="POST",
            raw_target=raw_target,
            raw_body=raw_body,
            required_scope=required_scope,
            operation=f"key_{operation}",
        )
    except ServiceAuthError as error:
        return jsonify({"error": error.code, "message": error.message}), error.status_code

    limit_response = _internal_service_rate_limit_response(operation, service_jwt_claims)
    if limit_response is not None:
        return limit_response

    idempotency_key = _validated_internal_idempotency_key()
    if idempotency_key is None:
        return jsonify({
            "error": "invalid_idempotency_key",
            "message": "A valid Idempotency-Key header is required.",
        }), 400

    try:
        payload = request.get_json(force=True)
        required_fields = {
            "organization_id",
            "project_id",
            "environment_id",
            "tenant_id",
            "source_version",
        }
        if (
            request.query_string
            or not isinstance(payload, dict)
            or set(payload) != required_fields
        ):
            raise ValueError("invalid_lifecycle_payload")
        normalized_key_id = str(uuid.UUID(key_id))
        organization_id = str(uuid.UUID(payload["organization_id"]))
        project_id = str(uuid.UUID(payload["project_id"]))
        environment_id = str(uuid.UUID(payload["environment_id"]))
        tenant_id = payload["tenant_id"]
        source_version = payload["source_version"]
        if (
            not isinstance(tenant_id, str)
            or not TENANT_ID_PATTERN.fullmatch(tenant_id)
            or isinstance(source_version, bool)
            or not isinstance(source_version, int)
            or source_version < 1
            or source_version > 2_147_483_647
        ):
            raise ValueError("invalid_lifecycle_payload")
    except (KeyError, TypeError, ValueError, json.JSONDecodeError):
        return jsonify({
            "error": "invalid_lifecycle_payload",
            "message": "The key lifecycle payload is invalid.",
        }), 400

    expected_tenant_id = developer_scope_tenant_id(
        organization_id, project_id, environment_id
    )
    if tenant_id != expected_tenant_id:
        return jsonify({
            "error": "invalid_tenant_scope",
            "message": "Tenant scope does not match project/environment binding.",
        }), 400

    try:
        consume_service_jwt_replay(service_jwt_claims)
    except ServiceAuthError as error:
        return jsonify({"error": error.code, "message": error.message}), error.status_code

    canonical_request = json.dumps(
        {
            "operation": operation,
            "key_id": normalized_key_id,
            "organization_id": organization_id,
            "project_id": project_id,
            "environment_id": environment_id,
            "tenant_id": tenant_id,
            "source_version": source_version,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    request_hash = hashlib.sha256(canonical_request.encode("utf-8")).hexdigest()
    service_subject = (
        service_jwt_claims.get("sub")
        if service_jwt_claims is not None
        else SERVICE_JWT_SUBJECT
    )
    _retain_request_tenant_scope(tenant_id)
    now = datetime.now(timezone.utc)
    session = _open_session(read_only=False)
    try:
        from models import ApiKeyLifecycleIdempotencyRecord, ApiKeyRecord

        session.query(ApiKeyLifecycleIdempotencyRecord).filter(
            ApiKeyLifecycleIdempotencyRecord.expires_at <= now
        ).delete(synchronize_session=False)
        session.commit()
        record = (
            session.query(ApiKeyRecord)
            .filter_by(id=normalized_key_id)
            .with_for_update()
            .first()
        )
        if record is None:
            return jsonify({"error": "key_not_found", "message": "API key was not found."}), 404

        metadata = record.api_metadata or {}
        if (
            record.tenant_id != tenant_id
            or metadata.get("source") != "developer-platform"
            or metadata.get("organization_id") != organization_id
            or metadata.get("project_id") != project_id
            or metadata.get("environment_id") != environment_id
        ):
            return jsonify({
                "error": "tenant_mismatch",
                "message": "Key identity is not bound to the supplied tenant scope.",
            }), 409

        prior_request = (
            session.query(ApiKeyLifecycleIdempotencyRecord)
            .filter_by(
                service_subject=service_subject,
                operation=operation,
                key_id=normalized_key_id,
                idempotency_key=idempotency_key,
            )
            .first()
        )
        if prior_request is not None:
            if prior_request.request_hash != request_hash:
                return jsonify({
                    "error": "idempotency_key_reused",
                    "message": "Idempotency-Key was already used for a different request.",
                }), 409
            return jsonify(prior_request.response), 200

        if source_version <= record.source_version:
            return jsonify({
                "error": "stale_source_version",
                "message": "The key lifecycle source version must be newer.",
                "source_version": record.source_version,
            }), 409

        source_status = metadata.get("source_status")
        is_terminal = source_status in {"REVOKED", "COMPROMISED", "EXPIRED"} or record.revoked_at is not None
        if operation == "suspend" and is_terminal:
            return jsonify({
                "error": "terminal_key_state",
                "message": "A terminal API key cannot be suspended or reactivated.",
            }), 409

        previous_status = source_status or ("ACTIVE" if record.active else "INACTIVE")
        record.active = False
        record.source_version = source_version
        if operation == "revoke":
            record.revoked_at = record.revoked_at or now
            metadata["source_status"] = "REVOKED"
            result_status = "revoked"
        else:
            metadata["source_status"] = "SUSPENDED"
            result_status = "suspended"
        record.api_metadata = {
            **metadata,
            "source": "developer-platform",
            "organization_id": organization_id,
            "project_id": project_id,
            "environment_id": environment_id,
            "source_version": source_version,
        }
        response_body = {
            "status": result_status,
            "key_id": normalized_key_id,
            "source_version": source_version,
            "active": False,
        }
        idempotency_record_id = str(uuid.uuid4())
        session.add(ApiKeyLifecycleIdempotencyRecord(
            id=idempotency_record_id,
            service_subject=service_subject,
            operation=operation,
            key_id=normalized_key_id,
            idempotency_key=idempotency_key,
            request_hash=request_hash,
            response=response_body,
            created_at=now,
            expires_at=now + timedelta(hours=24),
        ))
        persist_audit_event(session, ActionAuditRecord(
            tenant_id=tenant_id,
            actor=service_subject,
            actor_type="service",
            actor_id=service_subject,
            actor_authentication_method="service_jwt" if service_jwt_claims else "hmac",
            action=f"api_key.{operation}",
            category="security",
            resource_type="api_key",
            resource_id=normalized_key_id,
            outcome="success",
            details={
                "previous_status": previous_status,
                "status": result_status.upper(),
                "source_version": source_version,
                "idempotency_key_sha256": hashlib.sha256(
                    idempotency_key.encode("ascii")
                ).hexdigest(),
            },
            idempotency_key=f"api-key-lifecycle:{idempotency_record_id}",
        ))
        session.commit()
        return jsonify(response_body), 200
    except Exception:
        session.rollback()
        logger.exception(
            "Developer API-key %s operation failed for key id %s",
            operation,
            normalized_key_id,
        )
        return jsonify({
            "error": "key_lifecycle_failed",
            "message": "The key lifecycle operation could not be completed.",
        }), 503
    finally:
        session.close()


@app.post("/internal/v1/keys/<key_id>/revoke")
def revoke_developer_api_key(key_id: str):
    """Terminally revoke a Developer Platform API key."""
    return _apply_developer_api_key_lifecycle(key_id, "revoke")


@app.post("/internal/v1/keys/<key_id>/suspend")
def suspend_developer_api_key(key_id: str):
    """Temporarily suspend a Developer Platform API key."""
    return _apply_developer_api_key_lifecycle(key_id, "suspend")


@app.after_request
def _inject_security_headers(response: Response) -> Response:
    """Inject robust security and CORS headers into all API responses."""
    allowed_origins = {
        origin.strip()
        for origin in os.getenv(
            "PESAGUARD_CORS_ALLOWED_ORIGINS", DEFAULT_CORS_ALLOWED_ORIGINS
        ).split(",")
        if origin.strip() and origin.strip() != "*"
    }
    origin = request.headers.get("Origin")
    if origin:
        vary = response.headers.get("Vary", "")
        if "Origin" not in {item.strip() for item in vary.split(",") if item.strip()}:
            response.headers["Vary"] = f"{vary}, Origin".strip(", ")
    if origin in allowed_origins:
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, PATCH, DELETE, OPTIONS"
        response.headers["Access-Control-Allow-Headers"] = DEFAULT_CORS_ALLOWED_HEADERS
        response.headers["Access-Control-Expose-Headers"] = DEFAULT_CORS_EXPOSED_HEADERS
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if request.path == "/docs":
        response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self' https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline'; connect-src 'self'"
    if request.path.startswith(("/v1/", "/tenant/", "/tenants/", "/providers", "/metrics", "/discrepancies", "/incidents", "/public/status")):
        response.headers["Cache-Control"] = "no-store"
    if _request_is_https():
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


@app.errorhandler(413)
def handle_request_too_large(_error):
    return jsonify({"error": "request_too_large", "message": "Request payload too large."}), 413


@app.errorhandler(400)
def handle_bad_request(_error):
    return jsonify({"error": "bad_request", "message": "Malformed request syntax."}), 400


@app.errorhandler(HTTPException)
def handle_http_exception(error: HTTPException) -> Response:
    return jsonify({
        "error": error.name.lower().replace(" ", "_"),
        "message": error.description,
        "status_code": error.code,
    }), error.code


@app.errorhandler(Exception)
def handle_internal_error(error: Exception) -> Response:
    logger.exception("Unhandled exception in dashboard API: %s", error)
    return jsonify({
        "error": "internal_server_error",
        "message": "An unexpected error occurred. Our engineering team has been notified.",
    }), 500


@app.route("/health", methods=["GET"])
def health():
    payload = build_health_payload()
    payload = sanitize_health_payload(payload)
    status_code = 200 if payload.get("status") == "ok" else 503
    return jsonify(payload), status_code


@app.route("/live", methods=["GET"])
def liveness():
    return jsonify({"status": "ok"}), 200, {"Cache-Control": "no-store"}


@app.route("/ready", methods=["GET"])
def readiness():
    payload = sanitize_health_payload(build_health_payload())
    status_code = 200 if payload.get("status") == "ok" else 503
    return jsonify(payload), status_code, {"Cache-Control": "no-store"}


@app.route("/version", methods=["GET"])
def version():
    return jsonify(VersionService().snapshot()), 200, {"Cache-Control": "no-store"}


@app.route("/v1/settings", methods=["GET"])
@require_auth("read:settings")
def get_settings():
    tenant_id = _current_tenant_id()
    if not tenant_id:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    return jsonify(settings_store.get(tenant_id)), 200


@app.route("/v1/settings", methods=["POST"])
@require_auth("write:settings")
def update_settings():
    """Update settings for the authenticated tenant only."""
    tenant_id = _current_tenant_id()
    if not tenant_id:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    payload, error = _json_object()
    if error:
        return error

    requested_tenant = payload.pop("tenant_id", None)
    if requested_tenant is not None and requested_tenant != tenant_id:
        return jsonify({"error": "tenant_access_denied", "message": "Cannot modify settings for another tenant."}), 403
    unknown_fields = set(payload) - _SETTING_FIELDS
    if unknown_fields:
        return jsonify({"error": "invalid_request", "message": "Unsupported settings field."}), 400
    if "preferred_locale" in payload:
        error = _validate_locale(payload["preferred_locale"])
        if error:
            return error
    if "user_locale_overrides" in payload:
        error = _validate_locale_overrides(payload["user_locale_overrides"])
        if error:
            return error

    if "preferred_locale" in payload:
        payload["preferred_locale"] = payload["preferred_locale"].strip()
    updated_settings = settings_store.update(tenant_id, payload)
    logger.info("Settings updated successfully for tenant_id=%s", tenant_id)
    return jsonify(updated_settings), 200


@app.route("/openapi.json", methods=["GET"])
def openapi_spec():
    contract_path = Path(__file__).resolve().parents[1] / "docs" / "api" / "openapi.json"
    spec = openapi_spec_service.load(contract_path)
    spec.setdefault("info", {})["title"] = "PesaGuard API and Operations Dashboard"
    spec["x-api-contract-version"] = api_contract_service.metadata()
    spec["x-api-versioning"] = {
        "strategy": "URL major version",
        "versioned_path_patterns": ["/api/v{major}", "/v{major}"],
        "response_header": "X-API-Version",
        "breaking_change_policy": "Introduce a new major version and retain supported prior versions.",
    }
    provider_path_parameters = [
        {
            "name": "provider_id",
            "in": "path",
            "required": True,
            "schema": {"type": "string", "minLength": 1},
        }
    ]
    discrepancy_path_parameters = [
        {
            "name": "discrepancy_id",
            "in": "path",
            "required": True,
            "schema": {"type": "string", "minLength": 1},
        }
    ]
    dashboard_paths = {
        "/public/status": {
            "get": {
                "summary": "Get sanitized public platform status",
                "description": (
                    "Unauthenticated read-only status for the API and its reported "
                    "dependencies. A degraded or failed health check returns HTTP 503 "
                    "with the status payload."
                ),
                "security": [],
                "responses": {
                    "200": {"description": "Covered health checks are operational."},
                    "503": {"description": "A covered health check is degraded or failed."},
                },
            },
        },
        "/tenant/current": {
            "get": {"summary": "Get current tenant configuration", "responses": {"200": {"description": "Tenant configuration"}}},
        },
        "/tenant/current/locale": {
            "get": {"summary": "Get effective tenant locale", "responses": {"200": {"description": "Locale configuration"}}},
            "post": {"summary": "Update tenant locale", "responses": {"200": {"description": "Locale updated"}}},
        },
        "/tenant/current/user-locale": {
            "post": {"summary": "Set or clear a user locale override", "responses": {"200": {"description": "User locale updated"}}},
        },
        "/providers": {
            "get": {"summary": "List payment providers", "responses": {"200": {"description": "Provider list"}}},
            "post": {"summary": "Register a payment provider", "responses": {"201": {"description": "Provider registered"}}},
        },
        "/providers/{provider_id}": {
            "parameters": provider_path_parameters,
            "get": {"summary": "Get provider details", "responses": {"200": {"description": "Provider details"}}},
            "patch": {"summary": "Update provider configuration", "responses": {"200": {"description": "Provider updated"}}},
        },
        "/providers/{provider_id}/connection": {
            "parameters": provider_path_parameters,
            "post": {
                "summary": "Report a non-connected provider status",
                "description": "Caller reports cannot assert a verified connection; use a supported live connection test.",
                "responses": {
                    "200": {"description": "Non-connected status updated"},
                    "409": {"description": "A live check is required to report connected"},
                },
            },
        },
        "/providers/{provider_id}/test-connection": {
            "parameters": provider_path_parameters,
            "post": {
                "summary": "Test a supported provider connection",
                "description": "Registers PesaGuard callback URLs through the Daraja C2B API and verifies callback setup for the configured shortcode. This operation supports callback registration and live connectivity validation for Daraja callbacks.",
                "responses": {
                    "200": {"description": "Provider connection test result"},
                    "409": {"description": "A direct test is not implemented for this provider"},
                    "503": {"description": "Provider credentials or test configuration are unavailable"},
                },
            },
        },
        "/providers/{provider_id}/health": {
            "parameters": provider_path_parameters,
            "post": {
                "summary": "Report a non-healthy provider status",
                "description": "Caller reports cannot assert healthy status without a verified health check.",
                "responses": {
                    "200": {"description": "Non-healthy status updated"},
                    "409": {"description": "A live check is required to report healthy"},
                },
            },
        },
        "/discrepancies": {
            "get": {"summary": "List discrepancies with advanced filters", "responses": {"200": {"description": "Paginated list"}}},
        },
        "/discrepancies/{discrepancy_id}/resolve": {
            "parameters": discrepancy_path_parameters,
            "post": {"summary": "Resolve single discrepancy", "responses": {"200": {"description": "Successfully resolved"}}},
        },
        "/discrepancies/bulk-resolve": {
            "post": {"summary": "Bulk resolve discrepancies", "responses": {"200": {"description": "Batch operation completed"}}},
        },
    }
    for path_item in dashboard_paths.values():
        path_item["servers"] = [{"url": "/"}]
    spec.setdefault("paths", {}).update(dashboard_paths)
    openapi_spec_service.validate(spec)
    return jsonify(spec), 200


@app.route("/docs", methods=["GET"])
def docs():
    html = """
    <!doctype html>
    <html lang="en">
      <head>
        <meta charset="utf-8">
        <title>PesaGuard Dashboard API</title>
        <script src="https://cdn.jsdelivr.net/npm/redoc@2.2.0/bundles/redoc.standalone.js"></script>
        <style>
          body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
          .top-bar { background: #0b3d91; color: white; padding: 1rem 2rem; display: flex; justify-content: space-between; align-items: center; }
          .top-bar a { color: #ffd700; text-decoration: none; font-weight: bold; }
        </style>
      </head>
      <body>
        <div class="top-bar">
          <h1>PesaGuard Dashboard API</h1>
          <a href="/openapi.json">OpenAPI Spec (JSON)</a>
        </div>
        <redoc spec-url="/openapi.json"></redoc>
      </body>
    </html>
    """
    return Response(html, mimetype="text/html"), 200


@require_auth("read:metrics")
def _authenticated_metrics():
    if "text/plain" in request.headers.get("Accept", ""):
        return Response(build_metrics_payload(), mimetype="text/plain; version=0.0.4")

    tenant_id = _current_tenant_id()
    session = _open_session()
    try:
        one_minute_ago = datetime.now(timezone.utc) - timedelta(minutes=1)
        transactions_per_minute = session.query(Transaction).filter(Transaction.created_at >= one_minute_ago).count()
        query = session.query(Discrepancy)
        if tenant_id is not None:
            query = query.filter(Discrepancy.tenant_id == tenant_id)
        open_count = query.filter(Discrepancy.resolved.is_(False)).count()
        resolved_count = query.filter(Discrepancy.resolved.is_(True)).count()
        total_count = query.count()
        severity_rows = query.with_entities(Discrepancy.severity, func.count(Discrepancy.id)).group_by(Discrepancy.severity).all()
        status_rows = query.with_entities(Discrepancy.status, func.count(Discrepancy.id)).group_by(Discrepancy.status).all()
        severity_breakdown = Counter({severity or "unknown": count for severity, count in severity_rows})
        status_breakdown = Counter({status or "unknown": count for status, count in status_rows})

        today = datetime.now(timezone.utc).date()
        trend_start = datetime.combine(today - timedelta(days=6), datetime.min.time(), tzinfo=timezone.utc)
        trend_rows_query = session.query(
            func.date(Discrepancy.detected_at), func.count(Discrepancy.id)
        ).filter(Discrepancy.detected_at >= trend_start)
        if tenant_id is not None:
            trend_rows_query = trend_rows_query.filter(Discrepancy.tenant_id == tenant_id)
        trend_rows = {str(day): count for day, count in trend_rows_query.group_by(func.date(Discrepancy.detected_at)).all()}
        trend_series = [trend_rows.get((today - timedelta(days=offset)).isoformat(), 0) for offset in range(6, -1, -1)]

        return jsonify({
            "transactions_per_minute": transactions_per_minute,
            "reconciliation_latency_p50": None,
            "reconciliation_latency_p95": None,
            "discrepancy_rate": round(open_count / max(total_count, 1), 3),
            "open_count": open_count,
            "resolved_count": resolved_count,
            "severity_breakdown": dict(severity_breakdown),
            "status_breakdown": dict(status_breakdown),
            "trend_series": trend_series,
        }), 200
    finally:
        session.close()


@app.route("/metrics", methods=["GET"])
def metrics():
    if prometheus_token_matches(request):
        return Response(build_metrics_payload(), mimetype="text/plain; version=0.0.4")
    return _authenticated_metrics()


def _import_permission_response():
    user = get_current_user()
    try:
        if user and (
            AuthRBAC.check_permission(user, "manage:imports")
            or AuthRBAC.check_permission(user, "write:transactions")
        ):
            return None
    except AuthenticationUnavailable:
        return jsonify({
            "error": "authorization_unavailable",
            "message": "Authorization state is temporarily unavailable.",
        }), 503
    logger.warning(
        "authorization.denied user=%s permission=manage:imports|write:transactions",
        getattr(user, "user_id", "unknown"),
    )
    return jsonify({"error": "insufficient_scope", "message": "Access denied."}), 403


@app.route("/api/v1/imports/preview", methods=["POST"])
@require_auth()
def preview_import():
    """Preview a bounded sample without storing the file or creating a job."""
    permission_response = _import_permission_response()
    if permission_response is not None:
        return permission_response
    tenant_id = get_current_user().tenant_id
    gate_response = _verification_gate_response(tenant_id)
    if gate_response is not None:
        return gate_response
    uploaded = request.files.get("file")
    source = (request.form.get("source") or "bank").strip().lower()
    if uploaded is None or not uploaded.filename:
        return jsonify({"error": "file_required", "message": "Multipart field 'file' is required."}), 400

    content = uploaded.stream.read(MAX_IMPORT_BYTES + 1)
    if len(content) > MAX_IMPORT_BYTES:
        return jsonify({"error": "request_too_large", "message": "Import file exceeds the configured size limit."}), 413
    try:
        preview = batch_import_service.preview(
            source=source,
            filename=uploaded.filename,
            content=content,
        )
        return jsonify(preview), 200
    except BatchImportError as exc:
        return jsonify({"error": "invalid_import", "message": str(exc)}), 400


@app.route("/api/v1/imports", methods=["POST"])
@require_auth()
def create_import():
    """Store a tenant-scoped import object and create a queued batch job."""
    permission_response = _import_permission_response()
    if permission_response is not None:
        return permission_response
    tenant_id = get_current_user().tenant_id
    gate_response = _verification_gate_response(tenant_id)
    if gate_response is not None:
        return gate_response
    uploaded = request.files.get("file")
    source = request.form.get("source", "bank").strip().lower()
    if uploaded is None or not uploaded.filename:
        return jsonify({"error": "file_required", "message": "Multipart field 'file' is required."}), 400
    content = uploaded.read()
    session = _open_session()
    try:
        job = batch_import_service.submit(
            session,
            tenant_id=tenant_id,
            source=source,
            filename=uploaded.filename,
            content=content,
        )
        return jsonify({
            "import_id": job.id,
            "tenant_id": job.tenant_id,
            "source": job.source,
            "filename": job.filename,
            "status": job.status,
            "records_received": job.records_received,
            "records_valid": job.records_valid,
            "records_failed": job.records_failed,
            "attempts": job.attempts,
        }), 202
    except BatchImportError as exc:
        session.rollback()
        return jsonify({"error": "invalid_import", "message": str(exc)}), 400
    finally:
        session.close()


@app.route("/api/v1/imports/<import_id>", methods=["GET"])
@require_auth()
def get_import(import_id: str):
    """Return tenant-scoped import progress and validation counters."""
    permission_response = _import_permission_response()
    if permission_response is not None:
        return permission_response
    tenant_id = get_current_user().tenant_id
    session = _open_session(read_only=True)
    try:
        job = session.query(ImportJob).filter(
            ImportJob.id == import_id,
            ImportJob.tenant_id == tenant_id,
        ).first()
        if job is None:
            return jsonify({"error": "not_found", "message": "Import job not found."}), 404
        return jsonify({
            "import_id": job.id,
            "tenant_id": job.tenant_id,
            "source": job.source,
            "filename": job.filename,
            "records_received": job.records_received,
            "records_valid": job.records_valid,
            "records_failed": job.records_failed,
            "attempts": job.attempts,
            "started_at": job.started_at.isoformat() if job.started_at else None,
            "completed_at": job.completed_at.isoformat() if job.completed_at else None,
            "lease_expires_at": job.lease_expires_at.isoformat() if job.lease_expires_at else None,
            "status": job.status,
            "errors": job.error_summary or [],
        }), 200
    finally:
        session.close()


@app.route("/api/v1/metrics/merchants", methods=["GET"])
@require_dashboard_approval
@require_auth(required_permission="read:analytics")
def merchant_metrics():
    """Read precomputed merchant metrics without scanning transaction history."""
    tenant_id = get_current_user().tenant_id
    granularity = request.args.get("granularity", "day").strip().lower()
    if granularity not in {"hour", "day", "week"}:
        return jsonify({"error": "invalid_granularity"}), 400
    merchant_id = request.args.get("merchant_id")
    session = _open_session(read_only=True)
    try:
        query = session.query(MerchantMetric).filter(
            MerchantMetric.tenant_id == tenant_id,
            MerchantMetric.granularity == granularity,
        ).order_by(MerchantMetric.bucket_start.desc()).limit(500)
        if merchant_id:
            query = query.filter(MerchantMetric.merchant_id == merchant_id)
        currency = request.args.get("currency")
        if currency:
            from normalization import NormalizationError, normalize_currency

            try:
                query = query.filter(MerchantMetric.currency == normalize_currency(currency))
            except NormalizationError:
                return jsonify({"error": "invalid_currency"}), 400
        rows = query.all()
        return jsonify({"tenant_id": tenant_id, "granularity": granularity, "items": [{
            "merchant_id": row.merchant_id,
            "currency": row.currency,
            "bucket_start": row.bucket_start.isoformat(),
            "transaction_count": row.transaction_count,
            "total_volume": str(row.total_volume),
            "average_transaction": str(row.average_transaction),
            "failed_transactions": row.failed_transactions,
            "reconciled_transactions": row.reconciled_transactions,
            "anomaly_count": row.anomaly_count,
            "failure_rate": row.failed_transactions / row.transaction_count if row.transaction_count else 0.0,
            "reconciliation_rate": row.reconciled_transactions / row.transaction_count if row.transaction_count else 0.0,
            "anomaly_rate": row.anomaly_count / row.transaction_count if row.transaction_count else 0.0,
        } for row in rows]}), 200
    finally:
        session.close()


@app.route("/api/v1/lineage/transactions/<transaction_id>", methods=["GET"])
@require_auth(required_permission="read:analytics")
def transaction_lineage(transaction_id: str):
    """Trace one tenant transaction back to its provider source event."""
    tenant_id = get_current_user().tenant_id
    session = _open_session(read_only=True)
    try:
        rows = session.query(LineageRecord).filter(
            LineageRecord.tenant_id == tenant_id,
            LineageRecord.transaction_id == transaction_id,
        ).order_by(LineageRecord.created_at.asc(), LineageRecord.id.asc()).all()
        return jsonify({"tenant_id": tenant_id, "transaction_id": transaction_id, "items": [{
            "stage": row.stage,
            "event_id": row.event_id,
            "source": row.source,
            "source_event_id": row.source_event_id,
            "upstream_event_id": row.upstream_event_id,
            "ingestion_time": row.ingestion_time.isoformat(),
            "pipeline_version": row.pipeline_version,
            "transformation_version": row.transformation_version,
            "job_id": row.job_id,
            "correlation_id": row.correlation_id,
        } for row in rows]}), 200
    finally:
        session.close()


@app.route("/api/v1/catalog/datasets", methods=["GET"])
@require_auth(required_permission="read:analytics")
def catalog_datasets():
    """List governed data assets and their operational metadata."""
    return jsonify({"version": data_catalog.version, "datasets": [asset.to_dict() for asset in data_catalog.list()]}), 200


@app.route("/api/v1/catalog/datasets/<dataset_name>", methods=["GET"])
@require_auth(required_permission="read:analytics")
def catalog_dataset(dataset_name: str):
    try:
        return jsonify(data_catalog.dataset(dataset_name).to_dict()), 200
    except CatalogError:
        return jsonify({"error": "not_found", "message": "Dataset is not registered."}), 404


def _resolve_operations_tenant_id() -> Optional[str]:
    user = get_current_user()
    if user is not None:
        return user.tenant_id
    if not _api_auth_required():
        return request.headers.get("X-Tenant-ID", "").strip() or None
    return None


@app.route("/api/v1/dashboard/setup-status", methods=["GET"])
@require_auth(required_permission="read:analytics")
def dashboard_setup_status():
    """Return persisted, tenant-scoped evidence for the optional setup checklist."""
    current_user = get_current_user()
    tenant_id = current_user.tenant_id if current_user is not None else _resolve_operations_tenant_id()
    if tenant_id is None:
        return jsonify({"error": "tenant_context_required"}), 401

    session = _open_session(read_only=True)
    try:
        providers = session.query(PaymentProvider).filter(
            PaymentProvider.tenant_id == tenant_id,
            or_(
                func.lower(PaymentProvider.name).like("%m-pesa%"),
                func.lower(PaymentProvider.name).like("%mpesa%"),
                func.lower(PaymentProvider.provider_type).like("%mpesa%"),
            ),
        ).all()
        if any(
            provider.status.lower() == "active"
            and provider.connection_status.lower() == "connected"
            and provider.health_status.lower() in {"healthy", "operational"}
            and (provider.health_details or {}).get("callback_status") == "received"
            for provider in providers
        ):
            mpesa_status = "complete"
        elif any(
            provider.status.lower() == "active"
            and provider.connection_status.lower() == "connected"
            and (provider.health_details or {}).get("callback_status") == "registered"
            for provider in providers
        ):
            mpesa_status = "in_progress"
        elif not providers:
            mpesa_status = "not_started"
        elif any(
            provider.status.lower() == "active"
            and (
                provider.connection_status.lower() in {"failed", "disconnected"}
                or provider.health_status.lower() in {"failed", "unhealthy", "degraded"}
            )
            for provider in providers
        ) or all(provider.status.lower() != "active" for provider in providers):
            mpesa_status = "needs_attention"
        else:
            mpesa_status = "in_progress"

        import_rows = session.query(
            ImportJob.status,
            ImportJob.records_received,
            ImportJob.records_valid,
        ).filter(
            ImportJob.tenant_id == tenant_id
        ).all()
        if any(
            status == "completed" and records_received > 0 and records_valid > 0
            for status, records_received, records_valid in import_rows
        ):
            import_setup_status = "complete"
        elif any(status in {"queued", "running"} for status, _, _ in import_rows):
            import_setup_status = "in_progress"
        elif any(status in {"failed", "completed"} for status, _, _ in import_rows):
            import_setup_status = "needs_attention"
        else:
            import_setup_status = "not_started"

        has_reconciliation = session.query(ReconciliationMatch.id).filter(
            ReconciliationMatch.tenant_id == tenant_id,
            ReconciliationMatch.status != "PENDING",
        ).first() is not None
        active_members_query = session.query(
            func.count(func.distinct(OrganizationMembership.user_id))
        ).filter(
            OrganizationMembership.tenant_id == tenant_id,
            OrganizationMembership.active.is_(True),
        )
        if current_user is not None:
            active_members_query = active_members_query.filter(
                OrganizationMembership.user_id != current_user.user_id
            )
        additional_active_members = active_members_query.scalar() or 0
        return jsonify({
            "steps": [
                {"id": "mpesa_connection", "status": mpesa_status},
                {"id": "transaction_import", "status": import_setup_status},
                {"id": "reconciliation_rules", "status": "not_tracked"},
                {"id": "first_reconciliation", "status": "complete" if has_reconciliation else "not_started"},
                {"id": "team_members", "status": "complete" if additional_active_members > 0 else "not_tracked"},
            ]
        }), 200
    finally:
        session.close()


@app.route("/api/v1/auth/onboarding/verification-documents", methods=["GET"])
@require_auth()
def list_verification_documents():
    """List tenant-scoped verification document metadata."""
    current_user = get_current_user()
    tenant_id = getattr(current_user, "tenant_id", None) if current_user else None
    organization_id = (
        getattr(current_user, "organization_id", None) if current_user else None
    )
    if not tenant_id or not organization_id:
        return jsonify({"error": "tenant_context_required"}), 401

    session = _open_session(read_only=True)
    try:
        case = (
            session.query(OrganizationVerificationCase)
            .filter_by(tenant_id=tenant_id, organization_id=organization_id)
            .first()
        )
        if case is None:
            return jsonify({"documents": []}), 200

        checks = (
            session.query(OrganizationVerificationCheck)
            .filter_by(tenant_id=tenant_id, case_id=case.id)
            .all()
        )

        documents = []
        for check in checks:
            if check.check_type.startswith("document:"):
                documents.append(
                    {
                        "id": check.id,
                        "documentType": check.check_type[len("document:") :],
                        "contentType": check.provider or "application/octet-stream",
                        "uploadedAt": check.checked_at.isoformat()
                        if check.checked_at
                        else None,
                        "evidenceReference": check.evidence_reference,
                        "evidenceHash": check.evidence_hash,
                    }
                )

        return jsonify({"documents": documents}), 200
    finally:
        session.close()


@app.route("/api/v1/auth/onboarding/verification-documents", methods=["POST"])
@require_auth()
def upload_verification_document():
    """Upload a verification document with MIME type and size validation."""
    current_user = get_current_user()
    tenant_id = getattr(current_user, "tenant_id", None) if current_user else None
    organization_id = (
        getattr(current_user, "organization_id", None) if current_user else None
    )
    submitted_by = getattr(current_user, "user_id", None) if current_user else None
    if not tenant_id or not organization_id or not submitted_by:
        return jsonify({"error": "tenant_context_required"}), 401

    uploaded = request.files.get("file")
    document_type = (request.form.get("document_type") or "").strip()
    if uploaded is None or not uploaded.filename:
        return jsonify(
            {"error": "file_required", "message": "Multipart field 'file' is required."}
        ), 400
    if not document_type:
        return jsonify(
            {
                "error": "document_type_required",
                "message": "Form field 'document_type' is required.",
            }
        ), 400

    content = uploaded.read()
    if len(content) > MAX_VERIFICATION_DOCUMENT_BYTES:
        return jsonify(
            {"error": "request_too_large", "message": "Document exceeds 5 MB."}
        ), 413

    content_type = (
        (uploaded.content_type or "application/octet-stream").strip().lower()
    )
    if content_type not in ALLOWED_VERIFICATION_DOCUMENT_MIME_TYPES:
        return jsonify(
            {
                "error": "invalid_document_type",
                "message": "Only PDF, JPG, and PNG documents are allowed.",
            }
        ), 415

    file_hash = hashlib.sha256(content).hexdigest()

    tenant_dir = VERIFICATION_DOCUMENT_UPLOAD_DIR / tenant_id
    tenant_dir.mkdir(parents=True, exist_ok=True)

    document_id = f"orgvd_{uuid.uuid4().hex}"
    stored_path = tenant_dir / f"{document_id}_{uploaded.filename}"
    stored_path.write_bytes(content)

    session = _open_session()
    try:
        case = (
            session.query(OrganizationVerificationCase)
            .filter_by(tenant_id=tenant_id, organization_id=organization_id)
            .with_for_update()
            .first()
        )
        if case is None:
            organization = (
                session.query(Organization)
                .filter_by(id=organization_id, tenant_id=tenant_id)
                .first()
            )
            if organization is None:
                return jsonify(
                    {"error": "not_found", "message": "Organization not found."}
                ), 404
            case = create_case(session, organization, submitted_by)

        check_type = f"document:{document_type}"
        check = (
            session.query(OrganizationVerificationCheck)
            .filter_by(
                tenant_id=tenant_id,
                case_id=case.id,
                check_type=check_type,
            )
            .first()
        )

        if check is None:
            check = OrganizationVerificationCheck(
                tenant_id=tenant_id,
                case_id=case.id,
                check_type=check_type,
                status="passed",
                required=True,
                provider=content_type,
                evidence_reference=str(stored_path),
                evidence_hash=file_hash,
                authoritative=False,
                failure_confirmed=False,
                checked_at=datetime.now(timezone.utc),
            )
            session.add(check)
        else:
            check.status = "passed"
            check.provider = content_type
            check.evidence_reference = str(stored_path)
            check.evidence_hash = file_hash
            check.checked_at = datetime.now(timezone.utc)
            check.updated_at = datetime.now(timezone.utc)

        session.commit()

        return jsonify(
            {
                "id": check.id,
                "documentType": document_type,
                "contentType": content_type,
                "uploadedAt": check.checked_at.isoformat(),
                "evidenceReference": check.evidence_reference,
                "evidenceHash": check.evidence_hash,
            }
        ), 201
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


@app.route(
    "/api/v1/auth/onboarding/verification-documents/<document_id>",
    methods=["DELETE"],
)
@require_auth()
def delete_verification_document(document_id: str):
    """Delete a verification document and its check record."""
    current_user = get_current_user()
    tenant_id = getattr(current_user, "tenant_id", None) if current_user else None
    if not tenant_id:
        return jsonify({"error": "tenant_context_required"}), 401

    session = _open_session()
    try:
        check = (
            session.query(OrganizationVerificationCheck)
            .filter_by(id=document_id, tenant_id=tenant_id)
            .first()
        )
        if check is None:
            return jsonify({"error": "not_found", "message": "Document not found."}), 404

        if not check.check_type.startswith("document:"):
            return jsonify(
                {"error": "invalid_request", "message": "Not a document record."}
            ), 400

        try:
            Path(check.evidence_reference).unlink(missing_ok=True)
        except OSError:
            pass

        session.delete(check)
        session.commit()

        return jsonify({"message": "Document deleted."}), 200
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


@app.route("/api/v1/operations/outbox", methods=["GET"])
@require_auth(required_permission="read:analytics")
def operations_outbox():
    """Return tenant-scoped outbox lag, retry, and dead-letter counts."""
    tenant_id = _resolve_operations_tenant_id()
    if tenant_id is None:
        return jsonify({"error": "tenant_context_required"}), 401
    session = _open_session(read_only=True)
    try:
        rows = (
            session.query(AuditOutboxEntry.status, func.count(AuditOutboxEntry.id))
            .filter(AuditOutboxEntry.tenant_id == tenant_id)
            .group_by(AuditOutboxEntry.status)
            .all()
        )
        counts = {status: count for status, count in rows}
        oldest_pending = (
            session.query(func.min(AuditOutboxEntry.created_at))
            .filter(
                AuditOutboxEntry.tenant_id == tenant_id,
                AuditOutboxEntry.status.in_(("pending", "in_progress", "failed")),
            )
            .scalar()
        )
        lag_seconds = max(0, int((datetime.now(timezone.utc) - oldest_pending).total_seconds())) if oldest_pending else 0
        return jsonify({
            "tenant_id": tenant_id,
            "pending": counts.get("pending", 0),
            "in_progress": counts.get("in_progress", 0),
            "failed": counts.get("failed", 0),
            "dead_letter": counts.get("dead_letter", 0),
            "oldest_pending_lag_seconds": lag_seconds,
        }), 200
    finally:
        session.close()


@app.route("/api/v1/operations/scheduled-jobs", methods=["GET"])
@require_auth(required_permission="read:analytics")
def list_scheduled_jobs():
    """List tenant-owned scheduled jobs without exposing task payloads."""
    from models import ScheduledJob, ScheduledJobBackfill, ScheduledJobRun
    from scheduler import Scheduler

    tenant_id = _resolve_operations_tenant_id()
    if tenant_id is None:
        return jsonify({"error": "tenant_context_required"}), 401
    limit, error = _query_int("limit", 50, 1, 100)
    if error:
        return error

    session = _open_session(read_only=True)
    try:
        jobs = (
            session.query(ScheduledJob)
            .filter(ScheduledJob.tenant_id == tenant_id)
            .order_by(ScheduledJob.job_key.asc())
            .limit(limit)
            .all()
        )
        scheduler = Scheduler(session)
        items = []
        for job in jobs:
            latest = (
                session.query(ScheduledJobRun)
                .filter(
                    ScheduledJobRun.tenant_id == tenant_id,
                    ScheduledJobRun.job_id == job.id,
                )
                .order_by(ScheduledJobRun.started_at.desc())
                .first()
            )
            backfill_counts = dict(
                session.query(
                    ScheduledJobBackfill.status,
                    func.count(ScheduledJobBackfill.id),
                )
                .filter(
                    ScheduledJobBackfill.tenant_id == tenant_id,
                    ScheduledJobBackfill.job_id == job.id,
                )
                .group_by(ScheduledJobBackfill.status)
                .all()
            )
            items.append({
                "job_key": job.job_key,
                "task_name": job.task_name,
                "enabled": bool(job.enabled),
                "interval_seconds": job.interval_seconds,
                "timeout_seconds": job.timeout_seconds,
                "max_attempts": job.max_attempts,
                "retry_backoff_seconds": job.retry_backoff_seconds,
                "next_run_at": job.next_run_at.isoformat() if job.next_run_at else None,
                "retry_at": job.retry_at.isoformat() if job.retry_at else None,
                "last_run_at": job.last_run_at.isoformat() if job.last_run_at else None,
                "run_count": job.run_count,
                "failure_count": job.failure_count,
                "latest_run_status": latest.status if latest else None,
                "dependency_job_keys": scheduler.dependencies(tenant_id, job.job_key),
                "backfills": backfill_counts,
            })
        return jsonify({"tenant_id": tenant_id, "items": items, "limit": limit}), 200
    finally:
        session.close()


@app.route("/api/v1/operations/scheduled-jobs/<job_key>/history", methods=["GET"])
@require_auth(required_permission="read:analytics")
def scheduled_job_history(job_key: str):
    """Return bounded, tenant-scoped run and recovery history."""
    from scheduler import Scheduler, SchedulerError

    tenant_id = _resolve_operations_tenant_id()
    if tenant_id is None:
        return jsonify({"error": "tenant_context_required"}), 401
    limit, error = _query_int("limit", 100, 1, 500)
    if error:
        return error
    session = _open_session(read_only=True)
    try:
        scheduler = Scheduler(session)
        try:
            runs = scheduler.run_history(tenant_id, job_key, limit=limit)
        except SchedulerError:
            return jsonify({"error": "invalid_history_limit"}), 400
        return jsonify({
            "tenant_id": tenant_id,
            "job_key": job_key,
            "items": [
                {
                    "run_id": run.id,
                    "scheduled_for": run.scheduled_for.isoformat(),
                    "started_at": run.started_at.isoformat(),
                    "finished_at": run.finished_at.isoformat() if run.finished_at else None,
                    "attempt": run.attempt_number,
                    "trigger_type": run.trigger_type,
                    "backfill_id": run.backfill_id,
                    "status": run.status,
                    "error_type": run.error_type,
                    "resolution_by": run.resolution_by,
                    "resolution_reason": run.resolution_reason,
                    "worker_id": run.worker_id,
                }
                for run in runs
            ],
        }), 200
    finally:
        session.close()


@app.route("/api/v1/operations/scheduled-jobs", methods=["POST"])
@require_auth(required_permission="manage:settings")
def create_scheduled_reconciliation_job():
    """Register a tenant schedule for an explicitly allow-listed task."""
    from scheduler import Scheduler, SchedulerError
    from scheduled_tasks import TASK_HANDLERS

    tenant_id = _resolve_operations_tenant_id()
    if tenant_id is None:
        return jsonify({"error": "tenant_context_required"}), 401
    payload, error = _json_object()
    if error:
        return error
    job_key = payload.get("job_key")
    interval = payload.get("interval_seconds")
    timeout = payload.get("timeout_seconds")
    attempts = payload.get("max_attempts", 3)
    backoff = payload.get("retry_backoff_seconds", 30)
    batch_size = payload.get("batch_size", 100)
    task_name = payload.get("task_name", "reconciliation.pending_transactions")
    dependencies = payload.get("depends_on", [])
    if (
        not isinstance(job_key, str)
        or not job_key.strip()
        or len(job_key) > 255
        or type(interval) is not int
        or type(timeout) is not int
        or type(attempts) is not int
        or type(backoff) is not int
        or type(batch_size) is not int
        or not isinstance(task_name, str)
        or task_name not in TASK_HANDLERS
        or not isinstance(dependencies, list)
        or any(not isinstance(item, str) for item in dependencies)
    ):
        return jsonify({"error": "invalid_request"}), 400
    if not 1 <= batch_size <= 500:
        return jsonify({"error": "invalid_batch_size"}), 400
    first_run_at = None
    if payload.get("first_run_at") is not None:
        first_run_at = _normalize_datetime(payload["first_run_at"])
        if first_run_at is None:
            return jsonify({"error": "invalid_first_run_at"}), 400

    user = get_current_user()
    actor_id = str(getattr(user, "user_id", "local-operator"))
    session = _open_session()
    try:
        if task_name.startswith("reconciliation."):
            verification_status = tenant_verification_status(session, tenant_id)
            if verification_status is not None:
                return jsonify({
                    "error": "organization_verification_required",
                    "message": "Complete organization verification before scheduling live reconciliation.",
                    "verification_status": verification_status,
                }), 403
        scheduler = Scheduler(session)
        job = scheduler.register(
            tenant_id,
            job_key.strip(),
            task_name,
            interval,
            payload={"batch_size": batch_size},
            first_run_at=first_run_at,
            max_attempts=attempts,
            retry_backoff_seconds=backoff,
            timeout_seconds=timeout,
        )
        for dependency in dependencies:
            scheduler.add_dependency(tenant_id, job.job_key, dependency)
        persist_audit_event(session, ActionAuditRecord(
            tenant_id=tenant_id,
            actor=actor_id,
            action="scheduled_job_registered",
            category="operations",
            outcome="success",
            severity="warning",
            resource_type="scheduled_job",
            resource_id=job.id,
            idempotency_key=f"scheduler-register:{tenant_id}:{job.job_key}",
            details={
                "interval_seconds": interval,
                "timeout_seconds": timeout,
                "depends_on": dependencies,
                "batch_size": batch_size,
                "task_name": task_name,
            },
        ))
        session.commit()
        return jsonify({
            "job_key": job.job_key,
            "task_name": job.task_name,
            "enabled": bool(job.enabled),
            "next_run_at": job.next_run_at.isoformat() if job.next_run_at else None,
        }), 201
    except SchedulerError as exc:
        session.rollback()
        return jsonify({"error": "invalid_schedule", "message": str(exc)}), 400
    except Exception:
        session.rollback()
        logger.exception("Failed registering scheduled reconciliation tenant=%s", tenant_id)
        return jsonify({"error": "schedule_registration_failed"}), 503
    finally:
        session.close()


@app.route("/api/v1/operations/scheduled-jobs/<job_key>/backfills", methods=["POST"])
@require_auth(required_permission="manage:settings")
def create_scheduled_job_backfill(job_key: str):
    """Queue an auditable historical reconciliation window."""
    from scheduler import Scheduler, SchedulerError

    tenant_id = _resolve_operations_tenant_id()
    if tenant_id is None:
        return jsonify({"error": "tenant_context_required"}), 401
    payload, error = _json_object()
    if error:
        return error
    start_at = _normalize_datetime(payload.get("start_at"))
    end_at = _normalize_datetime(payload.get("end_at"))
    idempotency_key = payload.get("idempotency_key")
    reason = payload.get("reason")
    if (
        start_at is None
        or end_at is None
        or not isinstance(idempotency_key, str)
        or not isinstance(reason, str)
    ):
        return jsonify({"error": "invalid_backfill_request"}), 400

    user = get_current_user()
    actor_id = str(getattr(user, "user_id", "local-operator"))
    session = _open_session()
    try:
        verification_status = tenant_verification_status(session, tenant_id)
        if verification_status is not None:
            return jsonify({
                "error": "organization_verification_required",
                "message": "Complete organization verification before scheduling a reconciliation backfill.",
                "verification_status": verification_status,
            }), 403
        scheduler = Scheduler(session)
        backfill = scheduler.enqueue_backfill(
            tenant_id,
            job_key,
            start_at,
            end_at,
            idempotency_key=idempotency_key,
            requested_by=actor_id,
            reason=reason,
        )
        persist_audit_event(session, ActionAuditRecord(
            tenant_id=tenant_id,
            actor=actor_id,
            action="scheduled_job_backfill_requested",
            category="operations",
            outcome="success",
            severity="warning",
            resource_type="scheduled_job_backfill",
            resource_id=backfill.id,
            idempotency_key=f"scheduler-backfill:{tenant_id}:{job_key}:{idempotency_key}",
            details={
                "job_key": job_key,
                "start_at": start_at.isoformat(),
                "end_at": end_at.isoformat(),
                "reason": reason,
            },
        ))
        session.commit()
        return jsonify({
            "backfill_id": backfill.id,
            "job_key": backfill.job_key,
            "status": backfill.status,
            "start_at": backfill.start_at.isoformat(),
            "end_at": backfill.end_at.isoformat(),
            "idempotency_key": backfill.idempotency_key,
        }), 202
    except SchedulerError as exc:
        session.rollback()
        return jsonify({"error": "invalid_backfill_request", "message": str(exc)}), 400
    except Exception:
        session.rollback()
        logger.exception(
            "Failed enqueueing scheduled backfill tenant=%s job=%s",
            tenant_id,
            job_key,
        )
        return jsonify({"error": "backfill_enqueue_failed"}), 503
    finally:
        session.close()


@app.route("/api/v1/operations/scheduled-runs/<run_id>/resolve", methods=["POST"])
@require_auth(required_permission="manage:settings")
def resolve_scheduled_run(run_id: str):
    """Audited operator resolution for an interrupted occurrence or backfill."""
    from scheduler import Scheduler, SchedulerError

    tenant_id = _resolve_operations_tenant_id()
    if tenant_id is None:
        return jsonify({"error": "tenant_context_required"}), 401
    payload, error = _json_object()
    if error:
        return error
    resolution = payload.get("resolution")
    reason = payload.get("reason")
    if resolution not in {"retry", "skip"} or not isinstance(reason, str):
        return jsonify({"error": "invalid_resolution"}), 400
    user = get_current_user()
    actor_id = str(getattr(user, "user_id", "local-operator"))
    session = _open_session()
    try:
        persist_audit_event(session, ActionAuditRecord(
            tenant_id=tenant_id,
            actor=actor_id,
            action="scheduled_run_operator_resolution",
            category="operations",
            outcome="success",
            severity="critical",
            resource_type="scheduled_job_run",
            resource_id=run_id,
            idempotency_key=f"scheduler-run-resolution:{tenant_id}:{run_id}",
            details={
                "resolution": resolution,
                "reason": reason,
                "confirm_idempotent_replay": (
                    payload.get("confirm_idempotent_replay") is True
                ),
            },
        ))
        result = Scheduler(session).resolve_interrupted_run(
            tenant_id,
            run_id,
            resolution=resolution,
            operator_id=actor_id,
            reason=reason,
            confirm_idempotent_replay=(
                payload.get("confirm_idempotent_replay") is True
            ),
        )
        return jsonify(result), 200
    except SchedulerError as exc:
        session.rollback()
        return jsonify({"error": "resolution_rejected", "message": str(exc)}), 409
    except Exception:
        session.rollback()
        logger.exception(
            "Failed resolving scheduled run tenant=%s run=%s",
            tenant_id,
            run_id,
        )
        return jsonify({"error": "resolution_failed"}), 503
    finally:
        session.close()


@app.route("/api/v1/operations/dead-letters", methods=["GET"])
@require_auth(required_permission="read:analytics")
def list_dead_letters():
    """Return bounded, tenant-scoped ingestion and delivery failure metadata."""
    tenant_id = _resolve_operations_tenant_id()
    if tenant_id is None:
        return jsonify({"error": "tenant_context_required"}), 401
    try:
        page = int(request.args.get("page", "1"))
        per_page = int(request.args.get("per_page", "20"))
    except ValueError:
        return jsonify({"error": "invalid_pagination"}), 400
    if page < 1 or per_page < 1 or per_page > 100:
        return jsonify({"error": "invalid_pagination"}), 400

    session = _open_session(read_only=True)
    try:
        query = session.query(DeadLetter).filter(DeadLetter.tenant_id == tenant_id)
        total = query.count()
        entries = (
            query.order_by(DeadLetter.created_at.desc(), DeadLetter.id.desc())
            .offset((page - 1) * per_page)
            .limit(per_page)
            .all()
        )
        return jsonify({
            "items": [
                {
                    "id": entry.id,
                    "reason": entry.reason,
                    "status": entry.replay_status,
                    "replay_attempts": entry.attempts or 0,
                    "processed": bool(entry.processed),
                    "has_error_details": bool(entry.error_detail),
                    "created_at": entry.created_at.isoformat() if entry.created_at else None,
                    "replayed_at": entry.replayed_at.isoformat() if entry.replayed_at else None,
                }
                for entry in entries
            ],
            "page": page,
            "per_page": per_page,
            "total": total,
        }), 200
    finally:
        session.close()


@app.route("/api/v1/operations/dead-letters/<dead_letter_id>/replay", methods=["POST"])
@require_auth(required_permission="resolve:discrepancies")
def replay_dead_letter(dead_letter_id: str):
    """Queue one tenant dead-letter entry for bounded, auditable replay."""
    user = get_current_user()
    tenant_id = _resolve_operations_tenant_id()
    if tenant_id is None:
        return jsonify({"error": "tenant_context_required"}), 401
    actor_id = str(getattr(user, "user_id", "operator"))
    payload, error = _json_object()
    if error:
        return error
    replay_reason = payload.get("reason")
    if not isinstance(replay_reason, str) or not replay_reason.strip() or len(replay_reason) > 2000:
        return jsonify({"error": "replay_reason_required"}), 400
    from background_tasks import DEAD_LETTER_REPLAY_LEASE_SECONDS

    session = _open_session()
    try:
        entry = session.query(DeadLetter).filter(
            DeadLetter.id == dead_letter_id,
            DeadLetter.tenant_id == tenant_id,
        ).with_for_update().first()
        if entry is None:
            return jsonify({"error": "not_found", "message": "Dead-letter entry not found."}), 404
        if entry.replay_status == "replaying":
            replay_started_at = entry.replayed_at
            if replay_started_at is not None and replay_started_at.tzinfo is None:
                replay_started_at = replay_started_at.replace(tzinfo=timezone.utc)
            stale = (
                replay_started_at is None
                or (datetime.now(timezone.utc) - replay_started_at).total_seconds()
                >= DEAD_LETTER_REPLAY_LEASE_SECONDS
            )
            if not stale:
                return jsonify({
                    "error": "replay_in_progress",
                    "message": "The replay worker still owns this attempt.",
                }), 409
            entry.replay_status = "failed"
            entry.error_detail = (
                "replay lease expired; operator review required before retry"
            )
        if (entry.attempts or 0) >= 3 or entry.replay_status == "queued":
            return jsonify({"error": "replay_limit", "message": "Dead-letter replay is already queued or has reached its limit."}), 409
        entry.processed = False
        entry.processed_at = None
        entry.attempts = (entry.attempts or 0) + 1
        entry.replay_status = "queued"
        entry.replayed_by = actor_id
        entry.replayed_at = datetime.now(timezone.utc)
        entry.replay_reason = replay_reason.strip()
        persist_audit_event(session, ActionAuditRecord(
            tenant_id=tenant_id,
            actor=actor_id,
            action="dead_letter_replayed",
            category="operations",
            outcome="success",
            severity="warning",
            resource_type="dead_letter",
            resource_id=entry.id,
            idempotency_key=f"dead-letter-replay:{entry.id}:{entry.attempts}",
            details={"reason": replay_reason.strip(), "attempt": entry.attempts},
        ))
        session.commit()
        try:
            from background_tasks import REDIS_URL, RQ_QUEUE_NAME, replay_dead_letter_job
            import redis
            import rq
            queue = rq.Queue(name=RQ_QUEUE_NAME, connection=redis.from_url(REDIS_URL, socket_connect_timeout=5, socket_timeout=5))
            job = queue.enqueue(replay_dead_letter_job, entry.id, tenant_id, job_timeout=60)
            enqueue_result = {"status": "queued", "job_id": job.id}
            if enqueue_result.get("status") == "failed":
                return jsonify({"id": entry.id, "status": entry.replay_status, "attempts": entry.attempts, "queue": enqueue_result}), 503
        except Exception as exc:
            logger.exception("Dead-letter replay enqueue failed for id=%s", entry.id)
            failed_session = _open_session()
            try:
                failed_entry = failed_session.query(DeadLetter).filter(
                    DeadLetter.id == entry.id,
                    DeadLetter.tenant_id == tenant_id,
                ).first()
                if failed_entry is not None:
                    failed_entry.replay_status = "failed"
                    failed_entry.error_detail = "replay enqueue unavailable"
                    failed_session.commit()
            finally:
                failed_session.close()
            return jsonify({"id": entry.id, "status": "failed", "attempts": entry.attempts, "error": "replay_deferred"}), 503
        return jsonify({"id": entry.id, "status": entry.replay_status, "attempts": entry.attempts}), 200
    finally:
        session.close()


def _normalize_datetime(value: Any) -> Optional[datetime]:
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            try:
                parsed = parsedate_to_datetime(value)
            except (TypeError, ValueError, OverflowError):
                return None
        if parsed.tzinfo is None:
            return parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    return None


def _build_sla_context(item: Discrepancy) -> Dict[str, Any]:
    detected_at = _normalize_datetime(item.detected_at)
    if not detected_at:
        return {"sla_status": "on_track", "sla_remaining_minutes": None}

    elapsed = max(0, int((datetime.now(timezone.utc) - detected_at).total_seconds() // 60))
    remaining = max(SLA_WINDOW_MINUTES - elapsed, 0)

    if item.resolved:
        return {"sla_status": "resolved", "sla_remaining_minutes": 0}
    if remaining <= 10:
        return {"sla_status": "breaching", "sla_remaining_minutes": remaining}
    if remaining <= 20:
        return {"sla_status": "warning", "sla_remaining_minutes": remaining}
    return {"sla_status": "on_track", "sla_remaining_minutes": remaining}


@app.route("/discrepancies", methods=["GET"])
@require_auth("read:discrepancies")
def discrepancies():
    status = request.args.get("status", "").strip()
    requested_tenant = request.args.get("tenant", "").strip()
    severity = request.args.get("severity", "").strip()
    resolved = request.args.get("resolved", "").strip()
    query_text = request.args.get("q", "").strip()
    page, error = _query_int("page", 1, 1, 1000000)
    if error:
        return error
    per_page, error = _query_int("per_page", 10, 1, 100)
    if error:
        return error

    tenant = _current_tenant_id()
    if not tenant:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    if requested_tenant and requested_tenant != tenant:
        return jsonify({"error": "tenant_access_denied", "message": "Forbidden tenant scope."}), 403
    error = _validate_filter("status", status, {"needs_review", "assigned", "resolved", "open", "closed", "pending", "missing_payment", "missing_transaction", "amount_mismatch", "duplicate"})
    if error:
        return error
    error = _validate_filter("severity", severity, {"critical", "warning", "info"})
    if error:
        return error
    error = _validate_filter("resolved", resolved, {"open", "resolved"})
    if error:
        return error
    if len(query_text) > 200:
        return jsonify({"error": "invalid_parameter", "message": "q must be 200 characters or fewer."}), 400

    session = _open_session()
    try:
        rows = session.query(Discrepancy)
        if status:
            rows = rows.filter((Discrepancy.anomaly_type == status) | (Discrepancy.status == status))
        if severity:
            rows = rows.filter(Discrepancy.severity == severity)
        if tenant:
            rows = rows.filter(Discrepancy.tenant_id == tenant)
        if resolved == "open":
            rows = rows.filter(Discrepancy.resolved.is_(False))
        elif resolved == "resolved":
            rows = rows.filter(Discrepancy.resolved.is_(True))
        if query_text:
            like_term = f"%{query_text}%"
            rows = rows.filter(
                (Discrepancy.trans_id.like(like_term)) | (Discrepancy.anomaly_type.like(like_term))
            )

        total = rows.count()
        items = rows.order_by(Discrepancy.detected_at.desc()).offset((page - 1) * per_page).limit(per_page).all()

        return jsonify({
            "page": page,
            "per_page": per_page,
            "total": total,
            "items": [{
                "id": item.id,
                "trans_id": item.trans_id,
                "anomaly_type": item.anomaly_type,
                "status": item.status,
                "severity": item.severity,
                "resolved": item.resolved,
                "tenant_id": item.tenant_id,
                "details": item.details,
                "assignee": item.assignee,
                "notes": item.notes,
                "timeline": item.timeline or [],
                "detected_at": item.detected_at.isoformat() if item.detected_at else None,
                **_build_sla_context(item),
            } for item in items],
        }), 200
    finally:
        session.close()


def _tenant_route_allowed(tenant_id: str) -> bool:
    current_tenant = _current_tenant_id()
    user = get_current_user()
    return bool(
        TENANT_ID_PATTERN.fullmatch(tenant_id or "")
        and current_tenant
        and (tenant_id == current_tenant or (user and AuthRBAC.check_permission(user, "manage:all_tenants")))
    )


@app.route("/tenants/<tenant_id>/settings", methods=["GET"])
@require_auth("read:settings")
def get_tenant_settings(tenant_id: str):
    if not _tenant_route_allowed(tenant_id):
        return jsonify({"error": "tenant_access_denied", "message": "Cross-tenant settings access prohibited."}), 403
    return jsonify(settings_store.get(tenant_id)), 200


@app.route("/tenants/<tenant_id>/settings", methods=["POST"])
@require_auth("write:settings")
def update_tenant_settings(tenant_id: str):
    if not _tenant_route_allowed(tenant_id):
        return jsonify({"error": "tenant_access_denied", "message": "Cross-tenant settings access prohibited."}), 403
    payload, error = _json_object()
    if error:
        return error
    unknown_fields = set(payload) - _SETTING_FIELDS - {"tenant_id"}
    if unknown_fields:
        return jsonify({"error": "invalid_request", "message": "Unsupported settings field."}), 400
    payload.pop("tenant_id", None)
    if "preferred_locale" in payload:
        error = _validate_locale(payload["preferred_locale"])
        if error:
            return error
    if "user_locale_overrides" in payload:
        error = _validate_locale_overrides(payload["user_locale_overrides"])
        if error:
            return error
    if "preferred_locale" in payload:
        payload["preferred_locale"] = payload["preferred_locale"].strip()
    updated = settings_store.update(tenant_id, payload)
    logger.info("Settings modified for tenant_id=%s", tenant_id)
    return jsonify(updated), 200


@app.route("/activity-feed", methods=["GET"])
@require_auth("read:discrepancies")
def activity_feed():
    limit, error = _query_int("limit", 5, 1, 100)
    if error:
        return error
    tenant_id = _current_tenant_id()
    session = _open_session()
    try:
        query = session.query(Discrepancy)
        if tenant_id is not None:
            query = query.filter(Discrepancy.tenant_id == tenant_id)
        discrepancies = query.order_by(Discrepancy.detected_at.desc()).limit(limit).all()
        
        items = []
        for item in discrepancies:
            timeline = item.timeline or []
            if timeline:
                latest = timeline[-1]
                items.append({
                    "id": item.id,
                    "event": latest.get("event", "activity"),
                    "message": latest.get("message", str(item.details or "No details")),
                    "severity": item.severity,
                    "timestamp": latest.get("ts", item.detected_at.isoformat() if item.detected_at else None),
                    "trans_id": item.trans_id,
                })
            else:
                items.append({
                    "id": item.id,
                    "event": "created",
                    "message": str(item.details or "Incident created"),
                    "severity": item.severity,
                    "timestamp": item.detected_at.isoformat() if item.detected_at else None,
                    "trans_id": item.trans_id,
                })
        return jsonify({"items": items}), 200
    finally:
        session.close()


@app.route("/assignment-queue", methods=["GET"])
@require_auth("read:discrepancies")
def assignment_queue():
    tenant_id = _current_tenant_id()
    session = _open_session()
    try:
        query = session.query(Discrepancy).filter(Discrepancy.resolved.is_(False))
        if tenant_id is not None:
            query = query.filter(Discrepancy.tenant_id == tenant_id)
        discrepancies = query.order_by(Discrepancy.detected_at.desc()).all()

        items = []
        for item in discrepancies:
            queue_status = "assigned" if item.assignee else "needs_assignment"
            items.append({
                "id": item.id,
                "trans_id": item.trans_id,
                "severity": item.severity,
                "assignee": item.assignee or "Unassigned",
                "queue_status": queue_status,
                "anomaly_type": item.anomaly_type,
                "detected_at": item.detected_at.isoformat() if item.detected_at else None,
            })
        return jsonify({"items": items}), 200
    finally:
        session.close()


@app.route("/discrepancies/<discrepancy_id>/resolve", methods=["POST"])
@require_auth("write:discrepancies")
def resolve_discrepancy(discrepancy_id: str):
    tenant_id = _current_tenant_id()
    session = SessionLocal()
    try:
        discrepancy = _tenant_scoped_get(session, Discrepancy, discrepancy_id, tenant_id)
        if not discrepancy:
            return jsonify({"error": "not_found", "message": "Discrepancy record not found."}), 404

        payload, error = _json_object()
        if error:
            return error
        error = _validate_fields(payload, {"note": (str, False)})
        if error:
            return error
        current_user = get_current_user()
        actor = getattr(current_user, "user_id", None) or getattr(current_user, "username", None) or "system"
        discrepancy.resolved = True
        discrepancy.resolved_at = datetime.now(timezone.utc)
        discrepancy.resolution_note = payload.get("note", discrepancy.resolution_note)

        persist_audit_event(session, ActionAuditRecord(
            tenant_id=discrepancy.tenant_id or "default",
            actor=actor,
            action="resolve_discrepancy",
            details={"discrepancy_id": discrepancy.id, "note": payload.get("note", "")},
        ))
        session.commit()
        logger.info("Discrepancy resolved successfully: id=%s", discrepancy_id)
        return jsonify({"status": "resolved", "id": discrepancy.id}), 200
    finally:
        session.close()


@app.route("/discrepancies/bulk-resolve", methods=["POST"])
@require_auth("bulk:operations")
def bulk_resolve_discrepancies():
    tenant_id = _current_tenant_id()
    session = SessionLocal()
    try:
        payload, error = _json_object()
        if error:
            return error
        error = _validate_fields(payload, {"ids": (list, True), "note": (str, False)})
        if error:
            return error
        ids = payload.get("ids", [])
        note = payload.get("note", "Bulk resolved")

        updated = 0
        skipped_ids = []
        for discrepancy_id in ids:
            discrepancy = _tenant_scoped_get(session, Discrepancy, discrepancy_id, tenant_id)
            if not discrepancy:
                skipped_ids.append(discrepancy_id)
                continue
            discrepancy.resolved = True
            discrepancy.resolved_at = datetime.now(timezone.utc)
            discrepancy.resolution_note = note
            discrepancy.timeline = discrepancy.timeline or []
            discrepancy.timeline.append({
                "ts": datetime.now(timezone.utc).isoformat(),
                "event": "bulk_resolved",
                "message": note,
            })
            updated += 1

        session.commit()
        logger.info("Bulk resolved %s discrepancies successfully", updated)
        return jsonify({"status": "resolved", "updated": updated, "skipped_ids": skipped_ids}), 200
    finally:
        session.close()


@app.route("/discrepancies/<discrepancy_id>/notes", methods=["POST"])
@require_auth("write:discrepancies")
def save_notes(discrepancy_id: str):
    tenant_id = _current_tenant_id()
    session = SessionLocal()
    try:
        discrepancy = _tenant_scoped_get(session, Discrepancy, discrepancy_id, tenant_id)
        if not discrepancy:
            return jsonify({"error": "not_found", "message": "Discrepancy record not found."}), 404

        payload, error = _json_object()
        if error:
            return error
        error = _validate_fields(payload, {"note": (str, True)})
        if error:
            return error
        note = payload.get("note", "").strip()
        if note:
            discrepancy.notes = (discrepancy.notes + f"\n- {note}") if discrepancy.notes else f"- {note}"
            discrepancy.timeline = discrepancy.timeline or []
            discrepancy.timeline.append({
                "ts": datetime.now(timezone.utc).isoformat(),
                "event": "note_added",
                "message": note,
            })
            session.commit()

        return jsonify({"status": "saved", "notes": discrepancy.notes or ""}), 200
    finally:
        session.close()


@app.route("/discrepancies/<discrepancy_id>/assign", methods=["POST"])
@require_auth("write:discrepancies")
def assign_discrepancy(discrepancy_id: str):
    tenant_id = _current_tenant_id()
    session = SessionLocal()
    try:
        discrepancy = _tenant_scoped_get(session, Discrepancy, discrepancy_id, tenant_id)
        if not discrepancy:
            return jsonify({"error": "not_found", "message": "Discrepancy record not found."}), 404

        payload, error = _json_object()
        if error:
            return error
        error = _validate_fields(payload, {"assignee": (str, True)})
        if error:
            return error
        assignee = payload.get("assignee", "").strip()
        discrepancy.assignee = assignee
        discrepancy.timeline = discrepancy.timeline or []
        discrepancy.timeline.append({
            "ts": datetime.now(timezone.utc).isoformat(),
            "event": "assigned",
            "message": f"Assigned to {assignee}" if assignee else "Assignment cleared",
        })
        session.commit()
        return jsonify({"status": "assigned", "assignee": discrepancy.assignee}), 200
    finally:
        session.close()


@app.route("/analytics/sla-metrics", methods=["GET"])
@require_auth("read:discrepancies")
def analytics_sla_metrics():
    tenant_id = _current_tenant_id()
    session = _open_session()
    try:
        query = session.query(Discrepancy).filter(Discrepancy.severity == "critical")
        if tenant_id is not None:
            query = query.filter(Discrepancy.tenant_id == tenant_id)
        discrepancies = query.all()

        on_track = warning = breaching = 0
        for item in discrepancies:
            sla_status = _build_sla_context(item).get("sla_status", "on_track")
            if sla_status == "on_track":
                on_track += 1
            elif sla_status == "warning":
                warning += 1
            elif sla_status == "breaching":
                breaching += 1

        return jsonify({
            "on_track": on_track,
            "warning": warning,
            "breaching": breaching,
            "total": len(discrepancies),
        }), 200
    finally:
        session.close()


@app.route("/analytics/resolution-times", methods=["GET"])
@require_auth("read:discrepancies")
def analytics_resolution_times():
    tenant_id = _current_tenant_id()
    session = _open_session()
    try:
        query = session.query(Discrepancy).filter(
            Discrepancy.resolved.is_(True),
            Discrepancy.resolved_at.isnot(None),
            Discrepancy.detected_at.isnot(None),
        )
        if tenant_id is not None:
            query = query.filter(Discrepancy.tenant_id == tenant_id)
        resolved_items = query.all()

        if not resolved_items:
            return jsonify({"average_resolution_time": 0, "median_resolution_time": 0, "p95_resolution_time": 0}), 200

        resolution_times = []
        for item in resolved_items:
            detected = _normalize_datetime(item.detected_at)
            resolved = _normalize_datetime(item.resolved_at)
            if detected and resolved:
                resolution_times.append(max(0, int((resolved - detected).total_seconds() // 60)))

        if not resolution_times:
            return jsonify({"average_resolution_time": 0, "median_resolution_time": 0, "p95_resolution_time": 0}), 200

        resolution_times.sort()
        average = sum(resolution_times) // len(resolution_times)
        median = resolution_times[len(resolution_times) // 2]
        p95_index = max(0, int(len(resolution_times) * 0.95) - 1)
        p95 = resolution_times[p95_index]

        return jsonify({
            "average_resolution_time": average,
            "median_resolution_time": median,
            "p95_resolution_time": p95,
        }), 200
    finally:
        session.close()


@app.route("/analytics/operator-stats", methods=["GET"])
@require_auth("read:discrepancies")
def analytics_operator_stats():
    tenant_id = _current_tenant_id()
    session = _open_session()
    try:
        query = session.query(Discrepancy)
        if tenant_id is not None:
            query = query.filter(Discrepancy.tenant_id == tenant_id)
        discrepancies = query.all()

        operator_data: Dict[str, Dict[str, Any]] = {}
        for item in discrepancies:
            assignee = item.assignee or "Unassigned"
            data = operator_data.setdefault(assignee, {
                "assigned_count": 0, "resolved_count": 0,
                "total_resolution_time": 0, "resolution_samples": 0,
            })
            data["assigned_count"] += 1
            if item.resolved:
                data["resolved_count"] += 1
                detected = _normalize_datetime(item.detected_at)
                resolved = _normalize_datetime(item.resolved_at)
                if detected and resolved:
                    minutes = max(0, int((resolved - detected).total_seconds() // 60))
                    data["total_resolution_time"] += minutes
                    data["resolution_samples"] += 1

        stats = []
        for operator, data in operator_data.items():
            avg_time = data["total_resolution_time"] // data["resolution_samples"] if data["resolution_samples"] else 0
            stats.append({
                "operator": operator,
                "assigned_count": data["assigned_count"],
                "resolved_count": data["resolved_count"],
                "average_resolution_time": avg_time,
            })

        stats.sort(key=lambda x: x["resolved_count"], reverse=True)
        return jsonify(stats), 200
    finally:
        session.close()


@app.route("/discrepancies/export/csv", methods=["GET"])
@require_auth("read:discrepancies")
def export_discrepancies_csv():
    status = request.args.get("status", "").strip()
    severity = request.args.get("severity", "").strip()
    resolved = request.args.get("resolved", "").strip()
    tenant_id = _current_tenant_id()
    if not tenant_id:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    error = _validate_filter("status", status, {"needs_review", "assigned", "resolved", "open", "closed", "pending", "missing_payment", "missing_transaction", "amount_mismatch", "duplicate"})
    if error:
        return error
    error = _validate_filter("severity", severity, {"critical", "warning", "info"})
    if error:
        return error
    error = _validate_filter("resolved", resolved, {"open", "resolved"})
    if error:
        return error

    session = _open_session()
    try:
        rows = session.query(Discrepancy)
        if tenant_id is not None:
            rows = rows.filter(Discrepancy.tenant_id == tenant_id)
        if status:
            rows = rows.filter((Discrepancy.anomaly_type == status) | (Discrepancy.status == status))
        if severity:
            rows = rows.filter(Discrepancy.severity == severity)
        if resolved == "open":
            rows = rows.filter(Discrepancy.resolved.is_(False))
        elif resolved == "resolved":
            rows = rows.filter(Discrepancy.resolved.is_(True))

        items = rows.order_by(Discrepancy.detected_at.desc()).all()

        text_buf = io.StringIO()
        writer = csv.DictWriter(text_buf, fieldnames=[
            "id", "trans_id", "anomaly_type", "severity", "status", "resolved",
            "tenant_id", "assignee", "detected_at", "resolved_at", "notes"
        ])
        writer.writeheader()
        for item in items:
            writer.writerow({
                "id": sanitize_csv_cell(item.id),
                "trans_id": sanitize_csv_cell(item.trans_id),
                "anomaly_type": sanitize_csv_cell(item.anomaly_type),
                "severity": sanitize_csv_cell(item.severity),
                "status": sanitize_csv_cell(item.status),
                "resolved": "Yes" if item.resolved else "No",
                "tenant_id": sanitize_csv_cell(item.tenant_id or "N/A"),
                "assignee": sanitize_csv_cell(item.assignee or "Unassigned"),
                "detected_at": sanitize_csv_cell(item.detected_at.isoformat() if item.detected_at else ""),
                "resolved_at": sanitize_csv_cell(item.resolved_at.isoformat() if item.resolved_at else ""),
                "notes": sanitize_csv_cell(item.notes or ""),
            })

        buffer = io.BytesIO(text_buf.getvalue().encode("utf-8"))
        buffer.seek(0)
        return send_file(
            buffer,
            mimetype="text/csv",
            as_attachment=True,
            download_name=f"pesaguard_incidents_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.csv",
        )
    finally:
        session.close()


@app.route("/analytics/incident-trends", methods=["GET"])
@require_auth("read:discrepancies")
def analytics_incident_trends():
    tenant_id = _current_tenant_id()
    session = _open_session()
    try:
        now = datetime.now(timezone.utc)

        def _scoped(q):
            return q.filter(Discrepancy.tenant_id == tenant_id) if tenant_id is not None else q

        weekly_data = []
        for week_offset in range(3, -1, -1):
            week_start = now - timedelta(days=7 * (week_offset + 1))
            week_end = now - timedelta(days=7 * week_offset)
            count = _scoped(session.query(Discrepancy).filter(
                Discrepancy.detected_at >= week_start,
                Discrepancy.detected_at < week_end,
            )).count()
            resolved = _scoped(session.query(Discrepancy).filter(
                Discrepancy.detected_at >= week_start,
                Discrepancy.detected_at < week_end,
                Discrepancy.resolved.is_(True),
            )).count()
            weekly_data.append({"week": f"W{4-week_offset}", "incidents": count, "resolved": resolved, "open": count - resolved})

        monthly_data = []
        for month_offset in range(11, -1, -1):
            month_start = (now.replace(day=1) - timedelta(days=month_offset * 30)).replace(day=1)
            month_end = (month_start + timedelta(days=32)).replace(day=1)
            count = _scoped(session.query(Discrepancy).filter(
                Discrepancy.detected_at >= month_start,
                Discrepancy.detected_at < month_end,
            )).count()
            resolved = _scoped(session.query(Discrepancy).filter(
                Discrepancy.detected_at >= month_start,
                Discrepancy.detected_at < month_end,
                Discrepancy.resolved.is_(True),
            )).count()
            monthly_data.append({"month": month_start.strftime("%b"), "incidents": count, "resolved": resolved, "open": count - resolved})

        return jsonify({"weekly": weekly_data, "monthly": monthly_data}), 200
    finally:
        session.close()


@app.route("/incidents/auto-escalate", methods=["POST"])
@require_auth("bulk:operations")
def auto_escalate_incidents():
    escalation_minutes, error = _query_int("escalation_minutes", 45, 1, 10080)
    if error:
        return error
    tenant_id = _current_tenant_id()
    session = _open_session()
    try:
        threshold = datetime.now(timezone.utc) - timedelta(minutes=escalation_minutes)
        query = session.query(Discrepancy).filter(
            Discrepancy.severity == "critical",
            Discrepancy.resolved.is_(False),
            Discrepancy.detected_at < threshold,
        )
        if tenant_id is not None:
            query = query.filter(Discrepancy.tenant_id == tenant_id)
        old_critical = query.all()

        escalated = 0
        for incident in old_critical:
            if not incident.assignee:
                incident.assignee = "On-Call Lead"
                incident.timeline = incident.timeline or []
                incident.timeline.append({
                    "ts": datetime.now(timezone.utc).isoformat(),
                    "event": "auto_escalated",
                    "message": f"Auto-escalated after {escalation_minutes} minutes (critical SLA breach)",
                })
                escalated += 1

        session.commit()
        return jsonify({"status": "escalated", "count": escalated, "threshold_minutes": escalation_minutes}), 200
    finally:
        session.close()


@app.route("/incidents/filters/presets", methods=["GET"])
@require_auth("read:discrepancies")
def incident_filter_presets():
    """Return built-in and persisted filter presets for the active tenant."""
    tenant_id = _current_tenant_id()
    if not tenant_id:
        return jsonify({"error": "tenant_context_required", "message": "Tenant context is required."}), 403
    session = _open_session(read_only=True)
    try:
        return jsonify({"presets": _incident_filter_presets(session, tenant_id)}), 200
    finally:
        session.close()


def _default_incident_filter_presets() -> Dict[str, Dict[str, str]]:
    return {
        "critical_open": {"severity": "critical", "resolved": "open"},
        "needs_review": {"status": "needs_review"},
        "all": {},
    }


def _incident_filter_presets(session: Session, tenant_id: str) -> Dict[str, Dict[str, Any]]:
    presets: Dict[str, Dict[str, Any]] = _default_incident_filter_presets()
    rows = (
        session.query(DiscrepancyFilterPreset)
        .filter_by(tenant_id=tenant_id)
        .order_by(DiscrepancyFilterPreset.name.asc())
        .all()
    )
    presets.update({row.name: row.filters for row in rows})
    return presets


@app.route("/incidents/filters/presets", methods=["POST"])
@require_auth("write:discrepancies")
def create_incident_filter_preset():
    """Create or replace a filter preset for the active tenant."""
    payload, error = _json_object()
    if error:
        return error
    error = _validate_fields(payload, {"name": (str, False), "filters": (dict, False)})
    if error:
        return error
    name = str(payload.get("name") or "custom_preset").strip()
    if not name:
        return jsonify({"error": "missing_name", "message": "Preset name is required."}), 400
    if len(name) > 128:
        return jsonify({"error": "invalid_request", "message": "Preset name must be 128 characters or fewer."}), 400
    tenant_id = _current_tenant_id()
    if not tenant_id:
        return jsonify({"error": "tenant_context_required", "message": "Tenant context is required."}), 403

    filters = payload.get("filters") or {}
    user = get_current_user()
    owner_user_id = str(getattr(user, "user_id", "") or "") or None
    session = _open_session(read_only=False)
    try:
        preset = (
            session.query(DiscrepancyFilterPreset)
            .filter_by(tenant_id=tenant_id, name=name)
            .one_or_none()
        )
        if preset is None:
            preset = DiscrepancyFilterPreset(
                id=f"filterpreset_{uuid.uuid4().hex}",
                tenant_id=tenant_id,
                owner_user_id=owner_user_id,
                name=name,
                filters=filters,
            )
            session.add(preset)
        else:
            preset.filters = filters

        session.commit()
        return jsonify({"status": "saved", "presets": _incident_filter_presets(session, tenant_id)}), 201
    finally:
        session.close()


@app.route("/analytics/reconciliation-report", methods=["GET"])
@require_auth("read:discrepancies")
def reconciliation_report():
    days, error = _query_int("days", 7, 1, 3650)
    if error:
        return error
    tenant_id = _current_tenant_id()
    session = _open_session()
    try:
        cutoff = datetime.now(timezone.utc) - timedelta(days=days)
        query = session.query(Discrepancy).filter(Discrepancy.detected_at >= cutoff)
        if tenant_id is not None:
            query = query.filter(Discrepancy.tenant_id == tenant_id)
        all_items = query.all()

        total = len(all_items)
        resolved = sum(1 for item in all_items if item.resolved)
        open_count = total - resolved

        by_severity: Dict[str, int] = {}
        by_status: Dict[str, int] = {}
        for item in all_items:
            by_severity[item.severity or "unknown"] = by_severity.get(item.severity or "unknown", 0) + 1
            by_status[item.status or "unknown"] = by_status.get(item.status or "unknown", 0) + 1

        resolution_times = [
            int((item.resolved_at - item.detected_at).total_seconds() // 60)
            for item in all_items if item.resolved and item.detected_at and item.resolved_at
        ]
        avg_resolution_time = sum(resolution_times) // len(resolution_times) if resolution_times else 0

        return jsonify({
            "report_period_days": days,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "summary": {
                "total_incidents": total,
                "resolved": resolved,
                "open": open_count,
                "resolution_rate": round(resolved / max(total, 1), 3),
                "average_resolution_minutes": avg_resolution_time,
            },
            "by_severity": by_severity,
            "by_status": by_status,
            "critical_count": by_severity.get("critical", 0),
            "sla_compliant_percentage": round((resolved / max(total, 1)) * 100, 1),
        }), 200
    finally:
        session.close()


@app.route("/incidents/bulk-assign", methods=["POST"])
@require_auth("bulk:operations")
def bulk_assign_incidents():
    tenant_id = _current_tenant_id()
    session = _open_session()
    try:
        payload, error = _json_object()
        if error:
            return error
        error = _validate_fields(payload, {"ids": (list, True), "assignee": (str, True), "note": (str, False)})
        if error:
            return error
        ids = payload.get("ids", [])
        assignee = payload.get("assignee", "").strip()
        note = payload.get("note", "Bulk assigned")

        updated = 0
        skipped_ids = []
        for incident_id in ids:
            incident = _tenant_scoped_get(session, Discrepancy, incident_id, tenant_id)
            if not incident:
                skipped_ids.append(incident_id)
                continue
            incident.assignee = assignee
            incident.timeline = incident.timeline or []
            incident.timeline.append({
                "ts": datetime.now(timezone.utc).isoformat(),
                "event": "bulk_assigned",
                "message": f"Bulk assigned to {assignee}: {note}",
            })
            updated += 1

        session.commit()
        return jsonify({"status": "assigned", "updated": updated, "skipped_ids": skipped_ids}), 200
    finally:
        session.close()


@app.route("/incidents/search", methods=["GET"])
@require_auth("read:discrepancies")
def search_incidents():
    query_text = request.args.get("q", "").strip()
    severity = request.args.get("severity", "").strip()
    assignee = request.args.get("assignee", "").strip()
    page, error = _query_int("page", 1, 1, 1000000)
    if error:
        return error
    per_page, error = _query_int("per_page", 20, 1, 100)
    if error:
        return error
    tenant_id = _current_tenant_id()
    if not tenant_id:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    error = _validate_filter("severity", severity, {"critical", "warning", "info"})
    if error:
        return error
    if len(query_text) > 200 or len(assignee) > 200:
        return jsonify({"error": "invalid_parameter", "message": "Search filters must be 200 characters or fewer."}), 400

    session = _open_session()
    try:
        rows = session.query(Discrepancy)
        if tenant_id is not None:
            rows = rows.filter(Discrepancy.tenant_id == tenant_id)
        if query_text:
            like_term = f"%{query_text}%"
            rows = rows.filter(
                (Discrepancy.trans_id.like(like_term)) |
                (Discrepancy.anomaly_type.like(like_term)) |
                (Discrepancy.notes.like(like_term))
            )
        if severity:
            rows = rows.filter(Discrepancy.severity == severity)
        if assignee:
            rows = rows.filter(Discrepancy.assignee == assignee)

        total = rows.count()
        items = rows.order_by(Discrepancy.detected_at.desc()).offset((page - 1) * per_page).limit(per_page).all()

        return jsonify({
            "query": query_text,
            "page": page,
            "per_page": per_page,
            "total": total,
            "items": [{
                "id": item.id,
                "trans_id": item.trans_id,
                "anomaly_type": item.anomaly_type,
                "severity": item.severity,
                "assignee": item.assignee,
                "detected_at": item.detected_at.isoformat() if item.detected_at else None,
            } for item in items],
        }), 200
    finally:
        session.close()


if __name__ == "__main__":
    logger.info("Starting canonical dashboard API; database schema must be managed by Alembic.")
    port = runtime_config.port
    debug_mode = os.getenv("FLASK_DEBUG", "false").lower() in {"true", "1", "yes"}
    app.run(host=os.getenv("PESAGUARD_BIND_HOST", "127.0.0.1"), port=port, debug=debug_mode)
