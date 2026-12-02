"""Enterprise-grade, highly optimized, production-ready PesaGuard dashboard API service."""

from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import json
import logging
import math
import os
import re
import threading
import time
import uuid
from collections import Counter
from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
from email.utils import parsedate_to_datetime
from functools import wraps
from pathlib import Path
from typing import Any

# Register durable workflow models on the shared SQLAlchemy metadata before migration/test setup.
from pesaguard_backend_pipeline import workflow_models as _workflow_models  # noqa: F401
from action_audit import ActionAuditRecord, AuditOutboxEntry, persist_audit_event
from action_audit import Base as AuditBase
from auth_rbac import (
    TENANT_ID_PATTERN,
    AuthenticationUnavailable,
    AuthRBAC,
    assert_auth_configuration,
    auth_required,
    configure_revocation_store,
    developer_scope_tenant_id,
    dev_auth_bypass_active_for_request,
    dev_auth_bypass_principal,
    get_current_user,
    parse_bearer_token,
    require_auth,
)
from batch_ingestion import (
    MAX_IMPORT_BYTES,
    BatchImportDraftConflictError,
    BatchImportError,
    BatchImportIdempotencyConflictError,
    BatchImportService,
)
from data_catalog import CatalogError, load_catalog
from environment import required_env, runtime_environment
from event_store import EventStore
from expected_ledger import ExpectedLedgerImportService, IdempotencyConflictError
from export_routes import bp as export_bp
from export_routes import sanitize_csv_cell
from flask import Flask, Response, g, has_request_context, jsonify, request, send_file
from health import build_health_payload, sanitize_health_payload
from ingestion import IngestionService
from logging_utils import (
    bind_observability_context,
    clear_observability_context,
    configure_logging,
    get_correlation_id,
    get_observability_context,
    set_correlation_id,
)
from lifecycle import InvalidLifecycleTransition, transition_discrepancy
from metrics import build_metrics_payload, record_security_event
from models import (
    Base,
    DeadLetter,
    Discrepancy,
    DiscrepancyEvent,
    DiscrepancyFilterPreset,
    ImportJob,
    LineageRecord,
    MerchantMetric,
    ReconciliationMatch,
    ReconciliationGroundTruth,
    FraudRiskAssessment,
    MpesaIntegration,
    MpesaServiceConfiguration,
    ReconciliationMatch,
    FraudRiskAssessment,
    MpesaCallbackEndpoint,
    FraudRiskAssessment,
    ProcessedTransaction,
    ReconciliationMatch,
    ReconciliationOutbox,
    TransactionOutbox,
    Organization,
    OrganizationInvitation,
    OrganizationMembership,
    PaymentProvider,
    Transaction,
    UserAccount,
)
from pesaguard_backend_pipeline.communications.mailer import send_mpesa_source_alert_email
from observability import build_traceparent, new_span_id, new_trace_id
from r2_storage import R2StorageError
from otel_tracing import extract_trace_context
from prometheus_auth import prometheus_token_matches
from provider_management_service import ProviderManagementService
from mpesa_configuration import MpesaConfigurationError, MpesaConfigurationService
from mpesa_integration_service import MpesaIntegrationService, SERVICE_CODES
from mpesa_operation_service import MpesaOperationService
from mpesa_operation_webhooks import create_mpesa_operation_webhook_blueprint
from mpesa_stk_service import MpesaStkService
from shared.daraja.auth_client import DarajaAuthClient
from public_contact import create_public_contact_blueprint
from public_contact_admin import create_public_contact_admin_blueprint
from public_contact_webhooks import create_public_contact_webhook_blueprint
from public_sales_support import create_public_sales_support_blueprint
from public_request_tracking import create_public_request_tracking_blueprint
from request_management import create_request_management_blueprint
from public_status import create_public_status_blueprint
from public_status_operations import create_public_status_operations_blueprint
from rate_limiter import ENABLE_REDIS_RATE_LIMITING, RateLimiter
from runtime_config import RuntimeConfig
from security_helpers import get_client_ip, is_allowed_source, is_payload_within_limit
from sqlalchemy import case, func, text
from sqlalchemy.exc import (
    DBAPIError,
    DisconnectionError,
    IntegrityError,
    InterfaceError,
    InvalidRequestError,
    OperationalError,
    SQLAlchemyError,
)
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.sql.elements import TextClause
from sqlalchemy.sql.selectable import SelectBase
from tenant_org_routes import bp as tenant_org_bp
from tenant_settings import TenantSettingsStore
from transaction_routes import create_transaction_blueprint
from werkzeug.exceptions import BadRequest, HTTPException
from workflow_api import create_workflow_blueprint
from pesaguard.infrastructure.database import create_database_engine, create_session_factory

configure_logging()
logger = logging.getLogger("pesaguard.dashboard")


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

# Same-origin communications console: access tokens remain in browser memory,
# and the UI calls the authenticated API on this host without cross-origin setup.
_COMMUNICATIONS_UI_DIR = Path(__file__).resolve().parents[1] / "frontend" / "communications"


@app.get("/communications")
@app.get("/communications/")
def communications_console():
    index_file = _COMMUNICATIONS_UI_DIR / "index.html"
    if not index_file.is_file():
        return jsonify({"error": "communications_console_unavailable"}), 404
    return send_file(index_file, mimetype="text/html")


@app.get("/communications/app.js")
def communications_console_script():
    script_file = _COMMUNICATIONS_UI_DIR / "app.js"
    if not script_file.is_file():
        return jsonify({"error": "communications_console_unavailable"}), 404
    return send_file(script_file, mimetype="application/javascript")
app.register_blueprint(tenant_org_bp)
runtime_config = RuntimeConfig.from_env()
PUBLIC_API_URL = runtime_config.public_api_url
DEFAULT_CORS_ALLOWED_ORIGINS = ",".join((
    PUBLIC_API_URL,
    "https://www.pesaguard.co.ke",
    "https://app.pesaguard.co.ke",
    "https://docs.pesaguard.co.ke",
    "https://status.pesaguard.co.ke",
))
LOCAL_STATUS_ORIGINS = {
    "http://localhost:4174",
    "http://localhost:4175",
    "http://127.0.0.1:4174",
    "http://127.0.0.1:4175",
}
LOCAL_PUBLIC_SITE_ORIGINS = {
    "http://localhost:3002",
    "http://127.0.0.1:3002",
    "http://localhost:3100",
    "http://127.0.0.1:3100",
}
STATUS_SITE_ORIGIN = "https://status.pesaguard.co.ke"
DEFAULT_CORS_ALLOWED_HEADERS = (
    "Authorization, Content-Type, Idempotency-Key, traceparent, "
    "X-Correlation-ID, X-Request-ID"
)
DEFAULT_CORS_EXPOSED_HEADERS = (
    "Retry-After, X-Correlation-ID, X-RateLimit-Limit, "
    "X-RateLimit-Remaining, X-RateLimit-Reset, X-Request-ID"
)


def _cors_allowed_origins() -> set[str]:
    configured = os.getenv("PESAGUARD_CORS_ALLOWED_ORIGINS")
    if configured is not None:
        return {
            origin.strip()
            for origin in configured.split(",")
            if origin.strip() and origin.strip() != "*"
        }

    origins = {origin.strip() for origin in DEFAULT_CORS_ALLOWED_ORIGINS.split(",") if origin.strip()}
    if os.getenv("PESAGUARD_ENVIRONMENT", "").strip().lower() in {"development", "test"}:
        origins.update(LOCAL_STATUS_ORIGINS)
        origins.update(LOCAL_PUBLIC_SITE_ORIGINS)
    return origins


def _cors_origin_allowed(origin: str | None, path: str) -> bool:
    if origin in _cors_allowed_origins():
        return True
    if origin == "https://www.pesaguard.co.ke" and path in {
        "/contact",
        "/public/contact",
        "/sales/enquiries",
        "/sales/demo-requests",
        "/support/tickets",
    }:
        return True
    return origin == "https://status.pesaguard.co.ke" and path.startswith("/public/status")


assert_auth_configuration()
_IMPORT_MULTIPART_OVERHEAD_BYTES = 64 * 1024
app.config["MAX_CONTENT_LENGTH"] = max(
    runtime_config.api_body_limit,
    MAX_IMPORT_BYTES + _IMPORT_MULTIPART_OVERHEAD_BYTES,
)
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
    if _environment in {"prod", "production"} and not ENABLE_REDIS_RATE_LIMITING:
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
    connect_args = kwargs.get("connect_args", {})
    engine = create_database_engine(
        database_url,
        pool_size=kwargs.get("pool_size"),
        max_overflow=kwargs.get("max_overflow"),
        connect_timeout=connect_args.get("connect_timeout"),
        sqlite_pool_mode="isolated",
    )
    try:
        from metrics import instrument_engine_query_timing
        instrument_engine_query_timing(engine)
    except Exception:
        logger.debug("Database query timing instrumentation skipped.", exc_info=True)
    return engine


if DATABASE_URL.startswith("sqlite"):
    primary_engine = _create_engine(DATABASE_URL)
else:
    primary_engine = _create_engine(
        DATABASE_URL,
        pool_pre_ping=True,
        pool_size=_env_int("DB_POOL_SIZE", 10),
        max_overflow=_env_int("DB_MAX_OVERFLOW", 20),
    )

engine = primary_engine

# All workflow reads and writes use the primary database and authenticated tenant scope.
workflow_session_factory = create_session_factory(primary_engine)
app.register_blueprint(create_workflow_blueprint(workflow_session_factory))

# Read-only, tenant-scoped registry evidence lookup (server-to-server only).
from pesaguard_backend_pipeline.registry_datasource_routes import (
    create_registry_datasource_blueprint,
)

app.register_blueprint(create_registry_datasource_blueprint(workflow_session_factory))

if READ_REPLICA_DATABASE_URL and READ_REPLICA_DATABASE_URL.startswith("sqlite"):
    replica_engine = _create_engine(READ_REPLICA_DATABASE_URL)
elif READ_REPLICA_DATABASE_URL:
    replica_engine = _create_engine(
        READ_REPLICA_DATABASE_URL,
        pool_pre_ping=True,
        pool_size=_env_int("DB_POOL_SIZE", 10),
        max_overflow=_env_int("DB_MAX_OVERFLOW", 20),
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


def _resolve_engine(read_only: bool | None = None):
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

    def __call__(self, read_only: bool | None = None, **kwargs):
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
configure_revocation_store(primary_engine, create_session_factory(primary_engine))
provider_management = ProviderManagementService(SessionLocal)
mpesa_configuration = MpesaConfigurationService(SessionLocal)
mpesa_integrations = MpesaIntegrationService(SessionLocal, mpesa_configuration)
transaction_event_store = EventStore(database_url=DATABASE_URL)
batch_import_service = BatchImportService(IngestionService(transaction_event_store))
expected_ledger_import_service = ExpectedLedgerImportService(batch_import_service.storage)
mpesa_stk_service = MpesaStkService(
    SessionLocal,
    mpesa_configuration,
    mpesa_integrations,
    IngestionService(transaction_event_store),
)
mpesa_operation_service = MpesaOperationService(
    SessionLocal,
    mpesa_configuration,
    IngestionService(transaction_event_store),
)


def _send_mpesa_source_alert_if_due(tenant_id: str, provider_id: str, issue: str) -> None:
    now = datetime.now(UTC)
    claim_id = uuid.uuid4().hex
    recipient = ""
    workspace_name = ""
    source_type = "Paybill"
    try:
        with SessionLocal() as session:
            provider = (
                session.query(PaymentProvider)
                .filter_by(id=provider_id, tenant_id=tenant_id, provider_type="mpesa")
                .with_for_update()
                .first()
            )
            if provider is None:
                return
            organization = session.query(Organization).filter_by(tenant_id=tenant_id).first()
            if organization is None or not organization.owner_user_id:
                return
            owner = session.query(UserAccount).filter_by(
                id=organization.owner_user_id,
                tenant_id=tenant_id,
            ).first()
            attributes = dict(owner.attributes or {}) if owner else {}
            recipient = str(owner.email or "").strip().lower() if owner else ""
            if not recipient or not attributes.get("email_verified", False):
                return
            account_configuration = dict(provider.account_configuration or {})
            account_type = str(
                account_configuration.get("account_type")
                or account_configuration.get("shortcode_type")
                or ""
            ).upper()
            source_type = "Buy Goods Till" if account_type in {"BUY_GOODS", "TILL", "BUY_GOODS_TILL"} else "Paybill"
            metadata = dict(provider.provider_metadata or {})
            alert_state = metadata.get("mpesa_source_email_alert")
            if not isinstance(alert_state, dict):
                alert_state = {}
            last_attempt_at = alert_state.get("last_attempt_at")
            if isinstance(last_attempt_at, str):
                try:
                    last_attempt = datetime.fromisoformat(last_attempt_at)
                    if last_attempt.tzinfo is None:
                        last_attempt = last_attempt.replace(tzinfo=UTC)
                    if now - last_attempt < timedelta(hours=6):
                        return
                except ValueError:
                    pass
            alert_state.update({
                "status": "sending",
                "claim_id": claim_id,
                "issue": issue,
                "last_attempt_at": now.isoformat(),
            })
            metadata["mpesa_source_email_alert"] = alert_state
            provider.provider_metadata = metadata
            workspace_name = organization.name
            session.commit()
    except SQLAlchemyError as exc:
        logger.error(
            "M-Pesa source alert claim failed (provider_id=%s, error_type=%s).",
            provider_id,
            type(exc).__name__,
        )
        return

    result = send_mpesa_source_alert_email(
        to=recipient,
        tenant_id=tenant_id,
        event_id=claim_id,
        workspace_name=workspace_name,
        source_type=source_type,
        issue=issue,
        dashboard_url=os.getenv("PESAGUARD_APP_URL", "https://app.pesaguard.co.ke").rstrip("/") + "/workspace",
    )
    try:
        with SessionLocal() as session:
            provider = (
                session.query(PaymentProvider)
                .filter_by(id=provider_id, tenant_id=tenant_id, provider_type="mpesa")
                .with_for_update()
                .first()
            )
            if provider is None:
                return
            metadata = dict(provider.provider_metadata or {})
            alert_state = metadata.get("mpesa_source_email_alert")
            if isinstance(alert_state, dict) and alert_state.get("claim_id") == claim_id:
                alert_state.update({
                    "status": "accepted" if result.ok else "failed",
                    "updated_at": datetime.now(UTC).isoformat(),
                    "error_code": None if result.ok else (result.error_code or "EMAIL_DELIVERY_FAILED"),
                })
                metadata["mpesa_source_email_alert"] = alert_state
                provider.provider_metadata = metadata
                session.commit()
    except SQLAlchemyError as exc:
        logger.error(
            "M-Pesa source alert state update failed (provider_id=%s, error_type=%s).",
            provider_id,
            type(exc).__name__,
        )
    if not result.ok:
        logger.warning(
            "M-Pesa source alert email was not accepted (provider_id=%s, error_code=%s).",
            provider_id,
            result.error_code or "EMAIL_DELIVERY_FAILED",
        )
data_catalog = load_catalog()
from pesaguard_backend_pipeline.communications.operations_routes import (
    create_operations_blueprint,
)
from pesaguard_backend_pipeline.communications.product_routes import (
    create_product_blueprint,
)
from pesaguard_backend_pipeline.communications.routes import create_webhook_blueprint

app.register_blueprint(
    create_webhook_blueprint(
        SessionLocal,
        require_auth_fn=require_auth,
        current_user_fn=get_current_user,
    )
)
app.register_blueprint(
    create_mpesa_operation_webhook_blueprint(mpesa_operation_service)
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
    create_public_status_blueprint(SessionLocal, lambda: build_health_payload())
)
app.register_blueprint(create_public_contact_blueprint(SessionLocal))
app.register_blueprint(create_public_sales_support_blueprint(SessionLocal))
app.register_blueprint(create_public_request_tracking_blueprint(SessionLocal))
app.register_blueprint(create_public_contact_webhook_blueprint(SessionLocal))
app.register_blueprint(
    create_public_contact_admin_blueprint(
        SessionLocal,
        require_auth_fn=require_auth,
        current_user_fn=get_current_user,
    )
)
app.register_blueprint(create_request_management_blueprint(
    SessionLocal,
    require_auth_fn=require_auth,
    current_user_fn=get_current_user,
))
app.register_blueprint(create_public_status_operations_blueprint(SessionLocal))


def _open_session(read_only: bool | None = None):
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


def _current_tenant_id() -> str | None:
    """Retrieve the active tenant ID from the verified security context."""
    user = get_current_user()
    if user:
        return getattr(user, "tenant_id", None)
    if _api_auth_required():
        return None
    return runtime_config.tenant_id


def _current_organization_id() -> str | None:
    """Resolve the organization exclusively from the verified principal."""
    user = get_current_user()
    if user is None:
        return None
    organization_id = getattr(user, "organization_id", None)
    return organization_id.strip() if isinstance(organization_id, str) and organization_id.strip() else None


def _current_mpesa_scope() -> tuple[str, str] | None:
    tenant_id = _current_tenant_id()
    user = get_current_user()
    if not tenant_id or user is None:
        return None

    user_id = getattr(user, "user_id", None)
    if not isinstance(user_id, str) or not user_id.strip():
        return None

    organization_id = _current_organization_id()
    # Scope is security-sensitive and must observe onboarding writes immediately,
    # even when ordinary GET requests are routed to a read replica.
    # Scope is security-sensitive and must observe onboarding writes immediately,
    # even when ordinary GET requests are routed to a read replica.
    with SessionLocal(read_only=False) as session:
        if organization_id:
            organization = session.query(Organization.id).filter_by(
                id=organization_id,
                tenant_id=tenant_id,
            ).first()
        else:
            account = session.query(UserAccount).filter_by(
                id=user_id,
                tenant_id=tenant_id,
            ).first()
            attributes = account.attributes if account is not None else None
            candidate_id = (
                str(attributes.get("organization_id") or "").strip()
                if isinstance(attributes, dict) else ""
            )
            if not candidate_id:
                return None
            organization = session.query(Organization.id).filter_by(
                id=candidate_id,
                tenant_id=tenant_id,
                owner_user_id=user_id,
            ).first()

    if organization is None:
        return None
    return tenant_id, organization[0]


def _onboarding_mpesa_owner_scope(user) -> tuple[str, str] | None:
    roles = getattr(user, "roles", [])
    if (
        user is None
        or getattr(user, "principal_type", "user") != "user"
        or getattr(user, "email_verified", None) is not True
        or getattr(user, "onboarding_completed", None) is not False
        or not isinstance(roles, list)
        or not any(AuthRBAC.normalize_role_name(role) == "org-admin" for role in roles)
    ):
        return None
    user_id = getattr(user, "user_id", None)
    tenant_id = getattr(user, "tenant_id", None)
    if not isinstance(user_id, str) or not user_id.strip() or not tenant_id:
        return None

    token_organization_id = _current_organization_id()
    with SessionLocal(read_only=False) as session:
        account = session.query(UserAccount).filter_by(
            id=user_id,
            tenant_id=tenant_id,
        ).first()
        attributes = account.attributes if account is not None else None
        account_organization_id = (
            str(attributes.get("organization_id") or "").strip()
            if isinstance(attributes, dict) else ""
        )
        if (
            token_organization_id
            and account_organization_id
            and token_organization_id != account_organization_id
        ):
            return None
        organization_id = token_organization_id or account_organization_id
        if not organization_id:
            return None
        organization = session.query(Organization.id).filter_by(
            id=organization_id,
            tenant_id=tenant_id,
            owner_user_id=user_id,
            status="draft",
        ).first()

    return (tenant_id, organization[0]) if organization is not None else None


def require_mpesa_access(required_permission: str):
    """Allow draft-workspace owners to configure M-Pesa without granting tenant-wide access."""
    def decorator(f):
        @wraps(f)
        @require_auth()
        def decorated_function(*args, **kwargs):
            user = get_current_user()
            try:
                permitted = AuthRBAC.check_permission(user, required_permission)
            except AuthenticationUnavailable:
                return jsonify({
                    "error": "authorization_unavailable",
                    "message": "Authorization state is temporarily unavailable.",
                }), 503
            if not permitted:
                owner_scope = _onboarding_mpesa_owner_scope(user)
                if owner_scope is None or owner_scope != _current_mpesa_scope():
                    record_security_event()
                    return jsonify({"error": "insufficient_scope", "message": "Access denied."}), 403
            return f(*args, **kwargs)

        decorated_function.required_permission = required_permission
        return decorated_function

    return decorator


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


def _validate_fields(payload: dict[str, Any], schema: dict[str, tuple[type, bool]]):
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


def _bearer_token(header: str) -> str | None:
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
_PROVIDER_TYPES = {"payment", "mpesa"}
_SUPPORTED_FINANCIAL_SOURCES = (
    {
        "id": "mpesa",
        "name": "M-Pesa",
        "category": "Mobile money",
        "description": "Connect a Safaricom M-Pesa Paybill or Till to receive transaction events.",
        "ingestion_methods": ["provider_events"],
    },
)
_SUPPORTED_FINANCIAL_SERVICES = (
    {
        "id": "mpesa_reconciliation",
        "name": "M-Pesa transaction reconciliation",
        "category": "Reconciliation",
        "description": "Record your workspace's need to reconcile M-Pesa transactions.",
        "availability_status": "limited",
        "capabilities": ["transaction_matching"],
        "required_source_ids": ["mpesa"],
        "limitations": "This step records a setup preference; it does not start reconciliation processing.",
    },
)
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
        "private_key", "secret", "token", "username", "passkey",
        "callback_secret", "callback_signing_secret",
    },
    "api_configuration": {
        "base_url", "endpoint", "host", "port", "timeout", "verify_tls",
        "api_version", "region", "sandbox", "environment", "register_callbacks",
        "callback_url",
    },
    "account_configuration": {
        "account_id", "account_name", "country", "currency", "paybill",
        "shortcode", "till_number", "merchant_id", "shortcode_type",
        "business_identifier_name", "register_callbacks", "account_type",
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


def _public_provider(provider: dict[str, Any]) -> dict[str, Any]:
    result = dict(provider)
    credentials = result.get("credentials")
    if isinstance(credentials, dict):
        configured = bool(credentials.get("isConfigured", credentials.get("configured", bool(credentials))))
        if str(result.get("provider_type") or "").lower() == "mpesa":
            result["credentials"] = credentials
        else:
            result["credentials"] = {"configured": configured}
    webhook = result.get("webhook_configuration")
    if isinstance(webhook, dict) and "isConfigured" not in webhook:
        result["webhook_configuration"] = {"isConfigured": bool(webhook)}
    result.pop("tenant_id", None)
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


def _validate_provider_payload(payload: dict[str, Any], partial: bool = False):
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
    if "status" in payload:
        if not isinstance(payload["status"], str):
            return (jsonify({"error": "invalid_request", "message": "Provider status must be a string."}), 400), None
        normalized_status = payload["status"].strip().lower()
        if normalized_status not in _PROVIDER_STATUSES:
            return (jsonify({"error": "invalid_request", "message": "Unsupported provider status."}), 400), None
        normalized_payload["status"] = normalized_status
    if normalized_payload.get("provider_type") == "mpesa":
        account = normalized_payload.get("account_configuration") or {}
        if account:
            shortcode = str(account.get("shortcode") or account.get("paybill") or account.get("till_number") or "").strip()
            shortcode_type = str(account.get("shortcode_type") or "").strip().lower()
            if not re.fullmatch(r"[0-9]{5,7}", shortcode):
                return (jsonify({"error": "invalid_request", "message": "Enter a valid 5 to 7 digit Paybill or Till number."}), 400), None
            if shortcode_type not in {"paybill", "till"}:
                return (jsonify({"error": "invalid_request", "message": "Choose Paybill or Buy Goods / Till."}), 400), None
            api_configuration = normalized_payload.get("api_configuration") or {}
            if api_configuration.get("register_callbacks") is not True:
                return (jsonify({"error": "invalid_request", "message": "Confirm callback URL registration."}), 400), None
        credentials = normalized_payload.get("credentials") or {}
        if not partial:
            consumer_key = str(credentials.get("consumer_key") or os.getenv("DARAJA_CONSUMER_KEY", "")).strip()
            consumer_secret = str(credentials.get("consumer_secret") or os.getenv("DARAJA_CONSUMER_SECRET", "")).strip()
            passkey = str(credentials.get("passkey") or "").strip()
            if not consumer_key or not consumer_secret or not passkey:
                return (jsonify({
                    "error": "invalid_mpesa_credentials",
                    "message": "Consumer key, consumer secret, and passkey are required.",
                }), 400), None
            normalized_payload["credentials"] = {
                **credentials,
                "consumer_key": consumer_key,
                "consumer_secret": consumer_secret,
                "passkey": passkey,
            }
    return None, normalized_payload


def _valid_nested_mapping(value: Any, depth: int = 0, allowed_keys: set[str] | None = None) -> bool:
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


def _load_tenant_user(user_id: str, tenant_id: str) -> UserAccount | None:
    session = SessionLocal(read_only=False)
    try:
        return session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).first()
    finally:
        session.close()


def _tenant_scoped_get(session, model, record_id: str, tenant_id: str | None):
    """Fetch a database record ensuring absolute tenant isolation (IDOR protection)."""
    if not tenant_id:
        logger.warning("Tenant-scoped lookup rejected without tenant context: record=%s", record_id)
        return None
    return session.query(model).filter(model.id == record_id, model.tenant_id == tenant_id).one_or_none()


def _append_discrepancy_event(
    session,
    discrepancy: Discrepancy,
    *,
    actor: str,
    from_state: str | None,
    to_state: str,
    reason: str,
    details: dict[str, Any] | None = None,
    event_key: str | None = None,
) -> DiscrepancyEvent:
    event = DiscrepancyEvent(
        id=f"disc_evt_{uuid.uuid4().hex}",
        tenant_id=discrepancy.tenant_id,
        discrepancy_id=discrepancy.id,
        event_key=event_key or f"operator:{uuid.uuid4().hex}",
        from_state=from_state,
        to_state=to_state,
        actor=actor,
        reason=reason,
        correlation_id=get_correlation_id() or None,
        details=details or {},
        created_at=datetime.now(UTC),
    )
    session.add(event)
    return event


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
        "providers": [
            _public_provider(provider)
            for provider in provider_management.list(
                tenant_id, organization_id=_current_organization_id()
            )
        ],
        "supported_sources": [dict(source) for source in _SUPPORTED_FINANCIAL_SOURCES],
        "services": [dict(service) for service in _SUPPORTED_FINANCIAL_SERVICES],
    }), 200


@app.route("/api/v1/sources/health", methods=["GET"])
@require_auth("read:providers")
def list_source_health():
    tenant_id = _current_tenant_id()
    if not tenant_id:
        return jsonify({
            "error": "tenant_context_required",
            "message": "Authenticated tenant context is required.",
        }), 403
    raw_page = request.args.get("page", "1")
    raw_per_page = request.args.get("per_page", "25")
    if (
        len(raw_page) > 9
        or not raw_page.isascii()
        or not raw_page.isdecimal()
        or len(raw_per_page) > 3
        or not raw_per_page.isascii()
        or not raw_per_page.isdecimal()
    ):
        return jsonify({
            "error": "invalid_pagination",
            "message": "Page must be positive and per_page must be between 1 and 100.",
        }), 400
    page = int(raw_page)
    per_page = int(raw_per_page)
    if page < 1 or page > 1_000_000 or not 1 <= per_page <= 100:
        return jsonify({
            "error": "invalid_pagination",
            "message": "Page must be positive and per_page must be between 1 and 100.",
        }), 400
    try:
        health = provider_management.list_health_summaries(
            tenant_id,
            organization_id=_current_organization_id(),
            page=page,
            per_page=per_page,
        )
    except SQLAlchemyError:
        logger.exception("Tenant provider health summary query failed")
        return jsonify({
            "error": "source_health_unavailable",
            "message": "Provider health is temporarily unavailable.",
        }), 503
    return jsonify(health), 200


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
    requested_tenant = payload.pop("tenant_id", None)
    if requested_tenant is not None and requested_tenant != tenant_id:
        return jsonify({
            "error": "tenant_access_denied",
            "message": "Workspace access was denied.",
        }), 404
    error, payload = _validate_provider_payload(payload)
    if error:
        return error
    try:
        caller = get_current_user()
        provider = provider_management.register(
            tenant_id,
            payload.get("name"),
            payload.get("provider_type", "payment"),
            actor=getattr(caller, "user_id", "system"),
            request_id=getattr(g, "correlation_id", None),
            credentials=payload.get("credentials"),
            api_configuration=payload.get("api_configuration"),
            account_configuration=payload.get("account_configuration"),
            metadata=payload.get("metadata"),
            supported_currencies=payload.get("supported_currencies"),
            capabilities=payload.get("capabilities"),
            webhook_configuration=payload.get("webhook_configuration"),
            status=payload.get("status"),
            organization_id=_current_organization_id(),
        )
    except ValueError as error:
        logger.info("Provider registration rejected: %s", error)
        return jsonify({"error": "invalid_request", "message": "Invalid provider configuration."}), 400
    except Exception:
        logger.exception("Provider registration failed")
        return jsonify({"error": "provider_operation_failed", "message": "Provider registration failed."}), 500
    return jsonify(_public_provider(provider)), 201


@app.route("/providers/<provider_id>", methods=["GET"])
@require_auth("read:providers")
def get_provider(provider_id: str):
    error = _validate_provider_id(provider_id)
    if error:
        return error
    tenant_id = _current_tenant_id()
    if not tenant_id:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    provider = provider_management.get(
        tenant_id, provider_id, organization_id=_current_organization_id()
    )
    if provider is None:
        return jsonify({"error": "not_found", "message": "Provider not found."}), 404
    return jsonify(_public_provider(provider)), 200


def _validate_mpesa_configuration_payload(payload: dict[str, Any], *, partial: bool):
    allowed = {
        "accountType", "shortcode", "tillNumber", "businessName", "environment",
        "consumerKey", "consumerSecret", "passkey", "callbackSecret", "securityCredential",
        "initiatorName", "callbackUrl", "autoReconciliation", "registerCallbacks", "draft",
    }
    unknown = set(payload) - allowed
    if unknown:
        return None, (jsonify({"error": "invalid_request", "message": "Unsupported M-Pesa configuration field."}), 400)
    account_type = payload.get("accountType")
    if account_type is not None and account_type not in {"PAYBILL", "BUY_GOODS"}:
        return None, (jsonify({"error": "invalid_request", "message": "accountType must be PAYBILL or BUY_GOODS."}), 400)
    environment = payload.get("environment")
    if environment is not None and environment not in {"sandbox", "production"}:
        return None, (jsonify({"error": "invalid_request", "message": "environment must be sandbox or production."}), 400)
    account_type = payload.get("accountType")
    if account_type == "PAYBILL" and "tillNumber" in payload:
        return None, (jsonify({"error": "invalid_request", "message": "tillNumber is not valid for PAYBILL."}), 400)
    if account_type == "BUY_GOODS" and "shortcode" in payload:
        return None, (jsonify({"error": "invalid_request", "message": "shortcode is not valid for BUY_GOODS."}), 400)
    if "registerCallbacks" in payload and not isinstance(payload["registerCallbacks"], bool):
        return None, (jsonify({"error": "invalid_request", "message": "registerCallbacks must be a boolean."}), 400)
    if "draft" in payload and not isinstance(payload["draft"], bool):
        return None, (jsonify({"error": "invalid_request", "message": "draft must be a boolean."}), 400)
    for field in ("accountType", "environment"):
        if not partial and field not in payload:
            return None, (jsonify({"error": "invalid_request", "message": f"{field} is required."}), 400)
    shortcode_field = "shortcode" if payload.get("accountType") == "PAYBILL" else "tillNumber"
    identifier = payload.get(shortcode_field)
    if not partial and not isinstance(payload.get(shortcode_field), str):
        return None, (jsonify({"error": "invalid_request", "message": f"{shortcode_field} is required."}), 400)
    if identifier is not None:
        normalized = str(identifier).strip()
        complete_identifier = re.fullmatch(r"[0-9]{5,7}", normalized)
        draft_identifier = (
            partial
            and payload.get("draft") is True
            and re.fullmatch(r"[0-9]{0,7}", normalized)
        )
        if not complete_identifier and not draft_identifier:
            return None, (jsonify({"error": "invalid_request", "message": "The account identifier must contain 5 to 7 digits."}), 400)
        payload[shortcode_field] = normalized
    for field in ("consumerKey", "consumerSecret", "passkey", "callbackSecret", "securityCredential"):
        if field in payload:
            if not isinstance(payload[field], str) or len(payload[field]) > 4096:
                return None, (jsonify({"error": "invalid_request", "message": f"{field} is invalid."}), 400)
            payload[field] = payload[field].strip()
    if "initiatorName" in payload:
        if not isinstance(payload["initiatorName"], str) or len(payload["initiatorName"]) > 128:
            return None, (jsonify({"error": "invalid_request", "message": "initiatorName is invalid."}), 400)
        payload["initiatorName"] = payload["initiatorName"].strip()
    if "businessName" in payload:
        if not isinstance(payload["businessName"], str) or len(payload["businessName"].strip()) > 128:
            return None, (jsonify({"error": "invalid_request", "message": "businessName is invalid."}), 400)
        payload["businessName"] = payload["businessName"].strip()
    if "callbackUrl" in payload:
        callback_url = payload["callbackUrl"].strip() if isinstance(payload["callbackUrl"], str) else ""
        if callback_url and not callback_url.startswith("https://"):
            return None, (jsonify({"error": "invalid_request", "message": "callbackUrl must use HTTPS."}), 400)
        payload["callbackUrl"] = callback_url
    if "autoReconciliation" in payload and not isinstance(payload["autoReconciliation"], bool):
        return None, (jsonify({"error": "invalid_request", "message": "autoReconciliation must be a boolean."}), 400)
    normalized = {
        "account_type": payload.get("accountType"),
        "shortcode": payload.get("shortcode") if payload.get("accountType") == "PAYBILL" else payload.get("tillNumber"),
        "environment": payload.get("environment"),
        "consumer_key": payload.get("consumerKey"),
        "consumer_secret": payload.get("consumerSecret"),
        "passkey": payload.get("passkey"),
        "callback_secret": payload.get("callbackSecret"),
        "security_credential": payload.get("securityCredential"),
        "callback_url": payload.get("callbackUrl"),
        "initiator_name": payload.get("initiatorName"),
        "business_identifier_name": payload.get("businessName"),
        "auto_reconciliation": payload.get("autoReconciliation"),
        "register_callbacks": payload.get("registerCallbacks", True),
        "draft": payload.get("draft", False),
    }
    if not partial:
        business_name = payload.get("businessName")
        if not isinstance(business_name, str) or not business_name.strip():
            return None, (jsonify({"error": "invalid_request", "message": "businessName is required."}), 400)
        for field in ("consumerKey", "consumerSecret"):
            if not isinstance(payload.get(field), str) or not payload[field]:
                return None, (jsonify({"error": "invalid_request", "message": f"{field} is required."}), 400)
    if not normalized["draft"] and payload.get("registerCallbacks") is not True:
        return None, (jsonify({"error": "invalid_request", "message": "registerCallbacks must be true to register M-Pesa callbacks."}), 400)
    return normalized, None


@app.route("/api/v1/mpesa/configuration", methods=["GET"])
@app.route("/mpesa/configuration", methods=["GET"])
@require_mpesa_access("read:providers")
def get_mpesa_configuration():
    scope = _current_mpesa_scope()
    if not scope:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    tenant_id, organization_id = scope
    account_type = request.args.get("accountType")
    if account_type is not None and account_type not in {"PAYBILL", "BUY_GOODS"}:
        return jsonify({"error": "invalid_request", "message": "accountType must be PAYBILL or BUY_GOODS."}), 400
    environment = request.args.get("environment")
    if environment is not None and environment not in {"sandbox", "production"}:
        return jsonify({"error": "invalid_request", "message": "environment must be sandbox or production."}), 400
    return jsonify(mpesa_configuration.get(
        tenant_id, account_type, environment, organization_id=organization_id
    )), 200


@app.route("/api/v1/mpesa/configuration", methods=["POST", "PUT"])
@app.route("/mpesa/configuration", methods=["POST", "PUT"])
@require_mpesa_access("manage:providers")
def save_mpesa_configuration():
    scope = _current_mpesa_scope()
    if not scope:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    tenant_id, organization_id = scope
    payload, error = _json_object()
    if error:
        return error
    if (
        payload.get("environment") == "sandbox"
        and payload.get("draft") is not True
        and payload.get("accountType") in {"PAYBILL", "BUY_GOODS"}
        and not str(payload.get("consumerKey") or "").strip()
        and not str(payload.get("consumerSecret") or "").strip()
    ):
        existing = (
            mpesa_configuration.get(
                tenant_id,
                payload["accountType"],
                "sandbox",
                organization_id=organization_id,
            )
            if request.method == "PUT"
            else None
        )
        configured = existing.get("credentialsConfigured", {}) if existing else {}
        if not (
            configured.get("consumerKey")
            and configured.get("consumerSecret")
        ):
            environment_credentials = mpesa_configuration._local_sandbox_credentials()
            if environment_credentials:
                payload["consumerKey"] = environment_credentials["consumer_key"]
                payload["consumerSecret"] = environment_credentials["consumer_secret"]
    normalized, error = _validate_mpesa_configuration_payload(payload, partial=request.method == "PUT")
    if error:
        return error
    current_user = get_current_user()
    actor_id = str(getattr(current_user, "user_id", "") or getattr(current_user, "username", "") or "system")
    try:
        if request.method == "PUT":
            existing = mpesa_configuration.get(
                tenant_id, normalized["account_type"], normalized["environment"],
                organization_id=organization_id,
            )
            if not existing.get("isConfigured") and not existing.get("draftSaved") and not normalized["draft"]:
                return jsonify({"error": "not_found", "message": "M-Pesa configuration not found."}), 404
            if not normalized["draft"]:
                for field, credential in (
                    ("consumer_key", "consumerKey"),
                    ("consumer_secret", "consumerSecret"),
                ):
                    if not normalized[field] and not existing.get("credentialsConfigured", {}).get(credential):
                        return jsonify({"error": "invalid_request", "message": f"{credential} is required."}), 400
                if "businessName" in payload and not str(normalized["business_identifier_name"] or "").strip():
                    return jsonify({"error": "invalid_request", "message": "businessName is required."}), 400
                if not normalized["business_identifier_name"] and not str(existing.get("businessName") or "").strip():
                    return jsonify({"error": "invalid_request", "message": "businessName is required."}), 400
            for field in ("account_type", "shortcode", "environment", "business_identifier_name"):
                if normalized[field] is None:
                    normalized[field] = {
                        "account_type": existing.get("accountType"),
                        "shortcode": existing.get("shortcode"),
                        "environment": existing.get("environment"),
                        "business_identifier_name": existing.get("businessName"),
                    }[field]
        result = mpesa_configuration.save(
            tenant_id,
            actor_id,
            normalized,
            draft=bool(normalized["draft"]),
            request_id=get_correlation_id(),
            organization_id=organization_id,
        )
        integration = mpesa_integrations.sync_provider(
            tenant_id,
            result["id"],
            actor_id=actor_id,
            organization_id=organization_id,
        )
    except MpesaConfigurationError as exc:
        return jsonify({"error": exc.code, "message": str(exc)}), exc.status_code
    except Exception as error:
        logger.error("M-Pesa configuration operation failed (error_type=%s).", type(error).__name__)
        return jsonify({"error": "provider_operation_failed", "message": "M-Pesa configuration could not be saved."}), 500
    if integration is not None:
        result["integration"] = integration
    return jsonify(result), (200 if request.method == "PUT" else 201)


@app.route("/api/v1/mpesa/configuration/test", methods=["POST"])
@app.route("/mpesa/configuration/test", methods=["POST"])
@require_mpesa_access("manage:providers")
def test_mpesa_configuration():
    scope = _current_mpesa_scope()
    if not scope:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    tenant_id, organization_id = scope
    payload, error = _json_object()
    if error:
        return error
    if set(payload) - {"environment", "accountType"}:
        return jsonify({"error": "invalid_request", "message": "Unsupported M-Pesa connection-test field."}), 400
    if payload.get("environment") not in {"sandbox", "production"}:
        return jsonify({"error": "invalid_request", "message": "environment is required and must be sandbox or production."}), 400
    account_type = payload.get("accountType")
    if account_type is not None and account_type not in {"PAYBILL", "BUY_GOODS"}:
        return jsonify({"error": "invalid_request", "message": "accountType must be PAYBILL or BUY_GOODS."}), 400
    current_user = get_current_user()
    actor_id = str(getattr(current_user, "user_id", "") or getattr(current_user, "username", "") or "system")
    try:
        result = mpesa_configuration.test_connection(
            tenant_id,
            actor_id,
            request_id=get_correlation_id(),
            environment=payload.get("environment"),
            account_type=account_type,
            organization_id=organization_id,
        )
    except MpesaConfigurationError as exc:
        return jsonify({"error": exc.code, "message": str(exc)}), exc.status_code
    except Exception as error:
        logger.error("M-Pesa connection test failed (error_type=%s).", type(error).__name__)
        return jsonify({"error": "connection_test_failed", "message": "The M-Pesa connection test could not be completed."}), 500
    return jsonify(result), 200


def _mpesa_integration_id(payload: dict[str, Any]) -> str | None:
    value = payload.get("integrationId")
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", value):
        return None
    return value


def _mpesa_use_cases(payload: dict[str, Any]):
    value = payload.get("useCases", [])
    allowed = {
        "online_payments", "checkout", "customer_payments",
        "receive_payments", "collect_payments", "customer_collections",
        "supplier_payouts", "customer_disbursements", "payroll", "bulk_payouts",
        "business_payments", "supplier_settlements", "business_transfers",
        "payment_reversals",
    }
    if (
        not isinstance(value, list)
        or len(value) > 20
        or any(
            not isinstance(item, str)
            or item not in allowed
            for item in value
        )
    ):
        return None
    return sorted(set(value))


def _queue_mpesa_verification(
    tenant_id: str,
    organization_id: str,
    integration_id: str,
    actor_id: str,
    service_code: str = "C2B",
):
    verification_id = mpesa_integrations.start_verification(
        tenant_id,
        integration_id,
        actor_id,
        service_code=service_code,
        organization_id=organization_id,
    )
    from background_tasks import enqueue_mpesa_verification

    queued = enqueue_mpesa_verification(
        tenant_id,
        integration_id,
        verification_id,
    )
    if queued.get("status") != "queued":
        mpesa_integrations.fail_queued_verification(
            tenant_id,
            verification_id,
            "queue_unavailable",
            organization_id=organization_id,
        )
        return None, verification_id
    mpesa_integrations.set_queue_job_id(
        tenant_id,
        organization_id,
        verification_id,
        str(queued["job_id"]),
    )
    return queued, verification_id


@app.route("/api/v1/integrations/mpesa/status", methods=["GET"])
@require_mpesa_access("read:providers")
def get_mpesa_integration_status():
    scope = _current_mpesa_scope()
    if not scope:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    tenant_id, organization_id = scope
    environment = request.args.get("environment")
    account_type = request.args.get("accountType")
    if environment and environment not in {"sandbox", "production"}:
        return jsonify({"error": "invalid_request", "message": "environment must be sandbox or production."}), 400
    if account_type and account_type not in {"PAYBILL", "BUY_GOODS"}:
        return jsonify({"error": "invalid_request", "message": "accountType must be PAYBILL or BUY_GOODS."}), 400
    integration_id = request.args.get("integrationId")
    if integration_id and not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", integration_id):
        return jsonify({"error": "invalid_request", "message": "integrationId is invalid."}), 400
    if integration_id:
        integration = mpesa_integrations.get(
            tenant_id,
            integration_id,
            environment=environment,
            account_type=account_type,
            organization_id=organization_id,
        )
        if integration is None:
            return jsonify({"error": "not_found", "message": "M-Pesa integration not found."}), 404
        return jsonify({"integration": integration}), 200
    integrations = mpesa_integrations.list(tenant_id, organization_id)
    if environment:
        integrations = [item for item in integrations if item["environment"] == environment]
    if account_type:
        integrations = [item for item in integrations if item["accountType"] == account_type]
    return jsonify({"items": integrations}), 200


@app.route("/api/v1/integrations/mpesa/services", methods=["GET"])
@require_auth("read:providers")
def list_mpesa_services():
    scope = _current_mpesa_scope()
    integration_id = request.args.get("integrationId")
    if not scope:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    tenant_id, organization_id = scope
    if not integration_id or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", integration_id):
        return jsonify({"error": "invalid_request", "message": "integrationId is required."}), 400
    integration = mpesa_integrations.get(
        tenant_id, integration_id, organization_id=organization_id
    )
    if integration is None:
        return jsonify({"error": "not_found", "message": "M-Pesa integration not found."}), 404
    return jsonify({"integrationId": integration_id, "items": integration["services"]}), 200


@app.route("/api/v1/integrations/mpesa/services/<service_code>", methods=["GET"])
@require_auth("read:providers")
def get_mpesa_service(service_code: str):
    scope = _current_mpesa_scope()
    integration_id = request.args.get("integrationId")
    if not scope:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    tenant_id, organization_id = scope
    if service_code not in SERVICE_CODES:
        return jsonify({"error": "invalid_request", "message": "Unsupported M-Pesa service."}), 400
    if not integration_id or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", integration_id):
        return jsonify({"error": "invalid_request", "message": "integrationId is required."}), 400
    integration = mpesa_integrations.get(
        tenant_id, integration_id, organization_id=organization_id
    )
    if integration is None:
        return jsonify({"error": "not_found", "message": "M-Pesa integration not found."}), 404
    service = next((item for item in integration["services"] if item["code"] == service_code), None)
    if service is None:
        return jsonify({"error": "not_found", "message": "M-Pesa service not found."}), 404
    return jsonify({"integrationId": integration_id, "service": service}), 200


@app.route("/api/v1/integrations/mpesa/callbacks", methods=["GET"])
@require_auth("read:providers")
def list_mpesa_callbacks():
    scope = _current_mpesa_scope()
    integration_id = request.args.get("integrationId")
    if not scope:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    tenant_id, organization_id = scope
    if not integration_id or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", integration_id):
        return jsonify({"error": "invalid_request", "message": "integrationId is required."}), 400
    integration = mpesa_integrations.get(
        tenant_id, integration_id, organization_id=organization_id
    )
    if integration is None:
        return jsonify({"error": "not_found", "message": "M-Pesa integration not found."}), 404
    callbacks = [
        {"serviceCode": service["code"], **callback}
        for service in integration["services"]
        for callback in service["callbacks"]
    ]
    return jsonify({"integrationId": integration_id, "items": callbacks}), 200


@app.route("/api/v1/integrations/mpesa/verification-history", methods=["GET"])
@require_auth("read:providers")
def get_mpesa_verification_history():
    scope = _current_mpesa_scope()
    integration_id = request.args.get("integrationId")
    if not scope:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    tenant_id, organization_id = scope
    if not integration_id or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", integration_id):
        return jsonify({"error": "invalid_request", "message": "integrationId is required."}), 400
    if mpesa_integrations.get(
        tenant_id, integration_id, organization_id=organization_id
    ) is None:
        return jsonify({"error": "not_found", "message": "M-Pesa integration not found."}), 404
    try:
        limit = int(request.args.get("limit", "50"))
    except ValueError:
        return jsonify({"error": "invalid_request", "message": "limit must be a whole number."}), 400
    if limit < 1 or limit > 100:
        return jsonify({"error": "invalid_request", "message": "limit must be between 1 and 100."}), 400
    return jsonify({
        "integrationId": integration_id,
        "items": mpesa_integrations.verification_history(
            tenant_id, integration_id, limit, organization_id=organization_id
        ),
    }), 200


@app.route("/api/v1/integrations/mpesa/validate", methods=["POST"])
@require_mpesa_access("manage:providers")
def validate_mpesa_integration():
    if not _current_mpesa_scope():
        return jsonify({"error": "tenant_context_required", "message": "Authenticated organization context is required."}), 403
    payload, error = _json_object()
    if error:
        return error
    config_payload = {key: value for key, value in payload.items() if key != "useCases"}
    normalized, validation_error = _validate_mpesa_configuration_payload(config_payload, partial=False)
    if validation_error:
        return validation_error
    use_cases = _mpesa_use_cases(payload)
    if use_cases is None:
        return jsonify({"error": "invalid_request", "message": "Choose valid business use cases."}), 400
    missing: list[str] = []
    if use_cases and "online_payments" in use_cases and not normalized["passkey"]:
        missing.append("passkey")
    if any(case in use_cases for case in {
        "supplier_payouts", "customer_disbursements", "payroll", "bulk_payouts",
        "business_payments", "supplier_settlements", "business_transfers",
    }):
        if not normalized["initiator_name"]:
            missing.append("initiatorName")
        if not normalized["security_credential"]:
            missing.append("securityCredential")
    return jsonify({"valid": not missing, "missingFields": sorted(set(missing))}), 200


@app.route("/api/v1/integrations/mpesa/connect", methods=["POST"])
@require_mpesa_access("manage:providers")
def connect_mpesa_integration():
    payload, error = _json_object()
    if error:
        return error
    config_payload = {
        key: value for key, value in payload.items()
        if key != "useCases"
    }
    config_payload["registerCallbacks"] = True
    config_payload["draft"] = False
    normalized, validation_error = _validate_mpesa_configuration_payload(
        config_payload, partial=True
    )
    if validation_error:
        return validation_error
    use_cases = _mpesa_use_cases(payload)
    if use_cases is None:
        return jsonify({"error": "invalid_request", "message": "Choose valid business use cases."}), 400
    scope = _current_mpesa_scope()
    if not scope:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    tenant_id, organization_id = scope
    current_user = get_current_user()
    actor_id = str(getattr(current_user, "user_id", "") or getattr(current_user, "username", "") or "system")
    try:
        if (
            normalized["account_type"] not in {"PAYBILL", "BUY_GOODS"}
            or normalized["environment"] not in {"sandbox", "production"}
            or not re.fullmatch(r"[0-9]{5,7}", str(normalized["shortcode"] or ""))
            or not str(normalized["business_identifier_name"] or "").strip()
        ):
            return jsonify({"error": "configuration_incomplete", "message": "Complete the M-Pesa account details before connecting."}), 400
        existing = mpesa_configuration.get(
            tenant_id, normalized["account_type"], normalized["environment"],
            organization_id=organization_id,
        )
        if (
            normalized["environment"] == "sandbox"
            and not normalized["consumer_key"]
            and not normalized["consumer_secret"]
            and not (
                existing.get("credentialsConfigured", {}).get("consumerKey")
                and existing.get("credentialsConfigured", {}).get("consumerSecret")
            )
        ):
            environment_credentials = mpesa_configuration._local_sandbox_credentials()
            if environment_credentials:
                normalized["consumer_key"] = environment_credentials["consumer_key"]
                normalized["consumer_secret"] = environment_credentials["consumer_secret"]
        for field, public_field in (
            ("consumer_key", "consumerKey"),
            ("consumer_secret", "consumerSecret"),
        ):
            if not normalized[field] and not existing.get("credentialsConfigured", {}).get(public_field):
                return jsonify({"error": "configuration_incomplete", "message": "Enter the Daraja Consumer Key and Consumer Secret, or configure Sandbox credentials in the local API environment."}), 400
        if "online_payments" in use_cases and not (
            normalized["passkey"]
            or existing.get("credentialsConfigured", {}).get("passkey")
        ):
            return jsonify({"error": "configuration_incomplete", "message": "Enter a Daraja Passkey to set up STK Push."}), 400
        needs_disbursement_credentials = any(use_case in use_cases for use_case in {
            "supplier_payouts",
            "customer_disbursements",
            "payroll",
            "bulk_payouts",
            "business_payments",
            "supplier_settlements",
            "business_transfers",
            "payment_reversals",
        })
        if needs_disbursement_credentials and not (
            normalized["initiator_name"] or existing.get("initiatorName")
        ):
            return jsonify({"error": "configuration_incomplete", "message": "Enter the Daraja initiator name to configure disbursements and reversals."}), 400
        if needs_disbursement_credentials and not (
            normalized["security_credential"]
            or existing.get("credentialsConfigured", {}).get("securityCredential")
        ):
            return jsonify({"error": "configuration_incomplete", "message": "Enter the Safaricom-encrypted security credential to configure disbursements and reversals."}), 400
        saved = mpesa_configuration.save(
            tenant_id,
            actor_id,
            normalized,
            draft=False,
            request_id=get_correlation_id(),
            organization_id=organization_id,
        )
        integration = mpesa_integrations.sync_provider(
            tenant_id,
            saved["id"],
            actor_id=actor_id,
            organization_id=organization_id,
            submitted_profile={"use_cases": use_cases},
        )
        if integration is None:
            return jsonify({"error": "configuration_incomplete", "message": "Complete the M-Pesa account details before connecting."}), 400
        queued, verification_id = _queue_mpesa_verification(
            tenant_id, organization_id, integration["id"], actor_id
        )
        if queued is None:
            return jsonify({
                "error": "verification_queue_unavailable",
                "message": "Your configuration was saved, but its connection check could not be started. Retry the check from Integrations.",
                "integration": mpesa_integrations.get(
                    tenant_id, integration["id"], organization_id=organization_id
                ),
            }), 503
        return jsonify({
            "integration": mpesa_integrations.get(
                tenant_id, integration["id"], organization_id=organization_id
            ),
            "verificationId": verification_id,
            "verificationStatus": "QUEUED",
        }), 202
    except MpesaConfigurationError as exc:
        return jsonify({"error": exc.code, "message": str(exc)}), exc.status_code
    except SQLAlchemyError:
        logger.exception("M-Pesa integration could not be connected (tenant_id=%s).", tenant_id)
        return jsonify({"error": "integration_save_failed", "message": "The M-Pesa integration could not be saved. Try again."}), 503


@app.route("/api/v1/integrations/mpesa/detect", methods=["POST"])
@require_mpesa_access("manage:providers")
def detect_mpesa_integration_services():
    payload, error = _json_object()
    if error:
        return error
    integration_id = _mpesa_integration_id(payload)
    scope = _current_mpesa_scope()
    if not scope:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    tenant_id, organization_id = scope
    if not integration_id:
        return jsonify({"error": "invalid_request", "message": "integrationId is required."}), 400
    session = SessionLocal()
    try:
        integration = session.query(MpesaIntegration).filter_by(
            id=integration_id, tenant_id=tenant_id, organization_id=organization_id
        ).one_or_none()
        if integration is None:
            return jsonify({"error": "not_found", "message": "M-Pesa integration not found."}), 404
        provider_id = integration.provider_id
    finally:
        session.close()
    current_user = get_current_user()
    updated = mpesa_integrations.sync_provider(
        tenant_id,
        provider_id,
        actor_id=str(getattr(current_user, "user_id", "") or "system"),
        organization_id=organization_id,
        increment_credential_version=False,
    )
    return jsonify({"integration": updated}), 200


@app.route("/api/v1/integrations/mpesa/configure", methods=["POST"])
@require_auth("manage:providers")
def configure_mpesa_service():
    payload, error = _json_object()
    if error:
        return error
    scope = _current_mpesa_scope()
    tenant_id = scope[0] if scope else None
    organization_id = scope[1] if scope else None
    integration_id = _mpesa_integration_id(payload)
    service_code = payload.get("serviceCode")
    configuration = payload.get("configuration", {})
    if not scope:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    if not integration_id or service_code not in SERVICE_CODES:
        return jsonify({"error": "invalid_request", "message": "Choose a valid integration and service."}), 400
    if not isinstance(configuration, dict) or len(configuration) > 12:
        return jsonify({"error": "invalid_request", "message": "Service configuration is invalid."}), 400
    allowed_configuration = {
        "STK_PUSH": {"transactionType", "accountReference"},
        "B2C": {"commandId"},
        "B2B": {"commandId", "accountReference"},
        "REVERSAL": {"commandId"},
        "C2B": set(),
    }[service_code]
    if set(configuration) - allowed_configuration or any(
        not isinstance(value, str) or len(value) > 128
        for value in configuration.values()
    ):
        return jsonify({"error": "invalid_request", "message": "Service configuration contains unsupported values."}), 400
    integration = mpesa_integrations.get(
        tenant_id, integration_id, organization_id=organization_id
    ) if tenant_id else None
    if integration is None:
        return jsonify({"error": "not_found", "message": "M-Pesa integration not found."}), 404
    service_record = next(
        (item for item in integration["services"] if item["code"] == service_code),
        None,
    )
    if service_record is None or service_record["requirementStatus"] != "DETECTED":
        return jsonify({"error": "service_not_detected", "message": "This service was not detected for the saved business profile."}), 409
    passkey = payload.get("passkey")
    security_credential = payload.get("securityCredential")
    initiator_name = payload.get("initiatorName")
    required_secret = service_code == "STK_PUSH" and not isinstance(passkey, str)
    required_initiator = service_code in {"B2C", "B2B", "REVERSAL"} and (
        not isinstance(security_credential, str) or not isinstance(initiator_name, str)
    )
    if required_secret or required_initiator:
        return jsonify({"error": "invalid_request", "message": "Complete the service-specific credentials before saving."}), 400
    session = SessionLocal()
    try:
        integration_row = session.query(MpesaIntegration).filter_by(
            id=integration_id, tenant_id=tenant_id, organization_id=organization_id
        ).one_or_none()
        provider = session.query(PaymentProvider).filter_by(
            id=integration_row.provider_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
            provider_type="mpesa",
        ).one_or_none() if integration_row else None
        if integration_row is None or provider is None:
            return jsonify({"error": "not_found", "message": "M-Pesa integration not found."}), 404
        account = dict(provider.account_configuration or {})
        current_api = dict(provider.api_configuration or {})
        current_credentials = dict(provider.credentials or {})
        field_payload = {
            "account_type": integration_row.account_type,
            "shortcode": integration_row.shortcode,
            "environment": integration_row.environment,
            "business_identifier_name": integration_row.business_name,
            "register_callbacks": True,
            "initiator_name": (
                initiator_name.strip()
                if isinstance(initiator_name, str)
                else account.get("initiator_name")
            ),
        }
        if isinstance(passkey, str) and passkey:
            field_payload["passkey"] = passkey.strip()
        if isinstance(security_credential, str) and security_credential:
            field_payload["security_credential"] = security_credential.strip()
        if not field_payload.get("passkey") and isinstance(current_credentials.get("passkey"), dict):
            field_payload.pop("passkey", None)
        if not field_payload.get("security_credential") and isinstance(current_credentials.get("security_credential"), dict):
            field_payload.pop("security_credential", None)
    finally:
        session.close()
    current_user = get_current_user()
    actor_id = str(getattr(current_user, "user_id", "") or "system")
    try:
        saved = mpesa_configuration.save(
            tenant_id,
            actor_id,
            field_payload,
            draft=False,
            request_id=get_correlation_id(),
            organization_id=organization_id,
        )
        updated = mpesa_integrations.sync_provider(
            tenant_id, saved["id"], actor_id=actor_id,
            organization_id=organization_id, increment_credential_version=False
        )
        session = SessionLocal()
        try:
            service = session.query(
                    MpesaServiceConfiguration
                ).filter_by(
                tenant_id=tenant_id,
                organization_id=organization_id,
                integration_id=integration_id,
                service_code=service_code,
            ).with_for_update().one_or_none()
            if service is not None:
                service.service_configuration = configuration
                session.commit()
        finally:
            session.close()
    except MpesaConfigurationError as exc:
        return jsonify({"error": exc.code, "message": str(exc)}), exc.status_code
    return jsonify({"integration": mpesa_integrations.get(
        tenant_id, integration_id, organization_id=organization_id
    )}), 200


@app.route("/api/v1/integrations/mpesa/verify", methods=["POST"])
@require_auth("manage:providers")
def verify_mpesa_integration():
    payload, error = _json_object()
    if error:
        return error
    integration_id = _mpesa_integration_id(payload)
    service_code = payload.get("serviceCode", "C2B")
    scope = _current_mpesa_scope()
    if not scope:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    tenant_id, organization_id = scope
    if not integration_id or service_code not in SERVICE_CODES:
        return jsonify({"error": "invalid_request", "message": "Choose a valid integration and service."}), 400
    actor = get_current_user()
    actor_id = str(getattr(actor, "user_id", "") or "system")
    try:
        queued, verification_id = _queue_mpesa_verification(
            tenant_id, organization_id, integration_id, actor_id, service_code
        )
    except MpesaConfigurationError as exc:
        return jsonify({"error": exc.code, "message": str(exc)}), exc.status_code
    if queued is None:
        return jsonify({"error": "verification_queue_unavailable", "message": "The connection check could not be started. Try again."}), 503
    return jsonify({"verificationId": verification_id, "status": "QUEUED"}), 202


@app.route("/api/v1/integrations/mpesa/stk-push", methods=["POST"])
@require_auth("manage:providers")
def initiate_mpesa_stk_push():
    scope = _current_mpesa_scope()
    if not scope:
        return jsonify({
            "error": "organization_context_required",
            "message": "Authenticated organization context is required.",
        }), 403
    tenant_id, organization_id = scope
    payload, error = _json_object()
    if error:
        return error
    allowed_fields = {
        "integrationId", "phoneNumber", "amount", "accountReference",
        "transactionDescription",
    }
    if set(payload) - allowed_fields or not {
        "integrationId", "phoneNumber", "amount",
    }.issubset(payload):
        return jsonify({
            "error": "invalid_request",
            "message": "Provide the integration, phone number, and payment amount.",
        }), 400
    integration_id = _mpesa_integration_id(payload)
    if not integration_id:
        return jsonify({"error": "invalid_request", "message": "Choose a valid M-Pesa integration."}), 400
    idempotency_key = request.headers.get("Idempotency-Key", "")
    try:
        result = mpesa_stk_service.initiate(
            tenant_id,
            organization_id,
            integration_id,
            phone_number=payload["phoneNumber"],
            amount=payload["amount"],
            idempotency_key=idempotency_key,
            account_reference=payload.get("accountReference", "PESAGUARD"),
            transaction_description=payload.get("transactionDescription", "Payment"),
        )
    except MpesaConfigurationError as error:
        return jsonify({"error": error.code, "message": str(error)}), error.status_code
    except SQLAlchemyError as error:
        logger.error(
            "STK Push request could not be persisted (error_type=%s).",
            type(error).__name__,
        )
        return jsonify({
            "error": "request_persistence_failed",
            "message": "The payment request could not be saved.",
        }), 503
    return jsonify(result), 202


@app.route("/api/v1/integrations/mpesa/stk-push/<request_id>", methods=["GET"])
@require_auth("read:providers")
def get_mpesa_stk_push_status(request_id: str):
    scope = _current_mpesa_scope()
    if not scope:
        return jsonify({"error": "organization_context_required", "message": "Authenticated organization context is required."}), 403
    result = mpesa_stk_service.get_status(*scope, request_id)
    if result is None:
        return jsonify({"error": "not_found", "message": "M-Pesa request not found."}), 404
    return jsonify(result), 200


@app.route(
    "/api/v1/integrations/mpesa/operations/<service_code>",
    methods=["POST"],
)
@require_auth("manage:providers")
def initiate_mpesa_operation(service_code: str):
    scope = _current_mpesa_scope()
    if not scope:
        return jsonify({
            "error": "organization_context_required",
            "message": "Authenticated organization context is required.",
        }), 403
    tenant_id, organization_id = scope
    payload, error = _json_object()
    if error:
        return error
    service_code = service_code.upper()
    if service_code not in {"B2C", "B2B", "REVERSAL"}:
        return jsonify({"error": "invalid_request", "message": "Choose a supported M-Pesa service."}), 400
    allowed_fields = {
        "integrationId",
        "amount",
        "partyB",
        "originalTransactionId",
        "accountReference",
        "remarks",
        "occasion",
        "confirmed",
    }
    if set(payload) - allowed_fields or not {
        "integrationId", "amount", "confirmed",
    }.issubset(payload):
        return jsonify({
            "error": "invalid_request",
            "message": "Provide the integration, amount, and confirmation.",
        }), 400
    integration_id = _mpesa_integration_id(payload)
    if not integration_id:
        return jsonify({"error": "invalid_request", "message": "Choose a valid M-Pesa integration."}), 400
    try:
        result = mpesa_operation_service.initiate(
            tenant_id,
            organization_id,
            integration_id,
            service_code,
            amount=payload["amount"],
            idempotency_key=request.headers.get("Idempotency-Key", ""),
            confirmed=payload["confirmed"],
            party_b=payload.get("partyB"),
            original_transaction_id=payload.get("originalTransactionId"),
            account_reference=payload.get("accountReference", ""),
            remarks=payload.get("remarks", "PesaGuard transaction"),
            occasion=payload.get("occasion", ""),
        )
    except MpesaConfigurationError as error:
        return jsonify({"error": error.code, "message": str(error)}), error.status_code
    except SQLAlchemyError as error:
        logger.error(
            "M-Pesa operation could not be persisted (error_type=%s).",
            type(error).__name__,
        )
        return jsonify({
            "error": "request_persistence_failed",
            "message": "The M-Pesa request could not be saved.",
        }), 503
    return jsonify(result), 202


@app.route(
    "/api/v1/integrations/mpesa/operations/<service_code>/<request_id>",
    methods=["GET"],
)
@require_auth("read:providers")
def get_mpesa_operation_status(service_code: str, request_id: str):
    scope = _current_mpesa_scope()
    if not scope:
        return jsonify({
            "error": "organization_context_required",
            "message": "Authenticated organization context is required.",
        }), 403
    result = mpesa_operation_service.get_status(*scope, request_id)
    if result is None or result["serviceCode"] != service_code.upper():
        return jsonify({"error": "not_found", "message": "M-Pesa request not found."}), 404
    return jsonify(result), 200


@app.route("/api/v1/integrations/mpesa/credentials/rotate", methods=["POST"])
@require_auth("manage:providers")
def rotate_mpesa_credentials():
    payload, error = _json_object()
    if error:
        return error
    integration_id = _mpesa_integration_id(payload)
    scope = _current_mpesa_scope()
    tenant_id = scope[0] if scope else None
    organization_id = scope[1] if scope else None
    allowed = {"integrationId", "consumerKey", "consumerSecret", "passkey", "securityCredential"}
    if not tenant_id or not organization_id:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    if not integration_id or set(payload) - allowed:
        return jsonify({"error": "invalid_request", "message": "Provide a valid integration and replacement credentials."}), 400
    replacements = {
        key: value for key, value in payload.items()
        if key != "integrationId" and isinstance(value, str) and value.strip()
    }
    if not replacements:
        return jsonify({"error": "invalid_request", "message": "Enter at least one credential to rotate."}), 400
    integration = mpesa_integrations.get(
        tenant_id, integration_id, organization_id=organization_id
    )
    if integration is None:
        return jsonify({"error": "not_found", "message": "M-Pesa integration not found."}), 404
    session = SessionLocal()
    try:
        integration_row = session.query(MpesaIntegration).filter_by(
            id=integration_id, tenant_id=tenant_id, organization_id=organization_id
        ).one_or_none()
        provider = session.query(PaymentProvider).filter_by(
            id=integration_row.provider_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
            provider_type="mpesa",
        ).one_or_none() if integration_row else None
        if integration_row is None or provider is None:
            return jsonify({"error": "not_found", "message": "M-Pesa integration not found."}), 404
        field_payload = {
            "account_type": integration_row.account_type,
            "shortcode": integration_row.shortcode,
            "environment": integration_row.environment,
            "business_identifier_name": integration_row.business_name,
            "register_callbacks": True,
            **{
                "consumer_key": replacements.get("consumerKey"),
                "consumer_secret": replacements.get("consumerSecret"),
                "passkey": replacements.get("passkey"),
                "security_credential": replacements.get("securityCredential"),
            },
        }
        field_payload = {key: value for key, value in field_payload.items() if value is not None}
    finally:
        session.close()
    actor = get_current_user()
    actor_id = str(getattr(actor, "user_id", "") or "system")
    try:
        saved = mpesa_configuration.save(
            tenant_id,
            actor_id,
            field_payload,
            draft=False,
            request_id=get_correlation_id(),
            organization_id=organization_id,
        )
        mpesa_integrations.sync_provider(
            tenant_id,
            saved["id"],
            actor_id=actor_id,
            organization_id=organization_id,
            increment_credential_version=True,
        )
        queued, verification_id = _queue_mpesa_verification(
            tenant_id, organization_id, integration_id, actor_id
        )
    except MpesaConfigurationError as exc:
        return jsonify({"error": exc.code, "message": str(exc)}), exc.status_code
    if queued is None:
        return jsonify({"error": "verification_queue_unavailable", "message": "Credentials were rotated, but the connection check could not be started. Retry it from Integrations."}), 503
    return jsonify({
        "integration": mpesa_integrations.get(
            tenant_id, integration_id, organization_id=organization_id
        ),
        "verificationId": verification_id,
        "verificationStatus": "QUEUED",
    }), 202


@app.route("/api/v1/integrations/mpesa/services/<service_code>", methods=["PATCH"])
@require_auth("manage:providers")
def update_mpesa_service_state(service_code: str):
    payload, error = _json_object()
    if error:
        return error
    scope = _current_mpesa_scope()
    tenant_id = scope[0] if scope else None
    organization_id = scope[1] if scope else None
    integration_id = _mpesa_integration_id(payload)
    enabled = payload.get("enabled")
    if not tenant_id or not organization_id:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    if service_code not in SERVICE_CODES or not integration_id or not isinstance(enabled, bool):
        return jsonify({"error": "invalid_request", "message": "Choose a valid service and enabled state."}), 400
    actor = get_current_user()
    actor_id = str(getattr(actor, "user_id", "") or "system")
    try:
        result = mpesa_integrations.set_service_enabled(
            tenant_id,
            integration_id,
            service_code,
            enabled,
            actor_id,
            organization_id=organization_id,
        )
    except MpesaConfigurationError as exc:
        return jsonify({"error": exc.code, "message": str(exc)}), exc.status_code
    return jsonify(result), 200


def _is_platform_mpesa_admin() -> bool:
    user = get_current_user()
    return bool(
        user is not None
        and getattr(user, "principal_type", "user") == "user"
        and "platform-admin" in set(getattr(user, "roles", []) or [])
        and "manage:all_tenants" in set(getattr(user, "permissions", []) or [])
    )


@app.route("/api/v1/admin/integrations/mpesa", methods=["GET"])
@require_auth("manage:all_tenants")
def list_all_mpesa_integrations():
    if not _is_platform_mpesa_admin():
        return jsonify({"error": "forbidden", "message": "Access is not permitted."}), 403
    try:
        limit = min(100, max(1, int(request.args.get("limit", "50"))))
        offset = max(0, int(request.args.get("offset", "0")))
    except ValueError:
        return jsonify({"error": "invalid_request", "message": "limit and offset must be whole numbers."}), 400
    session = SessionLocal()
    try:
        rows = (
            session.query(MpesaIntegration)
            .order_by(MpesaIntegration.updated_at.desc())
            .offset(offset)
            .limit(limit)
            .all()
        )
        return jsonify({
            "items": [
                {"tenantId": row.tenant_id, "integration": mpesa_integrations._serialize(session, row)}
                for row in rows
            ],
            "limit": limit,
            "offset": offset,
        }), 200
    finally:
        session.close()


@app.route(
    "/api/v1/admin/integrations/mpesa/<integration_id>/services/<service_code>",
    methods=["PATCH"],
)
@require_auth("manage:all_tenants")
def admin_update_mpesa_service_state(integration_id: str, service_code: str):
    if not _is_platform_mpesa_admin():
        return jsonify({"error": "forbidden", "message": "Access is not permitted."}), 403
    if service_code not in SERVICE_CODES:
        return jsonify({"error": "invalid_request", "message": "Unsupported M-Pesa service."}), 400
    payload, error = _json_object()
    if error:
        return error
    enabled = payload.get("enabled")
    if set(payload) != {"enabled"} or not isinstance(enabled, bool):
        return jsonify({"error": "invalid_request", "message": "enabled must be a boolean."}), 400
    session = SessionLocal()
    try:
        integration = session.query(MpesaIntegration).filter_by(id=integration_id).one_or_none()
        if integration is None:
            return jsonify({"error": "not_found", "message": "M-Pesa integration not found."}), 404
        tenant_id = integration.tenant_id
        organization_id = integration.organization_id
    finally:
        session.close()
    actor = get_current_user()
    actor_id = str(getattr(actor, "user_id", "") or "platform-admin")
    try:
        result = mpesa_integrations.set_service_enabled(
            tenant_id,
            integration_id,
            service_code,
            enabled,
            actor_id,
            organization_id=organization_id,
        )
    except MpesaConfigurationError as exc:
        return jsonify({"error": exc.code, "message": str(exc)}), exc.status_code
    return jsonify({"tenantId": tenant_id, **result}), 200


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
    try:
        caller = get_current_user()
        provider = provider_management.update(
            tenant_id,
            provider_id,
            payload,
            actor=getattr(caller, "user_id", "system"),
            request_id=getattr(g, "correlation_id", None),
            organization_id=_current_organization_id(),
        )
    except ValueError:
        return jsonify({"error": "invalid_request", "message": "Invalid provider configuration."}), 400
    except Exception as error:
        logger.error(
            "Provider update failed (provider_id=%s, error_type=%s).",
            provider_id,
            type(error).__name__,
        )
        return jsonify({"error": "provider_operation_failed", "message": "Provider update failed."}), 500
    if provider is None:
        return jsonify({"error": "not_found", "message": "Provider not found."}), 404
    return jsonify(_public_provider(provider)), 200


@app.route("/providers/<provider_id>/test-connection", methods=["POST"])
@require_auth("manage:providers")
def provider_test_connection(provider_id: str):
    error = _validate_provider_id(provider_id)
    if error:
        return error
    tenant_id = _current_tenant_id()
    if not tenant_id:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    organization_id = _current_organization_id()
    provider = provider_management.get(
        tenant_id, provider_id, organization_id=organization_id
    )
    if provider is None:
        return jsonify({"error": "not_found", "message": "Provider not found."}), 404
    if provider.get("provider_type") != "mpesa":
        return jsonify({"error": "invalid_provider_type", "message": "Connection testing is only supported for M-Pesa."}), 400

    try:
        configuration = provider_management.get_decrypted_configuration(
            tenant_id, provider_id, organization_id=organization_id
        )
        credentials = (configuration or {}).get("credentials") or {}
        consumer_key = str(credentials.get("consumer_key") or "").strip()
        consumer_secret = str(credentials.get("consumer_secret") or "").strip()
        if not consumer_key or not consumer_secret:
            _send_mpesa_source_alert_if_due(tenant_id, provider_id, "credentials")
            return jsonify({
                "error": "invalid_mpesa_credentials",
                "message": "Daraja credentials are not configured.",
            }), 400
        api_configuration = (configuration or {}).get("api_configuration") or {}
        base_url = str(api_configuration.get("base_url") or "https://sandbox.safaricom.co.ke").rstrip("/")
        DarajaAuthClient(
            tenant_id,
            {
                "consumer_key": consumer_key,
                "consumer_secret": consumer_secret,
                "base_url": base_url,
            },
        ).get_access_token()
        account_configuration = (configuration or {}).get("account_configuration") or {}
        details = {
            "check": "daraja_oauth",
            "environment": str(api_configuration.get("environment") or ("sandbox" if "sandbox" in base_url else "production")),
            "callback_status": "registered",
            "shortcode_type": str(account_configuration.get("shortcode_type") or ""),
        }
        updated = provider_management.update_connection(
            tenant_id,
            provider_id,
            "connected",
            details,
            organization_id=organization_id,
        )
        updated = provider_management._update_operational(
            tenant_id,
            provider_id,
            status="active",
            health_status="healthy",
            health_details=details,
        ) or updated
        return jsonify(_public_provider(updated)), 200
    except LookupError:
        return jsonify({"error": "not_found", "message": "Provider not found."}), 404
    except Exception as error:
        logger.error(
            "M-Pesa connection test failed (tenant_id=%s, provider_id=%s, error_type=%s).",
            tenant_id,
            provider_id,
            type(error).__name__,
        )
        _send_mpesa_source_alert_if_due(tenant_id, provider_id, "sync")
        return jsonify({
            "error": "mpesa_provider_unavailable",
            "message": "Daraja verification is temporarily unavailable.",
        }), 502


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
    try:
        provider = provider_management.update_connection(
            tenant_id,
            provider_id,
            status,
            payload.get("details"),
            organization_id=_current_organization_id(),
        )
    except Exception as error:
        logger.error(
            "Provider connection update failed (provider_id=%s, error_type=%s).",
            provider_id,
            type(error).__name__,
        )
        return jsonify({"error": "provider_operation_failed", "message": "Provider connection update failed."}), 500
    if provider is None:
        return jsonify({"error": "not_found", "message": "Provider not found."}), 404
    if status in {"disconnected", "error"}:
        details = payload.get("details")
        callback_status = (
            str(details.get("callback_status") or "").lower()
            if isinstance(details, dict) else ""
        )
        issue = "callback" if callback_status in {"failed", "error", "unregistered"} else "sync"
        _send_mpesa_source_alert_if_due(tenant_id, provider_id, issue)
    return jsonify(_public_provider(provider)), 200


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
    try:
        provider = provider_management.update_health(
            tenant_id,
            provider_id,
            status,
            payload.get("details"),
            organization_id=_current_organization_id(),
        )
    except Exception as error:
        logger.error(
            "Provider health update failed (provider_id=%s, error_type=%s).",
            provider_id,
            type(error).__name__,
        )
        return jsonify({"error": "provider_operation_failed", "message": "Provider health update failed."}), 500
    if provider is None:
        return jsonify({"error": "not_found", "message": "Provider not found."}), 404
    if status in {"degraded", "unhealthy"}:
        details = payload.get("details")
        callback_status = (
            str(details.get("callback_status") or "").lower()
            if isinstance(details, dict) else ""
        )
        issue = "callback" if callback_status in {"failed", "error", "unregistered"} else "sync"
        _send_mpesa_source_alert_if_due(tenant_id, provider_id, issue)
    return jsonify(_public_provider(provider)), 200


@app.before_request
def establish_correlation_context():
    def valid_context_id(value: str) -> str:
        normalized = value.strip()
        return normalized if len(normalized) <= 128 and re.fullmatch(r"[A-Za-z0-9._:-]+", normalized) else ""

    clear_observability_context()
    request_id = valid_context_id(request.headers.get("X-Request-ID", "")) or str(uuid.uuid4())
    correlation_id = (
        valid_context_id(request.headers.get("X-Correlation-ID", ""))
        or request_id
    )
    incoming_trace = extract_trace_context({
        "traceparent": request.headers.get("traceparent", ""),
    })
    trace_id = (incoming_trace or {}).get("trace_id") or new_trace_id()
    span_id = (incoming_trace or {}).get("span_id") or new_span_id()
    set_correlation_id(correlation_id)
    bind_observability_context(
        request_id=request_id,
        correlation_id=correlation_id,
        trace_id=trace_id,
        span_id=span_id,
        traceparent=build_traceparent(trace_id, span_id),
    )


@app.after_request
def inject_correlation_id(response: Response) -> Response:
    response.headers["X-Correlation-ID"] = get_correlation_id()
    context = get_observability_context()
    if context.get("request_id"):
        response.headers["X-Request-ID"] = context["request_id"]
        if response.status_code >= 400 and response.is_json:
            error_payload = response.get_json(silent=True)
            if isinstance(error_payload, dict) and "error" in error_payload:
                error_payload.setdefault("request_id", context["request_id"])
                response.set_data(app.json.dumps(error_payload))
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
    clear_observability_context()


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
        origin = request.headers.get("Origin")
        if origin and not _cors_origin_allowed(origin, request.path):
            return jsonify({"error": "cors_origin_denied", "message": "Origin is not allowed."}), 403
        return None

    dev_auth_bypass = dev_auth_bypass_active_for_request()
    if dev_auth_bypass:
        g.user = dev_auth_bypass_principal()

    # Hosting probes can reach this legacy Flask mount instead of the FastAPI
    # control plane. Keep liveness/readiness probes independent of rate limiting;
    # readiness still reports dependency failures from the health checks.
    if request.method in {"GET", "HEAD"} and request.path == "/":
        return None

    if request.path.startswith("/health") or (
        request.method in {"GET", "HEAD"}
        and request.path in {"/livez", "/readyz"}
    ):
        return None

    if request.path.startswith(("/openapi", "/docs")):
        if app.testing or os.getenv("PESAGUARD_PUBLIC_API_DOCS", "0") == "1":
            return None
        if not _api_auth_required():
            return jsonify({"error": "not_found", "message": "Documentation is disabled."}), 404

    is_resend_webhook_request = request.path == "/webhooks/resend"
    is_communications_console_request = request.path in {"/communications", "/communications/", "/communications/app.js"}
    is_webhook_request = (
        request.path in {"/webhook", "/webhook/", "/webhook/mpesa/confirmation", "/webhook/mpesa/validation"}
        or request.path.startswith("/webhook/")
        or is_resend_webhook_request
    )
    is_import_upload = request.method == "POST" and request.path == "/api/v1/imports"
    body_limit = (
        runtime_config.webhook_body_limit
        if is_webhook_request
        else MAX_IMPORT_BYTES + _IMPORT_MULTIPART_OVERHEAD_BYTES
        if is_import_upload
        else runtime_config.api_body_limit
    )
    request.max_content_length = body_limit
    if is_import_upload and request.content_length is None:
        return jsonify({"error": "content_length_required", "message": "Import uploads must include Content-Length."}), 411
    if not is_payload_within_limit(request, max_body_bytes=body_limit):
        return jsonify({"error": "request_too_large", "message": "Payload exceeds maximum allowed size."}), 413

    client_ip = get_client_ip(request)
    if is_webhook_request and not is_resend_webhook_request and not is_allowed_source(client_ip, request):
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
        not dev_auth_bypass
        and _api_auth_required()
        and not (
            request.path.startswith("/public/status")
            or request.path in {
                "/public/contact",
                "/contact",
                "/sales/enquiries",
                "/sales/demo-requests",
                "/support/tickets",
            }
            or is_resend_webhook_request
            or is_communications_console_request
        )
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

    if dev_auth_bypass:
        return None

    allowed, status = api_rate_limiter.is_allowed(client_identity, request.path)
    if status.get("unavailable"):
        # Do not mislabel an infrastructure/security-control outage as a client
        # rate-limit violation. Production must remain fail-closed, but callers
        # need a retryable 503 and operators need an actionable signal.
        record_security_event()
        logger.error(
            "Distributed rate limiter unavailable; rejecting request safely for path: %s",
            request.path,
        )
        response = jsonify({
            "error": "rate_limiter_unavailable",
            "message": "Request protection is temporarily unavailable. Please retry shortly.",
        })
        response.status_code = 503
        response.headers["Retry-After"] = str(max(1, int(status.get("retry_after", 1))))
        return response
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


def _validated_internal_idempotency_key() -> str | None:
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
            expires_at = expires_at.astimezone(UTC)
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

    requested_status = status
    now = datetime.now(UTC)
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
                key_hash=key_hash or hashlib.sha256(f"revoked:{key_id}".encode()).hexdigest(),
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
    now = datetime.now(UTC)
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
    origin = request.headers.get("Origin")
    if origin:
        vary = response.headers.get("Vary", "")
        if "Origin" not in {item.strip() for item in vary.split(",") if item.strip()}:
            response.headers["Vary"] = f"{vary}, Origin".strip(", ")
    if _cors_origin_allowed(origin, request.path):
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, PATCH, DELETE, OPTIONS"
        response.headers["Access-Control-Allow-Headers"] = DEFAULT_CORS_ALLOWED_HEADERS
        response.headers["Access-Control-Expose-Headers"] = DEFAULT_CORS_EXPOSED_HEADERS
        response.headers["Access-Control-Allow-Credentials"] = "true"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if request.path == "/docs":
        response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self' https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline'; connect-src 'self'"
    if request.path.startswith((
        "/v1/",
        "/tenant/",
        "/tenants/",
        "/providers",
        "/metrics",
        "/discrepancies",
        "/incidents",
        "/public/status",
        "/public/contact",
    )) or request.path in {
        "/contact",
        "/sales/enquiries",
        "/sales/demo-requests",
        "/support/tickets",
    }:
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


@app.route("/livez", methods=["GET"])
def livez():
    return jsonify({"status": "alive"}), 200


@app.route("/health", methods=["GET"])
@app.route("/readyz", methods=["GET"])
def health():
    payload = build_health_payload()
    payload = sanitize_health_payload(payload)
    status_code = 200 if payload.get("status") == "ok" else 503
    return jsonify(payload), status_code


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


_API_SPEC_DIR = Path(__file__).resolve().parents[2] / "docs" / "api"


def _load_spec(filename: str):
    return jsonify(json.loads((_API_SPEC_DIR / filename).read_text(encoding="utf-8"))), 200


@app.route("/openapi.json", methods=["GET"])
def openapi_spec():
    """Return the implemented API surface with mounted dashboard routes."""
    spec = json.loads((_API_SPEC_DIR / "openapi.implemented.json").read_text(encoding="utf-8"))
    spec["servers"] = [{"url": "/api/v1"}]
    for rule in app.url_map.iter_rules():
        if rule.rule.startswith("/api/v1"):
            continue
        path = re.sub(r"<(?:[^:<>]+:)?([^<>]+)>", r"{\1}", rule.rule)
        if path in spec.get("paths", {}):
            spec["paths"][path]["servers"] = [{"url": "/"}]
    return jsonify(spec), 200


@app.route("/openapi.contract.json", methods=["GET"])
def openapi_contract():
    """Return the public target contract, including routes not yet implemented."""
    return _load_spec("openapi.json")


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
        one_minute_ago = datetime.now(UTC) - timedelta(minutes=1)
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

        today = datetime.now(UTC).date()
        trend_start = datetime.combine(today - timedelta(days=6), datetime.min.time(), tzinfo=UTC)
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
    return Response(build_metrics_payload(), mimetype="text/plain; version=0.0.4")


@app.route("/api/v1/imports", methods=["GET"])
@require_auth(required_permission="read:transactions")
def list_imports():
    """List durable import jobs for the authenticated tenant."""
    user = get_current_user()
    tenant_id = str(getattr(user, "tenant_id", "") or "").strip()
    if not tenant_id:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403

    page, error = _query_int("page", 1, 1, 1000000)
    if error:
        return error
    per_page, error = _query_int("per_page", 20, 1, 100)
    if error:
        return error
    status = request.args.get("status", "").strip().lower()
    if status and status not in {"queued", "running", "completed", "failed"}:
        return jsonify({"error": "invalid_status", "message": "status must be queued, running, completed, or failed."}), 400

    session = _open_session(read_only=True)
    try:
        query = session.query(ImportJob).filter(ImportJob.tenant_id == tenant_id)
        if status:
            query = query.filter(ImportJob.status == status)
        total = query.count()
        rows = (
            query.order_by(ImportJob.created_at.desc(), ImportJob.id.asc())
            .offset((page - 1) * per_page)
            .limit(per_page)
            .all()
        )
        return jsonify({
            "items": [{
                "import_id": job.id,
                "source": job.source,
                "filename": job.filename,
                "file_format": job.file_format,
                "status": job.status,
                "records_received": job.records_received,
                "records_valid": job.records_valid,
                "records_failed": job.records_failed,
                "column_mapping_id": job.column_mapping_id,
                "column_mapping_version": job.column_mapping_version,
                "validation_rules": [
                    {"id": snapshot["id"], "version": snapshot["version"]}
                    for snapshot in (job.validation_rule_snapshots or [])
                ],
                "created_at": job.created_at.isoformat() if job.created_at else None,
                "started_at": job.started_at.isoformat() if job.started_at else None,
                "completed_at": job.completed_at.isoformat() if job.completed_at else None,
            } for job in rows],
            "page": page,
            "per_page": per_page,
            "total": total,
        }), 200
    except SQLAlchemyError:
        logger.exception("Tenant import listing failed")
        return jsonify({"error": "imports_unavailable", "message": "Import history is temporarily unavailable."}), 503
    finally:
        session.close()


@app.route("/api/v1/imports/source-activity", methods=["GET"])
@require_auth(required_permission="read:transactions")
def import_source_activity():
    """Return bounded tenant import activity without inferring source freshness."""
    tenant_id = str(getattr(get_current_user(), "tenant_id", "") or "").strip()
    if not tenant_id:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403

    now = datetime.now(UTC)
    window_days = 30
    window_start = now - timedelta(days=window_days)
    session = _open_session(read_only=True)
    try:
        rows = (
            session.query(
                ImportJob.source,
                func.max(ImportJob.created_at).label("latest_import_at"),
                func.max(
                    case(
                        (ImportJob.status == "completed", ImportJob.completed_at),
                        else_=None,
                    )
                ).label("latest_successful_import_at"),
                func.count(ImportJob.id).label("total_imports"),
                func.sum(case((ImportJob.status == "completed", 1), else_=0)).label("completed_imports"),
                func.sum(case((ImportJob.status == "failed", 1), else_=0)).label("failed_imports"),
                func.sum(case((ImportJob.status.in_(("queued", "running")), 1), else_=0)).label("active_imports"),
            )
            .filter(
                ImportJob.tenant_id == tenant_id,
                ImportJob.created_at >= window_start,
            )
            .group_by(ImportJob.source)
            .order_by(ImportJob.source.asc())
            .limit(101)
            .all()
        )
        truncated = len(rows) > 100
        items = [{
            "source": source,
            "latest_import_at": _normalize_datetime(latest_import_at).isoformat() if latest_import_at else None,
            "latest_successful_import_at": (
                _normalize_datetime(latest_successful_import_at).isoformat()
                if latest_successful_import_at
                else None
            ),
            "total_imports": int(total_imports or 0),
            "completed_imports": int(completed_imports or 0),
            "failed_imports": int(failed_imports or 0),
            "active_imports": int(active_imports or 0),
        } for (
            source,
            latest_import_at,
            latest_successful_import_at,
            total_imports,
            completed_imports,
            failed_imports,
            active_imports,
        ) in rows[:100]]
        return jsonify({
            "tenant_id": tenant_id,
            "window_days": window_days,
            "generated_at": now.isoformat(),
            "freshness_evaluated": False,
            "freshness_note": "Import activity is not a source watermark; no freshness SLA is evaluated.",
            "truncated": truncated,
            "items": items,
        }), 200
    except SQLAlchemyError:
        logger.exception("Tenant import source activity query failed")
        return jsonify({"error": "import_activity_unavailable", "message": "Import activity is temporarily unavailable."}), 503
    finally:
        session.close()


@app.route("/api/v1/imports", methods=["POST"])
@require_auth(required_permission="write:transactions")
def create_import():
    """Store a tenant-scoped import object and create a queued batch job."""
    tenant_id = get_current_user().tenant_id
    uploaded = request.files.get("file")
    source = request.form.get("source", "bank").strip().lower()
    column_mapping_id = request.form.get("column_mapping_id", "").strip()
    raw_column_mapping_version = request.form.get("column_mapping_version", "").strip()
    validation_rule_ids = request.form.getlist("validation_rule_ids")
    raw_validation_rule_versions = request.form.getlist("validation_rule_versions")
    idempotency_key = request.headers.get("Idempotency-Key", "").strip()
    if uploaded is None or not uploaded.filename:
        return jsonify({"error": "file_required", "message": "Multipart field 'file' is required."}), 400
    if (column_mapping_id or validation_rule_ids) and not idempotency_key:
        return jsonify({
            "error": "idempotency_key_required",
            "message": "Mapped or validation-rule imports require an Idempotency-Key header.",
        }), 400
    if raw_column_mapping_version and (
        not column_mapping_id
        or len(raw_column_mapping_version) > 9
        or not raw_column_mapping_version.isascii()
        or not raw_column_mapping_version.isdecimal()
        or int(raw_column_mapping_version) < 1
    ):
        return jsonify({
            "error": "invalid_mapping_version",
            "message": "column_mapping_version must be a positive version for the selected mapping.",
        }), 400
    if raw_validation_rule_versions and len(raw_validation_rule_versions) != len(validation_rule_ids):
        return jsonify({
            "error": "invalid_validation_rule_versions",
            "message": "Provide one validation_rule_versions value for each selected rule.",
        }), 400
    if any(
        len(version) > 9
        or not version.isascii()
        or not version.isdecimal()
        or int(version) < 1
        for version in raw_validation_rule_versions
    ):
        return jsonify({
            "error": "invalid_validation_rule_versions",
            "message": "Validation-rule versions must be positive integers.",
        }), 400
    session = _open_session()
    try:
        job = batch_import_service.submit(
            session,
            tenant_id=tenant_id,
            source=source,
            filename=uploaded.filename,
            content=uploaded.stream,
            correlation_id=get_correlation_id(),
            column_mapping_id=column_mapping_id or None,
            column_mapping_version=(
                int(raw_column_mapping_version) if raw_column_mapping_version else None
            ),
            validation_rule_ids=validation_rule_ids,
            validation_rule_versions=[int(version) for version in raw_validation_rule_versions] or None,
            idempotency_key=idempotency_key or None,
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
            "submission_correlation_id": job.submission_correlation_id,
            "column_mapping_id": job.column_mapping_id,
            "column_mapping_version": job.column_mapping_version,
            "validation_rules": [
                {"id": snapshot["id"], "version": snapshot["version"]}
                for snapshot in (job.validation_rule_snapshots or [])
            ],
            "idempotent_replay": bool(getattr(job, "idempotent_replay", False)),
        }), 200 if getattr(job, "idempotent_replay", False) else 202
    except BatchImportDraftConflictError as exc:
        session.rollback()
        return jsonify({"error": "draft_version_conflict", "message": str(exc)}), 409
    except BatchImportIdempotencyConflictError as exc:
        session.rollback()
        return jsonify({"error": "idempotency_conflict", "message": str(exc)}), 409
    except BatchImportError as exc:
        session.rollback()
        return jsonify({"error": "invalid_import", "message": str(exc)}), 400
    finally:
        session.close()


@app.route("/api/v1/imports/<import_id>", methods=["GET"])
@require_auth(required_permission="read:transactions")
def get_import(import_id: str):
    """Return tenant-scoped import progress with bounded, sanitized failures."""
    tenant_id = get_current_user().tenant_id
    session = _open_session(read_only=True)
    try:
        job = session.query(ImportJob).filter(
            ImportJob.id == import_id,
            ImportJob.tenant_id == tenant_id,
        ).first()
        if job is None:
            return jsonify({"error": "not_found", "message": "Import job not found."}), 404
        try:
            current_stage, pipeline_stages = _serialize_import_pipeline_stages(job)
        except ValueError:
            logger.error("Stored import pipeline stage metadata is invalid")
            return jsonify({
                "error": "import_stage_metadata_unavailable",
                "message": "Import pipeline stage details are temporarily unavailable.",
            }), 503
        raw_errors = job.error_summary if isinstance(job.error_summary, list) else []
        errors = []
        for item in raw_errors[:20]:
            record_number = None
            code = None
            if isinstance(item, dict):
                record_value = item.get("record") if "record" in item else item.get("row")
                if type(record_value) is int and 0 <= record_value <= 9_007_199_254_740_991:
                    record_number = record_value
                raw_code = item.get("code")
                if (
                    isinstance(raw_code, str)
                    and 0 < len(raw_code) <= 64
                    and raw_code.isascii()
                    and all(character.isalnum() or character == "_" for character in raw_code)
                ):
                    code = raw_code.upper()
            if code is None:
                code = "IMPORT_RECORD_REJECTED" if record_number is not None else "IMPORT_FILE_PROCESSING_FAILED"
            errors.append({
                **({"record": record_number} if record_number is not None else {}),
                "code": code,
            })
        return jsonify({
            "import_id": job.id,
            "tenant_id": job.tenant_id,
            "source": job.source,
            "filename": job.filename,
            "records_received": job.records_received,
            "records_valid": job.records_valid,
            "records_failed": job.records_failed,
            "started_at": job.started_at.isoformat() if job.started_at else None,
            "completed_at": job.completed_at.isoformat() if job.completed_at else None,
            "status": job.status,
            "submission_correlation_id": job.submission_correlation_id,
            "current_stage": current_stage,
            "pipeline_stages": pipeline_stages,
            "column_mapping_id": job.column_mapping_id,
            "column_mapping_version": job.column_mapping_version,
            "validation_rules": [
                {"id": snapshot["id"], "version": snapshot["version"]}
                for snapshot in (job.validation_rule_snapshots or [])
            ],
            "error_summary_count": len(raw_errors),
            "errors": errors,
        }), 200
    finally:
        session.close()


@app.route("/api/v1/expected-ledger/preview", methods=["POST"])
@require_auth(required_permission="write:transactions")
def preview_expected_ledger_import():
    """Validate a bounded expected-ledger CSV without persisting it."""
    uploaded = request.files.get("file")
    if uploaded is None or not uploaded.filename:
        return jsonify({"error": "file_required", "message": "Multipart field 'file' is required."}), 400
    try:
        result = expected_ledger_import_service.preview(
            filename=uploaded.filename,
            content=uploaded.stream,
        )
        return jsonify(result), 200
    except BatchImportError as exc:
        return jsonify({"error": "invalid_expected_ledger", "message": str(exc)}), 400


@app.route("/api/v1/expected-ledger/imports", methods=["GET"])
@require_auth(required_permission="read:transactions")
def list_expected_ledger_imports():
    tenant_id = str(get_current_user().tenant_id or "").strip()
    if not tenant_id:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    status = request.args.get("status", "").strip().lower()
    if status and status not in {"queued", "running", "completed", "failed"}:
        return jsonify({"error": "invalid_status", "message": "status must be queued, running, completed, or failed."}), 400
    page, error = _query_int("page", 1, 1, 1000000)
    if error:
        return error
    per_page, error = _query_int("per_page", 20, 1, 100)
    if error:
        return error
    session = _open_session(read_only=True)
    try:
        query = session.query(ImportJob).filter(
            ImportJob.tenant_id == tenant_id,
            ImportJob.source == "expected_ledger",
        )
        if status:
            query = query.filter(ImportJob.status == status)
        total = query.count()
        rows = query.order_by(ImportJob.created_at.desc(), ImportJob.id.asc()).offset(
            (page - 1) * per_page
        ).limit(per_page).all()
        return jsonify({
            "items": [{
                "import_id": job.id,
                "filename": job.filename,
                "status": job.status,
                "records_received": job.records_received,
                "records_accepted": job.records_valid,
                "records_rejected": job.records_failed,
                "column_mapping_id": job.column_mapping_id,
                "column_mapping_version": job.column_mapping_version,
                "errors": job.error_summary or [],
                "created_at": job.created_at.isoformat() if job.created_at else None,
                "started_at": job.started_at.isoformat() if job.started_at else None,
                "completed_at": job.completed_at.isoformat() if job.completed_at else None,
            } for job in rows],
            "page": page,
            "per_page": per_page,
            "total": total,
        }), 200
    except SQLAlchemyError:
        logger.exception("Expected-ledger import listing failed")
        return jsonify({"error": "imports_unavailable", "message": "Import history is temporarily unavailable."}), 503
    finally:
        session.close()


@app.route("/api/v1/expected-ledger/imports", methods=["POST"])
@require_auth(required_permission="write:transactions")
def create_expected_ledger_import():
    """Queue an idempotent tenant-scoped expected-ledger CSV import."""
    tenant_id = str(get_current_user().tenant_id or "").strip()
    if not tenant_id:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    uploaded = request.files.get("file")
    if uploaded is None or not uploaded.filename:
        return jsonify({"error": "file_required", "message": "Multipart field 'file' is required."}), 400
    actor_id = str(getattr(get_current_user(), "user_id", "") or "")
    if not actor_id:
        return jsonify({"error": "user_identity_required", "message": "Authenticated user identity is required."}), 403
    session = _open_session()
    try:
        job, replayed = expected_ledger_import_service.submit(
            session,
            tenant_id=tenant_id,
            filename=uploaded.filename,
            content=uploaded.stream,
            idempotency_key=request.headers.get("Idempotency-Key", ""),
            actor_id=actor_id,
        )
        return jsonify({
            "import_id": job.id,
            "status": job.status,
            "records_received": job.records_received,
            "records_accepted": job.records_valid,
            "records_rejected": job.records_failed,
            "idempotent_replay": replayed,
        }), 200 if replayed else 202
    except IdempotencyConflictError as exc:
        session.rollback()
        return jsonify({"error": "idempotency_conflict", "message": str(exc)}), 409
    except BatchImportError as exc:
        session.rollback()
        return jsonify({"error": "invalid_expected_ledger", "message": str(exc)}), 400
    except R2StorageError:
        session.rollback()
        logger.error("Expected-ledger import storage is unavailable")
        return jsonify({"error": "import_storage_unavailable", "message": "Expected-ledger storage is temporarily unavailable."}), 503
    except SQLAlchemyError:
        session.rollback()
        logger.exception("Expected-ledger import submission failed")
        return jsonify({"error": "import_unavailable", "message": "Expected-ledger import could not be queued."}), 503
    finally:
        session.close()


@app.route("/api/v1/expected-ledger/imports/<import_id>", methods=["GET"])
@require_auth(required_permission="read:transactions")
def get_expected_ledger_import(import_id: str):
    tenant_id = str(get_current_user().tenant_id or "").strip()
    if not tenant_id:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    session = _open_session(read_only=True)
    try:
        job = session.query(ImportJob).filter(
            ImportJob.id == import_id,
            ImportJob.tenant_id == tenant_id,
            ImportJob.source == "expected_ledger",
        ).first()
        if job is None:
            return jsonify({"error": "not_found", "message": "Expected-ledger import not found."}), 404
        return jsonify({
            "import_id": job.id,
            "status": job.status,
            "records_received": job.records_received,
            "records_accepted": job.records_valid,
            "records_rejected": job.records_failed,
            "errors": job.error_summary or [],
            "created_at": job.created_at.isoformat() if job.created_at else None,
            "started_at": job.started_at.isoformat() if job.started_at else None,
            "completed_at": job.completed_at.isoformat() if job.completed_at else None,
        }), 200
    finally:
        session.close()


@app.route("/api/v1/metrics/merchants", methods=["GET"])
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
        rows = query.all()
        return jsonify({"tenant_id": tenant_id, "granularity": granularity, "items": [{
            "merchant_id": row.merchant_id,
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


@app.route("/api/v1/operations/outbox", methods=["GET"])
@require_auth(required_permission="read:analytics")
def operations_outbox():
    """Return tenant-scoped outbox lag, retry, and dead-letter counts."""
    tenant_id = get_current_user().tenant_id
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
        if oldest_pending is not None and oldest_pending.tzinfo is None:
            oldest_pending = oldest_pending.replace(tzinfo=UTC)
        lag_seconds = max(0, int((datetime.now(UTC) - oldest_pending).total_seconds())) if oldest_pending else 0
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


@app.route("/api/v1/operations/dead-letters/<dead_letter_id>/replay", methods=["POST"])
@require_auth(required_permission="resolve:discrepancies")
def replay_dead_letter(dead_letter_id: str):
    """Queue one tenant dead-letter entry for bounded, auditable replay."""
    tenant_id = get_current_user().tenant_id
    actor_id = str(getattr(get_current_user(), "user_id", "operator"))
    replay_reason = str((request.get_json(silent=True) or {}).get("reason", "operator replay"))[:4096]
    session = _open_session()
    try:
        entry = session.query(DeadLetter).filter(
            DeadLetter.id == dead_letter_id,
            DeadLetter.tenant_id == tenant_id,
        ).with_for_update().first()
        if entry is None:
            return jsonify({"error": "not_found", "message": "Dead-letter entry not found."}), 404
        if (entry.attempts or 0) >= 3 or entry.replay_status in {"queued", "replaying"}:
            return jsonify({"error": "replay_limit", "message": "Dead-letter replay is already queued or has reached its limit."}), 409
        entry.processed = False
        entry.processed_at = None
        entry.attempts = (entry.attempts or 0) + 1
        entry.replay_status = "queued"
        entry.replayed_by = actor_id
        entry.replayed_at = datetime.now(UTC)
        entry.replay_reason = replay_reason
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
            details={"reason": replay_reason, "attempt": entry.attempts},
        ))
        session.commit()
        try:
            import redis
            import rq
            from background_tasks import (
                REDIS_URL,
                RQ_QUEUE_NAME,
                replay_dead_letter_job,
            )
            queue = rq.Queue(name=RQ_QUEUE_NAME, connection=redis.from_url(REDIS_URL, socket_connect_timeout=5, socket_timeout=5))
            job = queue.enqueue(replay_dead_letter_job, entry.id, tenant_id, job_timeout=60)
            enqueue_result = {"status": "queued", "job_id": job.id}
            if enqueue_result.get("status") == "failed":
                return jsonify({"id": entry.id, "status": entry.replay_status, "attempts": entry.attempts, "queue": enqueue_result}), 503
        except Exception:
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


def _normalize_datetime(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            try:
                parsed = parsedate_to_datetime(value)
            except (TypeError, ValueError, OverflowError):
                return None
        if parsed.tzinfo is None:
            return parsed.replace(tzinfo=UTC)
        return parsed.astimezone(UTC)
    return None


def _serialize_import_pipeline_stages(job: ImportJob) -> tuple[str | None, list[dict[str, str | None]]]:
    allowed_stages = {
        "opening_file",
        "processing_records",
        "persisting_results",
        "completed",
        "failed",
    }
    history = job.pipeline_stage_history
    if not isinstance(history, list) or len(history) > 8:
        raise ValueError("invalid import stage history")
    stages: list[dict[str, str | None]] = []
    for entry in history:
        if (
            not isinstance(entry, dict)
            or set(entry) != {"stage", "started_at", "completed_at"}
            or not isinstance(entry.get("stage"), str)
            or entry.get("stage") not in allowed_stages
        ):
            raise ValueError("invalid import stage entry")
        started_at = _normalize_datetime(entry.get("started_at"))
        completed_at = _normalize_datetime(entry.get("completed_at"))
        if started_at is None or (
            entry.get("completed_at") is not None
            and completed_at is None
        ) or (completed_at is not None and completed_at < started_at):
            raise ValueError("invalid import stage timestamp")
        stages.append({
            "stage": entry["stage"],
            "started_at": started_at.isoformat(),
            "completed_at": completed_at.isoformat() if completed_at else None,
        })

    current_stage = job.current_stage
    if current_stage is not None and (
        not isinstance(current_stage, str)
        or current_stage not in allowed_stages
        or not stages
        or stages[-1]["stage"] != current_stage
    ):
        raise ValueError("invalid current import stage")
    if current_stage is None and stages:
        raise ValueError("current import stage is missing")
    return current_stage, stages


def _build_sla_context(item: Discrepancy) -> dict[str, Any]:
    detected_at = _normalize_datetime(item.detected_at)
    if not detected_at:
        return {"sla_status": "on_track", "sla_remaining_minutes": None}

    elapsed = max(0, int((datetime.now(UTC) - detected_at).total_seconds() // 60))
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
        if status == "assigned":
            # Assignment is represented by the assignee column, not by the
            # persisted discrepancy status value.
            rows = rows.filter(Discrepancy.assignee.isnot(None), Discrepancy.assignee != "")
        elif status:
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


@app.route("/discrepancies/<discrepancy_id>", methods=["GET"])
@require_auth("read:discrepancies")
def get_discrepancy(discrepancy_id: str):
    tenant_id = _current_tenant_id()
    if not tenant_id:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    session = _open_session()
    try:
        item = _tenant_scoped_get(session, Discrepancy, discrepancy_id, tenant_id)
        if item is None:
            return jsonify({"error": "not_found", "message": "Discrepancy record not found."}), 404
        return jsonify({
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
    if not tenant_id:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    session = SessionLocal()
    try:
        discrepancy = session.query(Discrepancy).filter(
            Discrepancy.id == discrepancy_id,
            Discrepancy.tenant_id == tenant_id,
        ).with_for_update().one_or_none()
        if not discrepancy:
            return jsonify({"error": "not_found", "message": "Discrepancy record not found."}), 404

        payload, error = _json_object()
        if error:
            return error
        error = _validate_fields(payload, {"note": (str, False)})
        if error:
            return error
        note = payload.get("note", "").strip()
        if len(note) > 1000:
            return jsonify({"error": "invalid_request", "message": "note must be 1000 characters or fewer."}), 400
        if discrepancy.resolved:
            return jsonify({"status": "resolved", "id": discrepancy.id, "idempotent_replay": True}), 200

        current_user = get_current_user()
        actor = str(getattr(current_user, "user_id", None) or getattr(current_user, "username", None) or "system")
        previous_status = discrepancy.status
        try:
            if discrepancy.status == "needs_review":
                discrepancy.status = transition_discrepancy(discrepancy.status, "reviewed")
                _append_discrepancy_event(
                    session,
                    discrepancy,
                    actor=actor,
                    from_state=previous_status,
                    to_state=discrepancy.status,
                    reason="authorized_resolution_review",
                    details={"action": "resolve"},
                )
                previous_status = discrepancy.status
            discrepancy.status = transition_discrepancy(discrepancy.status, "resolved")
        except InvalidLifecycleTransition:
            session.rollback()
            return jsonify({"error": "invalid_state_transition", "message": "Discrepancy cannot be resolved from its current state."}), 409

        discrepancy.resolved = True
        discrepancy.resolved_at = datetime.now(UTC)
        discrepancy.resolution_note = note or discrepancy.resolution_note
        _append_discrepancy_event(
            session,
            discrepancy,
            actor=actor,
            from_state=previous_status,
            to_state="resolved",
            reason="operator_resolution",
            details={"note_present": bool(note)},
        )

        persist_audit_event(session, ActionAuditRecord(
            tenant_id=tenant_id,
            actor=actor,
            action="resolve_discrepancy",
            details={"discrepancy_id": discrepancy.id, "from_state": previous_status, "to_state": "resolved"},
        ))
        session.commit()
        logger.info("Discrepancy resolved successfully: id=%s", discrepancy_id)
        return jsonify({"status": "resolved", "id": discrepancy.id}), 200
    finally:
        session.close()


@app.route("/discrepancies/<discrepancy_id>/review", methods=["POST"])
@require_auth("write:discrepancies")
def review_discrepancy(discrepancy_id: str):
    tenant_id = _current_tenant_id()
    if not tenant_id:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    session = SessionLocal()
    try:
        discrepancy = session.query(Discrepancy).filter(
            Discrepancy.id == discrepancy_id,
            Discrepancy.tenant_id == tenant_id,
        ).with_for_update().one_or_none()
        if discrepancy is None:
            return jsonify({"error": "not_found", "message": "Discrepancy record not found."}), 404

        payload, error = _json_object()
        if error:
            return error
        error = _validate_fields(payload, {"reason": (str, True)})
        if error:
            return error
        reason = payload["reason"].strip()
        if not reason or len(reason) > 1000:
            return jsonify({"error": "invalid_request", "message": "reason must be between 1 and 1000 characters."}), 400
        if discrepancy.resolved:
            return jsonify({"error": "invalid_state_transition", "message": "A resolved discrepancy cannot be reviewed."}), 409
        if discrepancy.status == "reviewed":
            return jsonify({"status": "reviewed", "id": discrepancy.id, "idempotent_replay": True}), 200

        current_user = get_current_user()
        actor = str(getattr(current_user, "user_id", None) or getattr(current_user, "username", None) or "system")
        previous_status = discrepancy.status
        try:
            discrepancy.status = transition_discrepancy(discrepancy.status, "reviewed")
        except InvalidLifecycleTransition:
            session.rollback()
            return jsonify({"error": "invalid_state_transition", "message": "Discrepancy cannot be reviewed from its current state."}), 409

        _append_discrepancy_event(
            session,
            discrepancy,
            actor=actor,
            from_state=previous_status,
            to_state="reviewed",
            reason=reason,
            details={"action": "review"},
        )
        persist_audit_event(session, ActionAuditRecord(
            tenant_id=tenant_id,
            actor=actor,
            action="review_discrepancy",
            details={"discrepancy_id": discrepancy.id, "from_state": previous_status, "to_state": "reviewed"},
        ))
        session.commit()
        return jsonify({"status": "reviewed", "id": discrepancy.id}), 200
    finally:
        session.close()


@app.route("/discrepancies/<discrepancy_id>/events", methods=["GET"])
@require_auth("read:discrepancies")
def discrepancy_event_history(discrepancy_id: str):
    tenant_id = _current_tenant_id()
    if not tenant_id:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    page, error = _query_int("page", 1, 1, 1000000)
    if error:
        return error
    per_page, error = _query_int("per_page", 50, 1, 100)
    if error:
        return error

    session = _open_session()
    try:
        discrepancy = _tenant_scoped_get(session, Discrepancy, discrepancy_id, tenant_id)
        if discrepancy is None:
            return jsonify({"error": "not_found", "message": "Discrepancy record not found."}), 404
        events = session.query(DiscrepancyEvent).filter(
            DiscrepancyEvent.tenant_id == tenant_id,
            DiscrepancyEvent.discrepancy_id == discrepancy.id,
        )
        total = events.count()
        items = events.order_by(
            DiscrepancyEvent.created_at.desc(),
            DiscrepancyEvent.id.desc(),
        ).offset((page - 1) * per_page).limit(per_page).all()
        return jsonify({
            "page": page,
            "per_page": per_page,
            "total": total,
            "items": [{
                "id": event.id,
                "from_state": event.from_state,
                "to_state": event.to_state,
                "actor": event.actor,
                "reason": event.reason,
                "correlation_id": event.correlation_id,
                "details": event.details or {},
                "created_at": event.created_at.isoformat() if event.created_at else None,
            } for event in items],
        }), 200
    finally:
        session.close()


@app.route("/discrepancies/bulk-resolve", methods=["POST"])
@require_auth("bulk:operations")
def bulk_resolve_discrepancies():
    tenant_id = _current_tenant_id()
    if not tenant_id:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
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
        if len(ids) > 100 or any(not isinstance(item, str) or not item for item in ids):
            return jsonify({"error": "invalid_request", "message": "ids must contain at most 100 non-empty strings."}), 400
        if len(note) > 1000:
            return jsonify({"error": "invalid_request", "message": "note must be 1000 characters or fewer."}), 400
        current_user = get_current_user()
        actor = str(getattr(current_user, "user_id", None) or getattr(current_user, "username", None) or "system")

        updated = 0
        skipped_ids = []
        resolved_ids = []
        for discrepancy_id in dict.fromkeys(ids):
            discrepancy = session.query(Discrepancy).filter(
                Discrepancy.id == discrepancy_id,
                Discrepancy.tenant_id == tenant_id,
            ).with_for_update().one_or_none()
            if not discrepancy:
                skipped_ids.append(discrepancy_id)
                continue
            if discrepancy.resolved:
                resolved_ids.append(discrepancy.id)
                continue
            previous_status = discrepancy.status
            try:
                if discrepancy.status == "needs_review":
                    discrepancy.status = transition_discrepancy(discrepancy.status, "reviewed")
                    _append_discrepancy_event(
                        session,
                        discrepancy,
                        actor=actor,
                        from_state=previous_status,
                        to_state="reviewed",
                        reason="authorized_bulk_resolution_review",
                        details={"action": "bulk_resolve"},
                    )
                    previous_status = "reviewed"
                discrepancy.status = transition_discrepancy(discrepancy.status, "resolved")
            except InvalidLifecycleTransition:
                skipped_ids.append(discrepancy_id)
                continue
            discrepancy.resolved = True
            discrepancy.resolved_at = datetime.now(UTC)
            discrepancy.resolution_note = note.strip() or discrepancy.resolution_note
            discrepancy.timeline = discrepancy.timeline or []
            discrepancy.timeline.append({
                "ts": datetime.now(UTC).isoformat(),
                "event": "bulk_resolved",
                "message": "Discrepancy resolved by an authorized bulk operation.",
            })
            _append_discrepancy_event(
                session,
                discrepancy,
                actor=actor,
                from_state=previous_status,
                to_state="resolved",
                reason="operator_bulk_resolution",
                details={"note_present": bool(note.strip())},
            )
            updated += 1
            resolved_ids.append(discrepancy.id)

        if resolved_ids:
            # One audit record for the whole batch (not per row): resolve_discrepancy
            # already covers the single-item case, and a bulk action is one operator
            # decision, so it should read back as one event with every id it touched.
            persist_audit_event(session, ActionAuditRecord(
                tenant_id=tenant_id or "default",
                actor=actor,
                action="bulk_resolve_discrepancies",
                details={"discrepancy_ids": resolved_ids, "note_present": bool(note.strip()), "skipped_ids": skipped_ids},
            ))
        session.commit()
        logger.info("Bulk resolved %s discrepancies successfully", updated)
        return jsonify({"status": "resolved", "updated": updated, "skipped_ids": skipped_ids}), 200
    finally:
        session.close()


@app.route("/discrepancies/<discrepancy_id>/notes", methods=["POST"])
@require_auth("write:discrepancies")
def save_notes(discrepancy_id: str):
    tenant_id = _current_tenant_id()
    if not tenant_id:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    session = SessionLocal()
    try:
        discrepancy = session.query(Discrepancy).filter(
            Discrepancy.id == discrepancy_id,
            Discrepancy.tenant_id == tenant_id,
        ).with_for_update().one_or_none()
        if not discrepancy:
            return jsonify({"error": "not_found", "message": "Discrepancy record not found."}), 404

        payload, error = _json_object()
        if error:
            return error
        error = _validate_fields(payload, {"note": (str, True)})
        if error:
            return error
        note = payload.get("note", "").strip()
        if len(note) > 2000:
            return jsonify({"error": "invalid_request", "message": "note must be 2000 characters or fewer."}), 400
        if note:
            idempotency_key = request.headers.get("Idempotency-Key", "").strip()
            if len(idempotency_key) > 128 or any(ord(char) < 32 for char in idempotency_key):
                return jsonify({"error": "invalid_request", "message": "Idempotency-Key must be 128 characters or fewer."}), 400
            note_hash = hashlib.sha256(note.encode("utf-8")).hexdigest()
            event_key = None
            if idempotency_key:
                event_key = "operator-note:" + hashlib.sha256(
                    f"{tenant_id}\0{discrepancy.id}\0{idempotency_key}".encode("utf-8")
                ).hexdigest()
                existing_event = session.query(DiscrepancyEvent).filter_by(
                    tenant_id=tenant_id,
                    event_key=event_key,
                ).one_or_none()
                if existing_event is not None:
                    if (existing_event.details or {}).get("request_hash") != note_hash:
                        return jsonify({"error": "idempotency_key_reused", "message": "Idempotency-Key was already used with a different note."}), 409
                    return jsonify({
                        "status": "saved",
                        "notes": discrepancy.notes or "",
                        "idempotent_replay": True,
                    }), 200
            current_user = get_current_user()
            actor = str(getattr(current_user, "user_id", None) or getattr(current_user, "username", None) or "system")
            discrepancy.notes = (discrepancy.notes + f"\n- {note}") if discrepancy.notes else f"- {note}"
            discrepancy.timeline = discrepancy.timeline or []
            discrepancy.timeline.append({
                "ts": datetime.now(UTC).isoformat(),
                "event": "note_added",
                "message": note,
            })
            _append_discrepancy_event(
                session,
                discrepancy,
                actor=actor,
                from_state=discrepancy.status,
                to_state=discrepancy.status,
                reason="operator_note_added",
                details={"note": note, "request_hash": note_hash},
                event_key=event_key,
            )
            persist_audit_event(session, ActionAuditRecord(
                tenant_id=tenant_id,
                actor=actor,
                action="add_discrepancy_note",
                details={"discrepancy_id": discrepancy.id, "note_length": len(note)},
            ))
            session.commit()

        return jsonify({"status": "saved", "notes": discrepancy.notes or ""}), 200
    finally:
        session.close()


@app.route("/discrepancies/<discrepancy_id>/assign", methods=["POST"])
@require_auth("write:discrepancies")
def assign_discrepancy(discrepancy_id: str):
    tenant_id = _current_tenant_id()
    if not tenant_id:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    session = SessionLocal()
    try:
        discrepancy = session.query(Discrepancy).filter(
            Discrepancy.id == discrepancy_id,
            Discrepancy.tenant_id == tenant_id,
        ).with_for_update().one_or_none()
        if not discrepancy:
            return jsonify({"error": "not_found", "message": "Discrepancy record not found."}), 404

        payload, error = _json_object()
        if error:
            return error
        error = _validate_fields(payload, {"assignee": (str, True)})
        if error:
            return error
        assignee = payload.get("assignee", "").strip()
        if len(assignee) > 128:
            return jsonify({"error": "invalid_request", "message": "assignee must be 128 characters or fewer."}), 400
        if discrepancy.assignee == assignee:
            return jsonify({"status": "assigned", "assignee": discrepancy.assignee, "idempotent_replay": True}), 200
        current_user = get_current_user()
        actor = str(getattr(current_user, "user_id", None) or getattr(current_user, "username", None) or "system")
        discrepancy.assignee = assignee
        discrepancy.timeline = discrepancy.timeline or []
        discrepancy.timeline.append({
            "ts": datetime.now(UTC).isoformat(),
            "event": "assigned",
            "message": f"Assigned to {assignee}" if assignee else "Assignment cleared",
        })
        _append_discrepancy_event(
            session,
            discrepancy,
            actor=actor,
            from_state=discrepancy.status,
            to_state=discrepancy.status,
            reason="assignment_updated",
            details={"assignee": assignee or None},
        )
        persist_audit_event(session, ActionAuditRecord(
            tenant_id=tenant_id,
            actor=actor,
            action="assign_discrepancy",
            details={"discrepancy_id": discrepancy.id, "assignee_set": bool(assignee)},
        ))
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

        operator_data: dict[str, dict[str, Any]] = {}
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
            download_name=f"pesaguard_incidents_{datetime.now(UTC).strftime('%Y%m%d_%H%M%S')}.csv",
        )
    finally:
        session.close()


@app.route("/analytics/incident-trends", methods=["GET"])
@require_auth("read:discrepancies")
def analytics_incident_trends():
    tenant_id = _current_tenant_id()
    session = _open_session()
    try:
        now = datetime.now(UTC)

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
        threshold = datetime.now(UTC) - timedelta(minutes=escalation_minutes)
        query = session.query(Discrepancy).filter(
            Discrepancy.severity == "critical",
            Discrepancy.resolved.is_(False),
            Discrepancy.detected_at < threshold,
        )
        if tenant_id is not None:
            query = query.filter(Discrepancy.tenant_id == tenant_id)
        old_critical = query.all()

        escalated = 0
        escalated_ids = []
        for incident in old_critical:
            if not incident.assignee:
                previous_status = incident.status
                try:
                    incident.status = transition_discrepancy(incident.status, "escalated")
                except InvalidLifecycleTransition:
                    continue
                incident.assignee = "On-Call Lead"
                incident.timeline = incident.timeline or []
                incident.timeline.append({
                    "ts": datetime.now(UTC).isoformat(),
                    "event": "auto_escalated",
                    "message": f"Auto-escalated after {escalation_minutes} minutes (critical SLA breach)",
                })
                _append_discrepancy_event(
                    session,
                    incident,
                    actor="system:critical_sla_escalation",
                    from_state=previous_status,
                    to_state="escalated",
                    reason="critical_sla_breach",
                    details={"threshold_minutes": escalation_minutes, "assignee": incident.assignee},
                )
                escalated += 1
                escalated_ids.append(incident.id)

        if escalated_ids:
            persist_audit_event(session, ActionAuditRecord(
                tenant_id=tenant_id or "default",
                actor="system:critical_sla_escalation",
                action="auto_escalate_discrepancies",
                details={"discrepancy_ids": escalated_ids, "threshold_minutes": escalation_minutes},
            ))

        session.commit()
        return jsonify({"status": "escalated", "count": escalated, "threshold_minutes": escalation_minutes}), 200
    finally:
        session.close()


@app.route("/incidents/filters/presets", methods=["GET", "POST"])
@require_auth("read:discrepancies")
def incident_filter_presets():
    """Return the tenant's discrepancy/incident search filter presets.

    Three presets (critical_open, needs_review, all) always exist. POST adds
    or replaces one more, scoped to the caller's tenant, persisted in
    discrepancy_filter_presets -- it used to return 201 without saving
    anything at all.
    """
    default_presets = {
        "critical_open": {"severity": "critical", "resolved": "open"},
        "needs_review": {"status": "needs_review"},
        "all": {},
    }
    tenant_id = _current_tenant_id() or "default"
    session = _open_session()
    try:
        if request.method == "POST":
            current_user = get_current_user()
            if _api_auth_required() and (current_user is None or not AuthRBAC.check_permission(current_user, "write:discrepancies")):
                return jsonify({"error": "insufficient_permissions", "message": "Write permission required."}), 403
            payload, error = _json_object()
            if error:
                return error
            error = _validate_fields(payload, {"name": (str, False), "filters": (dict, False)})
            if error:
                return error
            name = str(payload.get("name") or "custom_preset").strip()
            if not name:
                return jsonify({"error": "missing_name", "message": "Preset name is required."}), 400
            filters = payload.get("filters") or {}
            actor = getattr(current_user, "user_id", None) or getattr(current_user, "username", None)
            existing = (
                session.query(DiscrepancyFilterPreset)
                .filter(DiscrepancyFilterPreset.tenant_id == tenant_id, DiscrepancyFilterPreset.name == name)
                .one_or_none()
            )
            if existing:
                existing.filters = filters
                existing.owner_user_id = actor
            else:
                session.add(DiscrepancyFilterPreset(
                    id=str(uuid.uuid4()),
                    tenant_id=tenant_id,
                    owner_user_id=actor,
                    name=name,
                    filters=filters,
                ))
            session.commit()
            saved = dict(default_presets)
            for preset in session.query(DiscrepancyFilterPreset).filter(DiscrepancyFilterPreset.tenant_id == tenant_id):
                saved[preset.name] = preset.filters
            return jsonify({"status": "saved", "presets": saved}), 201

        presets = dict(default_presets)
        for preset in session.query(DiscrepancyFilterPreset).filter(DiscrepancyFilterPreset.tenant_id == tenant_id):
            presets[preset.name] = preset.filters
        return jsonify({"presets": presets}), 200
    finally:
        session.close()


@app.route("/api/v1/search/_definition", methods=["GET"])
@require_auth()
def tenant_unified_search_definition():
    """Search real tenant-scoped resources for the active organization."""
    requested_tenant = request.headers.get("X-Tenant-ID", "").strip()
    query = str(request.args.get("q") or "").strip()
    limit = min(max(request.args.get("limit", 12, type=int), 1), 25)
    if len(query) < 2:
        return jsonify({"results": [], "next_cursor": None}), 200
    if len(query) > 200:
        return jsonify({
            "error": "invalid_search_query",
            "message": "Search queries must be 200 characters or fewer.",
        }), 400

    tenant_id = _current_tenant_id()
    organization_id = _current_organization_id()
    if not tenant_id:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403

    principal = get_current_user()
    permissions = set(getattr(principal, "permissions", []) or [])
    scope = getattr(principal, "scope", "") or ""
    if isinstance(scope, str):
        permissions.update(scope.split())

    requested_types = [
        str(item).strip().lower()
        for item in str(request.args.get("types") or "").split(",")
        if str(item).strip()
    ]
    allowed_types = {
        "transaction": "read:transactions",
        "discrepancy": "read:discrepancies",
        "reconciliation": "read:discrepancies",
        "risk": "read:transactions",
        "import": "read:transactions",
        "provider": "read:providers",
        "mpesa": "read:providers",
    }
    types = requested_types or list(allowed_types)
    types = [item for item in types if item in allowed_types and allowed_types[item] in permissions]
    if not types:
        return jsonify({"results": [], "next_cursor": None}), 200

    pattern = f"%{query}%"
    results: list[dict[str, Any]] = []
    session = _open_session(read_only=True)
    try:
        if "transaction" in types:
            transaction_scope = session.query(Transaction).filter(Transaction.tenant_id == tenant_id)
            if organization_id:
                shortcodes = {
                    str(row.shortcode)
                    for row in session.query(MpesaIntegration.shortcode).filter(
                        MpesaIntegration.organization_id == organization_id,
                        MpesaIntegration.tenant_id == tenant_id,
                    ).all()
                    if str(row.shortcode).strip()
                }
                if shortcodes:
                    transaction_scope = transaction_scope.filter(Transaction.provider_account_id.in_(sorted(shortcodes)))
                else:
                    transaction_scope = transaction_scope.filter(Transaction.provider_account_id == "__no_organization_accounts__")
            rows = transaction_scope.filter(
                (Transaction.trans_id.ilike(pattern))
                | (Transaction.provider_transaction_id.ilike(pattern))
                | (Transaction.external_reference.ilike(pattern))
                | (Transaction.status.ilike(pattern))
            ).order_by(Transaction.created_at.desc()).limit(limit).all()
            results.extend({
                "id": row.id,
                "type": "transaction",
                "title": row.provider_transaction_id or row.external_reference or row.trans_id,
                "description": f"{row.provider.upper()} · {row.currency} {row.trans_amount}",
                "status": row.status,
                "route": f"/transactions/{row.id}",
            } for row in rows)

        if "discrepancy" in types:
            rows = session.query(Discrepancy).filter(
                Discrepancy.tenant_id == tenant_id,
                (
                    Discrepancy.id.ilike(pattern)
                    | Discrepancy.trans_id.ilike(pattern)
                    | Discrepancy.anomaly_type.ilike(pattern)
                    | Discrepancy.status.ilike(pattern)
                ),
            ).order_by(Discrepancy.detected_at.desc()).limit(limit).all()
            results.extend({
                "id": row.id,
                "type": "discrepancy",
                "title": row.id,
                "description": f"{row.anomaly_type.replace('_', ' ').title()} · Transaction {row.trans_id}",
                "status": row.status,
                "route": f"/exceptions/{row.id}",
            } for row in rows)

        if "reconciliation" in types:
            rows = session.query(ReconciliationMatch).filter(
                ReconciliationMatch.tenant_id == tenant_id,
                (
                    ReconciliationMatch.id.ilike(pattern)
                    | ReconciliationMatch.transaction_id.ilike(pattern)
                    | ReconciliationMatch.status.ilike(pattern)
                ),
            ).order_by(ReconciliationMatch.created_at.desc()).limit(limit).all()
            results.extend({
                "id": row.id,
                "type": "reconciliation",
                "title": row.id,
                "description": f"Transaction {row.transaction_id}",
                "status": row.status,
                "route": f"/reconciliation-results",
            } for row in rows)

        if "risk" in types:
            rows = session.query(FraudRiskAssessment).filter(
                FraudRiskAssessment.tenant_id == tenant_id,
                (
                    FraudRiskAssessment.id.ilike(pattern)
                    | FraudRiskAssessment.transaction_id.ilike(pattern)
                    | FraudRiskAssessment.risk_level.ilike(pattern)
                    | FraudRiskAssessment.action.ilike(pattern)
                ),
            ).order_by(FraudRiskAssessment.created_at.desc()).limit(limit).all()
            results.extend({
                "id": row.id,
                "type": "risk",
                "title": row.id,
                "description": f"{row.risk_level} risk · Transaction {row.transaction_id}",
                "status": row.risk_level,
                "route": f"/fraud-detection",
            } for row in rows)

        if "import" in types:
            rows = session.query(ImportJob).filter(
                ImportJob.tenant_id == tenant_id,
                (
                    ImportJob.id.ilike(pattern)
                    | ImportJob.source.ilike(pattern)
                    | ImportJob.filename.ilike(pattern)
                    | ImportJob.status.ilike(pattern)
                ),
            ).order_by(ImportJob.created_at.desc()).limit(limit).all()
            results.extend({
                "id": row.id,
                "type": "import",
                "title": row.filename,
                "description": f"{row.source} · {row.records_received} records",
                "status": row.status,
                "route": f"/import-sync-activity",
            } for row in rows)

        if "provider" in types or "mpesa" in types:
            rows = session.query(MpesaIntegration).filter(
                MpesaIntegration.tenant_id == tenant_id,
                (
                    MpesaIntegration.id.ilike(pattern)
                    | MpesaIntegration.shortcode.ilike(pattern)
                    | MpesaIntegration.business_name.ilike(pattern)
                    | MpesaIntegration.status.ilike(pattern)
                ),
            ).order_by(MpesaIntegration.created_at.desc()).limit(limit).all()
            results.extend({
                "id": row.id,
                "type": "mpesa",
                "title": row.business_name or row.shortcode,
                "description": f"{row.account_type} · {row.environment}",
                "status": row.status,
                "route": "/integrations",
            } for row in rows)

        results.sort(key=lambda item: item["title"].lower())
        return jsonify({"results": results[:limit], "next_cursor": None}), 200
    except SQLAlchemyError:
        logger.exception("Tenant unified search failed")
        return jsonify({
            "error": "search_unavailable",
            "message": "Search is temporarily unavailable.",
        }), 503
    finally:
        session.close()


@app.route("/api/v1/search", methods=["GET"])
@require_auth()
def tenant_unified_search():
    """Search permitted, tenant-scoped records for the active organization."""
    requested_tenant = request.headers.get("X-Tenant-ID", "").strip()
    query = str(request.args.get("q") or "").strip()
    if len(query) < 2:
        return jsonify({"results": [], "next_cursor": None}), 200
    if len(query) > 200:
        return jsonify({
            "error": "invalid_search_query",
            "message": "Search queries must be 200 characters or fewer.",
        }), 400
    limit = min(max(request.args.get("limit", 12, type=int), 1), 25)
    tenant_id = _current_tenant_id()
    organization_id = _current_organization_id()
    if not tenant_id:
        return jsonify({
            "error": "tenant_context_required",
            "message": "Authenticated tenant context is required.",
        }), 403
    if requested_tenant and requested_tenant != tenant_id:
        return jsonify({
            "error": "tenant_access_denied",
            "message": "Workspace access was denied.",
        }), 404

    principal = get_current_user()
    permissions = set(getattr(principal, "permissions", []) or [])
    scope = getattr(principal, "scope", "") or ""
    if isinstance(scope, str):
        permissions.update(scope.split())

    requested_types = [
        item.strip().lower()
        for item in str(request.args.get("types") or "").split(",")
        if item.strip()
    ]
    permission_by_type = {
        "transaction": "read:transactions",
        "discrepancy": "read:discrepancies",
        "reconciliation": "read:discrepancies",
        "risk": "read:transactions",
        "import": "read:transactions",
        "provider": "read:providers",
        "mpesa": "read:providers",
    }
    types = requested_types or list(permission_by_type)
    if _api_auth_required():
        types = [
            item for item in types
            if item in permission_by_type and permission_by_type[item] in permissions
        ]
    if not types:
        return jsonify({"results": [], "next_cursor": None}), 200

    pattern = f"%{query}%"
    results: list[dict[str, Any]] = []
    session = _open_session(read_only=True)
    try:
        if "transaction" in types:
            transaction_scope = session.query(Transaction).filter(Transaction.tenant_id == tenant_id)
            if organization_id:
                shortcodes = {
                    str(row.shortcode)
                    for row in session.query(MpesaIntegration.shortcode).filter(
                        MpesaIntegration.organization_id == organization_id,
                        MpesaIntegration.tenant_id == tenant_id,
                    ).all()
                    if str(row.shortcode).strip()
                }
                if shortcodes:
                    transaction_scope = transaction_scope.filter(Transaction.provider_account_id.in_(sorted(shortcodes)))
                else:
                    transaction_scope = transaction_scope.filter(
                        Transaction.provider_account_id == "__no_organization_accounts__"
                    )
            rows = transaction_scope.filter(
                Transaction.trans_id.ilike(pattern)
                | Transaction.provider_transaction_id.ilike(pattern)
                | Transaction.external_reference.ilike(pattern)
            ).order_by(Transaction.created_at.desc()).limit(limit).all()
            results.extend({
                "id": row.id,
                "type": "transaction",
                "title": row.trans_id or row.provider_transaction_id,
                "description": f"{row.provider.upper()} · {row.currency} {row.trans_amount}",
                "status": row.status,
                "route": f"/transactions/{row.id}",
            } for row in rows)

        if "discrepancy" in types:
            rows = session.query(Discrepancy).filter(
                Discrepancy.tenant_id == tenant_id,
                Discrepancy.id.ilike(pattern)
                | Discrepancy.trans_id.ilike(pattern)
                | Discrepancy.anomaly_type.ilike(pattern),
            ).order_by(Discrepancy.detected_at.desc()).limit(limit).all()
            results.extend({
                "id": row.id,
                "type": "discrepancy",
                "title": row.id,
                "description": f"{row.anomaly_type.replace('_', ' ').title()} · Transaction {row.trans_id}",
                "status": row.status,
                "route": f"/exceptions/{row.id}",
            } for row in rows)

        if "reconciliation" in types:
            rows = session.query(ReconciliationMatch).filter(
                ReconciliationMatch.tenant_id == tenant_id,
                ReconciliationMatch.id.ilike(pattern)
                | ReconciliationMatch.transaction_id.ilike(pattern)
                | ReconciliationMatch.status.ilike(pattern),
            ).order_by(ReconciliationMatch.created_at.desc()).limit(limit).all()
            results.extend({
                "id": row.id,
                "type": "reconciliation",
                "title": row.id,
                "description": f"Transaction {row.transaction_id}",
                "status": row.status,
                "route": "/reconciliation-results",
            } for row in rows)

        if "risk" in types:
            rows = session.query(FraudRiskAssessment).filter(
                FraudRiskAssessment.tenant_id == tenant_id,
                FraudRiskAssessment.id.ilike(pattern)
                | FraudRiskAssessment.transaction_id.ilike(pattern)
                | FraudRiskAssessment.risk_level.ilike(pattern),
            ).order_by(FraudRiskAssessment.created_at.desc()).limit(limit).all()
            results.extend({
                "id": row.id,
                "type": "risk",
                "title": row.id,
                "description": f"{row.risk_level} risk · Transaction {row.transaction_id}",
                "status": row.risk_level,
                "route": "/fraud-detection",
            } for row in rows)

        if "import" in types:
            rows = session.query(ImportJob).filter(
                ImportJob.tenant_id == tenant_id,
                ImportJob.id.ilike(pattern)
                | ImportJob.source.ilike(pattern)
                | ImportJob.filename.ilike(pattern),
            ).order_by(ImportJob.created_at.desc()).limit(limit).all()
            results.extend({
                "id": row.id,
                "type": "import",
                "title": row.filename,
                "description": f"{row.source} · {row.records_received} records",
                "status": row.status,
                "route": "/import-sync-activity",
            } for row in rows)

        if "provider" in types or "mpesa" in types:
            rows = session.query(MpesaIntegration).filter(
                MpesaIntegration.tenant_id == tenant_id,
                MpesaIntegration.id.ilike(pattern)
                | MpesaIntegration.shortcode.ilike(pattern)
                | MpesaIntegration.business_name.ilike(pattern),
            ).order_by(MpesaIntegration.created_at.desc()).limit(limit).all()
            results.extend({
                "id": row.id,
                "type": "mpesa",
                "title": row.business_name or row.shortcode,
                "description": f"{row.account_type} · {row.environment}",
                "status": row.status,
                "route": "/integrations",
            } for row in rows)

        results.sort(key=lambda item: item["title"].lower())
        return jsonify({"results": results[:limit], "next_cursor": None}), 200
    except SQLAlchemyError:
        logger.exception("Tenant unified search failed")
        return jsonify({
            "error": "search_unavailable",
            "message": "Search is temporarily unavailable.",
        }), 503
    finally:
        session.close()


def _parse_overview_period() -> tuple[datetime, datetime, str, str] | tuple[None, None, str, str]:
    now = datetime.now(UTC)
    time_zone = str(request.args.get("timezone") or "Africa/Nairobi").strip()
    try:
        ZoneInfo(time_zone)
    except (ZoneInfoNotFoundError, ValueError):
        return None, None, "invalid_timezone", ""

    interval = str(request.args.get("interval") or "day").strip().lower()
    if interval not in {"hour", "day", "week", "month"}:
        return None, None, "invalid_interval", ""

    raw_from = str(request.args.get("from") or "").strip()
    raw_to = str(request.args.get("to") or "").strip()
    if not raw_from and not raw_to:
        period_to = now
        period_from = now - timedelta(days=30)
    else:
        try:
            def parse_bound(raw: str, *, end: bool) -> datetime:
                if "T" in raw:
                    parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
                else:
                    parsed = datetime.combine(
                        datetime.fromisoformat(raw).date(),
                        datetime.max.time() if end else datetime.min.time(),
                        tzinfo=ZoneInfo(time_zone),
                    )
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=UTC)
                return parsed.astimezone(UTC)
            period_from = parse_bound(raw_from, end=False) if raw_from else now - timedelta(days=30)
            period_to = parse_bound(raw_to, end=True) if raw_to else now
        except (TypeError, ValueError):
            return None, None, "invalid_date_range", ""
    if period_from > period_to:
        return None, None, "invalid_date_range", ""
    if period_to - period_from > timedelta(days=366):
        return None, None, "date_range_too_large", ""
    return period_from, period_to, time_zone, interval


@app.route("/api/v1/dashboard/overview", methods=["GET"])
@require_auth("read:analytics")
def tenant_dashboard_overview():
    """Return verified, tenant-scoped persisted Overview analytics."""
    requested_tenant = request.headers.get("X-Tenant-ID", "").strip()
    tenant_id = _current_tenant_id()
    if not tenant_id:
        return jsonify({
            "error": "tenant_context_required",
            "message": "Authenticated tenant context is required.",
        }), 403
    if requested_tenant and requested_tenant != tenant_id:
        return jsonify({
            "error": "tenant_access_denied",
            "message": "Workspace access was denied.",
        }), 404

    period_from, period_to, time_zone, interval = _parse_overview_period()
    if period_from is None:
        return jsonify({
            "error": time_zone,
            "message": "Provide a valid, bounded reporting period.",
        }), 400

    session = _open_session(read_only=True)
    try:
        organization_id = _current_organization_id()
        account_ids = None
        scoped_transaction_ids = None
        if organization_id:
            organization = session.query(Organization.id).filter(
                Organization.id == organization_id,
                Organization.tenant_id == tenant_id,
            ).first()
            if organization is None:
                return jsonify({
                    "error": "organization_not_found",
                    "message": "Workspace not found.",
                }), 404
            account_ids = {
                str(row.shortcode)
                for row in session.query(MpesaIntegration.shortcode).filter(
                    MpesaIntegration.organization_id == organization_id,
                    MpesaIntegration.tenant_id == tenant_id,
                ).all()
                if str(row.shortcode).strip()
            }

        transaction_scope = session.query(Transaction).filter(Transaction.tenant_id == tenant_id)
        if account_ids is not None:
            if account_ids:
                transaction_scope = transaction_scope.filter(Transaction.provider_account_id.in_(sorted(account_ids)))
            else:
                transaction_scope = transaction_scope.filter(Transaction.provider_account_id == "__no_organization_accounts__")
            scoped_transaction_ids = {
                str(row.trans_id)
                for row in transaction_scope.with_entities(Transaction.trans_id).all()
            }

        period_transactions = transaction_scope.filter(
            Transaction.created_at >= period_from,
            Transaction.created_at <= period_to,
        )
        period_duration = period_to - period_from
        comparison_to = period_from
        comparison_from = comparison_to - period_duration
        comparison_transactions = transaction_scope.filter(
            Transaction.created_at >= comparison_from,
            Transaction.created_at < comparison_to,
        )

        def count_and_amount(query):
            count = query.count()
            amount_rows = query.with_entities(
                Transaction.currency,
                func.coalesce(func.sum(Transaction.trans_amount), 0),
            ).group_by(Transaction.currency).all()
            return count, {str(currency): str(amount or 0) for currency, amount in amount_rows}

        period_count, period_amount = count_and_amount(period_transactions)
        comparison_count, comparison_amount = count_and_amount(comparison_transactions)
        period_status_rows = period_transactions.with_entities(
            Transaction.status,
            func.count(Transaction.id),
        ).group_by(Transaction.status).all()
        period_status = {str(status): count for status, count in period_status_rows}

        transaction_trend_rows = period_transactions.with_entities(
            Transaction.created_at,
            Transaction.status,
            Transaction.trans_amount,
            Transaction.currency,
        ).order_by(Transaction.created_at.asc()).all()
        trend_buckets: dict[str, dict[str, int | str]] = {}
        for created_at, status, _amount, currency in transaction_trend_rows:
            if created_at.tzinfo is None:
                local_created = created_at.replace(tzinfo=UTC).astimezone(ZoneInfo(time_zone))
            else:
                local_created = created_at.astimezone(ZoneInfo(time_zone))
            if interval == "hour":
                key = local_created.strftime("%Y-%m-%dT%H:00:00")
            elif interval == "week":
                key = (local_created - timedelta(days=local_created.weekday())).strftime("%Y-%m-%d")
            elif interval == "month":
                key = local_created.strftime("%Y-%m-01")
            else:
                key = local_created.strftime("%Y-%m-%d")
            bucket = trend_buckets.setdefault(key, {"timestamp": key, "count": 0, "successful": 0, "failed": 0, "pending": 0})
            bucket["count"] = int(bucket["count"]) + 1
            normalized = str(status).upper()
            if normalized in {"RECONCILED", "VALIDATED"}:
                bucket["successful"] = int(bucket["successful"]) + 1
            elif normalized in {"FAILED", "REJECTED"}:
                bucket["failed"] = int(bucket["failed"]) + 1
            else:
                bucket["pending"] = int(bucket["pending"]) + 1
        transaction_trend = list(trend_buckets.values())

        discrepancy_scope = session.query(Discrepancy).filter(Discrepancy.tenant_id == tenant_id)
        if scoped_transaction_ids is not None:
            if scoped_transaction_ids:
                discrepancy_scope = discrepancy_scope.filter(Discrepancy.trans_id.in_(sorted(scoped_transaction_ids)))
            else:
                discrepancy_scope = discrepancy_scope.filter(Discrepancy.trans_id == "__no_organization_transactions__")
        period_discrepancies = discrepancy_scope.filter(
            Discrepancy.detected_at >= period_from,
            Discrepancy.detected_at <= period_to,
        )
        comparison_discrepancies = discrepancy_scope.filter(
            Discrepancy.detected_at >= comparison_from,
            Discrepancy.detected_at < comparison_to,
        )
        discrepancy_count = discrepancy_scope.count()
        open_discrepancies = discrepancy_scope.filter(Discrepancy.resolved.is_(False)).count()
        resolved_discrepancies = discrepancy_scope.filter(Discrepancy.resolved.is_(True)).count()
        severity_rows = period_discrepancies.with_entities(Discrepancy.severity, func.count(Discrepancy.id)).group_by(Discrepancy.severity).all()
        status_rows = period_discrepancies.with_entities(Discrepancy.status, func.count(Discrepancy.id)).group_by(Discrepancy.status).all()
        discrepancy_trend_rows = period_discrepancies.with_entities(Discrepancy.detected_at, Discrepancy.resolved).all()

        discrepancy_trend: dict[str, dict[str, int | str]] = {}
        for detected_at, resolved in discrepancy_trend_rows:
            if detected_at.tzinfo is None:
                local_detected = detected_at.replace(tzinfo=UTC).astimezone(ZoneInfo(time_zone))
            else:
                local_detected = detected_at.astimezone(ZoneInfo(time_zone))
            key = local_detected.strftime("%Y-%m-%d")
            bucket = discrepancy_trend.setdefault(key, {"timestamp": key, "created": 0, "resolved": 0, "outstanding": 0})
            bucket["created"] = int(bucket["created"]) + 1
            if resolved:
                bucket["resolved"] = int(bucket["resolved"]) + 1
        for bucket in discrepancy_trend.values():
            bucket["outstanding"] = max(0, int(bucket["created"]) - int(bucket["resolved"]))

        reconciliation_scope = session.query(ReconciliationMatch).filter(ReconciliationMatch.tenant_id == tenant_id)
        if scoped_transaction_ids:
            reconciliation_scope = reconciliation_scope.filter(ReconciliationMatch.transaction_id.in_(sorted(scoped_transaction_ids)))
        elif scoped_transaction_ids is not None:
            reconciliation_scope = reconciliation_scope.filter(ReconciliationMatch.transaction_id == "__no_organization_transactions__")
        period_reconciliation = reconciliation_scope.filter(
            ReconciliationMatch.created_at >= period_from,
            ReconciliationMatch.created_at <= period_to,
        )
        reconciliation_status_rows = period_reconciliation.with_entities(
            ReconciliationMatch.status,
            func.count(ReconciliationMatch.id),
        ).group_by(ReconciliationMatch.status).all()
        reconciliation_outcomes = {str(status): count for status, count in reconciliation_status_rows}
        eligible_reconciliation_count = sum(
            count for status, count in reconciliation_outcomes.items()
            if status not in {"PENDING", "EXCEPTION"}
        )
        matched_reconciliation_count = reconciliation_outcomes.get("MATCHED", 0)
        reconciliation_rate = (
            round((matched_reconciliation_count / eligible_reconciliation_count) * 100, 2)
            if eligible_reconciliation_count else None
        )
        reconciliation_trend_rows = period_reconciliation.with_entities(
            ReconciliationMatch.created_at,
            ReconciliationMatch.status,
        ).all()
        reconciliation_trend: dict[str, dict[str, int | str]] = {}
        for created_at, status in reconciliation_trend_rows:
            if created_at.tzinfo is None:
                local_created = created_at.replace(tzinfo=UTC).astimezone(ZoneInfo(time_zone))
            else:
                local_created = created_at.astimezone(ZoneInfo(time_zone))
            key = local_created.strftime("%Y-%m-%d")
            bucket = reconciliation_trend.setdefault(key, {"timestamp": key, "MATCHED": 0, "UNMATCHED": 0, "PARTIAL": 0, "PENDING": 0})
            normalized = str(status).upper()
            if normalized in bucket:
                bucket[normalized] = int(bucket[normalized]) + 1
            else:
                bucket["UNMATCHED"] = int(bucket["UNMATCHED"]) + 1

        risk_scope = session.query(FraudRiskAssessment).filter(FraudRiskAssessment.tenant_id == tenant_id)
        if scoped_transaction_ids:
            risk_scope = risk_scope.filter(FraudRiskAssessment.transaction_id.in_(sorted(scoped_transaction_ids)))
        elif scoped_transaction_ids is not None:
            risk_scope = risk_scope.filter(FraudRiskAssessment.transaction_id == "__no_organization_transactions__")
        period_risk = risk_scope.filter(
            FraudRiskAssessment.created_at >= period_from,
            FraudRiskAssessment.created_at <= period_to,
        )
        risk_rows = period_risk.with_entities(
            FraudRiskAssessment.risk_level,
            func.count(FraudRiskAssessment.id),
        ).group_by(FraudRiskAssessment.risk_level).all()
        risk_distribution = {str(level): count for level, count in risk_rows}

        processed_scope = session.query(ProcessedTransaction).filter(ProcessedTransaction.tenant_id == tenant_id)
        if account_ids:
            processed_scope = processed_scope.filter(ProcessedTransaction.provider_account_id.in_(sorted(account_ids)))
        elif account_ids is not None:
            processed_scope = processed_scope.filter(ProcessedTransaction.provider_account_id == "__no_organization_accounts__")
        period_processed = processed_scope.filter(
            ProcessedTransaction.received_at >= period_from,
            ProcessedTransaction.received_at <= period_to,
        )
        callback_status_rows = period_processed.with_entities(
            ProcessedTransaction.status,
            func.count(ProcessedTransaction.id),
        ).group_by(ProcessedTransaction.status).all()
        callback_summary = {str(status): count for status, count in callback_status_rows}
        callback_trend_rows = period_processed.with_entities(
            ProcessedTransaction.received_at,
            ProcessedTransaction.status,
        ).all()
        callback_trend: dict[str, dict[str, int | str]] = {}
        for received_at, status in callback_trend_rows:
            if received_at.tzinfo is None:
                local_received = received_at.replace(tzinfo=UTC).astimezone(ZoneInfo(time_zone))
            else:
                local_received = received_at.astimezone(ZoneInfo(time_zone))
            key = local_received.strftime("%Y-%m-%d")
            bucket = callback_trend.setdefault(key, {"timestamp": key, "successful": 0, "failed": 0, "pending": 0})
            normalized = str(status).lower()
            if normalized in {"validated", "stored"}:
                bucket["successful"] = int(bucket["successful"]) + 1
            elif normalized == "failed":
                bucket["failed"] = int(bucket["failed"]) + 1
            else:
                bucket["pending"] = int(bucket["pending"]) + 1

        import_scope = session.query(ImportJob).filter(ImportJob.tenant_id == tenant_id)
        period_imports = import_scope.filter(
            ImportJob.created_at >= period_from,
            ImportJob.created_at <= period_to,
        )
        import_status_rows = period_imports.with_entities(
            ImportJob.status,
            func.count(ImportJob.id),
        ).group_by(ImportJob.status).all()
        import_status = {str(status): count for status, count in import_status_rows}

        mpesa_scope = session.query(MpesaIntegration).filter(MpesaIntegration.tenant_id == tenant_id)
        if organization_id:
            mpesa_scope = mpesa_scope.filter(MpesaIntegration.organization_id == organization_id)

        now = datetime.now(UTC)
        recent_cutoff = now - timedelta(days=30)
        all_transaction_count = transaction_scope.count()
        all_transaction_status_rows = transaction_scope.with_entities(
            Transaction.status,
            func.count(Transaction.id),
        ).group_by(Transaction.status).all()
        all_amount_rows = transaction_scope.with_entities(
            Transaction.currency,
            func.coalesce(func.sum(Transaction.trans_amount), 0),
        ).group_by(Transaction.currency).all()
        recent_transactions = transaction_scope.filter(Transaction.created_at >= recent_cutoff).count()
        recent_discrepancies = discrepancy_scope.filter(Discrepancy.detected_at >= recent_cutoff).count()

        comparison_count_value = comparison_transactions.count()
        transaction_change = (
            round(((period_count - comparison_count_value) / comparison_count_value) * 100, 2)
            if comparison_count_value else None
        )

        mpesa_integrations = mpesa_scope.count()
        mpesa_status_rows = mpesa_scope.with_entities(
            MpesaIntegration.status,
            func.count(MpesaIntegration.id),
        ).group_by(MpesaIntegration.status).all()

        recent_discrepancy_items = period_discrepancies.order_by(
            Discrepancy.detected_at.desc(),
        ).limit(8).all()
        recent_risk_items = period_risk.order_by(
            FraudRiskAssessment.created_at.desc(),
        ).limit(8).all()
        recent_transaction_items = period_transactions.order_by(
            Transaction.created_at.desc(),
        ).limit(8).all()

        def percentage_change(current: int, previous: int) -> float | None:
            return round(((current - previous) / previous) * 100, 2) if previous else None

        discrepancy_change = percentage_change(
            period_discrepancies.count(),
            comparison_discrepancies.count(),
        )

        alerts: list[dict[str, Any]] = []
        for item in recent_discrepancy_items:
            if not item.resolved and item.severity == "critical":
                alerts.append({
                    "severity": "critical",
                    "description": "Critical discrepancy requires review.",
                    "reference": item.id,
                    "detected_at": item.detected_at.isoformat(),
                    "resource": "exceptions",
                })
        failed_import_count = import_status.get("failed", 0)
        if failed_import_count:
            alerts.append({
                "severity": "high",
                "description": f"{failed_import_count} import job(s) failed in the selected period.",
                "reference": None,
                "detected_at": period_to.isoformat(),
                "resource": "processing-jobs",
            })
        callback_failed = callback_summary.get("failed", 0)
        if callback_failed:
            alerts.append({
                "severity": "high",
                "description": f"{callback_failed} M-Pesa callback(s) failed in the selected period.",
                "reference": None,
                "detected_at": period_to.isoformat(),
                "resource": "integrations",
            })

        return jsonify({
            "tenant_id": tenant_id,
            "organization_id": organization_id,
            "generated_at": now.isoformat(),
            "data_source": "persisted_tenant_records",
            "period": {
                "from": period_from.isoformat(),
                "to": period_to.isoformat(),
                "timezone": time_zone,
                "interval": interval,
                "comparison_from": comparison_from.isoformat(),
                "comparison_to": comparison_to.isoformat(),
            },
            "kpis": {
                "transaction_count": {
                    "value": period_count,
                    "comparison_value": comparison_count_value,
                    "change_percent": transaction_change,
                },
                "transaction_value": {
                    "currency_amounts": period_amount,
                    "comparison_currency_amounts": comparison_amount,
                },
                "reconciliation_rate": {
                    "value": reconciliation_rate,
                    "eligible_count": eligible_reconciliation_count,
                    "matched_count": matched_reconciliation_count,
                },
                "open_discrepancies": {
                    "value": open_discrepancies,
                    "period_created": period_discrepancies.count(),
                    "change_percent": discrepancy_change,
                },
                "risk": {
                    "assessments": sum(risk_distribution.values()),
                    "high_or_critical": risk_distribution.get("HIGH", 0) + risk_distribution.get("CRITICAL", 0),
                },
                "processing": {
                    "imports": import_status,
                    "transaction_outbox_pending": session.query(TransactionOutbox).filter(
                        TransactionOutbox.tenant_id == tenant_id,
                        TransactionOutbox.status.in_(["pending", "failed", "processing"]),
                    ).count(),
                    "reconciliation_outbox_pending": session.query(ReconciliationOutbox).filter(
                        ReconciliationOutbox.tenant_id == tenant_id,
                        ReconciliationOutbox.status.in_(["pending", "failed", "processing"]),
                    ).count(),
                },
            },
            "transactions": {
                "total": all_transaction_count,
                "recent_30_days": recent_transactions,
                "amount_by_currency": {str(currency): str(amount or 0) for currency, amount in all_amount_rows},
                "by_status": {str(status): count for status, count in all_transaction_status_rows},
                "period_count": period_count,
                "period_amount": period_amount,
                "period_status": period_status,
                "trend": transaction_trend,
                "recent": [
                    {
                        "id": item.id,
                        "trans_id": item.trans_id,
                        "provider_transaction_id": item.provider_transaction_id,
                        "currency": item.currency,
                        "trans_amount": str(item.trans_amount),
                        "status": item.status,
                        "created_at": item.created_at.isoformat(),
                    } for item in recent_transaction_items
                ],
            },
            "discrepancies": {
                "total": discrepancy_count,
                "recent_30_days": recent_discrepancies,
                "open": open_discrepancies,
                "resolved": resolved_discrepancies,
                "period_count": period_discrepancies.count(),
                "comparison_count": comparison_discrepancies.count(),
                "by_severity": {str(severity): count for severity, count in severity_rows},
                "by_status": {str(status): count for status, count in status_rows},
                "trend": list(discrepancy_trend.values()),
                "recent": [
                    {
                        "id": item.id,
                        "trans_id": item.trans_id,
                        "anomaly_type": item.anomaly_type,
                        "status": item.status,
                        "severity": item.severity,
                        "resolved": item.resolved,
                        "assignee": item.assignee,
                        "detected_at": item.detected_at.isoformat(),
                        "resolved_at": item.resolved_at.isoformat() if item.resolved_at else None,
                    } for item in recent_discrepancy_items
                ],
            },
            "reconciliation": {
                "outcomes": reconciliation_outcomes,
                "rate": reconciliation_rate,
                "eligible_count": eligible_reconciliation_count,
                "matched_count": matched_reconciliation_count,
                "trend": list(reconciliation_trend.values()),
            },
            "risk": {
                "assessments": sum(risk_distribution.values()),
                "high_or_critical": risk_distribution.get("HIGH", 0) + risk_distribution.get("CRITICAL", 0),
                "distribution": risk_distribution,
                "recent": [
                    {
                        "id": item.id,
                        "transaction_id": item.transaction_id,
                        "risk_level": item.risk_level,
                        "risk_score": str(item.risk_score),
                        "action": item.action,
                        "reason_codes": item.reason_codes,
                        "created_at": item.created_at.isoformat(),
                    } for item in recent_risk_items
                ],
            },
            "mpesa": {
                "integration_count": mpesa_integrations,
                "integration_status": {str(status): count for status, count in mpesa_status_rows},
                "callback_summary": callback_summary,
                "callback_trend": list(callback_trend.values()),
            },
            "processing": {
                "import_status": import_status,
            },
            "alerts": alerts,
        }), 200
    except SQLAlchemyError:
        logger.exception("Tenant dashboard overview query failed")
        return jsonify({
            "error": "dashboard_overview_unavailable",
            "message": "Dashboard metrics are temporarily unavailable.",
        }), 503
    finally:
        session.close()


@app.route("/api/v1/dashboard/setup-status", methods=["GET"])
@require_auth("read:settings")
def tenant_dashboard_setup_status():
    tenant_id = _current_tenant_id()
    organization_id = _current_organization_id()
    requested_tenant = request.headers.get("X-Tenant-ID", "").strip()
    if not tenant_id:
        return jsonify({
            "error": "tenant_context_required",
            "message": "Authenticated tenant context is required.",
        }), 403
    if requested_tenant and requested_tenant != tenant_id:
        return jsonify({
            "error": "tenant_access_denied",
            "message": "Workspace access was denied.",
        }), 404
    if not organization_id:
        return jsonify({
            "error": "organization_context_required",
            "message": "Authenticated organization context is required.",
        }), 403

    session = _open_session(read_only=True)
    try:
        organization = session.query(Organization).filter(
            Organization.id == organization_id,
            Organization.tenant_id == tenant_id,
        ).one_or_none()
        if organization is None:
            return jsonify({
                "error": "organization_not_found",
                "message": "Workspace not found.",
            }), 404

        settings = organization.settings if isinstance(organization.settings, dict) else {}
        profile_status = (
            "complete"
            if organization.name.strip() and organization.slug.strip() and organization.owner_user_id
            else "needs_attention"
        )
        operational_fields = ("time_zone", "currency", "date_format")
        operational_values = [settings.get(field) for field in operational_fields]
        operational_status = (
            "complete"
            if all(isinstance(value, str) and value.strip() for value in operational_values)
            else "not_started"
        )

        active_members = session.query(OrganizationMembership.id).filter(
            OrganizationMembership.tenant_id == tenant_id,
            OrganizationMembership.organization_id == organization_id,
            OrganizationMembership.active.is_(True),
        ).count()
        pending_invitations = session.query(OrganizationInvitation.id).filter(
            OrganizationInvitation.tenant_id == tenant_id,
            OrganizationInvitation.organization_id == organization_id,
            OrganizationInvitation.invitation_type == "team",
            OrganizationInvitation.status == "pending",
        ).count()
        team_status = (
            "complete" if active_members > 1
            else "in_progress" if pending_invitations
            else "not_started"
        )

        integrations = session.query(MpesaIntegration.status).filter(
            MpesaIntegration.tenant_id == tenant_id,
            MpesaIntegration.organization_id == organization_id,
        ).all()
        integration_states = {str(row.status or "").strip().lower() for row in integrations}
        integration_status = (
            "complete" if integration_states & {"active", "connected", "healthy"}
            else "needs_attention" if integration_states & {"failed", "error", "disconnected"}
            else "in_progress" if integration_states
            else "not_started"
        )

        imports = session.query(ImportJob.status).filter(
            ImportJob.tenant_id == tenant_id,
        ).all()
        import_states = {str(row.status or "").strip().lower() for row in imports}
        import_status = (
            "complete" if "completed" in import_states
            else "needs_attention" if "failed" in import_states
            else "in_progress" if import_states & {"queued", "running"}
            else "not_started"
        )
        reconciliation_status = (
            "complete"
            if session.query(ReconciliationMatch.id).filter(
                ReconciliationMatch.tenant_id == tenant_id,
            ).first() is not None
            else "not_started"
        )
        return jsonify({
            "steps": [
                {"id": "organization_profile", "status": profile_status},
                {"id": "operational_settings", "status": operational_status},
                {"id": "team_members", "status": team_status},
                {"id": "integration", "status": integration_status},
                {"id": "data_import", "status": import_status},
                {"id": "first_reconciliation", "status": reconciliation_status},
            ],
        }), 200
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
        cutoff = datetime.now(UTC) - timedelta(days=days)
        query = session.query(Discrepancy).filter(Discrepancy.detected_at >= cutoff)
        if tenant_id is not None:
            query = query.filter(Discrepancy.tenant_id == tenant_id)
        all_items = query.all()

        total = len(all_items)
        resolved = sum(1 for item in all_items if item.resolved)
        open_count = total - resolved

        by_severity: dict[str, int] = {}
        by_status: dict[str, int] = {}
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
            "generated_at": datetime.now(UTC).isoformat(),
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


@app.route("/api/v1/reconciliation/certification", methods=["GET"])
@require_auth("read:discrepancies")
def reconciliation_certification():
    """Return fail-closed reconciliation holdout certification for the tenant."""
    tenant_id = _current_tenant_id()
    if not tenant_id:
        return jsonify({
            "error": "tenant_context_required",
            "message": "Authenticated tenant context is required.",
        }), 403

    session = _open_session(read_only=True)
    try:
        ground_truth_rows = (
            session.query(ReconciliationGroundTruth)
            .filter(ReconciliationGroundTruth.tenant_id == tenant_id)
            .all()
        )
        samples = []
        for row in ground_truth_rows:
            match = session.query(ReconciliationMatch).filter_by(
                tenant_id=tenant_id,
                transaction_id=row.transaction_id,
            ).one_or_none()
            samples.append({
                "expected_match_id": (
                    row.transaction_id
                    if row.expected_status == "MATCHED"
                    else None
                ),
                "predicted_match_id": (
                    row.transaction_id
                    if match is not None and match.status in {"MATCHED", "AUTO_MATCH", "AUTO_MATCHED"}
                    else None
                ),
                "decision": (
                    match.status
                    if match is not None
                    else "UNMATCHED"
                ),
            })

        from reconciliation_evaluation import evaluate_reconciliation_predictions
        from reconciliation_release_gate import (
            ReleaseGatePolicy,
            evaluate_reconciliation_release_gate,
        )

        if not samples:
            metrics = {
                "evaluated": False,
                "sample_count": 0,
                "precision": None,
                "recall": None,
                "false_positive_rate": None,
                "review_rate": None,
            }
            dataset_version = ""
            reviewed_by = ""
        else:
            metrics = evaluate_reconciliation_predictions(samples)
            approved_references = {
                str(row.approval_reference).strip()
                for row in ground_truth_rows
                if str(row.approval_reference or "").strip()
            }
            dataset_version = (
                ",".join(sorted(approved_references))
                if len(approved_references) == 1
                else ""
            )
            reviewers = {
                str(row.validated_by).strip()
                for row in ground_truth_rows
                if str(row.validated_by or "").strip()
            }
            reviewed_by = ",".join(sorted(reviewers)) if len(reviewers) == 1 else ""

        gate = evaluate_reconciliation_release_gate(
            metrics,
            policy=ReleaseGatePolicy(),
            dataset_version=dataset_version,
            is_holdout=bool(samples),
            reviewed_by=reviewed_by,
        )
        return jsonify({
            "tenant_id": tenant_id,
            "ground_truth_cases": len(samples),
            "metrics": metrics,
            "release_gate": gate,
        }), 200
    except SQLAlchemyError:
        logger.exception("Reconciliation certification query failed")
        return jsonify({
            "error": "reconciliation_certification_unavailable",
            "message": "Reconciliation certification is temporarily unavailable.",
        }), 503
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
        current_user = get_current_user()
        actor = getattr(current_user, "user_id", None) or getattr(current_user, "username", None) or "system"

        updated = 0
        skipped_ids = []
        assigned_ids = []
        for incident_id in ids:
            incident = _tenant_scoped_get(session, Discrepancy, incident_id, tenant_id)
            if not incident:
                skipped_ids.append(incident_id)
                continue
            incident.assignee = assignee
            incident.timeline = incident.timeline or []
            incident.timeline.append({
                "ts": datetime.now(UTC).isoformat(),
                "event": "bulk_assigned",
                "message": f"Bulk assigned to {assignee}: {note}",
            })
            updated += 1
            assigned_ids.append(incident.id)

        if assigned_ids:
            # One audit record for the whole batch, same convention as
            # bulk_resolve_discrepancies: a bulk action is one operator
            # decision, so it reads back as one event listing every id it touched.
            persist_audit_event(session, ActionAuditRecord(
                tenant_id=tenant_id or "default",
                actor=actor,
                action="bulk_assign_incidents",
                details={"discrepancy_ids": assigned_ids, "assignee": assignee, "note": note, "skipped_ids": skipped_ids},
            ))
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
