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
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, date, datetime, time as datetime_time, timedelta
from decimal import Decimal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
from email.utils import parsedate_to_datetime
from functools import wraps
from pathlib import Path
from typing import Any
from urllib.parse import quote

from communications.urls import app_url
# Register durable workflow models on the shared SQLAlchemy metadata before migration/test setup.
from pesaguard_backend_pipeline import workflow_models as _workflow_models  # noqa: F401
from action_audit import (
    ActionAuditRecord,
    AuditOutboxEntry,
    AuditPrivacySettings,
    persist_audit_event,
    privacy_safe_audit_dict,
    query_audit_entries,
    record_audit_log_access,
    sanitize_details,
)
from pesaguard.modules.developer_finance.routes import create_finance_blueprint, is_finance_bridge_path
from pesaguard.modules.notifications.models import CommunicationOutboxEntry
from pesaguard_backend_pipeline.workflow_models import TenantWorkflowRecord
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
    BatchImportRetryNotAllowedError,
    BatchImportRetryUnavailableError,
    BatchImportService,
    UnsupportedImportFormatError,
)
from data_catalog import CatalogError, load_catalog
from environment import required_env, runtime_environment
from event_store import EventStore
from expected_ledger import (
    ExpectedLedgerImportService,
    IdempotencyConflictError,
    resolve_expected_ledger_timezone,
)
from expected_payment_routes import create_expected_payment_blueprint
from reconciliation_sources import (
    list_reconciliation_sources,
    parse_reconciliation_period,
    validate_reconciliation_selection,
)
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
    AuditEvent,
    Base,
    DeadLetter,
    Discrepancy,
    DiscrepancyEvent,
    DiscrepancyFilterPreset,
    ExpectedLedgerEntry,
    ImportJob,
    LineageRecord,
    MerchantMetric,
    ReconciliationMatch,
    ReconciliationGroundTruth,
    FraudRiskAssessment,
    MpesaIntegration,
    MpesaServiceConfiguration,
    MpesaCallbackEndpoint,
    MpesaCallbackInboxEvent,
    ProcessedTransaction,
    ReconciliationOutbox,
    TransactionOutbox,
    OnboardingProvisioningJob,
    Organization,
    OrganizationInvitation,
    OrganizationMembership,
    PaymentProvider,
    Transaction,
    UserAccount,
    reconciliation_match_source,
)
from pesaguard_backend_pipeline.communications.mailer import send_mpesa_source_alert_email
from observability import build_traceparent, new_span_id, new_trace_id
from pesaguard.modules.reporting.routes import (
    ReportingRouteDependencies,
    register_reporting_routes,
)
from pesaguard.modules.exceptions.routes import (
    DiscrepancyRouteDependencies,
    discrepancy_belongs_to_organization,
    register_discrepancy_query_routes,
)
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
from pesaguard.modules.support.feature_interest import FEATURE_INTEREST_PATH, create_feature_interest_blueprint
from pesaguard.modules.support.developer_waitlist import WAITLIST_PATH, create_developer_waitlist_blueprint
from pesaguard.modules.support.public_contact import create_public_contact_blueprint
from pesaguard.modules.support.public_contact_admin import (
    create_public_contact_admin_blueprint,
)
from pesaguard.modules.support.public_contact_webhooks import (
    create_public_contact_webhook_blueprint,
)
from pesaguard.modules.support.public_sales_support import (
    create_public_sales_support_blueprint,
)
from pesaguard.modules.support.public_request_tracking import (
    create_public_request_tracking_blueprint,
)
from pesaguard.modules.support.request_management import (
    create_request_management_blueprint,
)
from public_status import create_public_status_blueprint
from public_status_operations import create_public_status_operations_blueprint
from rate_limiter import ENABLE_REDIS_RATE_LIMITING, RateLimiter
from runtime_config import RuntimeConfig
from security_helpers import (
    get_client_ip, is_allowed_source, is_payload_within_limit,
    public_application_body_limit,
)
from sqlalchemy import and_, case, func, or_, text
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
from tenant_org_routes import (
    bp as tenant_org_bp,
    configure_organization_session_factory,
)
from tenant_settings import TenantSettingsStore
from transaction_routes import create_transaction_blueprint
from werkzeug.exceptions import BadRequest, HTTPException
from werkzeug.utils import secure_filename
from workflow_api import create_workflow_blueprint
from pesaguard.infrastructure.cache.redis import create_redis_client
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
    "https://admin.pesaguard.co.ke",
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
        WAITLIST_PATH,
        FEATURE_INTEREST_PATH,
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
configure_organization_session_factory(app, SessionLocal)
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
    IngestionService(transaction_event_store),
)
mpesa_operation_service = MpesaOperationService(
    SessionLocal,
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
        dashboard_url=app_url("/dashboard"),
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
app.register_blueprint(create_developer_waitlist_blueprint(SessionLocal))
app.register_blueprint(create_feature_interest_blueprint(SessionLocal))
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
app.register_blueprint(create_expected_payment_blueprint(SessionLocal))
# Use the primary for the grant's current tenant/organization lifecycle state.
app.register_blueprint(create_finance_blueprint(lambda: SessionLocal(read_only=False)))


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


def _unambiguous_legacy_references(session, tenant_id, transactions):
    unique_references = session.query(Transaction.trans_id).filter(
        Transaction.tenant_id == tenant_id,
    ).group_by(Transaction.trans_id).having(func.count(Transaction.id) == 1)
    return transactions.with_entities(Transaction.trans_id).filter(
        Transaction.trans_id.in_(unique_references),
    )


def _organization_scope_for_user(session, tenant_id: str):
    user = get_current_user()
    organization_id = _current_organization_id()
    if not organization_id and not getattr(user, "organization_id_explicit", False):
        return None, None
    user_id = str(getattr(user, "user_id", "") or "").strip()
    if (
        not organization_id
        or not user_id
        or session.query(OrganizationMembership.id).filter_by(
            organization_id=organization_id,
            tenant_id=tenant_id,
            user_id=user_id,
            active=True,
        ).first() is None
    ):
        return None, (jsonify({
            "error": "organization_access_required",
            "message": "An active organization membership is required.",
        }), 403)
    return organization_id, None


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


def _has_mpesa_organization_access(
    user,
    tenant_id: str,
    organization_id: str,
    *,
    require_admin: bool,
) -> bool:
    user_id = getattr(user, "user_id", None)
    if not isinstance(user_id, str) or not user_id.strip():
        return False
    with SessionLocal(read_only=False) as session:
        organization = session.query(Organization).filter_by(
            id=organization_id,
            tenant_id=tenant_id,
        ).one_or_none()
        if organization is None or organization.status not in {
            "active", "draft", "pending_verification",
        }:
            return False
        if organization.owner_user_id == user_id:
            return True
        membership_query = session.query(OrganizationMembership.id).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
            user_id=user_id,
            active=True,
        )
        if require_admin:
            membership_query = membership_query.filter(
                OrganizationMembership.role == "owner"
            )
        return membership_query.first() is not None


def _is_verified_mpesa_user(user) -> bool:
    if user is None or getattr(user, "principal_type", "user") != "user":
        return False
    if getattr(user, "email_verified", None) is True:
        return True
    user_id = getattr(user, "user_id", None)
    tenant_id = getattr(user, "tenant_id", None)
    if not isinstance(user_id, str) or not user_id.strip() or not tenant_id:
        return False
    with SessionLocal(read_only=False) as session:
        account = session.query(UserAccount.attributes, UserAccount.status).filter_by(
            id=user_id,
            tenant_id=tenant_id,
        ).one_or_none()
    attributes = account[0] if account is not None else None
    status = str(account[1] or "").strip().lower() if account is not None else ""
    return (
        status == "active"
        and isinstance(attributes, dict)
        and attributes.get("email_verified") is True
    )


def _onboarding_mpesa_owner_scope(user) -> tuple[str, str] | None:
    if (
        user is None
        or getattr(user, "principal_type", "user") != "user"
        or not _is_verified_mpesa_user(user)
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
        ).filter(
            Organization.status.in_(("draft", "pending_verification"))
        ).first()

    return (tenant_id, organization[0]) if organization is not None else None


def require_mpesa_access(required_permission: str):
    """Require a verified user with an organization-scoped M-Pesa permission."""
    def decorator(f):
        @wraps(f)
        @require_auth()
        def decorated_function(*args, **kwargs):
            user = get_current_user()
            try:
                verified_user = _is_verified_mpesa_user(user)
            except SQLAlchemyError:
                logger.error("M-Pesa account verification lookup failed.")
                return jsonify({
                    "error": "authorization_unavailable",
                    "message": "Authorization state is temporarily unavailable.",
                }), 503
            if not verified_user:
                record_security_event()
                return jsonify({"error": "insufficient_scope", "message": "Access denied."}), 403
            try:
                permitted = AuthRBAC.check_permission(user, required_permission)
            except AuthenticationUnavailable:
                return jsonify({
                    "error": "authorization_unavailable",
                    "message": "Authorization state is temporarily unavailable.",
                }), 503
            scope = _current_mpesa_scope()
            require_admin = required_permission == "manage:providers"
            has_organization_access = bool(
                scope
                and _has_mpesa_organization_access(
                    user,
                    *scope,
                    require_admin=require_admin,
                )
            )
            if permitted and has_organization_access:
                return f(*args, **kwargs)

            owner_scope = _onboarding_mpesa_owner_scope(user)
            if owner_scope is not None and owner_scope == scope:
                return f(*args, **kwargs)

            record_security_event()
            return jsonify({"error": "insufficient_scope", "message": "Access denied."}), 403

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
        "private_key", "secret", "token", "username",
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
            account = result.get("account_configuration")
            api = result.get("api_configuration")
            account = account if isinstance(account, dict) else {}
            api = api if isinstance(api, dict) else {}
            shortcode = str(account.get("shortcode") or "").strip()
            account_type = str(
                account.get("account_type")
                or account.get("shortcode_type")
                or ""
            ).upper()
            result["mpesa_environment"] = (
                api.get("environment")
                if api.get("environment") in {"sandbox", "production"}
                else None
            )
            result["mpesa_account_type"] = (
                "BUY_GOODS" if account_type in {"BUY_GOODS", "TILL", "BUY_GOODS_TILL"}
                else "PAYBILL" if account_type in {"PAYBILL", "PAY_BILL"}
                else None
            )
            result["mpesa_account_identifier"] = (
                f"••••{shortcode[-2:]}" if shortcode else None
            )
            result.pop("account_configuration", None)
            result.pop("api_configuration", None)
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
            if not consumer_key or not consumer_secret:
                return (jsonify({
                    "error": "invalid_mpesa_credentials",
                    "message": "Consumer key and consumer secret are required.",
                }), 400), None
            normalized_payload["credentials"] = {
                **credentials,
                "consumer_key": consumer_key,
                "consumer_secret": consumer_secret,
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
        "consumerKey", "consumerSecret", "callbackSecret", "callbackUrl",
        "autoReconciliation", "registerCallbacks", "draft",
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
    for field in ("consumerKey", "consumerSecret", "callbackSecret"):
        if field in payload:
            if not isinstance(payload[field], str) or len(payload[field]) > 4096:
                return None, (jsonify({"error": "invalid_request", "message": f"{field} is invalid."}), 400)
            payload[field] = payload[field].strip()
            if field == "callbackSecret" and payload[field] and len(payload[field]) < 32:
                return None, (
                    jsonify({
                        "error": "invalid_request",
                        "message": "callbackSecret must contain at least 32 characters.",
                    }),
                    400,
                )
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
        "callback_secret": payload.get("callbackSecret"),
        "callback_url": payload.get("callbackUrl"),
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
            saved_credentials = existing.get("credentialsConfigured", {})
            credentials_saved = (
                isinstance(saved_credentials, dict)
                and saved_credentials.get("consumerKey") is True
                and saved_credentials.get("consumerSecret") is True
            )
            if not credentials_saved and not existing.get("draftSaved") and not normalized["draft"]:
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
        "receive_payments", "collect_payments", "customer_collections",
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
    from pesaguard.workers.mpesa.queue import enqueue_mpesa_verification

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
@require_mpesa_access("read:providers")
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
@require_mpesa_access("read:providers")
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
@require_mpesa_access("read:providers")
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
@require_mpesa_access("read:providers")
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
    return jsonify({"valid": True, "missingFields": []}), 200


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
@require_mpesa_access("manage:providers")
def configure_mpesa_service():
    payload, error = _json_object()
    if error:
        return error
    if set(payload) - {"integrationId", "serviceCode", "configuration"}:
        return jsonify({"error": "invalid_request", "message": "Unsupported service configuration field."}), 400
    scope = _current_mpesa_scope()
    tenant_id = scope[0] if scope else None
    organization_id = scope[1] if scope else None
    integration_id = _mpesa_integration_id(payload)
    service_code = payload.get("serviceCode")
    configuration = payload.get("configuration", {})
    if not scope:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    if not integration_id or service_code != "C2B":
        return jsonify({"error": "invalid_request", "message": "Choose a valid integration and service."}), 400
    if not isinstance(configuration, dict) or len(configuration) > 12:
        return jsonify({"error": "invalid_request", "message": "Service configuration is invalid."}), 400
    if configuration:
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
        }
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
@require_mpesa_access("manage:providers")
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
    if not integration_id or service_code != "C2B":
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


@app.route("/api/v1/integrations/mpesa/stk-push/<request_id>", methods=["GET"])
@require_mpesa_access("read:providers")
def get_mpesa_stk_push_status(request_id: str):
    scope = _current_mpesa_scope()
    if not scope:
        return jsonify({"error": "organization_context_required", "message": "Authenticated organization context is required."}), 403
    result = mpesa_stk_service.get_status(*scope, request_id)
    if result is None:
        return jsonify({"error": "not_found", "message": "M-Pesa request not found."}), 404
    return jsonify(result), 200


@app.route(
    "/api/v1/integrations/mpesa/operations/<service_code>/<request_id>",
    methods=["GET"],
)
@require_mpesa_access("read:providers")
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
@require_mpesa_access("manage:providers")
def rotate_mpesa_credentials():
    payload, error = _json_object()
    if error:
        return error
    integration_id = _mpesa_integration_id(payload)
    scope = _current_mpesa_scope()
    tenant_id = scope[0] if scope else None
    organization_id = scope[1] if scope else None
    allowed = {"integrationId", "consumerKey", "consumerSecret"}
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
@require_mpesa_access("manage:providers")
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
        and AuthRBAC.has_role(user, "super-admin")
        and AuthRBAC.check_permission(user, "manage:all_tenants")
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
    actor_id = str(getattr(actor, "user_id", "") or "super-admin")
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

    is_signed_communications_webhook_request = request.path in {
        "/webhooks/resend", "/api/v1/webhooks/reawap",
    }
    is_communications_console_request = request.path in {"/communications", "/communications/", "/communications/app.js"}
    is_webhook_request = (
        request.path in {"/webhook", "/webhook/", "/webhook/mpesa/confirmation", "/webhook/mpesa/validation"}
        or request.path.startswith("/webhook/")
        or (request.method == "POST" and request.path in {WAITLIST_PATH, FEATURE_INTEREST_PATH})
            or is_signed_communications_webhook_request
    )
    is_import_upload = request.method == "POST" and request.path == "/api/v1/imports"
    body_limit = (
        runtime_config.webhook_body_limit
        if is_webhook_request
        else MAX_IMPORT_BYTES + _IMPORT_MULTIPART_OVERHEAD_BYTES
        if is_import_upload
        else public_application_body_limit(request.method, request.path, runtime_config.api_body_limit)
    )
    request.max_content_length = body_limit
    if is_import_upload and request.content_length is None:
        return jsonify({"error": "content_length_required", "message": "Import uploads must include Content-Length."}), 411
    if not is_payload_within_limit(request, max_body_bytes=body_limit):
        return jsonify({"error": "request_too_large", "message": "Payload exceeds maximum allowed size."}), 413

    client_ip = get_client_ip(request)
    if is_webhook_request and not is_signed_communications_webhook_request and not is_allowed_source(client_ip, request):
        record_security_event()
        logger.warning("Rejected API request from unauthorized source IP: %s", client_ip)
        return jsonify({"error": "forbidden_source", "message": "Access denied from this source."}), 403

    client_identity = client_ip
    internal_finance = is_finance_bridge_path(request.path)
    # The Finance credential is not an end-user JWT or a PesaGuard API key.
    auth_header = "" if internal_finance else request.headers.get("Authorization", "")
    token = _bearer_token(auth_header)
    api_key = "" if internal_finance else request.headers.get("X-API-Key", "").strip()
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
                "catalog_datasets", "catalog_dataset", "operations_outbox", "operations_jobs",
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
            or is_signed_communications_webhook_request
            or is_communications_console_request
        )
        and not internal_key_sync
        and not internal_tenant_resolve
        and not internal_key_lifecycle
        and not internal_finance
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
    from pesaguard.modules.identity.service_auth import (
        ServiceAuthError,
        authenticate_internal_request,
    )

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
    from pesaguard.modules.identity.service_auth import (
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
                role="auditor",
                scopes=normalized_scopes,
                expires_at=expires_at,
                active=False,
                api_metadata={},
            )
            session.add(record)
        elif key_hash is not None:
            record.key_hash = key_hash

        record.key_prefix = key_prefix
        record.role = "auditor"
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

    from pesaguard.modules.identity.service_auth import (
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
if not _API_SPEC_DIR.is_dir():
    from sysconfig import get_path

    _API_SPEC_DIR = Path(get_path("data")) / "share" / "pesaguard" / "api"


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


@app.route("/api/v1/imports/options", methods=["GET"])
@require_auth(required_permission="read:transactions")
def import_options():
    """Return file-import sources and the active upload limit."""
    supported_sources = (
        ("mpesa", "M-Pesa"),
        ("airtel-money", "Airtel Money"),
        ("bank", "Bank"),
        ("pos", "Point of sale"),
        ("csv", "Other CSV data"),
    )
    adapters = batch_import_service.ingestion_service.adapters
    return jsonify({
        "sources": [
            {"id": source_id, "name": label}
            for source_id, label in supported_sources
            if source_id in adapters
        ],
        "max_file_size_bytes": MAX_IMPORT_BYTES,
        "supported_formats": ["csv"],
    }), 200


@app.route("/api/v1/imports/summary", methods=["GET"])
@require_auth(required_permission="read:transactions")
def import_summary():
    """Return full-scope import totals, independent of history pagination."""
    user = get_current_user()
    tenant_id = str(getattr(user, "tenant_id", "") or "").strip()
    if not tenant_id:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403

    session = _open_session(read_only=True)
    try:
        organization_id, scope_error = _organization_scope_for_user(session, tenant_id)
        if scope_error:
            return scope_error
        query = session.query(
            func.count(ImportJob.id),
            func.sum(case((ImportJob.status == "completed", 1), else_=0)),
            func.sum(case((ImportJob.status.in_(("queued", "running")), 1), else_=0)),
            func.sum(case((ImportJob.status == "failed", 1), else_=0)),
        ).filter(ImportJob.tenant_id == tenant_id)
        if organization_id:
            query = query.filter(ImportJob.organization_id == organization_id)
        total, completed, processing, failed = query.one()
        return jsonify({
            "total": int(total or 0),
            "completed": int(completed or 0),
            "processing": int(processing or 0),
            "failed": int(failed or 0),
        }), 200
    except SQLAlchemyError:
        logger.exception("Tenant import summary query failed")
        return jsonify({"error": "imports_unavailable", "message": "Import summary is temporarily unavailable."}), 503
    finally:
        session.close()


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
    search = request.args.get("q", "").strip()
    if len(search) > 200:
        return jsonify({"error": "invalid_search_query", "message": "Search queries must be 200 characters or fewer."}), 400
    source = request.args.get("source", "").strip().lower()
    if source and not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", source):
        return jsonify({"error": "invalid_source", "message": "Choose a supported financial source."}), 400
    date_from = request.args.get("from", "").strip()
    date_to = request.args.get("to", "").strip()
    try:
        from_day = date.fromisoformat(date_from) if date_from else None
        to_day = date.fromisoformat(date_to) if date_to else None
        if (date_from and (len(date_from) != 10 or from_day.isoformat() != date_from)) or (
            date_to and (len(date_to) != 10 or to_day.isoformat() != date_to)
        ):
            raise ValueError
        if (from_day and to_day and from_day > to_day) or to_day == date.max:
            raise ValueError
    except ValueError:
        return jsonify({"error": "invalid_date_range", "message": "Enter a valid date range."}), 400
    sort = request.args.get("sort", "created_at").strip().lower()
    order = request.args.get("order", "desc").strip().lower()
    if sort != "created_at" or order not in {"asc", "desc"}:
        return jsonify({"error": "invalid_sort", "message": "Imports can be sorted by date in ascending or descending order."}), 400

    session = _open_session(read_only=True)
    try:
        organization_id, scope_error = _organization_scope_for_user(session, tenant_id)
        if scope_error:
            return scope_error
        query = session.query(ImportJob).filter(ImportJob.tenant_id == tenant_id)
        if organization_id:
            query = query.filter(ImportJob.organization_id == organization_id)
        if status:
            query = query.filter(ImportJob.status == status)
        if source:
            query = query.filter(ImportJob.source == source)
        if from_day:
            query = query.filter(ImportJob.created_at >= datetime.combine(from_day, datetime_time.min, tzinfo=UTC))
        if to_day:
            query = query.filter(ImportJob.created_at < datetime.combine(to_day + timedelta(days=1), datetime_time.min, tzinfo=UTC))
        if search:
            pattern = f"%{search}%"
            query = query.filter(
                ImportJob.id.ilike(pattern)
                | ImportJob.source.ilike(pattern)
                | ImportJob.filename.ilike(pattern)
                | ImportJob.status.ilike(pattern)
            )
        total = query.count()
        sort_column = ImportJob.created_at.asc() if order == "asc" else ImportJob.created_at.desc()
        rows = (
            query.order_by(sort_column, ImportJob.id.asc())
            .offset((page - 1) * per_page)
            .limit(per_page)
            .all()
        )
        uploader_ids = {job.uploader_user_id for job in rows if job.uploader_user_id}
        uploader_names = {
            user_id: username
            for user_id, username in session.query(UserAccount.id, UserAccount.username).filter(
                UserAccount.tenant_id == tenant_id,
                UserAccount.id.in_(uploader_ids),
            ).all()
        } if uploader_ids else {}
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
                "records_accepted": job.records_valid,
                "records_rejected": job.records_failed,
                "records_duplicates": job.records_duplicates,
                "records_review_required": job.records_review_required,
                "retryable": job.retryable,
                "retry_count": job.retry_count,
                "retry_of_import_id": job.retry_of_import_id,
                "submitted_by": uploader_names.get(job.uploader_user_id),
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
        organization_id, scope_error = _organization_scope_for_user(session, tenant_id)
        if scope_error:
            return scope_error
        query = session.query(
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
            ).filter(
                ImportJob.tenant_id == tenant_id,
                ImportJob.created_at >= window_start,
            )
        if organization_id:
            query = query.filter(ImportJob.organization_id == organization_id)
        rows = query.group_by(ImportJob.source).order_by(
            ImportJob.source.asc()
        ).limit(101).all()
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
@require_auth(required_permission="write:imports")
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
    uploaded.stream.seek(0, os.SEEK_END)
    file_size = uploaded.stream.tell()
    uploaded.stream.seek(0)
    session = _open_session()
    try:
        organization_id, scope_error = _organization_scope_for_user(session, tenant_id)
        if scope_error:
            return scope_error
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
            organization_id=organization_id,
            uploader_user_id=get_current_user().user_id,
            file_size=file_size,
        )
        return jsonify({
            "import_id": job.id,
            "tenant_id": job.tenant_id,
            "source": job.source,
            "filename": job.filename,
            "file_format": job.file_format,
            "created_at": job.created_at.isoformat() if job.created_at else None,
            "status": job.status,
            "records_received": job.records_received,
            "records_valid": job.records_valid,
            "records_failed": job.records_failed,
            "records_duplicates": job.records_duplicates,
            "records_review_required": job.records_review_required,
            "retryable": job.retryable,
            "retry_count": job.retry_count,
            "retry_of_import_id": job.retry_of_import_id,
            "submitted_by": (
                session.query(UserAccount.username).filter_by(
                    id=job.uploader_user_id,
                    tenant_id=tenant_id,
                ).scalar()
                if job.uploader_user_id else None
            ),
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
    except (R2StorageError, OSError) as exc:
        session.rollback()
        logger.error(
            "Import object storage is unavailable (error_type=%s).",
            type(exc).__name__,
        )
        return jsonify({
            "error": "import_storage_unavailable",
            "message": "Import storage is temporarily unavailable.",
        }), 503
    except SQLAlchemyError as exc:
        session.rollback()
        logger.error(
            "Import submission persistence failed (error_type=%s).",
            type(exc).__name__,
        )
        return jsonify({
            "error": "import_unavailable",
            "message": "The import could not be queued. Please retry.",
        }), 503
    except UnsupportedImportFormatError as exc:
        session.rollback()
        try:
            uploader_id = str(get_current_user().user_id)
            uploader = session.query(UserAccount).filter_by(
                id=uploader_id,
                tenant_id=tenant_id,
            ).one_or_none()
            attributes = (
                uploader.attributes
                if uploader is not None and isinstance(uploader.attributes, dict)
                else {}
            )
            organization = session.query(Organization).filter_by(
                tenant_id=tenant_id,
            ).first()
            if (
                uploader is not None
                and attributes.get("email_verified") is True
                and isinstance(uploader.email, str)
                and uploader.status == "active"
                and organization is not None
            ):
                from communications.email_catalog import (
                    queue_catalog_email_for_account,
                )

                rejection_id = hashlib.sha256(
                    f"{tenant_id}:{uploader_id}:{get_correlation_id()}".encode("utf-8")
                ).hexdigest()[:32]
                rejection_timestamp = datetime.now(UTC)
                file_format = (
                    exc.file_format
                    if re.fullmatch(r"[a-z0-9]{1,10}", exc.file_format)
                    else "unknown"
                )
                queue_catalog_email_for_account(
                    session,
                    key="data_upload_rejected",
                    tenant_id=tenant_id,
                    account=uploader,
                    event_id=f"rejected_{rejection_id}",
                    event_timestamp=rejection_timestamp,
                    idempotency_key=(
                        f"email-catalog:data-upload-rejected:{rejection_id}"
                    ),
                    details={
                        "organization_name": organization.name,
                        "upload_reference": f"rejected_{rejection_id}",
                        "filename": (
                            secure_filename(uploaded.filename or "")[:180]
                            or "uploaded file"
                        ),
                        "rejection_timestamp": rejection_timestamp,
                        "rejection_reason": (
                            "This file format is not supported for data imports."
                        ),
                        "unsupported_format_or_validation_category": (
                            f"Unsupported file format ({file_format.upper()})."
                        ),
                        "corrective_instructions": (
                            "Export the data as a CSV file and upload it again."
                        ),
                        "accepted_format_requirements": (
                            "CSV (.csv) is currently supported."
                        ),
                        "resubmission_instructions": (
                            "Sign in to the workspace and submit the corrected CSV file."
                        ),
                    },
                )
            session.commit()
        except (ValueError, SQLAlchemyError) as queue_error:
            session.rollback()
            logger.error(
                "Unsupported import notice could not be queued (tenant_id=%s, error_type=%s).",
                tenant_id,
                type(queue_error).__name__,
            )
            return jsonify({
                "error": "import_rejection_notice_unavailable",
                "message": "The upload format is unsupported and its notification could not be queued.",
            }), 503
        return jsonify({"error": "invalid_import", "message": str(exc)}), 400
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
        organization_id, scope_error = _organization_scope_for_user(session, str(tenant_id))
        if scope_error:
            return scope_error
        job_query = session.query(ImportJob).filter(
            ImportJob.id == import_id,
            ImportJob.tenant_id == tenant_id,
        )
        if organization_id:
            job_query = job_query.filter(ImportJob.organization_id == organization_id)
        job = job_query.first()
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
            "file_format": job.file_format,
            "created_at": job.created_at.isoformat() if job.created_at else None,
            "submitted_by": (
                session.query(UserAccount.username).filter_by(
                    id=job.uploader_user_id,
                    tenant_id=tenant_id,
                ).scalar()
                if job.uploader_user_id else None
            ),
            "records_received": job.records_received,
            "records_valid": job.records_valid,
            "records_failed": job.records_failed,
            "records_duplicates": job.records_duplicates,
            "records_review_required": job.records_review_required,
            "retryable": job.retryable,
            "retry_count": job.retry_count,
            "retry_of_import_id": job.retry_of_import_id,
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


@app.route("/api/v1/imports/<import_id>/retry", methods=["POST"])
@require_auth(required_permission="write:imports")
def retry_import(import_id: str):
    """Create a new, tenant-scoped attempt for a retryable technical failure."""
    user = get_current_user()
    tenant_id = str(getattr(user, "tenant_id", "") or "").strip()
    actor_id = str(getattr(user, "user_id", "") or "").strip()
    if not tenant_id or not actor_id:
        return jsonify({
            "error": "user_identity_required",
            "message": "Authenticated tenant and user identities are required.",
        }), 403

    session = _open_session()
    try:
        organization_id, scope_error = _organization_scope_for_user(session, tenant_id)
        if scope_error:
            return scope_error
        job = batch_import_service.retry(
            session,
            import_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
            actor_id=actor_id,
        )
        replayed = bool(getattr(job, "idempotent_replay", False))
        return jsonify({
            "import_id": job.id,
            "retry_of_import_id": job.retry_of_import_id,
            "retry_count": job.retry_count,
            "source": job.source,
            "filename": job.filename,
            "status": job.status,
            "records_received": job.records_received,
            "records_valid": job.records_valid,
            "records_failed": job.records_failed,
            "records_accepted": job.records_valid,
            "records_rejected": job.records_failed,
            "records_duplicates": job.records_duplicates,
            "records_review_required": job.records_review_required,
            "idempotent_replay": replayed,
        }), 200 if replayed else 202
    except BatchImportRetryNotAllowedError as exc:
        session.rollback()
        return jsonify({
            "error": "retry_not_allowed",
            "message": str(exc),
        }), 409
    except BatchImportRetryUnavailableError as exc:
        session.rollback()
        logger.error(
            "Import retry content could not be verified (error_type=%s).",
            type(exc).__name__,
        )
        return jsonify({
            "error": "import_retry_unavailable",
            "message": "The original import content could not be verified for retry.",
        }), 503
    except BatchImportError:
        session.rollback()
        return jsonify({
            "error": "not_found",
            "message": "Import job not found or retry history is unavailable.",
        }), 404
    except (R2StorageError, OSError) as exc:
        session.rollback()
        logger.error(
            "Import retry storage is unavailable (error_type=%s).",
            type(exc).__name__,
        )
        return jsonify({
            "error": "import_storage_unavailable",
            "message": "Import storage is temporarily unavailable.",
        }), 503
    except SQLAlchemyError as exc:
        session.rollback()
        logger.error(
            "Import retry persistence failed (error_type=%s).",
            type(exc).__name__,
        )
        return jsonify({
            "error": "import_unavailable",
            "message": "The import retry could not be queued. Please retry.",
        }), 503
    finally:
        session.close()


@app.route("/api/v1/expected-ledger/preview", methods=["POST"])
@require_auth(required_permission="manage:expected_payments")
def preview_expected_ledger_import():
    """Validate a bounded expected-ledger CSV or XLSX without persisting it."""
    uploaded = request.files.get("file")
    if uploaded is None or not uploaded.filename:
        return jsonify({"error": "file_required", "message": "Multipart field 'file' is required."}), 400
    raw_mapping = request.form.get("column_mapping")
    try:
        column_mapping = json.loads(raw_mapping) if raw_mapping else None
    except json.JSONDecodeError:
        return jsonify({"error": "invalid_column_mapping", "message": "column_mapping must be valid JSON."}), 400
    if column_mapping is not None and not isinstance(column_mapping, dict):
        return jsonify({"error": "invalid_column_mapping", "message": "column_mapping must be an object."}), 400
    user = get_current_user()
    tenant_id = str(getattr(user, "tenant_id", "") or "").strip()
    if not tenant_id:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    session = _open_session(read_only=True)
    try:
        organization_id, scope_error = _organization_scope_for_user(session, tenant_id)
        if scope_error:
            return scope_error
        organization = session.query(Organization).filter_by(
            id=organization_id,
            tenant_id=tenant_id,
        ).one_or_none()
        if organization is None:
            return jsonify({
                "error": "organization_context_required",
                "message": "An active organization is required.",
            }), 403

        def find_existing_references(references: set[str]) -> set[str]:
            existing: set[str] = set()
            values = sorted(references)
            for offset in range(0, len(values), 500):
                query = session.query(
                    ExpectedLedgerEntry.expected_reference_normalized
                ).filter(
                    ExpectedLedgerEntry.tenant_id == tenant_id,
                    ExpectedLedgerEntry.expected_reference_normalized.in_(
                        values[offset:offset + 500]
                    ),
                )
                if organization_id:
                    query = query.filter(
                        ExpectedLedgerEntry.organization_id == organization_id
                    )
                existing.update(value for (value,) in query.all())
            return existing

        result = expected_ledger_import_service.preview(
            filename=uploaded.filename,
            content=uploaded.stream,
            column_mapping=column_mapping,
            existing_reference_lookup=find_existing_references,
            default_timezone=resolve_expected_ledger_timezone(organization),
        )
        return jsonify(result), 200
    except BatchImportError as exc:
        return jsonify({"error": "invalid_expected_ledger", "message": str(exc)}), 400
    except SQLAlchemyError as exc:
        session.rollback()
        logger.error(
            "Expected-ledger preview lookup failed (error_type=%s).",
            type(exc).__name__,
        )
        return jsonify({
            "error": "expected_ledger_preview_unavailable",
            "message": "Expected-payment references could not be checked. Please retry.",
        }), 503
    finally:
        session.close()


@app.route("/api/v1/expected-ledger/columns", methods=["POST"])
@require_auth(required_permission="manage:expected_payments")
def detect_expected_ledger_columns():
    uploaded = request.files.get("file")
    if uploaded is None or not uploaded.filename:
        return jsonify({"error": "file_required", "message": "Multipart field 'file' is required."}), 400
    try:
        result = expected_ledger_import_service.detect_columns(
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
        organization_id, scope_error = _organization_scope_for_user(session, tenant_id)
        if scope_error:
            return scope_error
        query = session.query(ImportJob).filter(
            ImportJob.tenant_id == tenant_id,
            ImportJob.source == "expected_ledger",
        )
        if organization_id:
            query = query.filter(ImportJob.organization_id == organization_id)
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
                "records_duplicates": job.records_duplicates,
                "records_review_required": job.records_review_required,
                "retryable": job.retryable,
                "retry_count": job.retry_count,
                "retry_of_import_id": job.retry_of_import_id,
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


@app.route("/api/v1/reconciliation/sources", methods=["GET"])
@require_auth(required_permission="read:transactions")
def reconciliation_sources():
    user = get_current_user()
    tenant_id = str(getattr(user, "tenant_id", "") or "").strip()
    if not tenant_id:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    try:
        start_at, end_at = parse_reconciliation_period(
            request.args.get("start_at"),
            request.args.get("end_at"),
        )
    except ValueError as exc:
        return jsonify({"error": "invalid_period", "message": str(exc)}), 400

    session = _open_session(read_only=True)
    try:
        organization_id, scope_error = _organization_scope_for_user(session, tenant_id)
        if scope_error:
            return scope_error
        return jsonify(list_reconciliation_sources(
            session,
            tenant_id,
            organization_id=organization_id,
            start_at=start_at,
            end_at=end_at,
        )), 200
    except SQLAlchemyError:
        logger.exception("Tenant reconciliation source listing failed")
        return jsonify({
            "error": "reconciliation_sources_unavailable",
            "message": "Reconciliation sources are temporarily unavailable.",
        }), 503
    finally:
        session.close()


@app.route("/api/v1/reconciliation/validate", methods=["POST"])
@require_auth(required_permission="execute:reconciliation")
def validate_reconciliation_sources():
    user = get_current_user()
    tenant_id = str(getattr(user, "tenant_id", "") or "").strip()
    if not tenant_id:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "invalid_json", "message": "A JSON object is required."}), 400

    session = _open_session(read_only=True)
    try:
        organization_id, scope_error = _organization_scope_for_user(session, tenant_id)
        if scope_error:
            return scope_error
        return jsonify(validate_reconciliation_selection(
            session,
            tenant_id,
            payload,
            organization_id=organization_id,
        )), 200
    except SQLAlchemyError:
        logger.exception("Tenant reconciliation preflight validation failed")
        return jsonify({
            "error": "reconciliation_validation_unavailable",
            "message": "Reconciliation validation is temporarily unavailable.",
        }), 503
    finally:
        session.close()


@app.route("/api/v1/expected-ledger/imports", methods=["POST"])
@require_auth(required_permission="manage:expected_payments")
def create_expected_ledger_import():
    """Queue an idempotent tenant-scoped expected-ledger file import."""
    tenant_id = str(get_current_user().tenant_id or "").strip()
    if not tenant_id:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    uploaded = request.files.get("file")
    if uploaded is None or not uploaded.filename:
        return jsonify({"error": "file_required", "message": "Multipart field 'file' is required."}), 400
    actor_id = str(getattr(get_current_user(), "user_id", "") or "")
    if not actor_id:
        return jsonify({"error": "user_identity_required", "message": "Authenticated user identity is required."}), 403
    raw_mapping = request.form.get("column_mapping")
    try:
        column_mapping = json.loads(raw_mapping) if raw_mapping else None
    except json.JSONDecodeError:
        return jsonify({"error": "invalid_column_mapping", "message": "column_mapping must be valid JSON."}), 400
    if column_mapping is not None and not isinstance(column_mapping, dict):
        return jsonify({"error": "invalid_column_mapping", "message": "column_mapping must be an object."}), 400
    session = _open_session()
    try:
        organization_id, scope_error = _organization_scope_for_user(session, tenant_id)
        if scope_error:
            return scope_error
        organization = session.query(Organization).filter_by(
            id=organization_id,
            tenant_id=tenant_id,
        ).one_or_none()
        if organization is None:
            return jsonify({
                "error": "organization_context_required",
                "message": "An active organization is required.",
            }), 403
        job, replayed = expected_ledger_import_service.submit(
            session,
            tenant_id=tenant_id,
            organization_id=organization_id,
            filename=uploaded.filename,
            content=uploaded.stream,
            idempotency_key=request.headers.get("Idempotency-Key", ""),
            column_mapping=column_mapping,
            actor_id=actor_id,
            expected_at_timezone=resolve_expected_ledger_timezone(organization),
        )
        return jsonify({
            "import_id": job.id,
            "status": job.status,
            "records_received": job.records_received,
            "records_accepted": job.records_valid,
            "records_rejected": job.records_failed,
            "records_duplicates": job.records_duplicates,
            "records_review_required": job.records_review_required,
            "retryable": job.retryable,
            "retry_count": job.retry_count,
            "retry_of_import_id": job.retry_of_import_id,
            "idempotent_replay": replayed,
        }), 200 if replayed else 202
    except IdempotencyConflictError as exc:
        session.rollback()
        return jsonify({"error": "idempotency_conflict", "message": str(exc)}), 409
    except BatchImportError as exc:
        session.rollback()
        return jsonify({"error": "invalid_expected_ledger", "message": str(exc)}), 400
    except (OSError, R2StorageError) as exc:
        session.rollback()
        logger.error(
            "Expected-ledger import storage is unavailable (error_type=%s).",
            type(exc).__name__,
        )
        return jsonify({
            "error": "import_storage_unavailable",
            "message": "Expected-ledger storage is temporarily unavailable.",
        }), 503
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
        organization_id, scope_error = _organization_scope_for_user(session, tenant_id)
        if scope_error:
            return scope_error
        job_query = session.query(ImportJob).filter(
            ImportJob.id == import_id,
            ImportJob.tenant_id == tenant_id,
            ImportJob.source == "expected_ledger",
        )
        if organization_id:
            job_query = job_query.filter(ImportJob.organization_id == organization_id)
        job = job_query.first()
        if job is None:
            return jsonify({"error": "not_found", "message": "Expected-ledger import not found."}), 404
        return jsonify({
            "import_id": job.id,
            "status": job.status,
            "records_received": job.records_received,
            "records_accepted": job.records_valid,
            "records_rejected": job.records_failed,
            "records_duplicates": job.records_duplicates,
            "records_review_required": job.records_review_required,
            "retryable": job.retryable,
            "retry_count": job.retry_count,
            "retry_of_import_id": job.retry_of_import_id,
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


@app.route("/api/v1/operations/jobs", methods=["GET"])
@require_auth(required_permission="read:analytics")
def operations_jobs():
    """Return tenant-scoped job health without exposing job payloads."""
    tenant_id = get_current_user().tenant_id
    now = datetime.now(UTC)
    session = _open_session(read_only=True)

    def summarize(model, *, pending_statuses, filters=(), timestamp_column=None):
        created_at = timestamp_column if timestamp_column is not None else model.created_at
        query = session.query(model.status, func.count(model.id)).filter(
            model.tenant_id == tenant_id,
            *filters,
        )
        counts = {status: count for status, count in query.group_by(model.status).all()}
        oldest_pending = session.query(func.min(created_at)).filter(
            model.tenant_id == tenant_id,
            model.status.in_(pending_statuses),
            *filters,
        ).scalar()
        if oldest_pending is not None and oldest_pending.tzinfo is None:
            oldest_pending = oldest_pending.replace(tzinfo=UTC)
        age_seconds = (
            max(0, int((now - oldest_pending).total_seconds()))
            if oldest_pending is not None
            else 0
        )
        return {
            "statuses": counts,
            "oldest_pending_age_seconds": age_seconds,
        }

    try:
        imports = summarize(ImportJob, pending_statuses=("queued", "running"))
        stale_before = now - timedelta(seconds=900)
        imports["stale_running"] = session.query(func.count(ImportJob.id)).filter(
            ImportJob.tenant_id == tenant_id,
            ImportJob.status == "running",
            or_(
                ImportJob.last_heartbeat_at <= stale_before,
                and_(
                    ImportJob.last_heartbeat_at.is_(None),
                    ImportJob.started_at <= stale_before,
                ),
                and_(
                    ImportJob.last_heartbeat_at.is_(None),
                    ImportJob.started_at.is_(None),
                    ImportJob.created_at <= stale_before,
                ),
            ),
        ).scalar() or 0
        reconciliation_runs = summarize(
            TenantWorkflowRecord,
            pending_statuses=("requested", "queued", "running"),
            filters=(TenantWorkflowRecord.domain.in_(("reconciliation_run", "report_run")),),
        )
        reconciliation_runs["stale_running"] = session.query(
            func.count(TenantWorkflowRecord.id)
        ).filter(
            TenantWorkflowRecord.tenant_id == tenant_id,
            TenantWorkflowRecord.domain.in_(("reconciliation_run", "report_run")),
            TenantWorkflowRecord.status == "running",
            TenantWorkflowRecord.updated_at <= stale_before,
        ).scalar() or 0
        mpesa_callbacks = summarize(
            MpesaCallbackInboxEvent,
            pending_statuses=("pending", "processing", "retrying"),
            timestamp_column=MpesaCallbackInboxEvent.received_at,
        )
        mpesa_callbacks["expired_leases"] = session.query(
            func.count(MpesaCallbackInboxEvent.id)
        ).filter(
            MpesaCallbackInboxEvent.tenant_id == tenant_id,
            MpesaCallbackInboxEvent.status == "processing",
            MpesaCallbackInboxEvent.lease_expires_at <= now,
        ).scalar() or 0
        transaction_outbox = summarize(
            TransactionOutbox,
            pending_statuses=("pending", "processing", "retrying"),
        )
        transaction_outbox["expired_leases"] = session.query(
            func.count(TransactionOutbox.id)
        ).filter(
            TransactionOutbox.tenant_id == tenant_id,
            TransactionOutbox.locked_until <= now,
            TransactionOutbox.status.in_(("pending", "processing", "retrying")),
        ).scalar() or 0
        communications = summarize(
            CommunicationOutboxEntry,
            pending_statuses=("pending", "leased", "retrying"),
        )
        communications["expired_leases"] = session.query(
            func.count(CommunicationOutboxEntry.id)
        ).filter(
            CommunicationOutboxEntry.tenant_id == tenant_id,
            CommunicationOutboxEntry.status == "leased",
            CommunicationOutboxEntry.lease_expires_at <= now,
        ).scalar() or 0
        return jsonify({
            "tenant_id": tenant_id,
            "imports": imports,
            "onboarding_provisioning": summarize(
                OnboardingProvisioningJob,
                pending_statuses=("queued", "processing"),
            ),
            "reconciliation_and_reports": reconciliation_runs,
            "mpesa_callbacks": mpesa_callbacks,
            "transaction_outbox": transaction_outbox,
            "communications": communications,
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
            from pesaguard.workers.transactions.dead_letter import (
                enqueue_dead_letter_replay,
            )

            enqueue_result = enqueue_dead_letter_replay(entry.id, tenant_id)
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


register_discrepancy_query_routes(
    app,
    DiscrepancyRouteDependencies(
        session_factory=lambda: _open_session(),
        current_tenant_id=_current_tenant_id,
        organization_scope=lambda session, tenant_id: _organization_scope_for_user(session, tenant_id),
        query_int=_query_int,
        validate_filter=_validate_filter,
        tenant_scoped_get=_tenant_scoped_get,
        build_sla_context=_build_sla_context,
        json_object=_json_object,
        validate_fields=_validate_fields,
        current_user=get_current_user,
        api_auth_required=_api_auth_required,
    ),
)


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


def _discrepancy_organization_access_error(session, discrepancy, tenant_id: str):
    if discrepancy.source_type not in {"transaction", "reconciliation"}:
        return None
    organization_id, scope_error = _organization_scope_for_user(session, tenant_id)
    if scope_error:
        return scope_error
    if not organization_id:
        return jsonify({
            "error": "organization_scope_required",
            "message": "An active organization scope is required.",
        }), 403
    if not discrepancy_belongs_to_organization(
        session, discrepancy, tenant_id, organization_id
    ):
        return jsonify({
            "error": "not_found",
            "message": "Discrepancy record not found.",
        }), 404
    return None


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
        organization_error = _discrepancy_organization_access_error(
            session, discrepancy, tenant_id
        )
        if organization_error:
            return organization_error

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
@require_auth("review:discrepancies")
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
        organization_error = _discrepancy_organization_access_error(
            session, discrepancy, tenant_id
        )
        if organization_error:
            return organization_error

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


@app.route("/discrepancies/<discrepancy_id>/escalate", methods=["POST"])
@require_auth("write:discrepancies")
def escalate_discrepancy(discrepancy_id: str):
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
        organization_error = _discrepancy_organization_access_error(
            session, discrepancy, tenant_id
        )
        if organization_error:
            return organization_error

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
            return jsonify({"error": "invalid_state_transition", "message": "A resolved discrepancy cannot be escalated."}), 409
        if discrepancy.status == "escalated":
            return jsonify({"status": "escalated", "id": discrepancy.id, "idempotent_replay": True}), 200

        current_user = get_current_user()
        actor = str(getattr(current_user, "user_id", None) or getattr(current_user, "username", None) or "system")
        previous_status = discrepancy.status
        try:
            discrepancy.status = transition_discrepancy(discrepancy.status, "escalated")
        except InvalidLifecycleTransition:
            session.rollback()
            return jsonify({"error": "invalid_state_transition", "message": "Discrepancy cannot be escalated from its current state."}), 409

        discrepancy.timeline = (discrepancy.timeline or []) + [{
            "status": "escalated",
            "timestamp": datetime.now(UTC).isoformat(),
            "message": "Exception escalated for further review.",
        }]
        _append_discrepancy_event(
            session,
            discrepancy,
            actor=actor,
            from_state=previous_status,
            to_state="escalated",
            reason=reason,
            details={"action": "escalate"},
        )
        persist_audit_event(session, ActionAuditRecord(
            tenant_id=tenant_id,
            actor=actor,
            action="escalate_discrepancy",
            details={"discrepancy_id": discrepancy.id, "from_state": previous_status, "to_state": "escalated"},
        ))
        session.commit()
        return jsonify({"status": "escalated", "id": discrepancy.id}), 200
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
@require_auth("write:investigation_notes")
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
        organization_error = _discrepancy_organization_access_error(
            session, discrepancy, tenant_id
        )
        if organization_error:
            return organization_error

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
        organization_error = _discrepancy_organization_access_error(
            session, discrepancy, tenant_id
        )
        if organization_error:
            return organization_error

        payload, error = _json_object()
        if error:
            return error
        error = _validate_fields(payload, {"assignee": (str, True)})
        if error:
            return error
        assignee = payload.get("assignee", "").strip()
        if len(assignee) > 128:
            return jsonify({"error": "invalid_request", "message": "assignee must be 128 characters or fewer."}), 400
        if assignee and discrepancy.source_type in {"transaction", "reconciliation"}:
            organization_id = _current_organization_id()
            eligible_member = session.query(OrganizationMembership.id).join(
                UserAccount,
                (UserAccount.id == OrganizationMembership.user_id)
                & (UserAccount.tenant_id == OrganizationMembership.tenant_id),
            ).filter(
                OrganizationMembership.id == assignee,
                OrganizationMembership.tenant_id == tenant_id,
                OrganizationMembership.organization_id == organization_id,
                OrganizationMembership.active.is_(True),
                UserAccount.status == "active",
            ).first()
            if eligible_member is None:
                return jsonify({
                    "error": "invalid_assignee",
                    "message": "Choose an active member of this organization.",
                }), 400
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


register_reporting_routes(
    app,
    ReportingRouteDependencies(
        session_factory=lambda: _open_session(),
        current_tenant_id=_current_tenant_id,
        organization_scope=lambda session, tenant_id: _organization_scope_for_user(session, tenant_id),
        build_sla_context=_build_sla_context,
        normalize_datetime=_normalize_datetime,
        query_int=_query_int,
        validate_filter=_validate_filter,
        sanitize_csv_cell=sanitize_csv_cell,
    ),
)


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
        transaction_scope = session.query(Transaction).filter(Transaction.tenant_id == tenant_id)
        if organization_id:
            transaction_scope = transaction_scope.filter(Transaction.organization_id == organization_id)
        organization_transaction_ids = transaction_scope.with_entities(Transaction.id)
        if "transaction" in types:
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
            discrepancy_query = session.query(Discrepancy).filter(
                Discrepancy.tenant_id == tenant_id,
                (
                    Discrepancy.id.ilike(pattern)
                    | Discrepancy.trans_id.ilike(pattern)
                    | Discrepancy.anomaly_type.ilike(pattern)
                    | Discrepancy.status.ilike(pattern)
                ),
            )
            if organization_id:
                discrepancy_query = discrepancy_query.filter(
                    Discrepancy.source_transaction_id.in_(organization_transaction_ids)
                )
            rows = discrepancy_query.order_by(
                Discrepancy.detected_at.desc()
            ).limit(limit).all()
            results.extend({
                "id": row.id,
                "type": "discrepancy",
                "title": row.id,
                "description": f"{row.anomaly_type.replace('_', ' ').title()} · Transaction {row.trans_id}",
                "status": row.status,
                "route": f"/exceptions/{row.id}",
            } for row in rows)

        if "reconciliation" in types:
            reconciliation_query = session.query(ReconciliationMatch).filter(
                ReconciliationMatch.tenant_id == tenant_id,
                (
                    ReconciliationMatch.id.ilike(pattern)
                    | ReconciliationMatch.transaction_id.ilike(pattern)
                    | ReconciliationMatch.status.ilike(pattern)
                ),
            )
            if organization_id:
                reconciliation_query = reconciliation_query.join(Transaction, reconciliation_match_source()).filter(
                    Transaction.id.in_(organization_transaction_ids),
                )
            rows = reconciliation_query.order_by(
                ReconciliationMatch.created_at.desc()
            ).limit(limit).all()
            results.extend({
                "id": row.id,
                "type": "reconciliation",
                "title": row.id,
                "description": f"Transaction {row.transaction_id}",
                "status": row.status,
                "route": f"/reconciliation-results",
            } for row in rows)

        if "risk" in types:
            risk_query = session.query(FraudRiskAssessment).filter(
                FraudRiskAssessment.tenant_id == tenant_id,
                (
                    FraudRiskAssessment.id.ilike(pattern)
                    | FraudRiskAssessment.transaction_id.ilike(pattern)
                    | FraudRiskAssessment.risk_level.ilike(pattern)
                    | FraudRiskAssessment.action.ilike(pattern)
                ),
            )
            if organization_id:
                legacy_references = _unambiguous_legacy_references(session, tenant_id, transaction_scope)
                risk_query = risk_query.filter(or_(
                    FraudRiskAssessment.transaction_id.in_(organization_transaction_ids),
                    FraudRiskAssessment.transaction_id.in_(legacy_references),
                ))
            rows = risk_query.order_by(
                FraudRiskAssessment.created_at.desc()
            ).limit(limit).all()
            results.extend({
                "id": row.id,
                "type": "risk",
                "title": row.id,
                "description": f"{row.risk_level} risk · Transaction {row.transaction_id}",
                "status": row.risk_level,
                "route": f"/fraud-detection",
            } for row in rows)

        if "import" in types:
            import_query = session.query(ImportJob).filter(
                ImportJob.tenant_id == tenant_id,
                (
                    ImportJob.id.ilike(pattern)
                    | ImportJob.source.ilike(pattern)
                    | ImportJob.filename.ilike(pattern)
                    | ImportJob.status.ilike(pattern)
                ),
            )
            if organization_id:
                import_query = import_query.filter(
                    ImportJob.organization_id == organization_id
                )
            rows = import_query.order_by(ImportJob.created_at.desc()).limit(limit).all()
            results.extend({
                "id": row.id,
                "type": "import",
                "title": row.filename,
                "description": f"{row.source} · {row.records_received} records",
                "status": row.status,
                "route": f"/import-sync-activity",
            } for row in rows)

        if "provider" in types or "mpesa" in types:
            provider_query = session.query(MpesaIntegration).filter(
                MpesaIntegration.tenant_id == tenant_id,
                (
                    MpesaIntegration.id.ilike(pattern)
                    | MpesaIntegration.shortcode.ilike(pattern)
                    | MpesaIntegration.business_name.ilike(pattern)
                    | MpesaIntegration.status.ilike(pattern)
                ),
            )
            if organization_id:
                provider_query = provider_query.filter(
                    MpesaIntegration.organization_id == organization_id
                )
            rows = provider_query.order_by(
                MpesaIntegration.created_at.desc()
            ).limit(limit).all()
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
        "transaction": {"read:transactions"},
        "exception": {"read:discrepancies"},
        "reconciliation_run": {"read:transactions"},
        "risk_alert": {"read:transactions"},
        "investigation": {"read:discrepancies", "write:investigation_notes"},
        "import": {"read:transactions"},
        "report": {"read:analytics"},
        "provider": {"read:settings"},
    }
    aliases = {
        "discrepancy": "exception",
        "reconciliation": "reconciliation_run",
        "risk": "risk_alert",
        "mpesa": "provider",
    }
    requested = {aliases.get(item, item) for item in requested_types}
    requested = requested or set(permission_by_type)
    def can_read_category(category: str) -> bool:
        if not _api_auth_required():
            return True
        return any(
            permission in permissions or AuthRBAC.check_permission(principal, permission)
            for permission in permission_by_type[category]
        )

    try:
        accessible_types = {
            item for item in permission_by_type if can_read_category(item)
        }
    except AuthenticationUnavailable:
        logger.warning("Tenant global search permission state is unavailable.")
        return jsonify({
            "error": "authorization_unavailable",
            "message": "Workspace search authorization is temporarily unavailable.",
        }), 503
    types = requested.intersection(accessible_types)
    partial_permissions = bool(requested.difference(accessible_types))
    if not types:
        return jsonify({
            "results": [],
            "next_cursor": None,
            "partial_permissions": partial_permissions,
            "accessible_types": [],
        }), 200

    pattern = f"%{query}%"

    def search_category(category: str) -> list[dict[str, Any]]:
        session = _open_session(read_only=True)
        try:
            transaction_ids = session.query(Transaction.id).filter(
                Transaction.tenant_id == tenant_id,
                Transaction.organization_id == organization_id,
            ) if organization_id else None
            transaction_refs = session.query(Transaction.trans_id).filter(
                Transaction.tenant_id == tenant_id,
                Transaction.organization_id == organization_id,
            ) if organization_id else None

            if category == "transaction":
                query_rows = session.query(Transaction).filter(
                    Transaction.tenant_id == tenant_id,
                    Transaction.trans_id.ilike(pattern)
                    | Transaction.provider_transaction_id.ilike(pattern)
                    | Transaction.external_reference.ilike(pattern),
                )
                if organization_id:
                    query_rows = query_rows.filter(Transaction.organization_id == organization_id)
                rows = query_rows.order_by(Transaction.created_at.desc()).limit(limit).all()
                return [{
                    "id": row.id,
                    "type": category,
                    "title": row.trans_id or row.provider_transaction_id,
                    "description": f"{row.provider.upper()} · {row.currency} {row.trans_amount}",
                    "status": row.status,
                    "amount": str(row.trans_amount),
                    "currency": row.currency,
                    "date": row.created_at.isoformat() if row.created_at else None,
                    "route": (
                        f"/app/transactions/{quote(str(row.id), safe='')}"
                        f"?recordId={quote(str(row.id), safe='')}"
                    ),
                } for row in rows]

            if category == "exception":
                query_rows = session.query(Discrepancy).filter(
                    Discrepancy.tenant_id == tenant_id,
                    Discrepancy.id.ilike(pattern)
                    | Discrepancy.trans_id.ilike(pattern)
                    | Discrepancy.anomaly_type.ilike(pattern),
                )
                if transaction_refs is not None:
                    query_rows = query_rows.filter(Discrepancy.trans_id.in_(transaction_refs))
                rows = query_rows.order_by(Discrepancy.detected_at.desc()).limit(limit).all()
                return [{
                    "id": row.id,
                    "type": category,
                    "title": row.id,
                    "description": f"{row.anomaly_type.replace('_', ' ').title()} · Transaction {row.trans_id}",
                    "status": row.status,
                    "date": row.detected_at.isoformat() if row.detected_at else None,
                    "route": (
                        f"/app/reconciliation/exceptions/{quote(str(row.id), safe='')}"
                        f"?recordId={quote(str(row.id), safe='')}"
                    ),
                } for row in rows]

            if category == "reconciliation_run":
                query_rows = session.query(TenantWorkflowRecord).filter(
                    TenantWorkflowRecord.tenant_id == tenant_id,
                    TenantWorkflowRecord.domain == "reconciliation_run",
                    TenantWorkflowRecord.id.ilike(pattern)
                    | TenantWorkflowRecord.title.ilike(pattern)
                    | TenantWorkflowRecord.status.ilike(pattern)
                    | TenantWorkflowRecord.description.ilike(pattern),
                )
                if organization_id:
                    query_rows = query_rows.filter(
                        TenantWorkflowRecord.organization_id == organization_id
                    )
                rows = query_rows.order_by(TenantWorkflowRecord.created_at.desc()).limit(limit).all()
                return [{
                    "id": row.id,
                    "type": category,
                    "title": row.title,
                    "description": row.description or "Reconciliation run",
                    "status": row.status,
                    "date": row.created_at.isoformat() if row.created_at else None,
                    "route": (
                        f"/app/reconciliation/runs/{quote(str(row.id), safe='')}"
                        f"?recordId={quote(str(row.id), safe='')}"
                    ),
                } for row in rows]

            if category == "risk_alert":
                query_rows = session.query(FraudRiskAssessment).filter(
                    FraudRiskAssessment.tenant_id == tenant_id,
                    FraudRiskAssessment.id.ilike(pattern)
                    | FraudRiskAssessment.transaction_id.ilike(pattern)
                    | FraudRiskAssessment.risk_level.ilike(pattern)
                    | FraudRiskAssessment.action.ilike(pattern),
                )
                if transaction_ids is not None:
                    query_rows = query_rows.filter(
                        or_(
                            FraudRiskAssessment.transaction_id.in_(transaction_ids),
                            FraudRiskAssessment.transaction_id.in_(transaction_refs),
                        )
                    )
                rows = query_rows.order_by(FraudRiskAssessment.created_at.desc()).limit(limit).all()
                return [{
                    "id": row.id,
                    "type": category,
                    "title": row.id,
                    "description": f"{row.risk_level} risk · Transaction {row.transaction_id}",
                    "status": row.risk_level,
                    "date": row.created_at.isoformat() if row.created_at else None,
                    "route": (
                        f"/app/risk/alerts/{quote(str(row.transaction_id), safe='')}"
                        f"?recordId={quote(str(row.transaction_id), safe='')}"
                    ),
                } for row in rows]

            if category in {"investigation", "report"}:
                domains = {
                    "investigation": ("fraud_investigation",),
                    "report": ("report_definition", "report_run"),
                }[category]
                workflow_organization_id = organization_id
                if category == "investigation":
                    user_id = str(getattr(principal, "user_id", "") or "").strip()
                    if not workflow_organization_id and user_id:
                        organization_ids = [
                            item[0]
                            for item in session.query(
                                OrganizationMembership.organization_id
                            ).filter_by(
                                tenant_id=tenant_id,
                                user_id=user_id,
                                active=True,
                            ).distinct().all()
                        ]
                        if len(organization_ids) != 1:
                            return []
                        workflow_organization_id = organization_ids[0]
                    if not workflow_organization_id:
                        return []
                    active_organization = session.query(Organization.id).filter_by(
                        id=workflow_organization_id,
                        tenant_id=tenant_id,
                        status="active",
                    ).first()
                    if active_organization is None:
                        return []
                query_rows = session.query(TenantWorkflowRecord).filter(
                    TenantWorkflowRecord.tenant_id == tenant_id,
                    TenantWorkflowRecord.domain.in_(domains),
                    TenantWorkflowRecord.id.ilike(pattern)
                    | TenantWorkflowRecord.title.ilike(pattern)
                    | TenantWorkflowRecord.status.ilike(pattern)
                    | TenantWorkflowRecord.description.ilike(pattern),
                )
                if workflow_organization_id:
                    query_rows = query_rows.filter(
                        TenantWorkflowRecord.organization_id == workflow_organization_id
                    )
                rows = query_rows.order_by(TenantWorkflowRecord.created_at.desc()).limit(limit).all()
                return [{
                    "id": row.id,
                    "type": category,
                    "title": row.title,
                    "description": row.description or row.domain.replace("_", " ").title(),
                    "status": row.status,
                    "date": row.created_at.isoformat() if row.created_at else None,
                    "route": (
                        (
                            f"/app/risk/investigations/{quote(str(row.id), safe='')}"
                            f"?recordId={quote(str(row.id), safe='')}"
                        )
                        if category == "investigation"
                        else (
                            (
                                f"/app/reports/runs/{quote(str(row.id), safe='')}"
                                f"?recordId={quote(str(row.id), safe='')}"
                            )
                            if row.domain == "report_run"
                            else (
                                f"/app/reports/{quote(str(row.id), safe='')}"
                                f"?recordId={quote(str(row.id), safe='')}"
                            )
                        )
                    ),
                } for row in rows]

            if category == "import":
                query_rows = session.query(ImportJob).filter(
                    ImportJob.tenant_id == tenant_id,
                    ImportJob.id.ilike(pattern)
                    | ImportJob.source.ilike(pattern)
                    | ImportJob.filename.ilike(pattern),
                )
                if organization_id:
                    query_rows = query_rows.filter(ImportJob.organization_id == organization_id)
                rows = query_rows.order_by(ImportJob.created_at.desc()).limit(limit).all()
                return [{
                    "id": row.id,
                    "type": category,
                    "title": row.filename,
                    "description": f"{row.source} · {row.records_received} records",
                    "status": row.status,
                    "date": row.created_at.isoformat() if row.created_at else None,
                    "route": (
                        f"/app/data/imports/{quote(str(row.id), safe='')}"
                        f"?recordId={quote(str(row.id), safe='')}"
                    ),
                } for row in rows]

            if category == "provider":
                query_rows = session.query(MpesaIntegration).filter(
                    MpesaIntegration.tenant_id == tenant_id,
                    MpesaIntegration.id.ilike(pattern)
                    | MpesaIntegration.shortcode.ilike(pattern)
                    | MpesaIntegration.business_name.ilike(pattern),
                )
                if organization_id:
                    query_rows = query_rows.filter(
                        MpesaIntegration.organization_id == organization_id
                    )
                rows = query_rows.order_by(MpesaIntegration.created_at.desc()).limit(limit).all()
                return [{
                    "id": row.id,
                    "type": category,
                    "title": row.business_name or row.shortcode,
                    "description": f"{row.account_type} · {row.environment}",
                    "status": row.status,
                    "date": row.created_at.isoformat() if row.created_at else None,
                    "route": f"/app/data/integrations?recordId={quote(str(row.id), safe='')}",
                } for row in rows]
            return []
        finally:
            session.close()

    try:
        with ThreadPoolExecutor(max_workers=min(len(types), 8)) as executor:
            category_results = list(executor.map(search_category, sorted(types)))
        for items in category_results:
            items.sort(
                key=lambda item: (item.get("date") or "", item["title"].lower()),
                reverse=True,
            )
        results = []
        for index in range(limit):
            for items in category_results:
                if index < len(items):
                    results.append(items[index])
                if len(results) >= limit:
                    break
            if len(results) >= limit:
                break
        return jsonify({
            "results": results,
            "next_cursor": None,
            "partial_permissions": partial_permissions,
            "accessible_types": sorted(types),
        }), 200
    except SQLAlchemyError:
        logger.exception("Tenant unified search failed")
        return jsonify({
            "error": "search_unavailable",
            "message": "Search is temporarily unavailable.",
        }), 503


def _dashboard_payment_method(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    normalized = re.sub(r"[^a-z0-9]+", "", value.strip().lower())
    if "stkpush" in normalized or "customerpaybillonline" in normalized:
        return "STK Push"
    if "buygoods" in normalized:
        return "C2B Buy Goods"
    if "paybill" in normalized or normalized == "c2b":
        return "C2B Paybill"
    if normalized in {"b2b", "business2business"}:
        return "B2B Transfer"
    return None


def _dashboard_transaction_payment_method(payload: Any) -> str | None:
    if not isinstance(payload, dict):
        return None
    return _dashboard_payment_method(
        payload.get("TransactionType")
        or payload.get("transaction_type")
        or payload.get("payment_method")
    )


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

        transaction_scope = session.query(Transaction).filter(Transaction.tenant_id == tenant_id)
        if organization_id:
            transaction_scope = transaction_scope.filter(Transaction.organization_id == organization_id)

        available_sources = sorted({
            str(provider).strip().lower()
            for (provider,) in transaction_scope.with_entities(Transaction.provider).distinct().all()
            if provider and str(provider).strip()
        })
        source_filter = str(request.args.get("source") or "").strip().lower()
        if len(source_filter) > 64 or (source_filter and source_filter not in available_sources):
            return jsonify({
                "error": "invalid_source",
                "message": "Choose a transaction source available in this workspace.",
            }), 400
        if source_filter:
            transaction_scope = transaction_scope.filter(func.lower(Transaction.provider) == source_filter)

        available_states = sorted({
            str(status).strip().upper()
            for (status,) in transaction_scope.with_entities(Transaction.status).distinct().all()
            if status and str(status).strip()
        })
        state_filter = str(request.args.get("status") or "").strip().upper()
        if len(state_filter) > 64 or (state_filter and state_filter not in available_states):
            return jsonify({
                "error": "invalid_status",
                "message": "Choose a transaction state available in this workspace.",
            }), 400
        if state_filter:
            transaction_scope = transaction_scope.filter(func.upper(Transaction.status) == state_filter)

        filter_transactions = bool(organization_id or source_filter or state_filter)
        scoped_transaction_ids = transaction_scope.with_entities(Transaction.id)

        period_transactions = transaction_scope.filter(
            Transaction.created_at >= period_from,
            Transaction.created_at <= period_to,
        )
        period_duration = period_to - period_from + timedelta(microseconds=1)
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
        period_currency_count_rows = period_transactions.with_entities(
            Transaction.currency,
            func.count(Transaction.id),
        ).group_by(Transaction.currency).all()
        comparison_currency_count_rows = comparison_transactions.with_entities(
            Transaction.currency,
            func.count(Transaction.id),
        ).group_by(Transaction.currency).all()
        period_count_by_currency = {
            str(currency): count for currency, count in period_currency_count_rows
        }
        comparison_count_by_currency = {
            str(currency): count for currency, count in comparison_currency_count_rows
        }
        period_status_rows = period_transactions.with_entities(
            Transaction.status,
            func.count(Transaction.id),
        ).group_by(Transaction.status).all()
        comparison_status_rows = comparison_transactions.with_entities(
            Transaction.status,
            func.count(Transaction.id),
        ).group_by(Transaction.status).all()
        period_status = {str(status): count for status, count in period_status_rows}
        comparison_status = {str(status): count for status, count in comparison_status_rows}
        transaction_type = func.coalesce(
            Transaction.raw_payload["TransactionType"].as_string(),
            Transaction.raw_payload["transaction_type"].as_string(),
            Transaction.raw_payload["payment_method"].as_string(),
        )
        payment_method_rows = period_transactions.with_entities(
            transaction_type,
            func.count(Transaction.id),
        ).group_by(transaction_type).all()
        payment_methods = Counter()
        for raw_method, count in payment_method_rows:
            method = _dashboard_payment_method(raw_method)
            if method:
                payment_methods[method] += count

        def aggregate_transaction_trend(query):
            trend_rows = query.with_entities(
                Transaction.created_at,
                Transaction.status,
                Transaction.trans_amount,
                Transaction.currency,
            ).order_by(Transaction.created_at.asc()).all()
            trend_buckets: dict[str, dict[str, Any]] = {}
            activity = [[0 for _ in range(24)] for _ in range(7)]
            for created_at, status, amount, currency in trend_rows:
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
                bucket = trend_buckets.setdefault(key, {
                    "timestamp": key,
                    "count": 0,
                    "successful": 0,
                    "failed": 0,
                    "pending": 0,
                    "currency_amounts": {},
                })
                bucket["count"] = int(bucket["count"]) + 1
                currency_amounts = bucket["currency_amounts"]
                currency_key = str(currency or "KES").upper()
                currency_amounts[currency_key] = str(
                    Decimal(str(currency_amounts.get(currency_key, "0"))) + Decimal(str(amount or 0))
                )
                activity[local_created.weekday()][local_created.hour] += 1
                normalized = str(status).upper()
                if normalized in {"RECONCILED", "VALIDATED"}:
                    bucket["successful"] = int(bucket["successful"]) + 1
                elif normalized in {"FAILED", "REJECTED"}:
                    bucket["failed"] = int(bucket["failed"]) + 1
                else:
                    bucket["pending"] = int(bucket["pending"]) + 1
            return list(trend_buckets.values()), activity

        transaction_trend, activity_counts = aggregate_transaction_trend(period_transactions)
        comparison_transaction_trend, comparison_activity_counts = aggregate_transaction_trend(comparison_transactions)

        discrepancy_scope = session.query(Discrepancy).filter(Discrepancy.tenant_id == tenant_id)
        if filter_transactions:
            discrepancy_scope = discrepancy_scope.filter(Discrepancy.source_transaction_id.in_(scoped_transaction_ids))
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
        anomaly_type_rows = period_discrepancies.with_entities(
            Discrepancy.anomaly_type,
            func.count(Discrepancy.id),
        ).group_by(Discrepancy.anomaly_type).all()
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
        if filter_transactions:
            reconciliation_scope = reconciliation_scope.join(Transaction, reconciliation_match_source()).filter(
                Transaction.id.in_(scoped_transaction_ids),
            )
        period_reconciliation = reconciliation_scope.filter(
            ReconciliationMatch.created_at >= period_from,
            ReconciliationMatch.created_at <= period_to,
        )
        reconciliation_statuses = (
            "MATCHED", "UNMATCHED", "PARTIAL", "MISMATCH",
            "DUPLICATE", "PENDING", "EXCEPTION", "AMBIGUOUS",
        )

        def aggregate_reconciliation(query):
            status_rows = query.with_entities(
                ReconciliationMatch.status,
                func.count(ReconciliationMatch.id),
            ).group_by(ReconciliationMatch.status).all()
            outcomes = {str(status).upper(): count for status, count in status_rows}
            eligible_count = sum(
                count for status, count in outcomes.items()
                if status not in {"PENDING", "EXCEPTION"}
            )
            matched_count = outcomes.get("MATCHED", 0)
            rate = (
                round((matched_count / eligible_count) * 100, 2)
                if eligible_count else None
            )
            trend_rows = query.with_entities(
                ReconciliationMatch.created_at,
                ReconciliationMatch.status,
            ).all()
            trend: dict[str, dict[str, Any]] = {}
            for created_at, status in trend_rows:
                if created_at.tzinfo is None:
                    local_created = created_at.replace(tzinfo=UTC).astimezone(ZoneInfo(time_zone))
                else:
                    local_created = created_at.astimezone(ZoneInfo(time_zone))
                key = local_created.strftime("%Y-%m-%d")
                bucket = trend.setdefault(key, {
                    "timestamp": key,
                    **{outcome: 0 for outcome in reconciliation_statuses},
                    "eligible_count": 0,
                    "matched_count": 0,
                })
                normalized = str(status).upper()
                outcome = normalized if normalized in reconciliation_statuses else "UNMATCHED"
                bucket[outcome] = int(bucket[outcome]) + 1
                if outcome not in {"PENDING", "EXCEPTION"}:
                    bucket["eligible_count"] = int(bucket["eligible_count"]) + 1
                    if outcome == "MATCHED":
                        bucket["matched_count"] = int(bucket["matched_count"]) + 1
            for bucket in trend.values():
                eligible = int(bucket["eligible_count"])
                bucket["match_rate"] = (
                    round((int(bucket["matched_count"]) / eligible) * 100, 2)
                    if eligible else None
                )
            return outcomes, eligible_count, matched_count, rate, list(trend.values())

        reconciliation_outcomes, eligible_reconciliation_count, matched_reconciliation_count, reconciliation_rate, reconciliation_trend = aggregate_reconciliation(period_reconciliation)
        comparison_reconciliation = reconciliation_scope.filter(
            ReconciliationMatch.created_at >= comparison_from,
            ReconciliationMatch.created_at < comparison_to,
        )
        comparison_reconciliation_outcomes, comparison_eligible_reconciliation_count, comparison_matched_reconciliation_count, comparison_reconciliation_rate, comparison_reconciliation_trend = aggregate_reconciliation(comparison_reconciliation)

        risk_scope = session.query(FraudRiskAssessment).filter(FraudRiskAssessment.tenant_id == tenant_id)
        if filter_transactions:
            legacy_references = _unambiguous_legacy_references(session, tenant_id, transaction_scope)
            risk_scope = risk_scope.filter(or_(
                FraudRiskAssessment.transaction_id.in_(scoped_transaction_ids),
                FraudRiskAssessment.transaction_id.in_(legacy_references),
            ))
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
        if organization_id:
            other_source = Transaction.__table__.alias()
            ambiguous = session.query(other_source.c.id).filter(
                other_source.c.tenant_id == Transaction.tenant_id,
                other_source.c.provider_account_id == Transaction.provider_account_id,
                other_source.c.trans_id == Transaction.trans_id,
                other_source.c.id != Transaction.id,
            ).correlate(Transaction).exists()
            processed_scope = processed_scope.join(Transaction, and_(
                Transaction.tenant_id == ProcessedTransaction.tenant_id,
                Transaction.provider_account_id == ProcessedTransaction.provider_account_id,
                Transaction.trans_id == ProcessedTransaction.daraja_trans_id,
                ~ambiguous,
            )).filter(Transaction.organization_id == organization_id)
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
        if organization_id:
            import_scope = import_scope.filter(
                ImportJob.organization_id == organization_id
            )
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

        pending_states = ("pending", "failed", "processing")
        transaction_outbox_scope = session.query(TransactionOutbox).filter(
            TransactionOutbox.tenant_id == tenant_id, TransactionOutbox.status.in_(pending_states),
        )
        reconciliation_outbox_scope = session.query(ReconciliationOutbox).filter(
            ReconciliationOutbox.tenant_id == tenant_id, ReconciliationOutbox.status.in_(pending_states),
        )
        if organization_id:
            transaction_outbox_scope = transaction_outbox_scope.filter(
                TransactionOutbox.payload["metadata"]["organization_id"].as_string() == organization_id,
            )
            reconciliation_outbox_scope = reconciliation_outbox_scope.filter(
                ReconciliationOutbox.payload["organization_id"].as_string() == organization_id,
            )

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
                "comparison_to": (comparison_to - timedelta(microseconds=1)).isoformat(),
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
                    "transaction_outbox_pending": transaction_outbox_scope.count(),
                    "reconciliation_outbox_pending": reconciliation_outbox_scope.count(),
                },
            },
            "transactions": {
                "total": all_transaction_count,
                "recent_30_days": recent_transactions,
                "amount_by_currency": {str(currency): str(amount or 0) for currency, amount in all_amount_rows},
                "by_status": {str(status): count for status, count in all_transaction_status_rows},
                "period_count": period_count,
                "period_amount": period_amount,
                "period_count_by_currency": period_count_by_currency,
                "period_status": period_status,
                "comparison_count": comparison_count,
                "comparison_amount": comparison_amount,
                "comparison_count_by_currency": comparison_count_by_currency,
                "comparison_status": comparison_status,
                "comparison_trend": comparison_transaction_trend,
                "available_sources": available_sources,
                "selected_source": source_filter or None,
                "available_states": available_states,
                "selected_state": state_filter or None,
                "payment_methods": dict(payment_methods),
                "trend": transaction_trend,
                "recent": [
                    {
                        "id": item.id,
                        "trans_id": item.trans_id,
                        "provider_transaction_id": item.provider_transaction_id,
                        "currency": item.currency,
                        "trans_amount": str(item.trans_amount),
                        "method": _dashboard_transaction_payment_method(item.raw_payload),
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
                "by_anomaly_type": {str(anomaly_type or "unknown"): count for anomaly_type, count in anomaly_type_rows},
                "trend": list(discrepancy_trend.values()),
                "recent": [
                    {
                        "id": item.id,
                        "trans_id": item.trans_id,
                        "source_type": item.source_type,
                        "source_transaction_id": item.source_transaction_id,
                        "source_reconciliation_run_id": item.source_reconciliation_run_id,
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
                "trend": reconciliation_trend,
                "comparison_outcomes": comparison_reconciliation_outcomes,
                "comparison_rate": comparison_reconciliation_rate,
                "comparison_eligible_count": comparison_eligible_reconciliation_count,
                "comparison_matched_count": comparison_matched_reconciliation_count,
                "comparison_trend": comparison_reconciliation_trend,
            },
            "activity_heatmap": {
                "weekdays": ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"],
                "hours": list(range(24)),
                "counts": activity_counts,
                "comparison_counts": comparison_activity_counts,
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
            ImportJob.organization_id == organization_id,
        ).order_by(ImportJob.created_at.desc(), ImportJob.id.desc()).all()
        latest_import_status = (
            str(imports[0].status or "").strip().lower() if imports else ""
        )
        import_status = {
            "completed": "complete",
            "failed": "needs_attention",
            "queued": "in_progress",
            "running": "in_progress",
        }.get(latest_import_status, "not_started")
        latest_reconciliation = session.query(ReconciliationMatch.status).filter(
            ReconciliationMatch.tenant_id == tenant_id,
        ).order_by(
            ReconciliationMatch.match_timestamp.desc(),
            ReconciliationMatch.id.desc(),
        ).first()
        reconciliation_result_status = (
            str(latest_reconciliation.status or "").strip().upper()
            if latest_reconciliation else ""
        )
        reconciliation_status = (
            "in_progress" if reconciliation_result_status == "PENDING"
            else "complete" if reconciliation_result_status in {
                "MATCHED", "UNMATCHED", "PARTIAL_MATCH", "DUPLICATE",
                "AUTO_MATCH", "AUTO_MATCHED", "MANUAL_MATCHED",
            }
            else "needs_attention" if reconciliation_result_status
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


@app.route("/api/v1/audit-events", methods=["GET"])
@require_auth("read:audit_logs")
def tenant_audit_events():
    """Return paginated tenant audit metadata without event details or secrets."""
    principal = get_current_user()
    tenant_id = _current_tenant_id()
    if principal is None or not tenant_id:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403
    page, error = _query_int("page", 1, 1, 1000000)
    if error:
        return error
    per_page, error = _query_int("per_page", 25, 1, 100)
    if error:
        return error
    event_type = request.args.get("event_type", "").strip()
    if len(event_type) > 128:
        return jsonify({"error": "invalid_event_type", "message": "event_type is too long."}), 400

    session = _open_session()
    try:
        query = session.query(AuditEvent).filter(AuditEvent.tenant_id == tenant_id)
        if event_type:
            query = query.filter(AuditEvent.event_type == event_type)
        total = query.count()
        rows = query.order_by(AuditEvent.created_at.desc(), AuditEvent.id.desc()).offset(
            (page - 1) * per_page
        ).limit(per_page).all()
        record_audit_log_access(
            session,
            principal,
            tenant_id,
            filters={
                "event_type": event_type or None,
                "page": page,
                "per_page": per_page,
            },
            allowed=True,
        )
        session.commit()
        return jsonify({
            "items": [{
                "id": row.id,
                "event_type": row.event_type,
                "aggregate_type": row.aggregate_type,
                "aggregate_id": row.aggregate_id,
                "actor": row.actor,
                "created_at": row.created_at.isoformat() if row.created_at else None,
            } for row in rows],
            "page": page,
            "per_page": per_page,
            "total": total,
        }), 200
    except SQLAlchemyError:
        session.rollback()
        logger.exception("Tenant audit event listing failed")
        return jsonify({"error": "audit_events_unavailable", "message": "Audit events are temporarily unavailable."}), 503
    finally:
        session.close()


@app.route("/api/v1/action-audit", methods=["GET"])
@require_auth("read:audit_logs")
def tenant_action_audit():
    """Search the append-only action ledger within the authenticated tenant."""
    principal = get_current_user()
    tenant_id = _current_tenant_id()
    if principal is None or not tenant_id:
        return jsonify({"error": "tenant_context_required", "message": "Authenticated tenant context is required."}), 403

    page, error = _query_int("page", 1, 1, 1_000_000)
    if error:
        return error
    per_page, error = _query_int("per_page", 25, 1, 100)
    if error:
        return error

    def optional_filter(name: str, max_length: int = 255) -> tuple[str | None, Any]:
        value = request.args.get(name, "").strip()
        if len(value) > max_length:
            return None, (
                jsonify({
                    "error": "invalid_audit_filter",
                    "message": f"{name} is too long.",
                }),
                400,
            )
        return value or None, None

    filter_limits = {
        "action": 128,
        "reason": 4096,
        "category": 64,
        "outcome": 32,
        "severity": 32,
        "actor": 255,
        "resource_type": 128,
        "resource_id": 255,
        "request_id": 128,
        "trace_id": 128,
        "correlation_id": 128,
    }
    filters: dict[str, Any] = {}
    for name, max_length in filter_limits.items():
        value, error = optional_filter(name, max_length)
        if error:
            return error
        filters[name] = value

    def parse_timestamp(name: str) -> tuple[datetime | None, Any]:
        value = request.args.get(name, "").strip()
        if not value:
            return None, None
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None, (
                jsonify({
                    "error": "invalid_audit_timestamp",
                    "message": f"{name} must be an ISO 8601 timestamp.",
                }),
                400,
            )
        if parsed.tzinfo is None:
            return None, (
                jsonify({
                    "error": "invalid_audit_timestamp",
                    "message": f"{name} must include a timezone.",
                }),
                400,
            )
        return parsed.astimezone(UTC), None

    filters["created_after"], error = parse_timestamp("created_after")
    if error:
        return error
    filters["created_before"], error = parse_timestamp("created_before")
    if error:
        return error
    if (
        filters["created_after"] is not None
        and filters["created_before"] is not None
        and filters["created_after"] > filters["created_before"]
    ):
        return jsonify({
            "error": "invalid_audit_timestamp_range",
            "message": "created_after must be earlier than or equal to created_before.",
        }), 400

    session = _open_session()
    try:
        rows = query_audit_entries(
            session,
            principal,
            tenant_id,
            **filters,
            limit=per_page + 1,
            offset=(page - 1) * per_page,
        )
        has_more = len(rows) > per_page
        rows = rows[:per_page]
        access_filter_summary = {
            key: value.isoformat() if isinstance(value, datetime) else value
            for key, value in filters.items()
            if key not in {"actor", "reason", "resource_id"}
        }
        access_filter_summary["actor_filter_present"] = bool(filters["actor"])
        access_filter_summary["reason_filter_present"] = bool(filters["reason"])
        access_filter_summary["resource_filter_present"] = bool(filters["resource_id"])
        access_filter_summary["page"] = page
        access_filter_summary["per_page"] = per_page
        record_audit_log_access(
            session,
            principal,
            tenant_id,
            filters={
                **access_filter_summary,
                "request_id": request.headers.get("X-Request-ID", "").strip()[:128] or None,
            },
            allowed=True,
        )
        settings = session.query(AuditPrivacySettings).filter_by(
            tenant_id=tenant_id,
        ).one_or_none()
        session.commit()
        items = []
        for entry in rows:
            safe_entry = privacy_safe_audit_dict(entry, settings)
            details = entry.details if isinstance(entry.details, dict) else {}
            reason = sanitize_details({"reason": details.get("reason")}).get("reason")
            items.append({
                "id": safe_entry["id"],
                "actor": safe_entry["actor"],
                "action": safe_entry["action"],
                "category": safe_entry["category"],
                "outcome": safe_entry["outcome"],
                "severity": safe_entry["severity"],
                "resource_type": safe_entry["resource_type"],
                "resource_id": safe_entry["resource_id"],
                "reason": reason,
                "request_id": safe_entry["request_id"],
                "trace_id": safe_entry["trace_id"],
                "correlation_id": safe_entry["correlation_id"],
                "event_hash": safe_entry["event_hash"],
                "signature_key_id": safe_entry["signature_key_id"],
                "created_at": safe_entry["created_at"],
                "details": safe_entry["details"],
            })
        return jsonify({
            "items": items,
            "page": page,
            "per_page": per_page,
            "has_more": has_more,
        }), 200
    except PermissionError:
        session.rollback()
        return jsonify({"error": "audit_access_denied", "message": "Audit events are not available for this tenant."}), 403
    except ValueError as exc:
        session.rollback()
        return jsonify({"error": "invalid_audit_filter", "message": str(exc)}), 400
    except SQLAlchemyError:
        session.rollback()
        logger.exception("Action audit search failed")
        return jsonify({"error": "audit_events_unavailable", "message": "Audit events are temporarily unavailable."}), 503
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


if __name__ == "__main__":
    logger.info("Starting canonical dashboard API; database schema must be managed by Alembic.")
    port = runtime_config.port
    debug_mode = os.getenv("FLASK_DEBUG", "false").lower() in {"true", "1", "yes"}
    app.run(host=os.getenv("PESAGUARD_BIND_HOST", "127.0.0.1"), port=port, debug=debug_mode)
