"""Bounded, secret-safe dependency health checks shared by PesaGuard services."""

from __future__ import annotations

import copy
import hashlib
import logging
import os
import re
import socket
import ssl
import threading
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import urlsplit

import requests
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.pool import NullPool

from environment import runtime_environment
from kafka_config import KafkaConfigurationError, kafka_client_config

logger = logging.getLogger("pesaguard.health")

_BUILD_REVISION_CANDIDATE = (
    os.getenv("PESAGUARD_BUILD_REVISION")
    or os.getenv("RENDER_GIT_COMMIT")
    or os.getenv("GIT_SHA")
    or "unknown"
)
BUILD_REVISION = (
    _BUILD_REVISION_CANDIDATE
    if re.fullmatch(r"[A-Za-z0-9._-]{1,100}", _BUILD_REVISION_CANDIDATE)
    else "unknown"
)
DEFAULT_DATABASE_URL = (os.getenv("DATABASE_URL") or "").strip()
KAFKA_BOOTSTRAP_SERVERS = (os.getenv("KAFKA_BOOTSTRAP_SERVERS") or "").strip()
REDIS_URL = (os.getenv("REDIS_URL") or "").strip()


def _bounded_float(name: str, default: float, minimum: float, maximum: float) -> float:
    try:
        value = float(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        return default
    if not minimum <= value <= maximum:
        return default
    return value


HEALTH_CHECK_TIMEOUT_SECONDS = _bounded_float(
    "PESAGUARD_HEALTH_CHECK_TIMEOUT_SECONDS", 3.0, 0.05, 10.0
)
HEALTH_CACHE_SECONDS = _bounded_float("PESAGUARD_HEALTH_CACHE_SECONDS", 5.0, 0.0, 30.0)
DATABASE_STATEMENT_TIMEOUT_MS = int(HEALTH_CHECK_TIMEOUT_SECONDS * 1000)
EXPECTED_SCHEMA_HEADS = {"20261117_merge_status_delivery_heads"}
WORKER_HEARTBEAT_TTL_SECONDS = _bounded_float(
    "PESAGUARD_STATUS_HEARTBEAT_TTL_SECONDS", 120.0, 10.0, 900.0
)

_environment = runtime_environment()
DATABASE_REQUIRED_FOR_OK = True
KAFKA_REQUIRED_FOR_OK = os.getenv(
    "PESAGUARD_HEALTH_REQUIRE_KAFKA",
    "1" if _environment in {"production", "staging"} else "0",
) == "1"
REDIS_REQUIRED_FOR_OK = os.getenv(
    "PESAGUARD_HEALTH_REQUIRE_REDIS",
    "1" if _environment in {"production", "staging"} else "0",
) == "1"
DARAJA_REQUIRED_FOR_OK = os.getenv("PESAGUARD_HEALTH_REQUIRE_DARAJA", "0") == "1"
WORKERS_REQUIRED_FOR_OK = os.getenv("PESAGUARD_HEALTH_REQUIRE_WORKERS", "0") == "1"
_EXPECTED_WORKER_IDS = frozenset({
    item.strip()
    for item in os.getenv(
        "PESAGUARD_HEALTH_WORKER_SERVICE_IDS",
        "transaction-processing,reconciliation,notifications-email,"
        "background-processing,workflow-scheduler,webhooks",
    ).split(",")
    if item.strip()
})

_health_executor = ThreadPoolExecutor(max_workers=6, thread_name_prefix="health-check")
_health_refresh_lock = threading.Lock()
_health_cache_lock = threading.Lock()
_health_cache: dict[str, Any] = {"checked_at": 0.0, "payload": None}

_daraja_check_lock = threading.Lock()
_daraja_check_cache: dict[str, Any] = {"checked_at": 0.0, "result": None}
_redis_client_cache: dict[str, Any] = {}
_redis_client_lock = threading.Lock()


def _state_status(classification: str) -> str:
    return "ok" if classification == "healthy" else classification


def _check(
    dependency: str,
    classification: str,
    required: bool,
    diagnostic: str,
    **details: Any,
) -> dict[str, Any]:
    result = {
        "status": _state_status(classification),
        "classification": classification,
        "required": required,
        "diagnostic": diagnostic,
    }
    result.update(details)
    return {"status": result["status"], dependency: result}


def _error_diagnostic(exc: BaseException) -> str:
    message = str(exc).lower()
    if isinstance(exc, ImportError):
        return "client_library_unavailable"
    if isinstance(exc, (TimeoutError, requests.Timeout)) or "timed out" in message or "timeout" in message:
        return "connection_timeout"
    if isinstance(exc, socket.gaierror) or any(
        phrase in message
        for phrase in ("name or service not known", "temporary failure in name resolution", "could not translate host name")
    ):
        return "dns_resolution_failed"
    if isinstance(exc, ssl.SSLError) or "ssl" in type(exc).__name__.lower() or "certificate" in message:
        return "tls_error"
    if "authentication failed" in message or "password authentication failed" in message:
        return "authentication_failed"
    if "connection refused" in message:
        return "connection_refused"
    return "connection_failed"


def _normalize_database_url(value: str) -> str:
    try:
        parsed = make_url(value)
    except Exception as exc:
        raise ValueError("database_url_invalid") from exc

    if parsed.drivername in {"postgres", "postgresql"}:
        parsed = parsed.set(drivername="postgresql+psycopg2")
    if runtime_environment() in {"production", "staging"} and not parsed.drivername.startswith("postgresql"):
        raise ValueError("production_database_must_be_postgresql")

    sslmode = (
        (os.getenv("PESAGUARD_DATABASE_SSLMODE") or "").strip().lower()
        or ("require" if runtime_environment() in {"production", "staging"} else "")
    )
    if sslmode:
        if sslmode not in {"disable", "allow", "prefer", "require", "verify-ca", "verify-full"}:
            raise ValueError("database_sslmode_invalid")
        query = dict(parsed.query)
        query.setdefault("sslmode", sslmode)
        parsed = parsed.set(query=query)
    return parsed.render_as_string(hide_password=False)


def _database_engine(database_url: str, timeout: float):
    normalized_url = _normalize_database_url(database_url)
    parsed = make_url(normalized_url)
    connect_args: dict[str, Any] = {}
    if parsed.drivername.startswith("postgresql"):
        connect_args["connect_timeout"] = max(1, int(timeout))
        statement_timeout = max(100, int(timeout * 1000))
        connect_args["options"] = (
            f"-c statement_timeout={statement_timeout} "
            f"-c lock_timeout={max(100, statement_timeout // 2)}"
        )
    elif parsed.drivername.startswith("sqlite"):
        connect_args["check_same_thread"] = False

    return create_engine(
        normalized_url,
        connect_args=connect_args,
        poolclass=NullPool,
        pool_pre_ping=True,
    )


def _check_postgres_schema(connection) -> dict[str, Any]:
    applied_heads = set(
        connection.execute(text("SELECT version_num FROM alembic_version")).scalars().all()
    )
    if applied_heads != EXPECTED_SCHEMA_HEADS:
        return {
            "classification": "failed",
            "diagnostic": "schema_revision_mismatch",
            "appliedRevisions": sorted(applied_heads),
            "expectedRevisions": sorted(EXPECTED_SCHEMA_HEADS),
        }

    table_names = set(
        connection.execute(
            text(
                "SELECT table_name FROM information_schema.tables "
                "WHERE table_schema = current_schema()"
            )
        ).scalars().all()
    )
    missing_tables = sorted({"transactions", "processed_transactions"} - table_names)
    if missing_tables:
        return {
            "classification": "failed",
            "diagnostic": "required_tables_missing",
            "missingTables": missing_tables,
        }
    return {"classification": "healthy", "diagnostic": "schema_current"}


def check_database_connection(timeout: float | None = None) -> dict[str, Any]:
    """Verify a short-lived SQL connection and required production schema."""
    database_url = (os.getenv("DATABASE_URL") or DEFAULT_DATABASE_URL).strip()
    required = DATABASE_REQUIRED_FOR_OK
    if not database_url:
        return _check("database", "not_configured", required, "database_url_missing")

    timeout = timeout or HEALTH_CHECK_TIMEOUT_SECONDS
    engine = None
    try:
        engine = _database_engine(database_url, timeout)
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
            if connection.dialect.name == "postgresql":
                schema = _check_postgres_schema(connection)
                if schema["classification"] != "healthy":
                    return _check(
                        "database",
                        schema["classification"],
                        required,
                        schema["diagnostic"],
                        **{key: value for key, value in schema.items() if key not in {"classification", "diagnostic"}},
                    )
        return _check("database", "healthy", required, "connectivity_and_schema_ok")
    except ValueError as exc:
        diagnostic = str(exc)
        logger.warning("Database readiness probe failed (%s).", diagnostic)
        return _check("database", "failed", required, diagnostic)
    except SQLAlchemyError as exc:
        detail = str(exc).lower()
        if "alembic_version" in detail or "does not exist" in detail:
            diagnostic = "schema_not_initialized"
        else:
            diagnostic = _error_diagnostic(exc)
        logger.warning("Database readiness probe failed (%s).", diagnostic)
        return _check("database", "failed", required, diagnostic)
    except Exception as exc:
        diagnostic = _error_diagnostic(exc)
        logger.warning("Database readiness probe failed (%s).", diagnostic)
        return _check("database", "failed", required, diagnostic)
    finally:
        if engine is not None:
            engine.dispose()


def check_kafka_connectivity(timeout: float | None = None) -> dict[str, Any]:
    """Verify broker connectivity and metadata for the required ingestion topic."""
    required = KAFKA_REQUIRED_FOR_OK
    if not (os.getenv("KAFKA_BOOTSTRAP_SERVERS") or "").strip():
        return _check("kafka", "not_configured", required, "bootstrap_servers_missing")

    try:
        options = kafka_client_config()
    except KafkaConfigurationError as exc:
        classification = "not_configured" if exc.diagnostic == "bootstrap_servers_missing" else "failed"
        return _check("kafka", classification, required, exc.diagnostic)

    admin = None
    timeout_ms = max(100, int((timeout or HEALTH_CHECK_TIMEOUT_SECONDS) * 1000))
    topic = (os.getenv("KAFKA_TOPIC_TRANSACTIONS") or "pesaguard.transactions.raw").strip()
    try:
        from kafka.admin import KafkaAdminClient

        admin = KafkaAdminClient(
            **options,
            client_id="pesaguard-readiness",
            request_timeout_ms=timeout_ms,
            api_version_auto_timeout_ms=timeout_ms,
        )
        topics = admin.list_topics()
        if topic not in topics:
            return _check("kafka", "failed", required, "ingestion_topic_unavailable")
        return _check("kafka", "healthy", required, "broker_metadata_available")
    except Exception as exc:
        diagnostic = _error_diagnostic(exc)
        logger.warning("Kafka readiness probe failed (%s).", diagnostic)
        return _check("kafka", "failed", required, diagnostic)
    finally:
        if admin is not None:
            try:
                admin.close()
            except Exception:
                logger.debug("Kafka readiness admin client close failed.")


def _redis_client(redis_url: str, timeout: float):
    cache_key = hashlib.sha256(f"{redis_url}:{timeout}".encode("utf-8")).hexdigest()
    with _redis_client_lock:
        client = _redis_client_cache.get(cache_key)
        if client is None:
            import redis

            client = redis.from_url(
                redis_url,
                socket_connect_timeout=timeout,
                socket_timeout=timeout,
                health_check_interval=30,
                retry_on_timeout=True,
            )
            _redis_client_cache[cache_key] = client
        return cache_key, client


def check_redis_connectivity(timeout: float | None = None) -> dict[str, Any]:
    """Verify Redis with finite connect/read timeouts and a reusable bounded pool."""
    required = REDIS_REQUIRED_FOR_OK
    redis_url = (os.getenv("REDIS_URL") or "").strip()
    if not redis_url:
        return _check("redis", "not_configured", required, "redis_url_missing")
    if not redis_url.startswith(("redis://", "rediss://")):
        return _check("redis", "failed", required, "redis_url_invalid")

    timeout = timeout or HEALTH_CHECK_TIMEOUT_SECONDS
    cache_key = hashlib.sha256(f"{redis_url}:{timeout}".encode("utf-8")).hexdigest()
    client = None
    try:
        cache_key, client = _redis_client(redis_url, timeout)
        client.ping()
        return _check("redis", "healthy", required, "ping_ok")
    except Exception as exc:
        diagnostic = _error_diagnostic(exc)
        with _redis_client_lock:
            _redis_client_cache.pop(cache_key, None)
        if client is not None:
            try:
                client.close()
            except Exception:
                logger.debug("Redis readiness client close failed.")
        logger.warning("Redis readiness probe failed (%s).", diagnostic)
        return _check("redis", "failed", required, diagnostic)


def _daraja_oauth_url() -> str | None:
    override = (os.getenv("DARAJA_OAUTH_URL") or "").strip()
    if override:
        parsed = urlsplit(override)
        if (
            parsed.scheme != "https"
            or parsed.hostname not in {"sandbox.safaricom.co.ke", "api.safaricom.co.ke"}
            or parsed.path != "/oauth/v1/generate"
            or parsed.username
            or parsed.password
            or parsed.fragment
            or parsed.query not in {"", "grant_type=client_credentials"}
        ):
            raise ValueError("daraja_oauth_url_invalid")
        return override if parsed.query else f"{override}?grant_type=client_credentials"

    base_url = (os.getenv("DARAJA_BASE_URL") or "").strip().rstrip("/")
    if not base_url and runtime_environment() in {"development", "test"}:
        base_url = "https://sandbox.safaricom.co.ke"
    if not base_url:
        return None
    parsed = urlsplit(base_url)
    if (
        parsed.scheme != "https"
        or parsed.hostname not in {"sandbox.safaricom.co.ke", "api.safaricom.co.ke"}
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
        or parsed.path not in {"", "/"}
    ):
        raise ValueError("daraja_base_url_invalid")
    return f"{base_url}/oauth/v1/generate?grant_type=client_credentials"


def check_daraja_connectivity(timeout: float | None = None) -> dict[str, Any]:
    """Check Safaricom OAuth without sending financial requests or exposing credentials."""
    required = DARAJA_REQUIRED_FOR_OK
    consumer_key = (os.getenv("DARAJA_CONSUMER_KEY") or "").strip()
    consumer_secret = (os.getenv("DARAJA_CONSUMER_SECRET") or "").strip()
    if not consumer_key and not consumer_secret:
        return _check("daraja", "not_configured", required, "credentials_missing")
    if not consumer_key or not consumer_secret:
        return _check("daraja", "failed", required, "credentials_incomplete")

    now = time.monotonic()
    with _daraja_check_lock:
        cached = _daraja_check_cache["result"]
        if cached is not None and now - _daraja_check_cache["checked_at"] < _bounded_float(
            "PESAGUARD_DARAJA_HEALTH_CACHE_SECONDS", 180.0, 0.0, 900.0
        ):
            return copy.deepcopy(cached)
        try:
            oauth_url = _daraja_oauth_url()
            if not oauth_url:
                result = _check("daraja", "not_configured", required, "base_url_missing")
            else:
                response = requests.get(
                    oauth_url,
                    auth=(consumer_key, consumer_secret),
                    timeout=(timeout or HEALTH_CHECK_TIMEOUT_SECONDS, timeout or HEALTH_CHECK_TIMEOUT_SECONDS),
                    allow_redirects=False,
                )
                try:
                    body = response.json() if response.status_code == 200 else {}
                    if response.status_code == 401 or response.status_code == 403:
                        result = _check("daraja", "failed", required, "authentication_failed")
                    elif response.status_code >= 500 or response.status_code == 429:
                        result = _check("daraja", "failed", required, "safaricom_unavailable")
                    elif response.status_code == 200 and isinstance(body, dict) and body.get("access_token"):
                        result = _check("daraja", "healthy", required, "oauth_authenticated")
                    else:
                        result = _check("daraja", "failed", required, "unexpected_oauth_response")
                finally:
                    response.close()
        except ValueError as exc:
            result = _check("daraja", "failed", required, str(exc))
        except Exception as exc:
            diagnostic = _error_diagnostic(exc)
            logger.warning("Daraja readiness probe failed (%s).", diagnostic)
            result = _check("daraja", "failed", required, diagnostic)
        _daraja_check_cache["result"] = result
        _daraja_check_cache["checked_at"] = now
        return copy.deepcopy(result)


def check_worker_heartbeats(timeout: float | None = None) -> dict[str, Any]:
    """Report worker heartbeat freshness from the API's status registry."""
    required = WORKERS_REQUIRED_FOR_OK
    database_url = (os.getenv("DATABASE_URL") or DEFAULT_DATABASE_URL).strip()
    if not database_url:
        return _check("workers", "not_configured", required, "database_url_missing")

    engine = None
    try:
        engine = _database_engine(database_url, timeout or HEALTH_CHECK_TIMEOUT_SECONDS)
        with engine.connect() as connection:
            rows = connection.execute(
                text("SELECT service_id, status, last_seen_at FROM public_status_heartbeats")
            ).mappings().all()
        if not rows:
            return _check("workers", "not_configured", required, "worker_heartbeats_missing")

        now = datetime.now(timezone.utc)
        fresh_services = set()
        for row in rows:
            last_seen = row["last_seen_at"]
            if last_seen.tzinfo is None:
                last_seen = last_seen.replace(tzinfo=timezone.utc)
            age = (now - last_seen.astimezone(timezone.utc)).total_seconds()
            if (
                row["service_id"] in _EXPECTED_WORKER_IDS
                and row["status"] in {"operational", "healthy"}
                and age <= WORKER_HEARTBEAT_TTL_SECONDS
            ):
                fresh_services.add(row["service_id"])
        missing = sorted(_EXPECTED_WORKER_IDS - fresh_services)
        if missing:
            return _check(
                "workers",
                "failed",
                required,
                "worker_heartbeats_stale_or_missing",
                missingServices=missing,
            )
        return _check("workers", "healthy", required, "worker_heartbeats_current")
    except SQLAlchemyError as exc:
        diagnostic = "worker_heartbeat_schema_missing" if "public_status_heartbeats" in str(exc).lower() else _error_diagnostic(exc)
        classification = "not_configured" if diagnostic == "worker_heartbeat_schema_missing" else "failed"
        logger.warning("Worker readiness probe failed (%s).", diagnostic)
        return _check("workers", classification, required, diagnostic)
    except Exception as exc:
        diagnostic = _error_diagnostic(exc)
        logger.warning("Worker readiness probe failed (%s).", diagnostic)
        return _check("workers", "failed", required, diagnostic)
    finally:
        if engine is not None:
            engine.dispose()


def check_observability() -> dict[str, Any]:
    """Report observability configuration without claiming unverified delivery."""
    try:
        from observability import otel_status, sentry_status

        sentry = sentry_status()
        otel = otel_status()
    except Exception:
        logger.warning("Observability readiness diagnostics are unavailable.")
        return _check("observability", "degraded", False, "diagnostics_unavailable")

    classifications = {sentry.get("classification"), otel.get("classification")}
    if classifications == {"not_configured"}:
        classification, diagnostic = "not_configured", "exporters_not_configured"
    elif "degraded" in classifications or "failed" in classifications:
        classification, diagnostic = "degraded", "exporter_delivery_unverified_or_invalid"
    else:
        classification, diagnostic = "healthy", "exporter_configuration_valid"
    return _check(
        "observability",
        classification,
        False,
        diagnostic,
        sentry=sentry,
        otel=otel,
    )


def _normalized_probe_result(name: str, result: Any, required: bool) -> dict[str, Any]:
    item = result.get(name) if isinstance(result, dict) else None
    if not isinstance(item, dict):
        return {
            "status": "failed",
            "classification": "failed",
            "required": required,
            "diagnostic": "invalid_probe_result",
        }
    classification = item.get("classification")
    if classification not in {"healthy", "degraded", "failed", "not_configured"}:
        old_status = item.get("status")
        classification = {
            "ok": "healthy",
            "healthy": "healthy",
            "degraded": "degraded",
            "failed": "failed",
            "not_configured": "not_configured",
        }.get(old_status, "failed")
    normalized = dict(item)
    normalized["classification"] = classification
    normalized["status"] = _state_status(classification)
    normalized["required"] = bool(item.get("required", required))
    normalized.setdefault("diagnostic", "probe_completed")
    return normalized


def build_health_payload() -> dict[str, Any]:
    """Run cached, concurrent dependency probes with one strict overall deadline."""
    now = time.monotonic()
    with _health_cache_lock:
        cached = _health_cache.get("payload")
        if cached is not None and now - _health_cache["checked_at"] <= HEALTH_CACHE_SECONDS:
            return copy.deepcopy(cached)

    with _health_refresh_lock:
        now = time.monotonic()
        with _health_cache_lock:
            cached = _health_cache.get("payload")
            if cached is not None and now - _health_cache["checked_at"] <= HEALTH_CACHE_SECONDS:
                return copy.deepcopy(cached)

        checks: dict[str, tuple[Callable[[], dict[str, Any]], bool]] = {
            "database": (check_database_connection, DATABASE_REQUIRED_FOR_OK),
            "kafka": (check_kafka_connectivity, KAFKA_REQUIRED_FOR_OK),
            "redis": (check_redis_connectivity, REDIS_REQUIRED_FOR_OK),
            "daraja": (check_daraja_connectivity, DARAJA_REQUIRED_FOR_OK),
            "workers": (check_worker_heartbeats, WORKERS_REQUIRED_FOR_OK),
            "observability": (check_observability, False),
        }
        started = time.monotonic()
        futures = {
            name: _health_executor.submit(function)
            for name, (function, _) in checks.items()
        }
        deadline = started + HEALTH_CHECK_TIMEOUT_SECONDS
        normalized: dict[str, Any] = {}
        for name, (_, required) in checks.items():
            future = futures[name]
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                future.cancel()
                normalized[name] = {
                    "status": "failed",
                    "classification": "failed",
                    "required": required,
                    "diagnostic": "probe_timeout",
                }
                continue
            try:
                result = future.result(timeout=remaining)
                normalized[name] = _normalized_probe_result(name, result, required)
            except FutureTimeoutError:
                future.cancel()
                normalized[name] = {
                    "status": "failed",
                    "classification": "failed",
                    "required": required,
                    "diagnostic": "probe_timeout",
                }
                logger.warning("%s readiness probe exceeded the overall deadline.", name)
            except Exception as exc:
                diagnostic = _error_diagnostic(exc)
                logger.warning("%s readiness probe failed (%s).", name, diagnostic)
                normalized[name] = {
                    "status": "failed",
                    "classification": "failed",
                    "required": required,
                    "diagnostic": diagnostic,
                }

        ready = all(
            not check["required"] or check["classification"] == "healthy"
            for check in normalized.values()
        )
        required_failed = any(
            check["required"] and check["classification"] != "healthy"
            for check in normalized.values()
        )
        optional_failure = any(
            not check["required"] and check["classification"] in {"degraded", "failed"}
            for check in normalized.values()
        )
        if normalized["database"]["classification"] != "healthy":
            overall = "failed"
        elif required_failed or optional_failure:
            overall = "degraded"
        else:
            overall = "ok"

        checked_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        payload = {
            "status": overall,
            "ready": ready,
            "service": "pesaguard",
            "release": BUILD_REVISION,
            "checkedAt": checked_at,
            "durationMs": round((time.monotonic() - started) * 1000, 1),
            "checks": normalized,
        }
        with _health_cache_lock:
            _health_cache["checked_at"] = time.monotonic()
            _health_cache["payload"] = copy.deepcopy(payload)
        return payload


def sanitize_health_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Remove diagnostics, worker inventories and exporter configuration for public probes."""
    checks = payload.get("checks")
    if not isinstance(checks, dict):
        checks = {}
    safe_checks = {}
    for name, check in checks.items():
        if not isinstance(check, dict):
            safe_checks[name] = {
                "status": "unknown",
                "classification": "failed",
                "required": True,
            }
            continue
        classification = check.get("classification")
        if classification not in {"healthy", "degraded", "failed", "not_configured"}:
            classification = "healthy" if check.get("status") == "ok" else check.get("status", "failed")
        safe_checks[name] = {
            "status": "ok" if classification == "healthy" else classification,
            "classification": classification,
            "required": bool(check.get("required", False)),
        }

    return {
        "status": payload.get("status", "failed"),
        "ready": bool(payload.get("ready", payload.get("status") == "ok")),
        "service": "pesaguard",
        "release": payload.get("release", "unknown"),
        "checkedAt": payload.get("checkedAt"),
        "durationMs": payload.get("durationMs"),
        "checks": safe_checks,
    }
