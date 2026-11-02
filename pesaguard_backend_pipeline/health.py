"""Health-check helpers shared by the web services."""

from __future__ import annotations

import logging
import math
import os
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, Optional

import requests
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from environment import required_env, runtime_environment
from integrations.kra.config import KraConfig
from integrations.kra.providers import KraPinCheckerProvider
from metrics import health_telemetry_snapshot

logger = logging.getLogger("pesaguard.health")

KAFKA_BOOTSTRAP_SERVERS = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")
DEFAULT_DATABASE_URL = required_env("DATABASE_URL")

def _health_dependency_required(environment_flag: str) -> bool:
    configured = os.getenv(environment_flag)
    if configured is not None:
        return configured.strip().lower() in {"1", "true", "yes", "on"}
    return runtime_environment() in {"staging", "production"}


KAFKA_REQUIRED_FOR_OK = _health_dependency_required("PESAGUARD_HEALTH_REQUIRE_KAFKA")
REDIS_REQUIRED_FOR_OK = _health_dependency_required("PESAGUARD_HEALTH_REQUIRE_REDIS")
RECONCILIATION_HEALTH_ENABLED = (
    os.getenv("PESAGUARD_RECONCILIATION_HEALTH_ENABLED", "0") == "1"
)
RECONCILIATION_HEARTBEAT_KEY = "pesaguard:health:reconciliation"
RECONCILIATION_HEARTBEAT_STALE_SECONDS = max(
    1,
    int(os.getenv("PESAGUARD_RECONCILIATION_HEARTBEAT_STALE_SECONDS", "120")),
)
QUEUE_HEALTH_ENABLED = os.getenv("PESAGUARD_QUEUE_HEALTH_ENABLED", "0") == "1"
WORKER_HEALTH_ENABLED = os.getenv("PESAGUARD_WORKER_HEALTH_ENABLED", "0") == "1"

DARAJA_OAUTH_URL = os.getenv(
    "DARAJA_OAUTH_URL",
    "https://sandbox.safaricom.co.ke/oauth/v1/generate?grant_type=client_credentials",
)
DARAJA_CHECK_CACHE_SECONDS = int(os.getenv("PESAGUARD_DARAJA_HEALTH_CACHE_SECONDS", "180"))
KRA_CHECK_CACHE_SECONDS = int(os.getenv("PESAGUARD_KRA_HEALTH_CACHE_SECONDS", "180"))
WEBHOOK_RECEIVER_HEALTH_URL = os.getenv("PESAGUARD_WEBHOOK_RECEIVER_HEALTH_URL", "")
_HEALTH_PROBE_EXECUTOR = ThreadPoolExecutor(
    max_workers=12,
    thread_name_prefix="health-probe",
)


def _database_connect_args(database_url: str, timeout: int) -> Dict[str, Any]:
    """Return database dialect-specific connection arguments."""
    if database_url.startswith("sqlite"):
        return {"check_same_thread": False}
    if database_url.startswith("postgresql"):
        return {"connect_timeout": timeout}
    return {}


_db_engines: Dict[str, Any] = {}
_db_engine_lock = threading.Lock()


def _get_or_create_engine(database_url: str, timeout: int):
    """Reuse cached database engines across health checks."""
    cache_key = f"{database_url}::{timeout}"
    with _db_engine_lock:
        engine = _db_engines.get(cache_key)
        if engine is None:
            from database_service import create_database_engine

            engine = create_database_engine(
                database_url,
                connect_args=_database_connect_args(database_url, timeout),
                **({"pool_size": 2, "max_overflow": 0} if not database_url.startswith("sqlite") else {}),
            )
            _db_engines[cache_key] = engine
        return engine


def check_database_connection(database_url: Optional[str] = None, timeout: int = 5) -> Dict[str, Any]:
    """Verify database connectivity via a ping query."""
    url = database_url or DEFAULT_DATABASE_URL
    database_type = (
        "postgresql"
        if url.startswith(("postgresql://", "postgresql+", "postgres://"))
        else "unknown"
    )
    try:
        engine = _get_or_create_engine(url, timeout)
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        database_type = engine.dialect.name
        return {
            "status": "ok",
            "database": {"status": "ok", "type": database_type},
        }
    except SQLAlchemyError as exc:
        logger.warning("Database health check failed: %s", exc)
        return {
            "status": "failed",
            "database": {
                "status": "failed",
                "type": database_type,
                "error": str(exc),
            },
        }
    except Exception as exc:
        logger.exception("Unexpected error during database health check: %s", exc)
        return {
            "status": "failed",
            "database": {
                "status": "failed",
                "type": database_type,
                "error": str(exc),
            },
        }


def check_kafka_connectivity(timeout: int = 5) -> Dict[str, Any]:
    """Check Kafka broker connectivity and ensure client resources are closed."""
    try:
        from kafka import KafkaProducer
    except ImportError:
        return {
            "status": "failed",
            "kafka": {"status": "failed", "error": "kafka-python not installed"},
        }

    producer = None
    try:
        producer = KafkaProducer(
            bootstrap_servers=KAFKA_BOOTSTRAP_SERVERS,
            request_timeout_ms=timeout * 1000,
            api_version_auto_timeout_ms=timeout * 1000,
        )
        if not producer.bootstrap_connected():
            return {
                "status": "failed",
                "kafka": {"status": "failed", "error": "unable to connect to Kafka brokers"},
            }
        return {"status": "ok", "kafka": {"status": "ok"}}
    except Exception as exc:
        return {
            "status": "failed",
            "kafka": {"status": "failed", "error": str(exc)},
        }
    finally:
        if producer is not None:
            try:
                producer.close(timeout=timeout)
            except Exception as close_exc:
                logger.debug("Error closing Kafka health-check producer: %s", close_exc)


_redis_client_cache: Dict[str, Any] = {}
_redis_client_lock = threading.Lock()


def _get_or_create_redis_client(redis_url: str, timeout: int):
    """Reuse cached Redis connection instances."""
    cache_key = f"{redis_url}::{timeout}"
    with _redis_client_lock:
        service = _redis_client_cache.get(cache_key)
        if service is None:
            from redis_service import RedisService

            service = RedisService(
                redis_url,
                socket_connect_timeout=timeout,
                socket_timeout=timeout,
            )
            _redis_client_cache[cache_key] = service
        return service


def check_redis_connectivity(timeout: int = 5) -> Dict[str, Any]:
    """Verify Redis server availability via ping."""
    try:
        service = _get_or_create_redis_client(REDIS_URL, timeout)
    except RuntimeError:
        return {
            "status": "failed",
            "redis": {"status": "failed", "error": "redis package not installed"},
        }

    try:
        service.ping()
        return {"status": "ok", "redis": {"status": "ok"}}
    except Exception as exc:
        with _redis_client_lock:
            service = _redis_client_cache.pop(f"{REDIS_URL}::{timeout}", None)
        if service is not None:
            service.close()
        return {
            "status": "failed",
            "redis": {"status": "failed", "error": str(exc)},
        }


def check_reconciliation_worker_health(timeout: int = 2) -> Dict[str, Any]:
    """Check the reconciliation consumer's expiring Redis heartbeat."""
    if not RECONCILIATION_HEALTH_ENABLED:
        return {
            "status": "unknown",
            "reconciliation": {
                "status": "unknown",
                "reason": "heartbeat_not_configured",
            },
        }
    try:
        service = _get_or_create_redis_client(REDIS_URL, timeout)
        if service.client().get(RECONCILIATION_HEARTBEAT_KEY) is None:
            return {
                "status": "failed",
                "reconciliation": {
                    "status": "failed",
                    "reason": "heartbeat_missing",
                },
            }
    except Exception:
        logger.warning("Reconciliation worker heartbeat check failed", exc_info=True)
        return {
            "status": "failed",
            "reconciliation": {
                "status": "failed",
                "reason": "heartbeat_unavailable",
            },
        }
    return {
        "status": "ok",
        "reconciliation": {"status": "ok"},
    }


def check_queue_system_health() -> Dict[str, Any]:
    """Check configured RQ queue metadata and report its current backlog."""
    if not QUEUE_HEALTH_ENABLED:
        return {"status": "unknown", "queue": {"status": "unknown"}}
    try:
        from rq import Queue

        client = _get_or_create_redis_client(REDIS_URL, 2).client()
        queue_names = tuple(
            name.strip()
            for name in os.getenv(
                "PESAGUARD_HEALTH_RQ_QUEUES",
                os.getenv("RQ_QUEUE_NAME", "transaction_events"),
            ).split(",")
            if name.strip()
        )
        if not queue_names:
            return {
                "status": "failed",
                "queue": {"status": "failed", "reason": "queue_names_not_configured"},
            }
        backlog = sum(Queue(name, connection=client).count for name in queue_names)
        return {
            "status": "ok",
            "queue": {"status": "ok", "backlog": backlog},
        }
    except Exception:
        logger.warning("Queue health check failed", exc_info=True)
        return {"status": "failed", "queue": {"status": "failed"}}


def _rq_workers_available(client: Any) -> bool:
    from rq import Queue, Worker

    queue_names = tuple(
        name.strip()
        for name in os.getenv(
            "PESAGUARD_HEALTH_RQ_QUEUES",
            os.getenv("RQ_QUEUE_NAME", "transaction_events"),
        ).split(",")
        if name.strip()
    )
    return any(
        Worker.all(connection=client, queue=Queue(name, connection=client))
        for name in queue_names
    )


def check_background_worker_health() -> Dict[str, Any]:
    """Check the active RQ worker registry for a configured transaction queue."""
    if not WORKER_HEALTH_ENABLED:
        return {"status": "unknown", "worker": {"status": "unknown"}}
    try:
        client = _get_or_create_redis_client(REDIS_URL, 2).client()
        if not _rq_workers_available(client):
            return {
                "status": "failed",
                "worker": {"status": "failed", "reason": "rq_worker_missing"},
            }
    except Exception:
        logger.warning("Background worker health check failed", exc_info=True)
        return {"status": "failed", "worker": {"status": "failed"}}
    return {"status": "ok", "worker": {"status": "ok"}}


def check_worker_heartbeat(worker_name: str) -> Dict[str, Any]:
    """Read one expiring Redis heartbeat for a named worker."""
    from worker_health import worker_heartbeat_key

    key = worker_heartbeat_key(worker_name)
    if not WORKER_HEALTH_ENABLED:
        return {"status": "unknown", worker_name: {"status": "unknown"}}
    try:
        client = _get_or_create_redis_client(REDIS_URL, 2).client()
        if client.get(key) is None:
            return {
                "status": "failed",
                worker_name: {"status": "failed", "reason": "heartbeat_missing"},
            }
    except Exception:
        logger.warning("%s worker heartbeat check failed", worker_name, exc_info=True)
        return {"status": "failed", worker_name: {"status": "failed"}}
    return {"status": "ok", worker_name: {"status": "ok"}}


def check_scheduled_jobs_health() -> Dict[str, Any]:
    result = check_worker_heartbeat("scheduler")
    return {"status": result["status"], "scheduled_jobs": result["scheduler"]}


def check_notification_service_health() -> Dict[str, Any]:
    result = check_worker_heartbeat("communications")
    return {"status": result["status"], "notification": result["communications"]}


def check_callback_processing_health() -> Dict[str, Any]:
    """Probe the callback receiver process independently from API readiness."""
    if not WEBHOOK_RECEIVER_HEALTH_URL:
        return {
            "status": "unknown",
            "callback_processing": {"status": "unknown"},
        }
    try:
        response = requests.get(
            WEBHOOK_RECEIVER_HEALTH_URL,
            timeout=(1, 2),
            allow_redirects=False,
        )
        body = response.json()
        if (
            response.status_code != 200
            or not isinstance(body, dict)
            or body.get("status") != "ok"
        ):
            return {
                "status": "failed",
                "callback_processing": {"status": "failed"},
            }
    except (requests.RequestException, ValueError):
        logger.warning("Webhook receiver health check failed", exc_info=True)
        return {
            "status": "failed",
            "callback_processing": {"status": "failed"},
        }
    return {
        "status": "ok",
        "callback_processing": {"status": "ok"},
    }


_daraja_check_lock = threading.Lock()
_daraja_check_cache: Dict[str, Any] = {"result": None, "checked_at": 0.0}


def check_daraja_connectivity(timeout: int = 5) -> Dict[str, Any]:
    """Verify Safaricom Daraja OAuth credentials and connectivity with rate-limiting cache."""
    consumer_key = os.getenv("DARAJA_CONSUMER_KEY", "")
    consumer_secret = os.getenv("DARAJA_CONSUMER_SECRET", "")

    if not consumer_key or not consumer_secret:
        return {
            "status": "degraded",
            "daraja": {"status": "degraded", "reason": "credentials_not_configured"},
        }

    now = time.time()
    with _daraja_check_lock:
        cached = _daraja_check_cache["result"]
        cached_at = _daraja_check_cache["checked_at"]
        if cached is not None and (now - cached_at) < DARAJA_CHECK_CACHE_SECONDS:
            return cached

        try:
            response = requests.get(
                DARAJA_OAUTH_URL,
                auth=(consumer_key, consumer_secret),
                timeout=timeout,
            )
            if response.status_code == 200 and "access_token" in response.json():
                result = {"status": "ok", "daraja": {"status": "ok"}}
            else:
                result = {
                    "status": "failed",
                    "daraja": {
                        "status": "failed",
                        "error": f"unexpected response (status {response.status_code})",
                    },
                }
        except Exception as exc:
            result = {
                "status": "failed",
                "daraja": {"status": "failed", "error": str(exc)},
            }

        _daraja_check_cache["result"] = result
        _daraja_check_cache["checked_at"] = now
        return result


_kra_check_lock = threading.Lock()
_kra_check_cache: Dict[str, Any] = {"result": None, "checked_at": 0.0}


def check_kra_connectivity() -> Dict[str, Any]:
    """Verify KRA sandbox/provider OAuth connectivity with a bounded cache."""
    try:
        config = KraConfig.from_env()
    except ValueError:
        logger.warning("KRA health check has invalid configuration")
        return {
            "status": "failed",
            "kra": {"status": "failed", "reason": "invalid_configuration"},
        }

    if not config.enabled:
        return {"status": "disabled", "kra": {"status": "disabled"}}
    if not config.is_ready():
        return {
            "status": "degraded",
            "kra": {"status": "degraded", "reason": "configuration_incomplete"},
        }

    now = time.monotonic()
    with _kra_check_lock:
        cached = _kra_check_cache["result"]
        checked_at = _kra_check_cache["checked_at"]
        if cached is not None and now - checked_at < KRA_CHECK_CACHE_SECONDS:
            return cached

        try:
            KraPinCheckerProvider(config=config).get_access_token()
        except RuntimeError as exc:
            logger.warning("KRA OAuth health check failed: %s", exc)
            result = {
                "status": "failed",
                "kra": {"status": "failed", "reason": "provider_unavailable"},
            }
        else:
            result = {"status": "ok", "kra": {"status": "ok"}}

        _kra_check_cache["result"] = result
        _kra_check_cache["checked_at"] = now
        return result


def check_webhook_ingestion_configuration() -> Dict[str, Any]:
    """Fail readiness when the signed, tenant-scoped webhook cannot accept events."""
    missing = []
    if not os.getenv("DARAJA_WEBHOOK_SIGNING_SECRET", "").strip():
        missing.append("webhook_signing_secret")
    if (
        not os.getenv("DARAJA_SHARED_SECRET", "").strip()
        and not os.getenv("DARAJA_ALLOWED_IPS", "").strip()
    ):
        missing.append("webhook_source_authentication")
    webhook_tenant_id = os.getenv("PESAGUARD_WEBHOOK_TENANT_ID")
    if webhook_tenant_id is None:
        webhook_tenant_id = os.getenv("TENANT_ID", "")
    if not webhook_tenant_id.strip():
        missing.append("tenant_context")
    else:
        try:
            from tenant_registry import is_active_tenant

            if not is_active_tenant(webhook_tenant_id.strip()):
                missing.append("tenant_context")
        except (ImportError, RuntimeError, SQLAlchemyError, ValueError):
            logger.warning("Webhook tenant registry check failed", exc_info=True)
            missing.append("tenant_registry")
    status = "ok" if not missing else "failed"
    return {
        "status": status,
        "webhook_ingestion": {
            "status": status,
            "missing_configuration": missing,
        },
    }


def build_health_payload() -> Dict[str, Any]:
    """Assemble health check telemetry across system dependencies."""
    started_at = time.monotonic()
    probes = {
        "database": check_database_connection,
        "kafka": check_kafka_connectivity,
        "redis": check_redis_connectivity,
        "reconciliation": check_reconciliation_worker_health,
        "queue": check_queue_system_health,
        "worker": check_background_worker_health,
        "scheduled_jobs": check_scheduled_jobs_health,
        "notification": check_notification_service_health,
        "callback_processing": check_callback_processing_health,
        "daraja": check_daraja_connectivity,
        "kra": check_kra_connectivity,
        "webhook_ingestion": check_webhook_ingestion_configuration,
    }
    probe_futures = {
        name: _HEALTH_PROBE_EXECUTOR.submit(probe)
        for name, probe in probes.items()
    }
    probe_results = {
        name: future.result()
        for name, future in probe_futures.items()
    }
    db_result = probe_results["database"]
    kafka_result = probe_results["kafka"]
    redis_result = probe_results["redis"]
    reconciliation_result = probe_results["reconciliation"]
    queue_result = probe_results["queue"]
    worker_result = probe_results["worker"]
    scheduled_jobs_result = probe_results["scheduled_jobs"]
    notification_result = probe_results["notification"]
    callback_result = probe_results["callback_processing"]
    daraja_result = probe_results["daraja"]
    kra_result = probe_results["kra"]
    webhook_result = probe_results["webhook_ingestion"]

    db_ok = db_result["database"]["status"] == "ok"
    kafka_ok = kafka_result["kafka"]["status"] == "ok"
    redis_ok = redis_result["redis"]["status"] == "ok"
    daraja_ok = daraja_result["daraja"]["status"] == "ok"
    kra_ok = kra_result["kra"]["status"] in {"ok", "disabled"}
    integration_status = (
        "failed"
        if "failed" in {
            daraja_result["daraja"]["status"],
            kra_result["kra"]["status"],
        }
        else "degraded"
        if "degraded" in {
            daraja_result["daraja"]["status"],
            kra_result["kra"]["status"],
        }
        else "ok"
        if daraja_ok and kra_ok
        else "unknown"
    )

    if not db_ok:
        overall_status = "failed"
    else:
        kafka_gate_ok = kafka_ok or not KAFKA_REQUIRED_FOR_OK
        redis_gate_ok = redis_ok or not REDIS_REQUIRED_FOR_OK
        reconciliation_gate_ok = (
            reconciliation_result["reconciliation"]["status"] == "ok"
            or not RECONCILIATION_HEALTH_ENABLED
        )
        webhook_ok = webhook_result["webhook_ingestion"]["status"] == "ok"
        if (
            kafka_gate_ok
            and redis_gate_ok
            and reconciliation_gate_ok
            and daraja_ok
            and kra_ok
            and webhook_ok
        ):
            overall_status = "ok"
        else:
            overall_status = "degraded"

    checks = {
        "database": db_result["database"],
        "kafka": kafka_result["kafka"],
        "redis": redis_result["redis"],
        "reconciliation": reconciliation_result["reconciliation"],
        "queue": queue_result["queue"],
        "worker": worker_result["worker"],
        "scheduled_jobs": scheduled_jobs_result["scheduled_jobs"],
        "notification": notification_result["notification"],
        "callback_processing": callback_result["callback_processing"],
        "daraja": daraja_result["daraja"],
        "kra": kra_result["kra"],
        "integrations": {"status": integration_status},
        "webhook_ingestion": webhook_result["webhook_ingestion"],
        "application_liveness": {"status": "ok"},
        "application_startup": {"status": "ok"},
        "application_readiness": {"status": overall_status},
        "database_pool": {"status": "unknown"},
        "risk": {"status": "unknown"},
        "authentication": {"status": "unknown"},
        "onboarding": {"status": "unknown"},
        "verification": {"status": "unknown"},
        "tenant_isolation": {"status": "unknown"},
        "audit_logging": {"status": "unknown"},
        "file_storage": {"status": "unknown"},
        "reports": {"status": "unknown"},
        "exports": {"status": "unknown"},
        "email": {"status": "unknown"},
        "realtime": {"status": "unknown"},
        "rate_limiting": {"status": "unknown"},
        "configuration": {"status": "unknown"},
        "metrics": {"status": "unknown"},
        "logging": {"status": "unknown"},
        "tracing": {"status": "unknown"},
        "alerts": {"status": "unknown"},
        "external_sites": {"status": "unknown"},
        "shutdown": {"status": "unknown"},
        "webhook_delivery": {"status": "unknown"},
        "tls_certificate": {"status": "unknown"},
        "transaction_ingestion": {"status": "unknown"},
    }
    metrics = health_telemetry_snapshot()
    if isinstance(queue_result.get("queue", {}).get("backlog"), int):
        metrics["queue_backlog"] = float(queue_result["queue"]["backlog"])
    metrics["health_check_response_ms"] = round(
        (time.monotonic() - started_at) * 1000,
        3,
    )
    payload = {
        "status": overall_status,
        "service": "pesaguard",
        "checks": checks,
        "metrics": metrics,
    }
    revision = (os.getenv("PESAGUARD_BUILD_REVISION") or "").strip()
    if re.fullmatch(r"[0-9a-fA-F]{7,64}", revision):
        payload["release"] = revision
    from public_status import build_public_status_payload

    payload["healthChecks"] = build_public_status_payload(
        payload,
        include_external_probes=False,
    )["healthChecks"]
    return payload


def sanitize_health_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Remove dependency details before returning health data to unauthenticated callers."""
    checks = payload.get("checks")
    if not isinstance(checks, dict):
        return {"status": payload.get("status", "unknown"), "service": "pesaguard", "checks": {}}
    sanitized = {
        "status": payload.get("status", "unknown"),
        "service": "pesaguard",
        "checks": {
            name: {"status": check.get("status", "unknown")}
            if isinstance(check, dict)
            else {"status": "unknown"}
            for name, check in checks.items()
        },
    }
    revision = payload.get("release")
    if isinstance(revision, str) and re.fullmatch(r"[0-9a-fA-F]{7,64}", revision):
        sanitized["release"] = revision
    health_checks = payload.get("healthChecks")
    if isinstance(health_checks, list):
        sanitized_health_checks = []
        allowed_statuses = {
            "ok",
            "degraded",
            "failed",
            "disabled",
            "unknown",
            "operational",
            "outage",
        }
        for check in health_checks:
            if not isinstance(check, dict):
                continue
            status = check.get("status")
            sanitized_check = {
                key: check[key]
                for key in ("id", "name", "category")
                if isinstance(check.get(key), str)
            }
            sanitized_check["status"] = (
                status
                if isinstance(status, str) and status in allowed_statuses
                else "unknown"
            )
            value = check.get("value")
            if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value):
                sanitized_check["value"] = value
            unit = check.get("unit")
            if isinstance(unit, str):
                sanitized_check["unit"] = unit
            sanitized_health_checks.append(sanitized_check)
        sanitized["healthChecks"] = sanitized_health_checks
    return sanitized
