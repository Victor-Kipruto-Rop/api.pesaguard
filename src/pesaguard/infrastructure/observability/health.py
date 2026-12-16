"""Health-check helpers shared by the web services."""

from __future__ import annotations

import logging
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import datetime, timezone
from typing import Any, Dict, Optional

import requests
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from pesaguard.core.config.environment import required_env, runtime_environment
from pesaguard.infrastructure.cache.redis import create_redis_client
from pesaguard.infrastructure.database import create_database_engine

logger = logging.getLogger("pesaguard.health")
BUILD_REVISION = os.getenv("PESAGUARD_BUILD_REVISION", "unknown")

KAFKA_BOOTSTRAP_SERVERS = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")
DEFAULT_DATABASE_URL = required_env("DATABASE_URL")

_environment = runtime_environment()
KAFKA_REQUIRED_FOR_OK = os.getenv(
    "PESAGUARD_HEALTH_REQUIRE_KAFKA",
    "1" if _environment in {"production", "staging"} else "0",
) == "1"
REDIS_REQUIRED_FOR_OK = os.getenv(
    "PESAGUARD_HEALTH_REQUIRE_REDIS",
    "1" if _environment in {"production", "staging"} else "0",
) == "1"

DARAJA_BASE_URL = os.getenv("DARAJA_BASE_URL", "https://sandbox.safaricom.co.ke").rstrip("/")
DARAJA_OAUTH_URL = os.getenv(
    "DARAJA_OAUTH_URL",
    f"{DARAJA_BASE_URL}/oauth/v1/generate?grant_type=client_credentials",
)
DARAJA_CHECK_CACHE_SECONDS = min(60, max(0, int(os.getenv("PESAGUARD_DARAJA_HEALTH_CACHE_SECONDS", "60"))))
HEALTH_CHECK_TOTAL_TIMEOUT_SECONDS = 8.0
_health_check_executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="health-check")


_db_engines: Dict[str, Any] = {}
_db_engine_lock = threading.Lock()


def _get_or_create_engine(database_url: str, timeout: int):
    cache_key = f"{database_url}::{timeout}"
    with _db_engine_lock:
        engine = _db_engines.get(cache_key)
        if engine is None:
            engine = create_database_engine(
                database_url,
                pool_size=None if database_url.startswith("sqlite") else 2,
                max_overflow=None if database_url.startswith("sqlite") else 0,
                connect_timeout=timeout if database_url.startswith("postgresql") else None,
                sqlite_pool_mode="sqlalchemy_default",
            )
            try:
                from pesaguard_backend_pipeline.metrics import instrument_engine_query_timing
                instrument_engine_query_timing(engine)
            except Exception:
                logger.debug("Health engine query timing instrumentation skipped.", exc_info=True)
            _db_engines[cache_key] = engine
        return engine


def check_database_connection(database_url: Optional[str] = None, timeout: int = 5) -> Dict[str, Any]:
    url = database_url or DEFAULT_DATABASE_URL
    try:
        engine = _get_or_create_engine(url, timeout)
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        return {"status": "ok", "database": {"status": "ok", "type": "sql"}}
    except SQLAlchemyError as exc:
        logger.warning("Database health check failed (%s).", type(exc).__name__)
        return {"status": "failed", "database": {"status": "failed", "error": str(exc)}}
    except Exception as exc:
        logger.error("Unexpected database health check error (%s).", type(exc).__name__)
        return {"status": "failed", "database": {"status": "failed", "error": str(exc)}}


def check_kafka_connectivity(timeout: int = 5) -> Dict[str, Any]:
    try:
        from kafka import KafkaProducer
    except ImportError:
        return {"status": "failed", "kafka": {"status": "failed", "error": "kafka-python not installed"}}

    producer = None
    try:
        producer = KafkaProducer(
            bootstrap_servers=KAFKA_BOOTSTRAP_SERVERS,
            request_timeout_ms=timeout * 1000,
            api_version_auto_timeout_ms=timeout * 1000,
        )
        if not producer.bootstrap_connected():
            return {"status": "failed", "kafka": {"status": "failed", "error": "unable to connect to Kafka brokers"}}
        return {"status": "ok", "kafka": {"status": "ok"}}
    except Exception as exc:
        return {"status": "failed", "kafka": {"status": "failed", "error": str(exc)}}
    finally:
        if producer is not None:
            try:
                producer.close(timeout=timeout)
            except Exception as close_exc:
                logger.debug("Kafka health-check producer close failed (%s).", type(close_exc).__name__)


_redis_client_cache: Dict[str, Any] = {}
_redis_client_lock = threading.Lock()


def _get_or_create_redis_client(redis_url: str, timeout: int):
    cache_key = f"{redis_url}::{timeout}"
    with _redis_client_lock:
        client = _redis_client_cache.get(cache_key)
        if client is None:
            client = create_redis_client(
                redis_url,
                socket_connect_timeout=timeout,
                socket_timeout=timeout,
            )
            _redis_client_cache[cache_key] = client
        return client


def check_redis_connectivity(timeout: int = 5) -> Dict[str, Any]:
    try:
        import redis  # noqa: F401
    except ImportError:
        return {"status": "failed", "redis": {"status": "failed", "error": "redis package not installed"}}

    try:
        _get_or_create_redis_client(REDIS_URL, timeout).ping()
        return {"status": "ok", "redis": {"status": "ok"}}
    except Exception as exc:
        with _redis_client_lock:
            _redis_client_cache.pop(f"{REDIS_URL}::{timeout}", None)
        return {"status": "failed", "redis": {"status": "failed", "error": str(exc)}}


_daraja_check_lock = threading.Lock()
_daraja_check_cache: Dict[str, Any] = {"result": None, "checked_at": 0.0}


def check_daraja_connectivity(timeout: int = 5) -> Dict[str, Any]:
    consumer_key = os.getenv("DARAJA_CONSUMER_KEY", "")
    consumer_secret = os.getenv("DARAJA_CONSUMER_SECRET", "")
    if not consumer_key or not consumer_secret:
        return {"status": "degraded", "daraja": {"status": "degraded", "reason": "credentials_not_configured"}}

    now = time.monotonic()
    with _daraja_check_lock:
        cached = _daraja_check_cache["result"]
        if cached is not None and (now - _daraja_check_cache["checked_at"]) < DARAJA_CHECK_CACHE_SECONDS:
            return cached
        try:
            response = requests.get(DARAJA_OAUTH_URL, auth=(consumer_key, consumer_secret), timeout=timeout)
            if response.status_code == 200 and "access_token" in response.json():
                result = {"status": "ok", "daraja": {"status": "ok"}}
            else:
                result = {"status": "failed", "daraja": {"status": "failed", "error": f"unexpected response (status {response.status_code})"}}
        except Exception as exc:
            result = {"status": "failed", "daraja": {"status": "failed", "error": str(exc)}}
        result["daraja"]["checkedAt"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        _daraja_check_cache["result"] = result
        _daraja_check_cache["checked_at"] = now
        return result


def build_health_payload() -> Dict[str, Any]:
    checks = {
        "database": check_database_connection,
        "kafka": check_kafka_connectivity,
        "redis": check_redis_connectivity,
        "daraja": check_daraja_connectivity,
    }
    futures = {
        name: _health_check_executor.submit(check)
        for name, check in checks.items()
    }
    _, pending = wait(
        futures.values(),
        timeout=HEALTH_CHECK_TOTAL_TIMEOUT_SECONDS,
    )
    results: Dict[str, Dict[str, Any]] = {}
    for name, future in futures.items():
        if future in pending:
            future.cancel()
            logger.warning("Dependency health check timed out for %s.", name)
            results[name] = {
                "status": "failed",
                name: {"status": "failed", "error": "health check timed out"},
            }
            continue
        try:
            results[name] = future.result()
        except Exception as exc:
            logger.error("Unexpected %s health check error (%s).", name, type(exc).__name__)
            results[name] = {
                "status": "failed",
                name: {"status": "failed", "error": "health check failed"},
            }

    db_result = results["database"]
    kafka_result = results["kafka"]
    redis_result = results["redis"]
    daraja_result = results["daraja"]

    db_ok = db_result["database"]["status"] == "ok"
    kafka_ok = kafka_result["kafka"]["status"] == "ok"
    redis_ok = redis_result["redis"]["status"] == "ok"
    daraja_ok = daraja_result["daraja"]["status"] == "ok"

    if not db_ok:
        overall_status = "failed"
    elif (kafka_ok or not KAFKA_REQUIRED_FOR_OK) and (redis_ok or not REDIS_REQUIRED_FOR_OK) and daraja_ok:
        overall_status = "ok"
    else:
        overall_status = "degraded"

    return {
        "status": overall_status,
        "service": "pesaguard",
        "release": BUILD_REVISION,
        "checks": {
            "database": db_result["database"],
            "kafka": kafka_result["kafka"],
            "redis": redis_result["redis"],
            "daraja": daraja_result["daraja"],
        },
    }


def sanitize_health_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Remove dependency details before returning health data to unauthenticated callers."""
    checks = payload.get("checks")
    if not isinstance(checks, dict):
        return {"status": payload.get("status", "unknown"), "service": "pesaguard", "checks": {}}
    return {
        "status": payload.get("status", "unknown"),
        "service": "pesaguard",
        "release": payload.get("release", "unknown"),
        "checks": {
            name: {"status": check.get("status", "unknown")}
            if isinstance(check, dict)
            else {"status": "unknown"}
            for name, check in checks.items()
        },
    }
