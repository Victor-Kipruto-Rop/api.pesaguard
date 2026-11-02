"""Tenant-scoped Redis velocity observations for fraud-risk scoring."""

from __future__ import annotations

import hashlib
import hmac
import logging
import threading
from datetime import datetime, timezone
from typing import Any, Mapping, Sequence

from fraud_risk_engine import (
    RiskDecision,
    assess_transaction,
    transaction_timestamp,
)
from normalization import NormalizationError, normalize_phone

logger = logging.getLogger("pesaguard.fraud_velocity")

_WINDOW_SECONDS = 60
_VELOCITY_SCRIPT = """
local now = tonumber(ARGV[1])
local cutoff = tonumber(ARGV[2])
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', cutoff)
redis.call('ZADD', KEYS[1], 'NX', now, ARGV[3])
redis.call('EXPIRE', KEYS[1], tonumber(ARGV[4]))
return redis.call('ZCOUNT', KEYS[1], cutoff, now)
"""

_redis_service = None
_redis_service_lock = threading.Lock()


class VelocityObservationUnavailable(RuntimeError):
    """The transaction lacks a safe identity or timestamp for velocity tracking."""


class VelocityStoreUnavailable(RuntimeError):
    """The distributed velocity store could not return a valid count."""


def _default_redis_client() -> Any:
    global _redis_service
    with _redis_service_lock:
        if _redis_service is None:
            from redis_service import RedisService

            _redis_service = RedisService(
                socket_connect_timeout=2,
                socket_timeout=2,
                decode_responses=True,
            )
        return _redis_service.client()


def _private_digest(secret: bytes, purpose: bytes, value: str) -> str:
    derived_key = hmac.new(
        secret,
        b"pesaguard:fraud-velocity:v1",
        hashlib.sha256,
    ).digest()
    return hmac.new(
        derived_key,
        purpose + b"\0" + value.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def record_customer_velocity(
    *,
    tenant_id: str,
    provider_account_id: str,
    customer_id: str,
    transaction_id: str,
    occurred_at: datetime,
    redis_client: Any | None = None,
    hmac_secret: str | bytes | None = None,
    window_seconds: int = _WINDOW_SECONDS,
) -> int:
    """Atomically add one idempotent transaction and count its 60-second window."""
    if not isinstance(tenant_id, str) or not tenant_id.strip():
        raise VelocityObservationUnavailable("tenant identity is required")
    if not isinstance(transaction_id, str) or not transaction_id.strip():
        raise VelocityObservationUnavailable("transaction identity is required")
    if not isinstance(occurred_at, datetime):
        raise VelocityObservationUnavailable("transaction timestamp is required")
    if type(window_seconds) is not int or window_seconds < 1:
        raise ValueError("window_seconds must be a positive integer")
    try:
        normalized_customer = normalize_phone(customer_id)
    except NormalizationError as exc:
        raise VelocityObservationUnavailable(
            "valid customer identity is required"
        ) from exc
    if normalized_customer == "unknown":
        raise VelocityObservationUnavailable("valid customer identity is required")

    if hmac_secret is None:
        from environment import required_env

        hmac_secret = required_env("JWT_SECRET_KEY")
    secret = hmac_secret.encode("utf-8") if isinstance(hmac_secret, str) else hmac_secret
    if not isinstance(secret, bytes) or len(secret) < 32:
        raise ValueError("velocity HMAC secret must contain at least 32 bytes")

    event_time = (
        occurred_at.replace(tzinfo=timezone.utc)
        if occurred_at.tzinfo is None
        else occurred_at.astimezone(timezone.utc)
    )
    timestamp_ms = int(event_time.timestamp() * 1000)
    scope = "\0".join(
        (tenant_id, provider_account_id or "", normalized_customer)
    )
    redis_key = "pesaguard:fraud-velocity:v1:" + _private_digest(
        secret,
        b"customer-scope",
        scope,
    )
    member = _private_digest(
        secret,
        b"transaction",
        f"{tenant_id}\0{transaction_id}",
    )
    client = redis_client if redis_client is not None else _default_redis_client()

    try:
        import redis
    except ImportError as exc:
        raise VelocityStoreUnavailable("Redis support is unavailable") from exc
    try:
        count = client.eval(
            _VELOCITY_SCRIPT,
            1,
            redis_key,
            timestamp_ms,
            timestamp_ms - window_seconds * 1000,
            member,
            window_seconds + 1,
        )
    except redis.exceptions.RedisError as exc:
        raise VelocityStoreUnavailable("Redis velocity operation failed") from exc
    if type(count) is not int or count < 0:
        raise VelocityStoreUnavailable("Redis returned an invalid velocity count")
    return count


def assess_transaction_with_distributed_velocity(
    transaction: Mapping[str, Any],
    history: Sequence[Mapping[str, Any]] = (),
    *,
    tenant_id: str,
    provider_account_id: str | None = None,
    redis_client: Any | None = None,
    hmac_secret: str | bytes | None = None,
    velocity_limit: float = 5.0,
    velocity_limit_per_minute: int | None = None,
) -> RiskDecision:
    """Add a Redis velocity signal, falling back to bounded history when unavailable."""
    if not isinstance(tenant_id, str) or not tenant_id.strip():
        raise ValueError("tenant_id is required for risk assessment")

    transaction_id = str(
        transaction.get("TransID")
        or transaction.get("trans_id")
        or transaction.get("transaction_id")
        or ""
    ).strip()
    account_id = provider_account_id or str(
        transaction.get("provider_account_id")
        or transaction.get("BusinessShortCode")
        or transaction.get("merchant_id")
        or ""
    ).strip()
    customer_id = str(
        transaction.get("MSISDN")
        or transaction.get("customer_id")
        or transaction.get("customer")
        or ""
    ).strip()
    occurred_at = transaction_timestamp(transaction)

    try:
        count = record_customer_velocity(
            tenant_id=tenant_id,
            provider_account_id=account_id,
            customer_id=customer_id,
            transaction_id=transaction_id,
            occurred_at=occurred_at,
            redis_client=redis_client,
            hmac_secret=hmac_secret,
        )
    except (
        RuntimeError,
        ValueError,
        OSError,
        ConnectionError,
    ) as exc:
        logger.warning(
            "fraud_velocity.degraded tenant_id=%s transaction_id=%s reason=%s",
            tenant_id,
            transaction_id or "unknown",
            type(exc).__name__,
        )
        return assess_transaction(
            transaction,
            history,
            velocity_limit=velocity_limit,
            velocity_limit_per_minute=velocity_limit_per_minute,
        )
    return assess_transaction(
        transaction,
        history,
        distributed_velocity_count=count,
        velocity_limit=velocity_limit,
        velocity_limit_per_minute=velocity_limit_per_minute,
    )
