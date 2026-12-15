"""
Multi-backend Rate Limiting Engine for PesaGuard API endpoints and webhooks.

Supports distributed Redis rate limiting for multi-worker production environments
and fallback thread-safe in-memory Token Bucket algorithm for standalone single-instance setups.
"""

from __future__ import annotations

import logging
import math
import os
import threading
import time
from functools import wraps
from typing import Any, Dict, Optional, Tuple

from environment import runtime_environment
from flask import Response, g, jsonify, make_response, request
from security_helpers import get_client_ip

logger = logging.getLogger("pesaguard.rate_limiter")

_BUCKET_IDLE_TTL_SECONDS = 60
# Bound unique identifiers retained per client/endpoint to prevent memory growth
# from attacker-controlled high-cardinality login attempts.
_MAX_DISTINCT_VALUES_PER_BUCKET = 1000

_REDIS_DISTINCT_VALUES_LUA = """
local key = KEYS[1]
local value = ARGV[1]
local ttl = tonumber(ARGV[2])
local max_values = tonumber(ARGV[3])
redis.call('SADD', key, value)
local count = redis.call('SCARD', key)
if count > max_values then
    redis.call('SPOP', key, count - max_values)
    count = redis.call('SCARD', key)
end
redis.call('EXPIRE', key, ttl)
return count
"""

_REDIS_RESERVE_DISTINCT_LUA = """
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local value = ARGV[3]
local limit = tonumber(ARGV[4])

redis.call('ZREMRANGEBYSCORE', key, '-inf', now - window)
if redis.call('ZSCORE', key, value) then
    return {1, redis.call('ZCARD', key), 0, 0}
end

local count = redis.call('ZCARD', key)
if count >= limit then
    local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
    local retry_after = math.max(1, math.ceil(tonumber(oldest[2]) + window - now))
    return {0, count, retry_after, 0}
end

redis.call('ZADD', key, now, value)
redis.call('EXPIRE', key, window)
return {1, count + 1, 0, 1}
"""

_REDIS_RELEASE_DISTINCT_LUA = """
local key = KEYS[1]
local value = ARGV[1]
redis.call('ZREM', key, value)
local count = redis.call('ZCARD', key)
if count == 0 then
    redis.call('DEL', key)
end
return count
"""

# Redis connection environment defaults
REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")
ENABLE_REDIS_RATE_LIMITING = (
    bool(os.getenv("REDIS_URL", "").strip())
    or os.getenv("ENABLE_REDIS_RATE_LIMITING", "").strip().lower() in {"1", "true", "yes", "on"}
    or os.getenv("PESAGUARD_ENABLE_REDIS_RATE_LIMIT", "0") == "1"
)

# Atomic Lua script for distributed token bucket evaluation in Redis
_REDIS_TOKEN_BUCKET_LUA = """
local key = KEYS[1]
local max_tokens = tonumber(ARGV[1])
local refill_rate = tonumber(ARGV[2])
local tokens_required = tonumber(ARGV[3])
local now = tonumber(ARGV[4])
local ttl = tonumber(ARGV[5])

local data = redis.call('HMGET', key, 'tokens', 'last_refill')
local tokens = tonumber(data[1])
local last_refill = tonumber(data[2])

if not tokens or not last_refill then
    tokens = max_tokens
    last_refill = now
else
    local delta = math.max(0, now - last_refill)
    tokens = math.min(max_tokens, tokens + (delta * refill_rate))
end

if tokens >= tokens_required then
    tokens = tokens - tokens_required
    redis.call('HMSET', key, 'tokens', tokens, 'last_refill', now)
    redis.call('EXPIRE', key, ttl)
    return {1, math.floor(tokens), max_tokens, 0}
else
    redis.call('HMSET', key, 'tokens', tokens, 'last_refill', now)
    redis.call('EXPIRE', key, ttl)
    local needed = tokens_required - tokens
    local reset_in = math.ceil(needed / refill_rate)
    return {0, 0, max_tokens, reset_in}
end
"""


class TokenBucketRateLimiter:
    """Thread-safe in-memory Token Bucket rate limiter."""

    def __init__(self, default_max_per_minute: int = 30):
        self.buckets: Dict[str, Tuple[float, float]] = {}
        self.distinct_values: Dict[str, Tuple[set[str], float, int]] = {}
        self.distinct_reservations: Dict[str, Tuple[Dict[str, float], int]] = {}
        self.max_tokens_per_minute = default_max_per_minute
        self.refill_rate = default_max_per_minute / 60.0
        self._lock = threading.Lock()

    def set_limits(self, max_requests_per_minute: int) -> None:
        """Update rate limit configuration."""
        with self._lock:
            self.max_tokens_per_minute = max(1, max_requests_per_minute)
            self.refill_rate = self.max_tokens_per_minute / 60.0

    def _evict_stale_buckets(self, current_time: float) -> None:
        """Purge stale buckets to prevent memory bloat under unauthenticated IP sweeps."""
        stale_keys = [
            key for key, (_, last_refill) in self.buckets.items()
            if current_time - last_refill > _BUCKET_IDLE_TTL_SECONDS
        ]
        for key in stale_keys:
            del self.buckets[key]
        stale_distinct_keys = [
            key for key, (_, last_seen, window_seconds) in self.distinct_values.items()
            if current_time - last_seen > window_seconds
        ]
        for key in stale_distinct_keys:
            del self.distinct_values[key]
        for key, (values, window_seconds) in list(self.distinct_reservations.items()):
            active_values = {
                value: created_at
                for value, created_at in values.items()
                if current_time - created_at < window_seconds
            }
            if active_values:
                self.distinct_reservations[key] = (active_values, window_seconds)
            else:
                del self.distinct_reservations[key]

    def is_allowed(
        self, client_id: str, endpoint: str, tokens_required: int = 1, *, limit_per_minute: int | None = None,
    ) -> Tuple[bool, Dict[str, Any]]:
        """Use the route's own capacity without mutating shared process settings."""
        bucket_key = f"{client_id}:{endpoint}"
        current_time = time.time()

        with self._lock:
            self._evict_stale_buckets(current_time)
            limit = max(1, limit_per_minute if limit_per_minute is not None else self.max_tokens_per_minute)
            refill_rate = limit / 60.0
            tokens, last_refill = self.buckets.get(bucket_key, (float(limit), current_time))
            tokens = min(float(limit), tokens + max(0, current_time - last_refill) * refill_rate)
            allowed = tokens >= tokens_required
            if allowed:
                tokens -= tokens_required
            self.buckets[bucket_key] = (tokens, current_time)
            reset_in = 0 if allowed else max(1, math.ceil((tokens_required - tokens) / refill_rate))
            return allowed, {
                "remaining": int(tokens) if allowed else 0,
                "limit": limit,
                "reset_in": reset_in,
                "retry_after": reset_in,
            }

    def record_distinct(
        self,
        client_id: str,
        endpoint: str,
        value: str,
        window_seconds: int,
    ) -> int:
        """Track distinct identifiers per client over a bounded detection window."""
        key = f"{client_id}:{endpoint}"
        now = time.time()
        with self._lock:
            current = self.distinct_values.get(key)
            if current is None or now - current[1] >= current[2]:
                values: set[str] = set()
            else:
                values = current[0]
            values.add(value)
            if len(values) > _MAX_DISTINCT_VALUES_PER_BUCKET:
                # Set order is intentionally irrelevant: this is a bounded abuse
                # signal, not a durable list of all identifiers.
                values.pop()
            self.distinct_values[key] = (values, now, window_seconds)
            return len(values)

    def reserve_distinct(
        self,
        client_id: str,
        endpoint: str,
        value: str,
        window_seconds: int,
        max_values: int,
    ) -> tuple[bool, int, int, bool]:
        """Reserve one distinct value in a rolling window."""
        key = f"{client_id}:{endpoint}"
        now = time.time()
        with self._lock:
            self._evict_stale_buckets(now)
            current = self.distinct_reservations.get(key)
            reservations = current[0] if current else {}
            reservations = {
                reserved_value: created_at
                for reserved_value, created_at in reservations.items()
                if now - created_at < window_seconds
            }
            self.distinct_reservations[key] = (reservations, window_seconds)
            if value in reservations:
                return True, len(reservations), 0, False
            if len(reservations) >= max_values:
                oldest = min(reservations.values())
                retry_after = max(1, int(oldest + window_seconds - now + 0.999))
                return False, len(reservations), retry_after, False
            reservations[value] = now
            return True, len(reservations), 0, True

    def release_distinct(self, client_id: str, endpoint: str, value: str) -> None:
        """Release a rolling-window reservation when its submission was not accepted."""
        key = f"{client_id}:{endpoint}"
        with self._lock:
            current = self.distinct_reservations.get(key)
            if current is None:
                return
            reservations, window_seconds = current
            reservations.pop(value, None)
            if not reservations:
                self.distinct_reservations.pop(key, None)
            else:
                self.distinct_reservations[key] = (reservations, window_seconds)

    def reset(self, client_id: str, endpoint: str) -> None:
        """Clear one in-memory bucket, for example after an authorized unlock."""
        key = f"{client_id}:{endpoint}"
        with self._lock:
            self.distinct_reservations.pop(key, None)
            self.buckets.pop(key, None)


class RedisRateLimiter:
    """Distributed Redis-backed rate limiter with atomic Lua evaluation."""

    def __init__(self, redis_url: str = REDIS_URL):
        self.redis_url = redis_url
        self._client: Any = None
        self._script: Any = None
        self._lock = threading.Lock()

    def _invalidate_client(self, expected_client: Any = None) -> None:
        """Discard a stale connection pool so the next request can reconnect."""
        with self._lock:
            if expected_client is not None and self._client is not expected_client:
                return
            client, self._client = self._client, None
            self._script = None
        if client is not None:
            try:
                client.close()
            except Exception:
                logger.debug("Unable to close stale Redis rate-limit client", exc_info=True)

    def _get_client(self) -> Any:
        if self._client is not None and self._script is not None:
            return self._client
        with self._lock:
            if self._client is not None and self._script is not None:
                return self._client
            import redis
            client = redis.from_url(
                self.redis_url,
                socket_connect_timeout=2,
                socket_timeout=2,
                health_check_interval=30,
                socket_keepalive=True,
            )
            try:
                # Fail during initialization rather than caching an unverified pool.
                client.ping()
                script = client.register_script(_REDIS_TOKEN_BUCKET_LUA)
            except Exception:
                try:
                    client.close()
                except Exception:
                    logger.debug("Unable to close failed Redis rate-limit client", exc_info=True)
                raise
            self._client = client
            self._script = script
            return client

    def is_allowed(self, client_id: str, endpoint: str, max_per_minute: int, tokens_required: int = 1) -> Tuple[bool, Dict[str, Any]]:
        """Execute atomic Lua script on Redis store."""
        key = f"pesaguard:ratelimit:{client_id}:{endpoint}"
        refill_rate = max_per_minute / 60.0
        now = time.time()
        ttl = _BUCKET_IDLE_TTL_SECONDS

        client = self._get_client()
        try:
            res = self._script(keys=[key], args=[max_per_minute, refill_rate, tokens_required, now, ttl], client=client)
        except Exception:
            # Redis-py pools can retain broken sockets after network timeouts. Drop
            # the cached pool so a later request can recover after Redis returns.
            self._invalidate_client(client)
            raise

        allowed = bool(res[0])
        remaining = int(res[1])
        limit = int(res[2])
        reset_in = int(res[3])

        return allowed, {
            "remaining": remaining,
            "limit": limit,
            "reset_in": reset_in,
            "retry_after": reset_in,
        }

    def record_distinct(self, client_id: str, endpoint: str, value: str, window_seconds: int) -> int:
        """Track distinct values atomically in Redis for distributed detection."""
        # Use a distinct Redis key type from the token-bucket hash. Reusing the
        # token-bucket key here causes Redis WRONGTYPE errors (hash vs. set).
        key = f"pesaguard:ratelimit:distinct:{client_id}:{endpoint}"
        client = self._get_client()
        try:
            # Lua keeps add/cap/TTL atomic across workers and prevents unbounded
            # set growth under high-cardinality attacker-controlled input.
            return int(
                client.eval(
                    _REDIS_DISTINCT_VALUES_LUA,
                    1,
                    key,
                    value,
                    window_seconds,
                    _MAX_DISTINCT_VALUES_PER_BUCKET,
                )
            )
        except Exception:
            self._invalidate_client(client)
            raise

    def reserve_distinct(
        self,
        client_id: str,
        endpoint: str,
        value: str,
        window_seconds: int,
        max_values: int,
    ) -> tuple[bool, int, int, bool]:
        """Atomically reserve a distinct value in a rolling Redis window."""
        key = f"pesaguard:ratelimit:rolling:{client_id}:{endpoint}"
        now = time.time()
        client = self._get_client()
        try:
            result = client.eval(
                _REDIS_RESERVE_DISTINCT_LUA,
                1,
                key,
                now,
                window_seconds,
                value,
                max_values,
            )
        except Exception:
            self._invalidate_client(client)
            raise
        return bool(result[0]), int(result[1]), int(result[2]), bool(result[3])

    def release_distinct(self, client_id: str, endpoint: str, value: str) -> None:
        """Release a rolling-window reservation after a failed database write."""
        key = f"pesaguard:ratelimit:rolling:{client_id}:{endpoint}"
        client = self._get_client()
        try:
            client.eval(_REDIS_RELEASE_DISTINCT_LUA, 1, key, value)
        except Exception:
            self._invalidate_client(client)
            raise

    def reset(self, client_id: str, endpoint: str) -> None:
        """Delete a distributed token bucket during an authorized account unlock."""
        bucket_key = f"pesaguard:ratelimit:{client_id}:{endpoint}"
        distinct_key = f"pesaguard:ratelimit:distinct:{client_id}:{endpoint}"
        rolling_key = f"pesaguard:ratelimit:rolling:{client_id}:{endpoint}"
        client = self._get_client()
        try:
            client.delete(bucket_key, distinct_key, rolling_key)
        except Exception:
            self._invalidate_client(client)
            raise


class RateLimiter:
    """Backward-compatible wrapper exposing set_limits/is_allowed for app webhook usage."""

    def __init__(self, default_max_per_minute: int = 30, *, fail_closed: Optional[bool] = None):
        self.max_requests_per_minute = default_max_per_minute
        # Authentication and webhook protection must never silently downgrade to
        # per-process limits in production. Tests/development can explicitly opt in
        # to the in-memory fallback with fail_closed=False.
        self.fail_closed = runtime_environment() in {"production", "staging"} if fail_closed is None else fail_closed
        self._memory = TokenBucketRateLimiter(default_max_per_minute=default_max_per_minute)
        self._redis = RedisRateLimiter() if ENABLE_REDIS_RATE_LIMITING else None

    def set_limits(self, max_requests_per_minute: int) -> None:
        self.max_requests_per_minute = max_requests_per_minute
        self._memory.set_limits(max_requests_per_minute)

    def is_allowed(self, client_id: str, endpoint: str, tokens_required: int = 1) -> Tuple[bool, Dict[str, Any]]:
        if self.fail_closed and (not ENABLE_REDIS_RATE_LIMITING or self._redis is None):
            _record_auth_limiter_unavailable()
            return False, {
                "remaining": 0,
                "limit": self.max_requests_per_minute,
                "reset_in": 1,
                "retry_after": 1,
                "unavailable": True,
            }
        if ENABLE_REDIS_RATE_LIMITING and self._redis:
            try:
                return self._redis.is_allowed(
                    client_id,
                    endpoint,
                    max_per_minute=self.max_requests_per_minute,
                    tokens_required=tokens_required,
                )
            except Exception as exc:
                if self.fail_closed:
                    logger.error("Redis rate limiter unavailable; failing closed: %s", exc)
                    _record_auth_limiter_unavailable()
                    return False, {
                        "remaining": 0,
                        "limit": self.max_requests_per_minute,
                        "reset_in": 1,
                        "retry_after": 1,
                        "unavailable": True,
                    }
                logger.warning("Redis limiter unavailable; using explicitly permitted in-memory fallback: %s", exc)
        return self._memory.is_allowed(client_id, endpoint, tokens_required=tokens_required)

    def record_distinct(
        self,
        client_id: str,
        endpoint: str,
        value: str,
        window_seconds: int,
    ) -> int:
        """Record a distinct value in the distributed store when configured."""
        if ENABLE_REDIS_RATE_LIMITING and self._redis:
            try:
                    return self._redis.record_distinct(client_id, endpoint, value, window_seconds)
            except Exception as exc:
                    logger.warning("Redis distinct-attempt tracker failed: %s", exc)
                    if self.fail_closed:
                        _record_auth_limiter_unavailable()
                        raise RuntimeError("Distributed rate limiter is unavailable") from exc
        return self._memory.record_distinct(client_id, endpoint, value, window_seconds)

    def reserve_distinct(
        self,
        client_id: str,
        endpoint: str,
        value: str,
        window_seconds: int,
        max_values: int,
    ) -> tuple[bool, int, int, bool]:
        """Reserve a distinct value using Redis in production or the allowed local fallback."""
        if self.fail_closed and (not ENABLE_REDIS_RATE_LIMITING or self._redis is None):
            _record_auth_limiter_unavailable()
            raise RuntimeError("Distributed rate limiter is unavailable")
        if ENABLE_REDIS_RATE_LIMITING and self._redis:
            try:
                return self._redis.reserve_distinct(
                    client_id, endpoint, value, window_seconds, max_values
                )
            except Exception as exc:
                logger.warning("Redis rolling-window limiter failed: %s", exc)
                if self.fail_closed:
                    _record_auth_limiter_unavailable()
                    raise RuntimeError("Distributed rate limiter is unavailable") from exc
        return self._memory.reserve_distinct(
            client_id, endpoint, value, window_seconds, max_values
        )

    def release_distinct(self, client_id: str, endpoint: str, value: str) -> None:
        """Release a distinct rolling-window reservation in the configured store."""
        if ENABLE_REDIS_RATE_LIMITING and self._redis:
            try:
                self._redis.release_distinct(client_id, endpoint, value)
                return
            except Exception as exc:
                logger.warning("Redis rolling-window reservation release failed: %s", exc)
                if self.fail_closed:
                    _record_auth_limiter_unavailable()
                    raise RuntimeError("Distributed rate limiter is unavailable") from exc
        self._memory.release_distinct(client_id, endpoint, value)

    def reset(self, client_id: str, endpoint: str) -> None:
        """Clear a client bucket in configured stores."""
        if ENABLE_REDIS_RATE_LIMITING and self._redis:
            try:
                    self._redis.reset(client_id, endpoint)
                    return
            except Exception as exc:
                    logger.warning("Redis rate-limiter reset failed: %s", exc)
                    if self.fail_closed:
                        _record_auth_limiter_unavailable()
                        raise RuntimeError("Distributed rate limiter is unavailable") from exc
        self._memory.reset(client_id, endpoint)


# Global limiter instances
_memory_limiter = TokenBucketRateLimiter()
_redis_limiter: Optional[RedisRateLimiter] = RedisRateLimiter() if ENABLE_REDIS_RATE_LIMITING else None


def _record_auth_limiter_unavailable() -> None:
    try:
        from metrics import record_business_metric
        record_business_metric("auth_rate_limiter_unavailable")
    except Exception:
        logger.debug("Unable to record auth rate-limiter outage metric", exc_info=True)


def _get_client_identifier() -> str:
    """Extract authenticated user ID, tenant ID, or client IP safely."""
    if hasattr(g, "user") and getattr(g.user, "user_id", None):
        return f"user_{g.user.user_id}"
    
    tenant_id = getattr(g, "tenant_id", None)
    ip = get_client_ip(request) or "unknown"

    if tenant_id:
        return f"tenant_{tenant_id}_{ip}"
    return f"ip_{ip}"


def rate_limit(
    max_requests_per_minute: int = 30,
    tokens_per_request: int = 1,
    endpoint_name: Optional[str] = None,
    *,
    fail_closed: Optional[bool] = None,
):
    """
    Enforce rate limits on Flask route endpoints.
    Emits standard RFC rate-limiting headers.
    """
    def decorator(func):
        @wraps(func)
        def decorated_function(*args, **kwargs):
            production = runtime_environment() in {"production", "staging"}
            require_distributed_limiter = production or fail_closed is True
            if production and not ENABLE_REDIS_RATE_LIMITING:
                _record_auth_limiter_unavailable()
                response = jsonify({
                    "error": "rate_limiter_unavailable",
                    "message": "Request protection is temporarily unavailable.",
                })
                response.status_code = 503
                response.headers["Retry-After"] = "1"
                response.headers["Cache-Control"] = "no-store"
                return response

            client_id = _get_client_identifier()
            endpoint = endpoint_name or request.endpoint or func.__name__

            allowed = True
            status: Dict[str, Any] = {}

            # Try Redis distributed limiter first if configured
            if ENABLE_REDIS_RATE_LIMITING and _redis_limiter:
                try:
                    allowed, status = _redis_limiter.is_allowed(
                        client_id, endpoint, max_requests_per_minute, tokens_per_request
                    )
                except Exception as exc:
                    logger.warning("Redis rate limiter unavailable, falling back to memory bucket: %s", exc)
                    if require_distributed_limiter:
                        try:
                            from metrics import record_security_event
                            record_security_event()
                        except Exception:
                            logger.debug("Unable to record auth rate-limit security event", exc_info=True)
                        _record_auth_limiter_unavailable()
                        resp = jsonify({
                            "error": "rate_limiter_unavailable",
                            "message": "Authentication is temporarily unavailable.",
                            "retry_after": 1,
                        })
                        resp.status_code = 503
                        resp.headers["Retry-After"] = "1"
                        resp.headers["Cache-Control"] = "no-store"
                        return resp
                    allowed, status = _memory_limiter.is_allowed(
                        client_id, endpoint, tokens_per_request, limit_per_minute=max_requests_per_minute,
                    )
            else:
                if require_distributed_limiter:
                    try:
                        from metrics import record_security_event
                        record_security_event()
                    except Exception:
                        logger.debug("Unable to record auth rate-limit security event", exc_info=True)
                    _record_auth_limiter_unavailable()
                    resp = jsonify({
                        "error": "rate_limiter_unavailable",
                        "message": "Request protection is temporarily unavailable.",
                        "retry_after": 1,
                    })
                    resp.status_code = 503
                    resp.headers["Retry-After"] = "1"
                    resp.headers["Cache-Control"] = "no-store"
                    return resp
                allowed, status = _memory_limiter.is_allowed(
                    client_id, endpoint, tokens_per_request, limit_per_minute=max_requests_per_minute,
                )

            g.rate_limit_status = status

            if not allowed:
                from metrics import record_security_event
                record_security_event()
                retry_after = status.get("reset_in", 60)
                resp = jsonify({
                    "error": "rate_limit_exceeded",
                    "message": "Too many requests. Please slow down.",
                    "retry_after": retry_after,
                })
                resp.status_code = 429
                resp.headers["Retry-After"] = str(max(1, int(retry_after)))
                resp.headers["Cache-Control"] = "no-store"
                resp.headers["X-RateLimit-Limit"] = str(status.get("limit", max_requests_per_minute))
                resp.headers["X-RateLimit-Remaining"] = "0"
                resp.headers["X-RateLimit-Reset"] = str(retry_after)
                return resp

            result = func(*args, **kwargs)
            explicit_response = isinstance(result, tuple) and isinstance(result[0], Response)
            response = result[0] if explicit_response else make_response(result)
            response.headers["X-RateLimit-Limit"] = str(status.get("limit", max_requests_per_minute))
            response.headers["X-RateLimit-Remaining"] = str(status.get("remaining", 0))
            return result if explicit_response else response

        return decorated_function

    return decorator


def get_rate_limit_status() -> Dict[str, Any]:
    """Retrieve rate limit telemetry status for the current request context."""
    return getattr(g, "rate_limit_status", {})
