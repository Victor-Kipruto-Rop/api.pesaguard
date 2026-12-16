"""Privacy-preserving observation of successful production tenant dashboard use."""
from datetime import datetime, timezone
from functools import lru_cache
import os
import time

SOURCE = "production-authenticated-session"
FAILURE_SOURCE = "production-auth-response"
ORIGIN = "https://app.pesaguard.co.ke"
ENDPOINT = "tenant_dashboard_overview"
LOOKBACK = 300


@lru_cache(maxsize=2)
def _redis_client(url):
    from pesaguard.infrastructure.cache.redis import create_redis_client
    return create_redis_client(url, socket_connect_timeout=0.15, socket_timeout=0.15)


def _configured_client():
    url = os.getenv("REDIS_URL", "").strip()
    return _redis_client(url) if url else None


def _bucket(t):
    seconds = int(t)
    return seconds - seconds % 60


def _key(bucket):
    return f"pesaguard:production:status:dashboard-access:v1:{bucket}"


def _failure_key(bucket):
    return f"pesaguard:production:status:auth-server-error:v1:{bucket}"


def record_auth_failure(*, environment, path, method, status_code, client=None, now=None):
    """Record only a server-side auth failure; bad credentials are expected traffic."""
    if (environment != "production" or method != "POST"
        or path not in {"/auth/login", "/api/v1/auth/login"}
        or not isinstance(status_code, int) or status_code < 500):
        return False
    try:
        client = client if client is not None else _configured_client()
        if client is None:
            return False
        bucket = _bucket(time.time() if now is None else now)
        return bool(client.set(_failure_key(bucket), str(bucket), nx=True, ex=LOOKBACK))
    except Exception:
        return False


def record_dashboard_response(*, environment, method, endpoint, origin, status_code,
                              is_json, principal, client=None, now=None):
    if (environment != "production" or method != "GET" or endpoint != ENDPOINT
        or origin != ORIGIN or status_code != 200 or not is_json
        or getattr(principal, "principal_type", None) != "user"
        or not getattr(principal, "session_id", None)
        or not getattr(principal, "user_id", None)
        or not getattr(principal, "tenant_id", None)
        or not getattr(principal, "organization_id", None)
        or getattr(principal, "onboarding_completed", None) is not True):
        return False
    try:
        client = client if client is not None else _configured_client()
        if client is None:
            return False
        bucket = _bucket(time.time() if now is None else now)
        return bool(client.set(_key(bucket), str(bucket), nx=True, ex=LOOKBACK))
    except Exception:
        # Optional instrumentation may not break an authenticated response.
        return False


def read_dashboard_evidence(*, environment, client=None, now=None):
    if environment != "production":
        return {}
    try:
        client = client if client is not None else _configured_client()
        if client is None:
            return {}
        t = time.time() if now is None else now.timestamp()
        current = _bucket(t)
        buckets = [current - n * 60 for n in range(LOOKBACK // 60)]
        values = client.mget([_key(bucket) for bucket in buckets] +
                             [_failure_key(bucket) for bucket in buckets])
        if not isinstance(values, (list, tuple)) or len(values) != len(buckets) * 2:
            return {}
        def latest(series):
            for bucket, raw in zip(buckets, series):
                if isinstance(raw, bytes):
                    raw = raw.decode("ascii", errors="replace")
                if raw == str(bucket) and 0 <= t - bucket < LOOKBACK:
                    return bucket
            return None

        success = latest(values[:len(buckets)])
        failure = latest(values[len(buckets):])
        if success is None and failure is None:
            return {}
        failed = failure is not None and (success is None or failure >= success)
        bucket = failure if failed else success
        checked = datetime.fromtimestamp(t, tz=timezone.utc)
        expiry = datetime.fromtimestamp(min(t + 120, bucket + LOOKBACK), tz=timezone.utc)
        return {"authentication-access": {
            "id": "authentication-access", "status": "degraded" if failed else "operational",
            "verified": True, "source": FAILURE_SOURCE if failed else SOURCE,
            "environment": "production", "observedAt": checked.isoformat(),
            "validUntil": expiry.isoformat(),
        }}
    except Exception:
        return {}
    return {}
