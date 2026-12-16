"""Redis client construction shared by APIs, workers, and health checks."""

from __future__ import annotations

from typing import Any


def create_redis_client(
    redis_url: str,
    *,
    socket_connect_timeout: float | None = None,
    socket_timeout: float | None = None,
    decode_responses: bool | None = None,
    health_check_interval: int | None = None,
    socket_keepalive: bool | None = None,
) -> Any:
    if not redis_url:
        raise ValueError("Redis URL must be configured")

    options: dict[str, Any] = {}
    for name, value in (
        ("socket_connect_timeout", socket_connect_timeout),
        ("socket_timeout", socket_timeout),
        ("health_check_interval", health_check_interval),
    ):
        if value is not None:
            if value <= 0:
                raise ValueError(f"{name} must be positive")
            options[name] = value
    if decode_responses is not None:
        options["decode_responses"] = decode_responses
    if socket_keepalive is not None:
        options["socket_keepalive"] = socket_keepalive

    import redis

    return redis.from_url(redis_url, **options)
