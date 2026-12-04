import pytest
import redis

from pesaguard.infrastructure.cache.redis import create_redis_client


def test_create_redis_client_preserves_supported_connection_options(monkeypatch):
    expected_client = object()
    captured = {}

    def from_url(url, **options):
        captured["url"] = url
        captured["options"] = options
        return expected_client

    monkeypatch.setattr(redis, "from_url", from_url)

    client = create_redis_client(
        "redis://cache.internal/2",
        socket_connect_timeout=2,
        socket_timeout=5,
        decode_responses=True,
        health_check_interval=30,
        socket_keepalive=True,
    )

    assert client is expected_client
    assert captured == {
        "url": "redis://cache.internal/2",
        "options": {
            "socket_connect_timeout": 2,
            "socket_timeout": 5,
            "decode_responses": True,
            "health_check_interval": 30,
            "socket_keepalive": True,
        },
    }


@pytest.mark.parametrize("timeout", [0, -1])
def test_create_redis_client_rejects_non_positive_timeouts(timeout):
    with pytest.raises(ValueError, match="must be positive"):
        create_redis_client(
            "redis://cache.internal/2",
            socket_connect_timeout=timeout,
        )
