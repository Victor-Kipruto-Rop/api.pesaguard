from datetime import datetime, timezone

import pytest
import redis

from fraud_risk_engine import assess_transaction
from fraud_velocity import (
    VelocityObservationUnavailable,
    VelocityStoreUnavailable,
    assess_transaction_with_distributed_velocity,
    record_customer_velocity,
)


class RecordingRedis:
    def __init__(self, result=0, error=None):
        self.result = result
        self.error = error
        self.calls = []

    def eval(self, *args):
        self.calls.append(args)
        if self.error:
            raise self.error
        return self.result


def _transaction(phone="0723484552"):
    return {
        "TransID": "receipt-velocity-1",
        "TransAmount": "1000",
        "Currency": "KES",
        "MSISDN": phone,
        "BusinessShortCode": "123456",
        "TransTime": "20261024120000",
    }


def test_redis_velocity_uses_private_tenant_scoped_idempotent_sorted_set():
    redis_client = RecordingRedis(result=5)
    event_time = datetime(2026, 10, 24, 12, 0, tzinfo=timezone.utc)

    count = record_customer_velocity(
        tenant_id="tenant-private",
        provider_account_id="account-private",
        customer_id="0723484552",
        transaction_id="receipt-private",
        occurred_at=event_time,
        redis_client=redis_client,
        hmac_secret="test-secret-that-is-at-least-thirty-two-bytes",
    )

    script, key_count, redis_key, score, cutoff, member, ttl = redis_client.calls[0]
    assert count == 5
    assert key_count == 1
    assert "tenant-private" not in redis_key
    assert "account-private" not in redis_key
    assert "0723484552" not in redis_key
    assert "receipt-private" not in member
    assert "ZREMRANGEBYSCORE" in script
    assert "ZADD" in script and "'NX'" in script
    assert "ZCOUNT" in script
    assert cutoff == score - 60_000
    assert ttl == 61


def test_default_redis_service_is_cached_and_uses_bounded_timeouts(monkeypatch):
    import fraud_velocity

    redis_client = RecordingRedis(result=1)
    calls = []

    class FakeRedisService:
        def __init__(self, **kwargs):
            calls.append(kwargs)

        def client(self):
            return redis_client

    monkeypatch.setattr(fraud_velocity, "_redis_service", None)
    monkeypatch.setattr("redis_service.RedisService", FakeRedisService)
    kwargs = {
        "tenant_id": "tenant-a",
        "provider_account_id": "account-a",
        "customer_id": "0723484552",
        "transaction_id": "receipt-1",
        "occurred_at": datetime(2026, 10, 24, 12, 0, tzinfo=timezone.utc),
        "hmac_secret": "test-secret-that-is-at-least-thirty-two-bytes",
    }

    assert record_customer_velocity(**kwargs) == 1
    assert record_customer_velocity(**kwargs) == 1

    assert calls == [
        {
            "socket_connect_timeout": 2,
            "socket_timeout": 2,
            "decode_responses": True,
        }
    ]


def test_redis_velocity_normalizes_equivalent_kenyan_phone_inputs():
    event_time = datetime(2026, 10, 24, 12, 0, tzinfo=timezone.utc)
    keys = []
    for phone in ("0723484552", "+254723484552"):
        redis_client = RecordingRedis(result=1)
        record_customer_velocity(
            tenant_id="tenant-a",
            provider_account_id="account-a",
            customer_id=phone,
            transaction_id="receipt-1",
            occurred_at=event_time,
            redis_client=redis_client,
            hmac_secret="test-secret-that-is-at-least-thirty-two-bytes",
        )
        keys.append(redis_client.calls[0][2])

    assert keys[0] == keys[1]


def test_redis_velocity_keys_are_isolated_by_tenant_and_provider_account():
    event_time = datetime(2026, 10, 24, 12, 0, tzinfo=timezone.utc)
    keys = []
    for tenant_id, account_id in (
        ("tenant-a", "account-a"),
        ("tenant-b", "account-a"),
        ("tenant-a", "account-b"),
    ):
        redis_client = RecordingRedis(result=1)
        record_customer_velocity(
            tenant_id=tenant_id,
            provider_account_id=account_id,
            customer_id="0723484552",
            transaction_id="receipt-1",
            occurred_at=event_time,
            redis_client=redis_client,
            hmac_secret="test-secret-that-is-at-least-thirty-two-bytes",
        )
        keys.append(redis_client.calls[0][2])

    assert len(set(keys)) == 3


def test_velocity_count_contributes_to_risk_score_without_changing_decision_contract():
    redis_client = RecordingRedis(result=5)

    decision = assess_transaction_with_distributed_velocity(
        _transaction(),
        [],
        tenant_id="tenant-a",
        provider_account_id="account-a",
        redis_client=redis_client,
        hmac_secret="test-secret-that-is-at-least-thirty-two-bytes",
    )

    assert decision.features.velocity == 1.0
    assert "velocity" in decision.rules_triggered
    assert decision.action == "monitor"


def test_configured_per_minute_velocity_limit_flags_only_counts_above_limit():
    at_limit = assess_transaction_with_distributed_velocity(
        _transaction(),
        [],
        tenant_id="tenant-a",
        provider_account_id="account-a",
        redis_client=RecordingRedis(result=20),
        hmac_secret="test-secret-that-is-at-least-thirty-two-bytes",
        velocity_limit_per_minute=20,
    )
    above_limit = assess_transaction_with_distributed_velocity(
        _transaction(),
        [],
        tenant_id="tenant-a",
        provider_account_id="account-a",
        redis_client=RecordingRedis(result=21),
        hmac_secret="test-secret-that-is-at-least-thirty-two-bytes",
        velocity_limit_per_minute=20,
    )

    assert "velocity" not in at_limit.rules_triggered
    assert "velocity" in above_limit.rules_triggered


@pytest.mark.parametrize("invalid_count", [-1, 1.5, True])
def test_risk_engine_rejects_invalid_distributed_velocity_counts(invalid_count):
    with pytest.raises(ValueError, match="velocity_count"):
        assess_transaction(
            _transaction(),
            distributed_velocity_count=invalid_count,
        )


def test_redis_failure_falls_back_to_history_velocity_and_logs_without_phone(caplog):
    transaction = _transaction()
    history = [
        {
            **transaction,
            "TransID": f"history-{index}",
            "TransTime": f"202610241159{index:02d}",
        }
        for index in range(5)
    ]
    redis_client = RecordingRedis(error=redis.exceptions.ConnectionError("unavailable"))

    degraded = assess_transaction_with_distributed_velocity(
        transaction,
        history,
        tenant_id="tenant-a",
        provider_account_id="account-a",
        redis_client=redis_client,
        hmac_secret="test-secret-that-is-at-least-thirty-two-bytes",
    )
    baseline = assess_transaction(transaction, history)

    assert degraded.features == baseline.features
    assert degraded.rules_triggered == baseline.rules_triggered
    assert "fraud_velocity.degraded" in caplog.text
    assert transaction["MSISDN"] not in caplog.text


def test_invalid_phone_does_not_create_a_redis_velocity_key():
    redis_client = RecordingRedis(result=1)

    with pytest.raises(VelocityObservationUnavailable):
        record_customer_velocity(
            tenant_id="tenant-a",
            provider_account_id="account-a",
            customer_id="not-a-phone",
            transaction_id="receipt-1",
            occurred_at=datetime(2026, 10, 24, 12, 0, tzinfo=timezone.utc),
            redis_client=redis_client,
            hmac_secret="test-secret-that-is-at-least-thirty-two-bytes",
        )

    assert redis_client.calls == []


def test_redis_velocity_rejects_invalid_store_counts():
    with pytest.raises(VelocityStoreUnavailable, match="invalid velocity count"):
        record_customer_velocity(
            tenant_id="tenant-a",
            provider_account_id="account-a",
            customer_id="0723484552",
            transaction_id="receipt-1",
            occurred_at=datetime(2026, 10, 24, 12, 0, tzinfo=timezone.utc),
            redis_client=RecordingRedis(result="1"),
            hmac_secret="test-secret-that-is-at-least-thirty-two-bytes",
        )


@pytest.mark.parametrize("window_seconds", [0, True])
def test_redis_velocity_requires_a_positive_integer_window(window_seconds):
    with pytest.raises(ValueError, match="window_seconds"):
        record_customer_velocity(
            tenant_id="tenant-a",
            provider_account_id="account-a",
            customer_id="0723484552",
            transaction_id="receipt-1",
            occurred_at=datetime(2026, 10, 24, 12, 0, tzinfo=timezone.utc),
            redis_client=RecordingRedis(result=1),
            hmac_secret="test-secret-that-is-at-least-thirty-two-bytes",
            window_seconds=window_seconds,
        )
