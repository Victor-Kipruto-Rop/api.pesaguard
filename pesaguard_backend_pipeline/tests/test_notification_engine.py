"""Tenant notification settings, digest aggregation and quota tests."""
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from pesaguard_backend_pipeline.communications.models import CommunicationNotification, CommunicationOutboxEntry
from pesaguard_backend_pipeline.communications.core.enums import CommunicationChannel, CommunicationPriority
from pesaguard_backend_pipeline.communications.notification_engine import (
    NotificationDigest, NotificationDigestItem, NotificationEventDeadLetter, TenantNotificationSettings, RedisTenantRateLimiter,
    build_digest_message, get_or_create_settings, queue_due_digests, record_digest_event, validate_settings_patch,
)
from pesaguard_backend_pipeline.models import Base

def db_session():
    import pesaguard_backend_pipeline.communications.notification_engine  # noqa
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine)()

def test_tenant_settings_are_isolated_and_patch_validated():
    db=db_session(); a=get_or_create_settings(db,"tenant-a"); b=get_or_create_settings(db,"tenant-b")
    patch=validate_settings_patch({"digest_frequency":"hourly","timezone":"Africa/Nairobi","high_value_threshold":"250000.25","email_hourly_limit":8})
    for key,value in patch.items(): setattr(a,key,value)
    db.commit()
    assert a.id != b.id and a.digest_frequency=="hourly" and b.digest_frequency=="daily"

def test_invalid_settings_are_rejected():
    for payload in ({"timezone":"Mars/Olympus"},{"tenant_id":"tenant-b"},{"email_hourly_limit":-1},{"digest_frequency":"every_second"}):
        try: validate_settings_patch(payload)
        except (ValueError,TypeError): pass
        else: raise AssertionError("invalid settings payload accepted")

def test_digest_membership_is_idempotent_and_uses_decimal_totals():
    db=db_session(); get_or_create_settings(db,"tenant-a").digest_frequency="hourly"
    now=datetime(2026,11,14,10,20,tzinfo=timezone.utc)
    digest=record_digest_event(db,tenant_id="tenant-a",recipient="verified@example.test",event_id="evt-1",event_type="transaction.completed",amount="1250.25",currency="KES",outcome="success",occurred_at=now)
    duplicate=record_digest_event(db,tenant_id="tenant-a",recipient="verified@example.test",event_id="evt-1",event_type="transaction.completed",amount="1250.25",currency="KES",outcome="success",occurred_at=now)
    record_digest_event(db,tenant_id="tenant-a",recipient="verified@example.test",event_id="evt-2",event_type="transaction.failed",amount="10.00",currency="KES",outcome="failed",occurred_at=now)
    db.commit()
    assert digest.id==duplicate.id and digest.event_count==2
    assert digest.successful_count==1 and digest.failed_count==1
    assert Decimal(str(digest.total_amount))==Decimal("1260.25")
    assert db.query(NotificationDigestItem).filter_by(tenant_id="tenant-a").count()==2
    subject,body=build_digest_message(db,digest)
    assert "hourly transaction summary" in subject and "1260.25" in body

def test_digest_separates_currencies_in_the_same_window():
    db=db_session(); get_or_create_settings(db,"tenant-a").digest_frequency="daily"
    now=datetime(2026,11,14,10,20,tzinfo=timezone.utc)
    kes=record_digest_event(db,tenant_id="tenant-a",recipient="x@example.test",event_id="1",event_type="transaction.completed",amount="100.25",currency="KES",outcome="success",occurred_at=now)
    usd=record_digest_event(db,tenant_id="tenant-a",recipient="x@example.test",event_id="2",event_type="transaction.completed",amount="10.50",currency="USD",outcome="success",occurred_at=now)
    db.commit()
    assert kes.id != usd.id
    assert kes.currency == "KES" and Decimal(str(kes.total_amount)) == Decimal("100.25")
    assert usd.currency == "USD" and Decimal(str(usd.total_amount)) == Decimal("10.50")
    assert db.query(NotificationDigest).filter_by(tenant_id="tenant-a").count() == 2

class FakeRedis:
    def __init__(self,fail=False): self.counts={}; self.fail=fail
    def eval(self,script,key_count,key,expiry):
        if self.fail: raise RuntimeError("redis unavailable")
        self.counts[key]=self.counts.get(key,0)+1
        return [self.counts[key],expiry]

def test_redis_quota_is_tenant_scoped_and_fails_closed():
    limiter=RedisTenantRateLimiter(FakeRedis())
    assert limiter.acquire(tenant_id="tenant-a",channel="email",limit=1)["allowed"]
    assert not limiter.acquire(tenant_id="tenant-a",channel="email",limit=1)["allowed"]
    assert limiter.acquire(tenant_id="tenant-b",channel="email",limit=1)["allowed"]
    unavailable=RedisTenantRateLimiter(FakeRedis(fail=True))
    assert not unavailable.acquire(tenant_id="tenant-a",channel="email",limit=10)["allowed"]
    assert unavailable.acquire(tenant_id="tenant-a",channel="email",limit=10,priority="critical")["allowed"]


def test_policy_fails_closed_for_unknown_events_and_uses_decimal_thresholds():
    from pesaguard_backend_pipeline.communications.core.enums import CommunicationChannel, CommunicationPriority
    from pesaguard_backend_pipeline.communications.policy import NotificationPolicyEngine
    policy = NotificationPolicyEngine()
    unknown = policy.decide("transaction.some_unregistered_event", tenant_id="tenant-a")
    assert unknown.channels == ()
    assert "unsupported_event_fail_closed" in unknown.reasons
    at_threshold = policy.decide("transaction.completed", tenant_id="tenant-a", context={"amount": "100000.00"})
    above_threshold = policy.decide("transaction.completed", tenant_id="tenant-a", context={"amount": "100000.0001"})
    assert at_threshold.priority is CommunicationPriority.HIGH
    assert CommunicationChannel.EMAIL in at_threshold.channels
    assert above_threshold.priority is CommunicationPriority.HIGH


def test_webhook_event_is_queued_only_for_opted_in_tenant_subscription():
    from pesaguard_backend_pipeline.communications.worker import _enqueue_policy_webhook_event
    from pesaguard_backend_pipeline.models import WebhookConfig
    from pesaguard_backend_pipeline.communications.models import CommunicationNotification, CommunicationOutboxEntry
    db = db_session()
    settings = get_or_create_settings(db, "tenant-a")
    settings.channels_enabled = {**settings.channels_enabled, "webhook": True}
    db.add(WebhookConfig(
        id="webhook_test_01", tenant_id="tenant-a", url="https://hooks.example.test/events",
        event_types=["transaction.completed"], active=True, retry_attempts=2, timeout_seconds=5,
        signing_secret="encrypted-placeholder",
    ))
    db.flush()
    event = {"tenant_id": "tenant-a", "event": "transaction.completed", "context": {"amount": "100.00", "currency": "KES", "transaction_id": "txn-1"}}
    notification_id = _enqueue_policy_webhook_event(db, event, "evt-webhook-1")
    duplicate_id = _enqueue_policy_webhook_event(db, event, "evt-webhook-1")
    db.commit()
    assert notification_id == duplicate_id
    notification = db.query(CommunicationNotification).filter_by(id=notification_id).one()
    assert notification.channel == "webhook"
    assert db.query(CommunicationOutboxEntry).filter_by(notification_id=notification_id).count() == 1

def test_replayed_event_after_window_rotation_does_not_create_empty_digest():
    db = db_session()
    settings = get_or_create_settings(db, "tenant-a")
    settings.digest_frequency = "hourly"
    first_window = datetime(2026, 11, 14, 10, 20, tzinfo=timezone.utc)
    next_window = datetime(2026, 11, 14, 11, 20, tzinfo=timezone.utc)
    first = record_digest_event(db, tenant_id="tenant-a", recipient="verified@example.test", event_id="stable-evt", event_type="transaction.completed", amount="50.00", currency="KES", outcome="success", occurred_at=first_window)
    replay = record_digest_event(db, tenant_id="tenant-a", recipient="verified@example.test", event_id="stable-evt", event_type="transaction.completed", amount="50.00", currency="KES", outcome="success", occurred_at=next_window)
    db.commit()
    assert replay.id == first.id
    assert db.query(NotificationDigest).filter_by(tenant_id="tenant-a").count() == 1

def test_critical_notifications_bypass_tenant_hourly_quota():
    class ExplodingRedis:
        def eval(self, *args):
            raise AssertionError("critical delivery must not consume tenant quota")
    limiter = RedisTenantRateLimiter(ExplodingRedis())
    result = limiter.acquire(tenant_id="tenant-a", channel="email", limit=0, priority="critical")
    assert result["allowed"] is True
    assert result["reason"] == "critical_priority_override"


def test_closed_digest_is_enqueued_once_to_communications_outbox():
    from pesaguard_backend_pipeline.communications.notification_engine import queue_due_digests
    from pesaguard_backend_pipeline.communications.models import CommunicationOutboxEntry, CommunicationNotification
    from pesaguard_backend_pipeline.communications.core.enums import CommunicationChannel
    db = db_session()
    get_or_create_settings(db, "tenant-a").digest_frequency = "hourly"
    occurred = datetime(2026, 11, 14, 10, 20, tzinfo=timezone.utc)
    digest = record_digest_event(db, tenant_id="tenant-a", recipient="verified@example.test", event_id="evt-queue-1", event_type="transaction.completed", amount="250.00", currency="KES", outcome="success", occurred_at=occurred)
    db.flush()

    class FakeEmailProvider:
        name = "test-email"
        supported_channels = frozenset({CommunicationChannel.EMAIL})
        def validate_recipient(self, channel, recipient):
            assert channel is CommunicationChannel.EMAIL
            return recipient
        def send(self, request):
            raise AssertionError("enqueue must not send synchronously")

    now = datetime(2026, 11, 14, 12, 0, tzinfo=timezone.utc)
    queued = queue_due_digests(db, provider_factory=FakeEmailProvider, now=now, limit=10)
    db.commit()
    assert queued == 1 and digest.status == "queued"
    notification = db.query(CommunicationNotification).filter_by(id=digest.notification_id).one()
    assert notification.channel == "email"
    assert db.query(CommunicationOutboxEntry).filter_by(notification_id=notification.id).count() == 1

def test_event_timestamp_parser_uses_source_time_and_falls_back_safely():
    from pesaguard_backend_pipeline.communications.worker import _event_occurred_at, _notification_event_context
    parsed = _event_occurred_at({"occurred_at": "2026-11-14T10:15:00+03:00"}, {})
    assert parsed.isoformat() == "2026-11-14T10:15:00+03:00"
    fallback = _event_occurred_at({"occurred_at": "not-a-date"}, {})
    assert fallback.tzinfo is not None
    context = _notification_event_context({"amount": "250.50", "currency": "KES", "context": {"status": "SUCCESS"}})
    assert context == {"status": "SUCCESS", "amount": "250.50", "currency": "KES"}

def test_malformed_notification_event_dead_letter_is_durable_and_idempotent():
    from types import SimpleNamespace
    from pesaguard_backend_pipeline.communications.worker import _persist_notification_event_dead_letter
    db = db_session()
    message = SimpleNamespace(topic="pesaguard.notifications.requested", partition=2, offset=41)
    payload = {"raw_base64": "eyJldmVudCI6"}
    _persist_notification_event_dead_letter(
        db, message, payload, error_code="INVALID_JSON",
        error_detail="Notification event is not valid UTF-8 JSON",
    )
    db.commit()
    _persist_notification_event_dead_letter(
        db, message, payload, error_code="INVALID_JSON",
        error_detail="Notification event is not valid UTF-8 JSON",
    )
    db.commit()
    rows = db.query(NotificationEventDeadLetter).filter_by(
        source_topic=message.topic, source_partition=2, source_offset=41,
    ).all()
    assert len(rows) == 1
    assert rows[0].status == "open" and rows[0].payload == payload


def test_routine_successful_transaction_does_not_enqueue_tenant_sms():
    from pesaguard_backend_pipeline.communications.worker import _enqueue_policy_sms_event
    class FakeSmsProvider:
        name = "fake-sms"
        def validate_recipient(self, channel, recipient):
            return recipient
    db = db_session()
    settings = get_or_create_settings(db, "tenant-a")
    settings.high_value_threshold = Decimal("100000.00")
    settings.currency = "KES"
    event = {
        "tenant_id": "tenant-a", "event": "transaction.completed",
        "event_id": "routine-success-1", "recipient": "254700000000",
        "amount": "2500.00", "currency": "KES",
    }
    result = _enqueue_policy_sms_event(db, event, lambda: FakeSmsProvider())
    assert result is False
    assert db.query(CommunicationNotification).filter_by(tenant_id="tenant-a").count() == 0


def test_high_value_success_can_enqueue_sms_at_tenant_threshold():
    from pesaguard_backend_pipeline.communications.worker import _enqueue_policy_sms_event
    class FakeSmsProvider:
        name = "fake-sms"
        def validate_recipient(self, channel, recipient):
            return recipient
    db = db_session()
    settings = get_or_create_settings(db, "tenant-a")
    settings.high_value_threshold = Decimal("100000.00")
    settings.currency = "KES"
    event = {
        "tenant_id": "tenant-a", "event": "transaction.completed",
        "event_id": "high-value-success-1", "recipient": "254700000000",
        "amount": "100000.00", "currency": "KES",
    }
    result = _enqueue_policy_sms_event(db, event, lambda: FakeSmsProvider())
    db.commit()
    assert result
    notification = db.query(CommunicationNotification).filter_by(id=result).one()
    assert notification.channel == "sms"
    assert notification.tenant_id == "tenant-a"

def test_notification_recipient_user_ids_are_validated():
    assert validate_settings_patch({"recipient_user_ids": ["user-a", "user-b"]})["recipient_user_ids"] == ["user-a", "user-b"]
    for value in (["user-a", "user-a"], [""], ["x" * 129], "user-a"):
        try:
            validate_settings_patch({"recipient_user_ids": value})
        except (ValueError, TypeError):
            pass
        else:
            raise AssertionError("invalid notification recipients accepted")


def test_transaction_received_policy_sends_only_high_value_immediate_alerts():
    from pesaguard_backend_pipeline.communications.policy import NotificationPolicyEngine
    engine = NotificationPolicyEngine()
    routine = engine.decide(
        "transaction.received", tenant_id="tenant-a",
        tenant_config={"high_value_threshold": "100000.00", "currency": "KES"},
        context={"amount": "2500.00", "currency": "KES"},
    )
    high = engine.decide(
        "transaction.received", tenant_id="tenant-a",
        tenant_config={"high_value_threshold": "100000.00", "currency": "KES"},
        context={"amount": "100000.00", "currency": "KES"},
    )
    assert routine.channels == ()
    assert set(high.channels) == {CommunicationChannel.SMS, CommunicationChannel.EMAIL}
    realtime = engine.decide(
        "transaction.received", tenant_id="tenant-a",
        tenant_config={"high_value_threshold": "100000.00", "currency": "KES", "digest_frequency": "realtime"},
        context={"amount": "2500.00", "currency": "KES"},
    )
    realtime_high = engine.decide(
        "transaction.received", tenant_id="tenant-a",
        tenant_config={"high_value_threshold": "100000.00", "currency": "KES", "digest_frequency": "realtime"},
        context={"amount": "100000.00", "currency": "KES"},
    )
    assert set(realtime.channels) == {CommunicationChannel.SMS, CommunicationChannel.EMAIL}
    assert realtime.priority == CommunicationPriority.NORMAL
    assert realtime_high.priority == CommunicationPriority.HIGH


def test_transaction_event_fans_out_only_to_configured_tenant_recipients():
    from pesaguard_backend_pipeline.communications.worker import _expand_transaction_event_for_recipients
    from pesaguard_backend_pipeline.models import UserIdentity
    db = db_session()
    settings = get_or_create_settings(db, "tenant-a")
    settings.recipient_user_ids = ["user-a"]
    db.add(UserIdentity(
        user_id="user-a", tenant_id="tenant-a", external_id="external-a",
        email="user-a@example.test", email_verified=True, status="ACTIVE",
    ))
    db.commit()
    source = {
        "event_type": "transaction.received", "event_id": "provider-event-1",
        "tenant_id": "tenant-a", "aggregate_id": "mpesa-tx-1",
        "occurred_at": "2026-11-14T10:15:00+03:00",
        "payload": {"TransAmount": "2500.00", "Currency": "KES", "TransID": "mpesa-tx-1"},
    }
    events = _expand_transaction_event_for_recipients(db, source)
    assert len(events) == 1
    assert events[0]["recipient_user_id"] == "user-a"
    assert events[0]["delivery_channel"] == "multi"
    assert events[0]["context"]["status"] == "provider_reported"

def test_tenant_event_publisher_targets_only_configured_recipients(monkeypatch):
    from pesaguard_backend_pipeline.communications import events
    db = db_session()
    settings = get_or_create_settings(db, "tenant-a")
    settings.recipient_user_ids = ["user-a", "user-b", "user-a"]
    db.commit()
    calls = []
    monkeypatch.setattr(events, "publish_notification_event", lambda payload, topic=events.NOTIFICATION_EVENT_TOPIC: calls.append(dict(payload)) or True)
    result = events.publish_tenant_notification_event(db, {
        "tenant_id": "tenant-a", "event": "reconciliation.exception_created",
        "event_id": "recon-event-1", "context": {"transaction_id": "tx-1"},
    })
    assert result == {"status": "queued", "recipient_count": 2}
    assert {item["recipient_user_id"] for item in calls} == {"user-a", "user-b"}
    assert all(item["delivery_channel"] == "multi" for item in calls)

def test_digest_provider_failure_uses_bounded_retry_backoff():
    db = db_session()
    settings = get_or_create_settings(db, "tenant-a")
    settings.digest_frequency = "daily"
    now = datetime(2026, 11, 15, 12, 0, tzinfo=timezone.utc)
    record_digest_event(
        db, tenant_id="tenant-a", recipient="finance@example.test",
        event_id="digest-backoff-1", event_type="transaction.received",
        amount="1200.00", currency="KES", outcome="reported",
        occurred_at=datetime(2026, 11, 13, 10, 0, tzinfo=timezone.utc),
    )
    db.commit()
    def unavailable_provider():
        raise RuntimeError("email provider unavailable")
    assert queue_due_digests(db, provider_factory=unavailable_provider, now=now) == 0
    digest = db.query(NotificationDigest).filter_by(tenant_id="tenant-a").one()
    assert digest.status == "ready"
    assert digest.attempt_count == 1
    assert digest.next_attempt_at == now + timedelta(seconds=30)
    assert queue_due_digests(db, provider_factory=unavailable_provider, now=now) == 0
    assert digest.attempt_count == 1
