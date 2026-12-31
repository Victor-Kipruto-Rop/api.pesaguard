"""Intelligence and resilience tests for the hardened communications platform."""

from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from pesaguard_backend_pipeline.communications.anomaly import (
    classify_anomaly,
    detect_otp_abuse,
    rolling_zscore,
)
from pesaguard_backend_pipeline.communications.core.enums import (
    CommunicationChannel,
    CommunicationPriority,
)
from pesaguard_backend_pipeline.communications.core.error_categories import (
    ProviderErrorCategory,
    category_for_code,
    category_for_exception,
    failover_eligible,
)
from pesaguard_backend_pipeline.communications.core.exceptions import (
    PermanentCommunicationError,
    TransientCommunicationError,
)
from pesaguard_backend_pipeline.communications.core.interfaces import (
    NotificationRequest,
    ProviderMessage,
)
from pesaguard_backend_pipeline.communications.cost import build_cost, estimate_segments
from pesaguard_backend_pipeline.communications.domain import (
    OtpRateLimited,
    issue_otp,
    verify_otp,
)
from pesaguard_backend_pipeline.communications.flags import is_enabled, snapshot
from pesaguard_backend_pipeline.communications.governor import RateGovernor
from pesaguard_backend_pipeline.communications.incidents import (
    InvalidIncidentTransition,
    report_incident,
    sla_breach,
    transition_incident,
)
from pesaguard_backend_pipeline.communications.models import (
    CommunicationDeliveryReport,
    CommunicationIncident,
    CommunicationNotification,
    CommunicationOtpChallenge,
    CommunicationOutboxEntry,
    CommunicationSavedFilter,
    CommunicationTenantQuota,
    CommunicationWebhookEvent,
    utc_now,
)
from pesaguard_backend_pipeline.communications.policy import NotificationPolicyEngine
from pesaguard_backend_pipeline.communications.providers.router import (
    CircuitBreaker,
    CircuitState,
    ProviderRouter,
)
from pesaguard_backend_pipeline.communications.webhooks import (
    ignore_webhook_event,
    process_delivery_webhook,
    replay_webhook_event,
)
from pesaguard_backend_pipeline.models import Base


def _catalog_event_inputs(key: str):
    import re

    from pesaguard_backend_pipeline.communications.email_catalog_spec import (
        EMAIL_CONTENT_SPECS,
    )

    spec = EMAIL_CONTENT_SPECS[key]
    details = {
        field_key: (
            datetime.now(timezone.utc)
            if field_key == "timestamp" or field_key.endswith("_timestamp")
            else f"Example {field_key.replace('_', ' ')}"
        )
        for field_key, _label in spec.required_fields
    }
    variable_names = set(re.findall(r"\{\{([a-z][a-z0-9_]*)\}\}", spec.subject))
    template_variables = {
        name: (
            "Example Organization"
            if name == "organization_name"
            else "2026-12-03"
            if name in {"date", "maintenance_date"}
            else "2026-12-01 to 2026-12-03"
            if name == "week_range"
            else f"example-{name}"
        )
        for name in variable_names
    }
    template_variables["event_timestamp"] = datetime.now(timezone.utc)
    template_variables["event_timezone"] = "UTC"
    return details, template_variables


class StubProvider:
    def __init__(self, name: str, *, failures: int = 0, error=None):
        self.name = name
        self.supported_channels = frozenset({CommunicationChannel.SMS})
        self.failures = failures
        self.error = error

    def send(self, request):
        if self.error is not None:
            raise self.error
        if self.failures > 0:
            self.failures -= 1
            raise TransientCommunicationError("provider timed out", code="PROVIDER_TIMEOUT")
        return ProviderMessage(self.name, f"{self.name}-1", "accepted")

    def validate_recipient(self, channel, recipient):
        return recipient


def session():
    engine = create_engine("sqlite://")
    import pesaguard_backend_pipeline.communications.models  # noqa: F401

    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine)()


# --- error classification ------------------------------------------------------


def test_error_categories_map_adapter_codes_and_gate_failover():
    assert category_for_code("PROVIDER_TIMEOUT") is ProviderErrorCategory.TIMEOUT
    assert category_for_code("PROVIDER_NOT_CONFIGURED") is ProviderErrorCategory.AUTHENTICATION_ERROR
    assert category_for_code("INVALID_RECIPIENT") is ProviderErrorCategory.INVALID_RECIPIENT
    assert (
        category_for_exception(TransientCommunicationError("x", code="PROVIDER_TIMEOUT"))
        is ProviderErrorCategory.TIMEOUT
    )
    assert failover_eligible(ProviderErrorCategory.TIMEOUT) is True
    assert failover_eligible(ProviderErrorCategory.INVALID_RECIPIENT) is False
    assert failover_eligible(ProviderErrorCategory.INSUFFICIENT_BALANCE) is False


# --- circuit breaker -------------------------------------------------------------


def test_circuit_breaker_opens_half_opens_and_closes():
    breaker = CircuitBreaker("test", failure_threshold=2, recovery_seconds=0)
    assert breaker.allow() is True
    breaker.record_failure(ProviderErrorCategory.TIMEOUT)
    assert breaker.state is CircuitState.CLOSED
    breaker.record_failure(ProviderErrorCategory.TIMEOUT)
    assert breaker.state is CircuitState.OPEN
    assert breaker.allow() is False
    assert breaker.allow() is True  # recovery_seconds=0 -> HALF_OPEN
    assert breaker.state is CircuitState.HALF_OPEN
    breaker.record_success()
    assert breaker.state is CircuitState.CLOSED
    snap = breaker.snapshot()
    assert snap["state"] == "CLOSED" and snap["provider"] == "test"


def test_router_fails_over_on_transient_but_not_permanent_errors():
    request = NotificationRequest(tenant_id="tenant-a", recipient="+254700000001", message="hi", idempotency_key="k1")
    primary = StubProvider("primary", error=TransientCommunicationError("timeout", code="PROVIDER_TIMEOUT"))
    backup = StubProvider("backup")
    router = ProviderRouter({"primary": primary, "backup": backup}, {CommunicationChannel.SMS: ["primary", "backup"]})
    assert router.send(request).provider == "backup"

    permanent_primary = StubProvider(
        "primary", error=PermanentCommunicationError("bad number", code="INVALID_RECIPIENT")
    )
    router2 = ProviderRouter(
        {"primary": permanent_primary, "backup": backup}, {CommunicationChannel.SMS: ["primary", "backup"]}
    )
    try:
        router2.send(request)
    except PermanentCommunicationError:
        pass
    else:
        raise AssertionError("permanent error must not fail over")
    snap = router2.snapshot()
    assert snap["backup"]["state"] == "CLOSED"


# --- incidents -------------------------------------------------------------------


def test_incident_fingerprint_deduplicates_and_aggregates():
    db = session()
    now = datetime.now(timezone.utc)
    first = report_incident(
        db,
        category="provider",
        title="Africa's Talking degradation",
        fingerprint="provider_degradation_africas_talking",
        severity="high",
        tenant_id="tenant-a",
        metrics={"error_category": "TIMEOUT"},
        now=now,
    )
    second = report_incident(
        db,
        category="provider",
        title="Africa's Talking degradation",
        fingerprint="provider_degradation_africas_talking",
        severity="high",
        tenant_id="tenant-a",
        metrics={"error_category": "TIMEOUT"},
        now=now,
    )
    assert first.id == second.id
    assert second.occurrence_count == 2
    assert db.query(CommunicationIncident).count() == 1


def test_incident_status_workflow_is_enforced():
    db = session()
    incident = report_incident(
        db, category="sla", title="SLA breach", fingerprint="sla_breach_tenant-a_critical", severity="medium"
    )
    transition_incident(db, incident, "investigating")
    assert incident.status == "investigating" and incident.acknowledged_at is not None
    transition_incident(db, incident, "mitigated")
    transition_incident(db, incident, "resolved")
    assert incident.resolved_at is not None
    try:
        transition_incident(db, incident, "investigating")
    except InvalidIncidentTransition:
        pass
    else:
        raise AssertionError("resolved -> investigating must be rejected")


# --- SLA --------------------------------------------------------------------------


def test_sla_breach_detection_uses_priority_targets():
    now = datetime.now(timezone.utc)
    assert sla_breach(now - timedelta(seconds=2), "critical") is None
    breach = sla_breach(now - timedelta(seconds=18), "critical")
    assert breach is not None and breach["target_seconds"] == 5 and breach["actual_seconds"] >= 18
    assert sla_breach(now - timedelta(seconds=10), "low") is None


# --- policy engine ------------------------------------------------------------------


def test_policy_engine_decides_channels_priorities_and_escalations():
    engine = NotificationPolicyEngine()

    small = engine.decide("transaction.completed", tenant_id="tenant-a", context={"amount": 1500})
    assert small.channels == ()
    assert small.priority is CommunicationPriority.LOW
    assert "routine_transaction_recorded_without_notification" in small.reasons

    tenant_opt_in = engine.decide(
        "transaction.completed",
        tenant_id="tenant-a",
        tenant_config={"notify_routine_transactions": True},
        context={"amount": 1500},
    )
    assert tenant_opt_in.channels == (CommunicationChannel.SMS,)
    assert tenant_opt_in.priority is CommunicationPriority.NORMAL

    high_value = engine.decide("transaction.completed", tenant_id="tenant-a", context={"amount": 250_000})
    assert CommunicationChannel.SMS in high_value.channels
    assert CommunicationChannel.EMAIL in high_value.channels
    assert high_value.priority is CommunicationPriority.HIGH
    assert CommunicationChannel.VOICE not in high_value.channels

    for routine_event in ("transaction.received", "transaction.pending"):
        decision = engine.decide(routine_event, tenant_id="tenant-a", context={})
        assert decision.channels == ()

    very_high_value = engine.decide("transaction.completed", tenant_id="tenant-a", context={"amount": 500_000})
    assert CommunicationChannel.VOICE in very_high_value.channels

    mfa = engine.decide("security.mfa_required", tenant_id="tenant-a", context={})
    assert mfa.channels == (CommunicationChannel.SMS, CommunicationChannel.EMAIL)
    assert mfa.priority is CommunicationPriority.CRITICAL

    confirmed = engine.decide("fraud.confirmed", tenant_id="tenant-a", context={"risk_score": 92})
    assert confirmed.priority is CommunicationPriority.CRITICAL and confirmed.create_incident is True

    analyst = engine.decide("reconciliation.exception_created", tenant_id="tenant-a", context={"amount": 500})
    assert analyst.template == "reconciliation.analyst_review" and analyst.priority is CommunicationPriority.NORMAL
    manager = engine.decide("reconciliation.exception_created", tenant_id="tenant-a", context={"amount": 5_000})
    assert manager.template == "reconciliation.manager_review"
    executive = engine.decide("reconciliation.exception_created", tenant_id="tenant-a", context={"amount": 500_000})
    assert executive.priority is CommunicationPriority.CRITICAL and executive.create_incident is True


def test_policy_quiet_hours_defers_normal_but_not_critical():
    quiet_config = {"quiet_hours_start": "22:00", "quiet_hours_end": "06:00", "quiet_hours_timezone": "UTC"}
    engine = NotificationPolicyEngine(now=datetime(2026, 9, 8, 23, 0, tzinfo=timezone.utc))

    normal = engine.decide("transaction.failed", tenant_id="tenant-a", tenant_config=quiet_config, context={})
    assert normal.quiet_hours_deferred is True and normal.delay_until is not None
    assert normal.delay_until.hour == 6

    critical = engine.decide(
        "fraud.confirmed", tenant_id="tenant-a", tenant_config=quiet_config, context={"risk_score": 95}
    )
    assert critical.quiet_hours_deferred is False and critical.delay_until is None


# --- cost engine -------------------------------------------------------------------


def test_segment_estimation_and_cost_build_are_accurate():
    assert estimate_segments("x" * 160) == 1
    assert estimate_segments("x" * 161) == 2
    assert estimate_segments("é" * 70) == 1
    assert estimate_segments("é" * 71) == 2
    cost = build_cost(CommunicationChannel.SMS, "x" * 340)
    assert cost["segments"] == 3 and cost["total_cost"] > 0 and cost["currency"] == "KES"


# --- anomaly detection -----------------------------------------------------------


def test_rolling_zscore_and_classification_detect_spikes():
    baseline = [100.0] * 20 + [104.0, 96.0]
    assert classify_anomaly(rolling_zscore(baseline, 420.0), sensitivity=3.0) == "spike"
    assert classify_anomaly(rolling_zscore(baseline, 100.0), sensitivity=3.0) is None
    assert classify_anomaly(rolling_zscore(baseline, 5.0), sensitivity=3.0) == "drop"


def test_otp_abuse_detection_flags_recipient_flood_and_ip_enumeration():
    db = session()
    now = datetime.now(timezone.utc)
    for index in range(7):
        db.add(
            CommunicationOtpChallenge(
                id=f"otp_{os.urandom(8).hex()}",
                tenant_id="tenant-a",
                recipient="+254700000001",
                purpose="login",
                code_hash="x" * 64,
                expires_at=now + timedelta(minutes=5),
                created_at=now - timedelta(minutes=1),
                consumed_at=now if index < 6 else None,
            )
        )
    for index in range(25):
        db.add(
            CommunicationOtpChallenge(
                id=f"otp_{os.urandom(8).hex()}",
                tenant_id="tenant-a",
                recipient=f"+254700000{index:05d}",
                purpose="login",
                code_hash="x" * 64,
                expires_at=now + timedelta(minutes=5),
                ip_address="203.0.113.9",
                created_at=now - timedelta(minutes=1),
            )
        )
    db.commit()
    findings = detect_otp_abuse(db, window_minutes=60, now=now)
    types = {finding["type"] for finding in findings}
    assert "otp_flood_same_recipient" in types
    assert "otp_enumeration_same_ip" in types


# --- OTP hardening -----------------------------------------------------------------


def test_otp_issue_verify_cooldown_and_attempt_limits():
    from communications.domain import _hash_otp

    db = session()
    now = datetime.now(timezone.utc)
    challenge, code = issue_otp(db, tenant_id="tenant-a", recipient="+254700000002", purpose="login", now=now)
    assert challenge.max_attempts == 5 and challenge.code_hash != code
    assert challenge.last_sent_at is not None
    assert 100000 <= int(code) <= 999999
    assert challenge.code_hash == _hash_otp(
        code,
        purpose="login",
        user_id="+254700000002",
        salt=challenge.id,
    )
    assert verify_otp(db, challenge, "000000", now=now) is False
    assert verify_otp(db, challenge, code, now=now) is True
    assert verify_otp(db, challenge, code, now=now) is False  # consumed
    try:
        issue_otp(db, tenant_id="tenant-a", recipient="+254700000002", purpose="login", now=now + timedelta(seconds=10))
    except OtpRateLimited as exc:
        assert exc.reason == "resend_cooldown"
    else:
        raise AssertionError("resend cooldown was not enforced")
    replacement, _replacement_code = issue_otp(
        db,
        tenant_id="tenant-a",
        recipient="+254700000002",
        purpose="login",
        now=now + timedelta(seconds=60),
    )
    assert replacement.id != challenge.id
    assert replacement.attempts == 0
    assert challenge.consumed_at is not None


def test_otp_wipes_the_hash_after_five_failed_attempts():
    db = session()
    now = datetime.now(timezone.utc)
    challenge, code = issue_otp(
        db,
        tenant_id="tenant-a",
        recipient="+254700000000",
        purpose="email_verification",
        now=now,
    )

    for _ in range(5):
        assert verify_otp(db, challenge, "000000", now=now) is False

    assert challenge.attempts == 5
    assert challenge.code_hash == ""
    assert challenge.consumed_at is not None
    assert verify_otp(db, challenge, code, now=now) is False


# --- rate governor + flags -----------------------------------------------------------


def test_rate_governor_enforces_bucket_and_backpressure():
    governor = RateGovernor(provider_rates={"africas_talking": 2}, queue_depth=0)
    assert governor.acquire("africas_talking") is True
    assert governor.acquire("africas_talking") is True
    assert governor.acquire("africas_talking") is False
    assert governor.wait_seconds("africas_talking") > 0
    deep = RateGovernor(queue_depth=10)
    assert deep.acquire("any", queue_depth=50) is False
    assert deep.acquire("any", queue_depth=5) is True


def test_feature_flags_default_and_env_override(monkeypatch):
    with pytest.raises(ValueError, match="unknown communication feature flag"):
        is_enabled("AFRICASTALKING_SMS")
    assert is_enabled("AFRICASTALKING_VOICE") is False
    monkeypatch.setenv("PESAGUARD_FLAG_AFRICASTALKING_VOICE", "true")
    assert is_enabled("AFRICASTALKING_VOICE") is True
    assert "PROVIDER_FAILOVER" in snapshot()


# --- webhook replay protection + inbox ---------------------------------------------


def _notification_with_provider_message(db, provider_message_id="AT-1"):
    notification = CommunicationNotification(
        id=f"notification_{os.urandom(8).hex()}",
        tenant_id="tenant-a",
        channel="sms",
        recipient="+254700000001",
        message="Payment received",
        priority="normal",
        status="submitted",
        idempotency_key=f"idemp-{os.urandom(4).hex()}",
        provider="africas_talking",
        provider_message_id=provider_message_id,
        created_at=datetime.now(timezone.utc) - timedelta(seconds=2),
        submitted_at=datetime.now(timezone.utc) - timedelta(seconds=1),
    )
    db.add(notification)
    db.flush()
    return notification


def _signed(body: bytes, secret="webhook-secret"):
    import hashlib
    import hmac

    return hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def test_webhook_replay_protection_rejects_stale_timestamps():
    db = session()
    stale = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
    body = f'{{"id": "event-old", "messageId": "AT-1", "status": "Delivered", "timestamp": "{stale}"}}'.encode()
    try:
        process_delivery_webhook(db, body, signature=_signed(body), secret="webhook-secret")
    except ValueError as exc:
        assert "too old" in str(exc)
    else:
        raise AssertionError("stale webhook timestamp was accepted")


def test_unknown_notification_webhook_is_stored_for_replay_not_rejected():
    db = session()
    body = b'{"id": "event-unknown", "messageId": "AT-UNKNOWN", "status": "Delivered"}'
    result = process_delivery_webhook(db, body, signature=_signed(body), secret="webhook-secret")
    assert result["status"] == "pending_review"
    stored = db.query(CommunicationWebhookEvent).filter_by(provider_event_id="event-unknown").one()
    assert stored.processing_status == "unprocessed" and stored.tenant_id is None
    replay = replay_webhook_event(db, stored.id)
    assert replay["status"] == "unresolved"


def test_webhook_processing_records_payload_hash_and_inbox_status():
    db = session()
    notification = _notification_with_provider_message(db, "AT-2")
    body = b'{"id": "event-2", "messageId": "AT-2", "status": "Delivered"}'
    result = process_delivery_webhook(db, body, signature=_signed(body), secret="webhook-secret")
    assert result["status"] == "processed"
    event = db.query(CommunicationWebhookEvent).filter_by(provider_event_id="event-2").one()
    assert event.processing_status == "processed" and len(event.payload_hash) == 64
    assert notification.status == "delivered" and notification.delivered_at is not None
    ignored = ignore_webhook_event(db, event.id)
    assert ignored["status"] == "ignored"


# --- worker error classification ------------------------------------------------------


def test_worker_classifies_errors_and_schedules_retry():
    from pesaguard_backend_pipeline.communications.application.notification_service import (
        NotificationService,
    )
    from pesaguard_backend_pipeline.communications.worker import process_outbox_once

    db = session()
    email_provider = StubProvider("email")
    email_provider.supported_channels = frozenset({CommunicationChannel.EMAIL})
    service = NotificationService(db, email_provider)
    notification = service.enqueue(
        NotificationRequest(
            tenant_id="tenant-a",
            recipient="worker@example.com",
            message="hello",
            idempotency_key="worker-classify-1",
            channel=CommunicationChannel.EMAIL,
            priority=CommunicationPriority.NORMAL,
        )
    )
    db.commit()

    class FailingProvider(StubProvider):
        def send(self, request):
            raise TransientCommunicationError("provider timed out", code="PROVIDER_TIMEOUT")

    process_outbox_once(
        db, provider_factory=lambda: FailingProvider("africas_talking"), worker_id="w1", publish_events=False
    )
    db.commit()
    from pesaguard_backend_pipeline.communications.models import CommunicationAttempt

    attempt = db.query(CommunicationAttempt).order_by(CommunicationAttempt.id.desc()).first()
    assert attempt.error_category == "TIMEOUT" and attempt.cost is not None
    entry = db.query(CommunicationOutboxEntry).filter_by(notification_id=notification.id).one()
    assert entry.status == "retrying"
    # Compare datetimes as offset-naive (SQLite strips tz info)
    assert entry.available_at.replace(tzinfo=timezone.utc) > utc_now()
    refreshed = db.query(CommunicationNotification).filter_by(id=notification.id).one()
    assert refreshed.status == "retrying" and refreshed.queued_at is not None
    db.close()


# --- persisted product models ----------------------------------------------------------


def test_saved_filters_and_quotas_persist_per_tenant():
    db = session()
    db.add(
        CommunicationSavedFilter(
            id="sf1", tenant_id="tenant-a", name="Failed SMS today", query={"status": "failed", "channel": "sms"}
        )
    )
    db.add(CommunicationTenantQuota(id="q1", tenant_id="tenant-a", scope="sms_daily", limit_value=10000))
    db.add(
        CommunicationSavedFilter(id="sf2", tenant_id="tenant-b", name="Failed SMS today", query={"status": "failed"})
    )
    db.commit()
    assert db.query(CommunicationSavedFilter).filter_by(tenant_id="tenant-a").count() == 1
    assert db.query(CommunicationSavedFilter).filter_by(name="Failed SMS today").count() == 2
    assert (
        db.query(CommunicationTenantQuota).filter_by(tenant_id="tenant-a", scope="sms_daily").one().limit_value == 10000
    )


def test_notification_event_worker_uses_policy_to_suppress_routine_sms():
    from pesaguard_backend_pipeline.communications.worker import (
        _enqueue_policy_sms_event,
    )

    db = session()
    provider = StubProvider("disabled")
    routine = {
        "event": "transaction.completed",
        "event_id": "routine-transaction-1",
        "tenant_id": "tenant-a",
        "recipient": "+254700000001",
        "tenant_config": {"notify_routine_transactions": True},
        "context": {"amount": 1500, "message": "Routine transaction"},
    }
    assert _enqueue_policy_sms_event(db, routine, lambda: provider) is False
    assert db.query(CommunicationNotification).count() == 0

    ingestion = {**routine, "event": "transaction.received", "event_id": "received-event-1"}
    assert _enqueue_policy_sms_event(db, ingestion, lambda: provider) is False
    assert db.query(CommunicationNotification).count() == 0

    high_value = {
        **routine,
        "event_id": "high-value-transaction-1",
        "context": {"amount": 250_000, "message": "High-value transaction"},
    }
    assert _enqueue_policy_sms_event(db, high_value, lambda: provider) is True
    notification = db.query(CommunicationNotification).one()
    assert notification.message == "High-value transaction"
    assert notification.priority == "high"
    assert notification.provider == "disabled"
    db.close()


def test_resend_delivery_events_update_email_outbox_and_never_regress(monkeypatch):
    from pesaguard_backend_pipeline.communications.webhooks import (
        process_resend_delivery_event,
    )

    db = session()
    notification = CommunicationNotification(
        id="email-notification-1",
        tenant_id="tenant-a",
        channel="email",
        recipient="member@example.com",
        message="Report ready",
        priority="normal",
        status="accepted",
        idempotency_key="email-idempotency-1",
        provider="resend",
        provider_message_id="re_email_1",
        metadata_json={},
    )
    db.add(notification)
    db.flush()

    delivered_payload = {"type": "email.delivered", "data": {"email_id": "re_email_1", "to": ["member@example.com"]}}
    delivered = process_resend_delivery_event(
        db,
        provider_event_id="svix-delivered-1",
        event_type="email.delivered",
        payload=delivered_payload,
        raw_body=b'{"type":"email.delivered"}',
    )
    assert delivered["status"] == "processed"
    assert notification.status == "delivered"
    assert notification.delivered_at is not None

    late_sent = process_resend_delivery_event(
        db,
        provider_event_id="svix-sent-late",
        event_type="email.sent",
        payload={"type": "email.sent", "data": {"email_id": "re_email_1"}},
        raw_body=b'{"type":"email.sent"}',
    )
    assert late_sent["status"] == "processed"
    assert notification.status == "delivered"

    duplicate = process_resend_delivery_event(
        db,
        provider_event_id="svix-delivered-1",
        event_type="email.delivered",
        payload=delivered_payload,
        raw_body=b'{"type":"email.delivered"}',
    )
    assert duplicate["status"] == "duplicate"

    complaint = process_resend_delivery_event(
        db,
        provider_event_id="svix-complaint-1",
        event_type="email.complained",
        payload={"type": "email.complained", "data": {"email_id": "re_email_1"}},
        raw_body=b'{"type":"email.complained"}',
    )
    assert complaint["status"] == "processed"
    assert notification.status == "complained"
    db.close()


def test_resend_delivery_confirmation_updates_workspace_activation_email():
    from pesaguard_backend_pipeline.communications.webhooks import process_resend_delivery_event

    db = session()
    notification = CommunicationNotification(
        id="workspace-activation-email-notification",
        tenant_id="tenant-activation",
        channel="email",
        recipient="owner@example.com",
        message="Your workspace is ready.",
        priority="high",
        status="accepted",
        idempotency_key="workspace-activated/owner-1/organization-1",
        provider="resend",
        provider_message_id="re_workspace_activation_1",
        template_id="email.catalog.organization_provisioned_successfully",
        metadata_json={"organization_id": "organization-1"},
    )
    db.add(notification)
    db.flush()

    delivered = process_resend_delivery_event(
        db,
        provider_event_id="svix-workspace-activation-delivered",
        event_type="email.delivered",
        payload={
            "type": "email.delivered",
            "data": {"email_id": "re_workspace_activation_1", "to": ["owner@example.com"]},
        },
        raw_body=b'{"type":"email.delivered","data":{"email_id":"re_workspace_activation_1"}}',
    )

    assert delivered["status"] == "processed"
    assert notification.status == "delivered"
    assert notification.delivered_at is not None
    report = db.query(CommunicationDeliveryReport).filter_by(
        notification_id=notification.id,
        provider_event_id="svix-workspace-activation-delivered",
    ).one()
    assert report.status == "delivered"
    assert report.raw_payload["data"]["email_id"] == "re_workspace_activation_1"
    db.close()


def test_resend_delivery_event_for_unknown_message_is_retained_for_replay():
    from pesaguard_backend_pipeline.communications.webhooks import (
        process_resend_delivery_event,
    )

    db = session()
    result = process_resend_delivery_event(
        db,
        provider_event_id="svix-unknown-1",
        event_type="email.delivered",
        payload={"type": "email.delivered", "data": {"email_id": "re_not_yet_persisted"}},
        raw_body=b'{"type":"email.delivered"}',
    )
    assert result["status"] == "pending_review"
    stored = db.query(CommunicationWebhookEvent).filter_by(provider="resend", provider_event_id="svix-unknown-1").one()
    assert stored.processing_status == "unprocessed"
    db.close()


def test_notification_worker_enqueues_policy_approved_resend_email(monkeypatch):
    import pesaguard_backend_pipeline.communications.worker as worker

    db = session()
    provider = StubProvider("resend")
    provider.supported_channels = frozenset({CommunicationChannel.EMAIL})
    monkeypatch.setattr(worker, "build_resend_email_provider", lambda: provider)
    event = {
        "event": "transaction.completed",
        "event_id": "high-value-email-1",
        "tenant_id": "tenant-a",
        "recipient_email": "finance@example.com",
        "context": {
            "amount": 250_000,
            "subject": "High-value transaction",
            "message": "A high-value transaction requires your attention.",
        },
    }
    assert worker._enqueue_policy_email_event(db, event) is True
    notification = db.query(CommunicationNotification).filter_by(channel="email").one()
    assert notification.provider == "resend"
    assert notification.recipient == "finance@example.com"
    assert notification.metadata_json["subject"] == "High-value transaction"
    assert notification.idempotency_key == "high-value-email-1:email:finance@example.com"
    db.close()


def test_workspace_activation_outbox_uses_the_centralized_email_template(monkeypatch):
    import importlib

    from communications.application.notification_service import NotificationService
    from communications.core.enums import (
        CommunicationChannel as OutboxCommunicationChannel,
        CommunicationPriority as OutboxCommunicationPriority,
    )
    from communications.core.interfaces import NotificationRequest as OutboxNotificationRequest
    from communications.providers.email import CentralizedTransactionalEmailProvider

    mailer = importlib.import_module("communications.mailer")
    worker = importlib.import_module("pesaguard.workers.notifications.worker")
    db = session()
    sent = []

    def accepted_email(**payload):
        sent.append(payload)
        return mailer.MailResult(
            ok=True,
            message_id="activation-email-accepted",
            provider="resend",
        )

    monkeypatch.setattr(mailer, "send_workspace_activated_email", accepted_email)
    notification = NotificationService(
        db,
        CentralizedTransactionalEmailProvider(),
    ).enqueue(
        OutboxNotificationRequest(
            tenant_id="tenant-activation",
            recipient="owner@example.com",
            message="Your PesaGuard workspace is active.",
            channel=OutboxCommunicationChannel.EMAIL,
            priority=OutboxCommunicationPriority.HIGH,
            template_id="onboarding.workspace_activated",
            idempotency_key="workspace-activated/owner-1/org-1",
            variables={
                "user_id": "owner-1",
                "event_id": "org-1",
                "workspace_name": "Example Workspace",
                "dashboard_url": "https://app.pesaguard.co.ke/dashboard",
            },
        )
    )
    db.commit()

    assert worker.process_outbox_once(db, publish_events=False) == 1
    db.refresh(notification)
    assert notification.status == "accepted"
    assert notification.provider == "resend"
    assert notification.provider_message_id == "activation-email-accepted"
    assert sent == [
        {
            "to": "owner@example.com",
            "user_id": "owner-1",
            "event_id": "org-1",
            "workspace_name": "Example Workspace",
            "dashboard_url": "https://app.pesaguard.co.ke/dashboard",
        }
    ]
    db.close()


def test_workspace_activation_email_explains_dashboard_setup_progress(monkeypatch):
    import importlib

    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    mailer = importlib.import_module("communications.mailer")
    sent = {}

    def capture_email(**payload):
        sent.update(payload)
        return mailer.MailResult(ok=True, message_id="activation-email", provider="resend")

    monkeypatch.setattr(mailer, "send_event_email", capture_email)
    mailer.send_workspace_activated_email(
        to="owner@example.com",
        user_id="owner-1",
        event_id="org-1",
        workspace_name="Example Workspace",
        dashboard_url="https://app.pesaguard.co.ke/dashboard",
    )

    assert sent["idempotency_key"] == "workspace-activated/owner-1/org-1"
    assert "Get set up checklist" in sent["text"]
    assert "do not block workspace access" in sent["text"]
    assert "https://app.pesaguard.co.ke/dashboard" in sent["text"]
    assert "Get set up" in sent["markup"]


def test_workspace_activation_email_is_skipped_for_unverified_owner(caplog):
    import importlib
    from types import SimpleNamespace

    onboarding_routes = importlib.import_module("pesaguard.modules.onboarding.workflow_routes")
    onboarding_routes._enqueue_workspace_activation_email(
        None,
        organization=SimpleNamespace(
            id="org-1",
            tenant_id="tenant-activation",
            name="Example Workspace",
        ),
        owner=SimpleNamespace(
            id="owner-1",
            email="owner@example.com",
            attributes={"email_verified": False},
        ),
    )

    assert "reason=email_not_verified" in caplog.text
    assert "owner@example.com" not in caplog.text


def test_catalog_email_event_queues_only_verified_same_tenant_users():
    from pesaguard_backend_pipeline.communications.events import build_notification_event
    from pesaguard_backend_pipeline.communications.models import CommunicationOutboxEntry
    from pesaguard_backend_pipeline.models import UserIdentity
    from pesaguard.workers.notifications import worker

    db = session()
    db.add(
        UserIdentity(
            user_id="user-a",
            tenant_id="tenant-a",
            external_id="external-a",
            email="Owner@Example.com",
            display_name="Owner Example",
            email_verified=True,
            status="ACTIVE",
        )
    )
    db.flush()
    details, template_variables = _catalog_event_inputs("report_generation_completed")
    event = build_notification_event(
        "email.catalog",
        tenant_id="tenant-a",
        recipient="user-a",
        context={
            "template_key": "report_generation_completed",
            "event_details": details,
            "template_variables": template_variables,
        },
        event_id="report-ready-1",
        delivery_channel="email",
    )

    assert worker._enqueue_policy_email_event(db, event) is True
    notification = db.query(CommunicationNotification).filter_by(channel="email").one()
    outbox = db.query(CommunicationOutboxEntry).filter_by(notification_id=notification.id).one()
    assert notification.recipient == "owner@example.com"
    assert notification.status == "queued"
    assert notification.template_id == "email.catalog.report_generation_completed"
    assert notification.metadata_json["purpose"] == "SYSTEM_ALERT"
    from communications.email_catalog_spec import SPEC_VERSION

    assert notification.metadata_json["template_version"] == SPEC_VERSION
    assert "Hello Owner Example" in notification.metadata_json["text"]
    assert outbox.status == "pending"
    assert "report-ready-1" in notification.metadata_json["text"]
    assert db.query(CommunicationNotification).count() == 1

    assert worker._enqueue_policy_email_event(db, event) is True
    assert db.query(CommunicationNotification).count() == 1

    cross_tenant = {**event, "tenant_id": "tenant-b"}
    with pytest.raises(ValueError, match="verified user in this tenant"):
        worker._enqueue_policy_email_event(db, cross_tenant)
    db.close()


def test_catalog_digest_requires_explicit_email_preference():
    from pesaguard_backend_pipeline.communications.email_catalog import queue_catalog_email
    from pesaguard_backend_pipeline.communications.models import CommunicationPreference
    from pesaguard_backend_pipeline.models import UserIdentity

    db = session()
    db.add(
        UserIdentity(
            user_id="user-digest",
            tenant_id="tenant-digest",
            external_id="external-digest",
            email="finance@example.com",
            display_name="Finance Example",
            email_verified=True,
            status="ACTIVE",
        )
    )
    db.flush()
    details, template_variables = _catalog_event_inputs("daily_reconciliation_summary")

    assert (
        queue_catalog_email(
            db,
            key="daily_reconciliation_summary",
            tenant_id="tenant-digest",
            recipient_user_id="user-digest",
            event_id="digest-1",
            details=details,
            template_variables=template_variables,
        )
        is None
    )

    db.add(
        CommunicationPreference(
            id="preference-digest",
            tenant_id="tenant-digest",
            recipient="finance@example.com",
            channels=["push"],
        )
    )
    db.flush()
    assert (
        queue_catalog_email(
            db,
            key="daily_reconciliation_summary",
            tenant_id="tenant-digest",
            recipient_user_id="user-digest",
            event_id="digest-1",
            details=details,
            template_variables=template_variables,
        )
        is None
    )

    preference = db.query(CommunicationPreference).filter_by(id="preference-digest").one()
    preference.channels = ["email"]
    db.flush()
    notification = queue_catalog_email(
        db,
        key="daily_reconciliation_summary",
        tenant_id="tenant-digest",
        recipient_user_id="user-digest",
        event_id="digest-1",
        details=details,
        template_variables=template_variables,
    )
    assert notification is not None
    assert notification.template_id == "email.catalog.daily_reconciliation_summary"
    db.close()


def test_catalog_workspace_activation_queues_verified_account_once_with_catalog_content():
    from pesaguard_backend_pipeline.communications.email_catalog import queue_catalog_email_for_account
    from pesaguard_backend_pipeline.communications.models import CommunicationOutboxEntry
    from pesaguard_backend_pipeline.models import UserAccount

    db = session()
    account = UserAccount(
        id="workspace-owner",
        tenant_id="tenant-workspace",
        username="Workspace Owner",
        email="OWNER@EXAMPLE.COM",
        status="active",
        attributes={"email_verified": True},
    )
    db.add(account)
    db.flush()
    details, template_variables = _catalog_event_inputs("organization_provisioned_successfully")
    first = queue_catalog_email_for_account(
        db,
        key="organization_provisioned_successfully",
        tenant_id="tenant-workspace",
        account=account,
        event_id="organization-workspace",
        details=details,
        template_variables=template_variables,
        event_timestamp="2026-10-18T12:00:00+00:00",
    )
    replay = queue_catalog_email_for_account(
        db,
        key="organization_provisioned_successfully",
        tenant_id="tenant-workspace",
        account=account,
        event_id="organization-workspace",
        details=details,
        template_variables=template_variables,
        event_timestamp="2026-10-18T12:00:00+00:00",
    )

    assert first is not None
    assert replay.id == first.id
    assert first.recipient == "owner@example.com"
    assert first.template_id == "email.catalog.organization_provisioned_successfully"
    assert first.metadata_json["event_reference"] == "organization-workspace"
    assert 'data-pesaguard-email-design="PG-E26"' in first.metadata_json["html"]
    assert 'data-pesaguard-email-template="organization_provisioned_successfully"' in first.metadata_json["html"]
    assert 'data-pesaguard-email-layout="workspace_activation"' in first.metadata_json["html"]
    assert (
        "your organization is active and its owner membership is in place"
        in first.metadata_json["text"].lower()
    )
    assert (
        db.query(CommunicationNotification)
        .filter_by(
            tenant_id="tenant-workspace",
            template_id="email.catalog.organization_provisioned_successfully",
        )
        .count()
        == 1
    )
    assert (
        db.query(CommunicationOutboxEntry)
        .filter_by(
            tenant_id="tenant-workspace",
            notification_id=first.id,
        )
        .count()
        == 1
    )

    with pytest.raises(ValueError, match="verified user in this tenant"):
        queue_catalog_email_for_account(
            db,
            key="organization_provisioned_successfully",
            tenant_id="different-tenant",
            account=account,
            event_id="organization-workspace",
            details=details,
            template_variables=template_variables,
            event_timestamp="2026-10-18T12:00:00+00:00",
        )
    db.close()


def test_catalog_email_is_delivered_only_by_the_outbox_worker(monkeypatch):
    from importlib import import_module

    from pesaguard_backend_pipeline.communications.events import build_notification_event
    from pesaguard_backend_pipeline.models import UserIdentity
    from pesaguard.workers.notifications import worker

    db = session()
    db.add(
        UserIdentity(
            user_id="user-report",
            tenant_id="tenant-report",
            external_id="external-report",
            email="reports@example.com",
            display_name="Reports Example",
            email_verified=True,
            status="ACTIVE",
        )
    )
    db.flush()
    details, template_variables = _catalog_event_inputs("report_generation_completed")
    event = build_notification_event(
        "email.catalog",
        tenant_id="tenant-report",
        recipient="user-report",
        context={
            "template_key": "report_generation_completed",
            "event_details": details,
            "template_variables": template_variables,
        },
        event_id="report-ready-outbox-1",
        delivery_channel="email",
    )
    assert worker._enqueue_policy_email_event(db, event) is True
    notification = db.query(CommunicationNotification).filter_by(channel="email").one()
    sent_requests = []

    class AcceptedEmailProvider:
        name = "resend"

        def send(self, request):
            sent_requests.append(request)
            return ProviderMessage("resend", "resend-message-1", "accepted")

    provider = AcceptedEmailProvider()
    email_provider_module = import_module("communications.providers.email")
    monkeypatch.setattr(
        email_provider_module,
        "CentralizedTransactionalEmailProvider",
        lambda: provider,
    )

    assert sent_requests == []
    assert worker.process_outbox_once(db, publish_events=False) == 1
    db.refresh(notification)
    assert notification.status == "accepted"
    assert notification.provider_message_id == "resend-message-1"
    assert len(sent_requests) == 1
    assert sent_requests[0].idempotency_key == notification.idempotency_key
    assert sent_requests[0].variables["subject"] == "Your PesaGuard report is ready"
    assert 'data-pesaguard-email-design="PG-E61"' in sent_requests[0].variables["html"]
    assert 'data-pesaguard-email-template="report_generation_completed"' in sent_requests[0].variables["html"]
    assert 'data-pesaguard-email-layout="report_ready"' in sent_requests[0].variables["html"]
    db.close()


def test_all_send_enabled_catalog_emails_flow_through_the_central_outbox(monkeypatch):
    from importlib import import_module
    from types import SimpleNamespace

    from flask import Flask
    from communications.product_routes import create_product_blueprint
    from pesaguard_backend_pipeline.communications.email_catalog import EMAIL_CATALOG
    from pesaguard_backend_pipeline.communications.models import CommunicationPreference
    from pesaguard_backend_pipeline.models import UserIdentity
    from pesaguard.workers.notifications import worker

    engine = create_engine("sqlite://")
    import pesaguard_backend_pipeline.communications.models  # noqa: F401
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    db = factory()
    tenant_id = "tenant-catalog-outbox"
    user_id = "catalog-outbox-user"
    recipient = "catalog@example.test"
    db.add(UserIdentity(
        user_id=user_id,
        tenant_id=tenant_id,
        external_id=user_id,
        email=recipient,
        display_name="Catalog Test User",
        email_verified=True,
        status="ACTIVE",
    ))
    db.add(CommunicationPreference(
        id="catalog-email-preference",
        tenant_id=tenant_id,
        recipient=recipient,
        channels=["email"],
    ))
    db.commit()
    db.close()

    keys = [
        key for key, template in EMAIL_CATALOG.items()
        if not template.secure_existing_flow and template.feature_gate is None
    ]
    assert keys

    user = SimpleNamespace(
        user_id=user_id,
        username="Catalog Test User",
        tenant_id=tenant_id,
        principal_type="user",
    )

    def require_auth(_permission):
        return lambda handler: handler

    app = Flask(__name__)
    app.register_blueprint(
        create_product_blueprint(factory, require_auth, lambda: user)
    )
    client = app.test_client()
    for key in keys:
        response = client.post(
            "/api/v1/communications/email-studio/test-send",
            json={"key": key},
            headers={"Idempotency-Key": f"email-studio-test-{key}"},
        )
        assert response.status_code == 202, (key, response.get_json())

    email_provider_module = import_module("communications.providers.email")
    provider_class = email_provider_module.CentralizedTransactionalEmailProvider
    submitted = []

    def accept_email(**kwargs):
        submitted.append(kwargs)
        return SimpleNamespace(
            ok=True,
            message_id=f"catalog-message-{len(submitted)}",
            provider="resend",
            fallback_used=False,
        )

    monkeypatch.setattr(
        email_provider_module,
        "CentralizedTransactionalEmailProvider",
        lambda: provider_class(send_email=accept_email),
    )

    db = factory()
    assert worker.process_outbox_once(
        db,
        limit=len(keys),
        publish_events=False,
    ) == len(keys)
    assert len(submitted) == len(keys)
    assert {message["to"] for message in submitted} == {recipient}
    assert all(
        message["subject"]
        and message["text"]
        and message["markup"]
        and message["idempotency_key"]
        for message in submitted
    )
    assert db.query(CommunicationNotification).filter_by(
        tenant_id=tenant_id,
        status="accepted",
    ).count() == len(keys)
    db.close()


def test_terminal_sms_failure_queues_resend_email_fallback(monkeypatch):
    import pesaguard_backend_pipeline.communications.worker as worker
    from pesaguard_backend_pipeline.communications.application.notification_service import (
        NotificationService,
    )

    db = session()
    email_provider = StubProvider("resend")
    email_provider.supported_channels = frozenset({CommunicationChannel.EMAIL})
    monkeypatch.setattr(worker, "build_resend_email_provider", lambda: email_provider)

    sms_notification = NotificationService(db, StubProvider("africas_talking")).enqueue(
        NotificationRequest(
            tenant_id="tenant-a",
            recipient="+254700000001",
            message="Transaction failed.",
            channel=CommunicationChannel.SMS,
            priority=CommunicationPriority.HIGH,
            idempotency_key="failed-sms-with-email-fallback",
            template_id="transaction.failure_notice",
            variables={
                "policy_fallback_channels": ["email"],
                "fallback_email_recipient": "finance@example.com",
                "fallback_email_subject": "Transaction failure",
                "fallback_email_message": "A transaction failed and requires your review.",
            },
        )
    )
    db.commit()

    class PermanentSmsFailure(StubProvider):
        def send(self, request):
            raise PermanentCommunicationError("SMS recipient rejected", code="INVALID_RECIPIENT")

    worker.process_outbox_once(
        db,
        provider_factory=lambda: PermanentSmsFailure("africas_talking"),
        worker_id="email-fallback-test",
        publish_events=False,
    )
    db.commit()
    fallback = db.query(CommunicationNotification).filter_by(channel="email").one()
    assert fallback.provider == "resend"
    assert fallback.recipient == "finance@example.com"
    assert fallback.status == "queued"
    assert fallback.idempotency_key == f"{sms_notification.id}:fallback:email"
    db.close()


def test_unmatched_resend_webhook_can_be_replayed_after_notification_is_persisted():
    from pesaguard_backend_pipeline.communications.webhooks import (
        process_resend_delivery_event,
    )

    db = session()
    payload = {"type": "email.delivered", "data": {"email_id": "re_email_late"}}
    result = process_resend_delivery_event(
        db,
        provider_event_id="svix-late-1",
        event_type="email.delivered",
        payload=payload,
        raw_body=b'{"type":"email.delivered"}',
    )
    assert result["status"] == "pending_review"
    event = db.query(CommunicationWebhookEvent).filter_by(provider="resend", provider_event_id="svix-late-1").one()
    notification = CommunicationNotification(
        id="email-late-notification",
        tenant_id="tenant-a",
        channel="email",
        recipient="member@example.com",
        message="Report ready",
        priority="normal",
        status="accepted",
        idempotency_key="email-late-1",
        provider="resend",
        provider_message_id="re_email_late",
        metadata_json={},
    )
    db.add(notification)
    db.flush()

    replay = replay_webhook_event(db, event.id, provider="resend")
    assert replay["status"] == "processed"
    assert notification.status == "delivered"
    assert event.processing_status == "processed"
    db.close()


def test_resend_publication_waits_for_commit_and_does_not_survive_rollback(monkeypatch):
    from pesaguard_backend_pipeline.communications import webhooks

    published = []
    monkeypatch.setattr(webhooks, "_publish_status_event", lambda *args: published.append(args[2]))
    db = session()
    db.add(CommunicationNotification(
        id="receipt", tenant_id="tenant-a", channel="email", recipient="example@example.org",
        message="Report", priority="normal", status="accepted", idempotency_key="test-commit",
        provider="resend", provider_message_id="re_local", metadata_json={},
    ))
    db.commit()

    def receive():
        webhooks.process_resend_delivery_event(
            db, provider_event_id="msg_commit", event_type="email.delivered",
            payload={"type": "email.delivered", "data": {"email_id": "re_local"}}, raw_body=b"fixture",
        )

    receive()
    assert published == []
    db.rollback()
    db.commit()
    assert published == []
    receive()
    db.commit()
    receive()
    db.commit()
    assert published == ["re_local"]
    db.close()
