"""Tenant-scoped notification preferences, rate limits and durable digests."""
from __future__ import annotations
import uuid
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from typing import Any
from zoneinfo import ZoneInfo
from sqlalchemy import CheckConstraint, Column, DateTime, ForeignKey, Index, Integer, JSON, Numeric, String, Text, UniqueConstraint, func, or_, text
from sqlalchemy.orm import Session
from pesaguard_backend_pipeline.models import Base

def utc_now():
    return datetime.now(timezone.utc)

class TenantNotificationSettings(Base):
    __tablename__ = "tenant_notification_settings"
    __table_args__ = (UniqueConstraint("tenant_id", name="uq_tenant_notification_settings_tenant"), CheckConstraint("digest_frequency IN ('realtime','hourly','daily','weekly')", name="ck_notification_digest_frequency"), CheckConstraint("email_hourly_limit >= 0 AND sms_hourly_limit >= 0 AND webhook_hourly_limit >= 0", name="ck_notification_channel_limits"), CheckConstraint("high_value_threshold >= 0", name="ck_notification_threshold_nonnegative"))
    id = Column(String(64), primary_key=True, default=lambda: "tns_" + uuid.uuid4().hex)
    tenant_id = Column(String(128), nullable=False)
    digest_frequency = Column(String(16), nullable=False, default="daily", server_default=text("'daily'"))
    timezone = Column(String(64), nullable=False, default="Africa/Nairobi", server_default=text("'Africa/Nairobi'"))
    high_value_threshold = Column(Numeric(20, 4), nullable=False, default=Decimal("100000.00"), server_default="100000.00")
    currency = Column(String(3), nullable=False, default="KES", server_default=text("'KES'"))
    channels_enabled = Column(JSON, nullable=False, default=lambda: {"in_app": True, "email": True, "sms": True, "webhook": False}, server_default=text("""'{"in_app":true,"email":true,"sms":true,"webhook":false}'"""))
    recipient_user_ids = Column(JSON, nullable=False, default=list, server_default=text("'[]'"))
    email_hourly_limit = Column(Integer, nullable=False, default=12, server_default="12")
    sms_hourly_limit = Column(Integer, nullable=False, default=30, server_default="30")
    webhook_hourly_limit = Column(Integer, nullable=False, default=120, server_default="120")
    quiet_hours_start = Column(String(5), nullable=True)
    quiet_hours_end = Column(String(5), nullable=True)
    enabled = Column(Integer, nullable=False, default=1, server_default="1")
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utc_now, server_default=func.now())
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now, server_default=func.now())

class NotificationDigest(Base):
    __tablename__ = "notification_digests"
    __table_args__ = (UniqueConstraint("tenant_id", "recipient", "frequency", "window_start", "currency", name="uq_notification_digest_window_currency"), CheckConstraint("status IN ('collecting','ready','queued','sent','failed')", name="ck_notification_digest_status"), Index("ix_notification_digest_due", "status", "window_end"), Index("ix_notification_digest_retry_due", "status", "next_attempt_at", "window_end"))
    id = Column(String(64), primary_key=True, default=lambda: "dig_" + uuid.uuid4().hex)
    tenant_id = Column(String(128), nullable=False)
    recipient = Column(String(255), nullable=False)
    frequency = Column(String(16), nullable=False)
    currency = Column(String(3), nullable=False, default="KES", server_default=text("'KES'"))
    window_start = Column(DateTime(timezone=True), nullable=False)
    window_end = Column(DateTime(timezone=True), nullable=False)
    status = Column(String(16), nullable=False, default="collecting", server_default=text("'collecting'"))
    event_count = Column(Integer, nullable=False, default=0, server_default="0")
    successful_count = Column(Integer, nullable=False, default=0, server_default="0")
    failed_count = Column(Integer, nullable=False, default=0, server_default="0")
    total_amount = Column(Numeric(24, 4), nullable=False, default=Decimal("0"), server_default="0")
    highest_amount = Column(Numeric(20, 4), nullable=True)
    highest_event_id = Column(String(128), nullable=True)
    notification_id = Column(String(64), ForeignKey("communication_notifications.id"), nullable=True)
    failure_reason = Column(Text, nullable=True)
    attempt_count = Column(Integer, nullable=False, default=0, server_default="0")
    next_attempt_at = Column(DateTime(timezone=True), nullable=True)
    queued_at = Column(DateTime(timezone=True), nullable=True)
    sent_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now, server_default=func.now())
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utc_now, server_default=func.now())

class NotificationDigestItem(Base):
    __tablename__ = "notification_digest_items"
    __table_args__ = (UniqueConstraint("tenant_id", "event_id", "recipient", name="uq_notification_digest_event_recipient"), Index("ix_notification_digest_items_digest", "digest_id", "created_at"))
    id = Column(String(64), primary_key=True, default=lambda: "dgi_" + uuid.uuid4().hex)
    digest_id = Column(String(64), ForeignKey("notification_digests.id", ondelete="CASCADE"), nullable=False)
    tenant_id = Column(String(128), nullable=False)
    event_id = Column(String(128), nullable=False)
    recipient = Column(String(255), nullable=False)
    amount = Column(Numeric(20, 4), nullable=False, default=Decimal("0"), server_default="0")
    currency = Column(String(3), nullable=False)
    outcome = Column(String(24), nullable=False)
    event_type = Column(String(96), nullable=False)
    occurred_at = Column(DateTime(timezone=True), nullable=False)
    payload = Column(JSON, nullable=False, default=dict, server_default=text("'{}'"))
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now, server_default=func.now())

class NotificationEventDeadLetter(Base):
    """Durable quarantine for malformed notification Kafka events."""
    __tablename__ = "notification_event_dead_letters"
    __table_args__ = (
        UniqueConstraint("source_topic", "source_partition", "source_offset", name="uq_notification_event_dead_letter_source"),
        Index("ix_notification_event_dead_letters_status", "status", "created_at"),
        CheckConstraint("status IN ('open','replayed','discarded')", name="ck_notification_event_dead_letter_status"),
    )
    id = Column(String(64), primary_key=True, default=lambda: "nedl_" + uuid.uuid4().hex)
    tenant_id = Column(String(128), nullable=True)
    source_topic = Column(String(249), nullable=False)
    source_partition = Column(Integer, nullable=False)
    source_offset = Column(Integer, nullable=False)
    event_id = Column(String(128), nullable=True)
    error_code = Column(String(64), nullable=False)
    error_detail = Column(Text, nullable=False)
    payload = Column(JSON, nullable=False, default=dict, server_default=text("'{}'"))
    status = Column(String(16), nullable=False, default="open", server_default=text("'open'"))
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now, server_default=func.now())
    resolved_at = Column(DateTime(timezone=True), nullable=True)


def get_or_create_settings(session: Session, tenant_id: str):
    if not tenant_id: raise ValueError("tenant_id is required")
    row = session.query(TenantNotificationSettings).filter_by(tenant_id=tenant_id).with_for_update().one_or_none()
    if row is None:
        row = TenantNotificationSettings(tenant_id=tenant_id); session.add(row); session.flush()
    return row

def validate_settings_patch(payload: dict[str, Any]) -> dict[str, Any]:
    allowed = {"digest_frequency", "timezone", "high_value_threshold", "currency", "channels_enabled", "email_hourly_limit", "sms_hourly_limit", "webhook_hourly_limit", "quiet_hours_start", "quiet_hours_end", "enabled", "recipient_user_ids"}
    if not isinstance(payload, dict) or set(payload) - allowed: raise ValueError("unsupported notification settings fields")
    result = dict(payload)
    if "digest_frequency" in result and result["digest_frequency"] not in {"realtime", "hourly", "daily", "weekly"}: raise ValueError("invalid digest_frequency")
    if "timezone" in result: ZoneInfo(str(result["timezone"]))
    if "high_value_threshold" in result:
        try: amount = Decimal(str(result["high_value_threshold"]))
        except (InvalidOperation, TypeError): raise ValueError("high_value_threshold must be decimal")
        if not amount.is_finite() or amount < 0 or amount > Decimal("9999999999999999.9999"): raise ValueError("high_value_threshold is outside supported range")
        result["high_value_threshold"] = amount
    if "currency" in result:
        if not isinstance(result["currency"], str) or len(result["currency"]) != 3 or not result["currency"].isalpha():
            raise ValueError("currency must be a three-letter ISO code")
        result["currency"] = result["currency"].upper()
    for key in ("email_hourly_limit", "sms_hourly_limit", "webhook_hourly_limit"):
        if key in result and (isinstance(result[key], bool) or not isinstance(result[key], int) or not 0 <= result[key] <= 10000): raise ValueError(key + " must be between 0 and 10000")
    for key in ("quiet_hours_start", "quiet_hours_end"):
        if key in result and result[key] is not None:
            value = str(result[key])
            if len(value) != 5 or value[2] != ":" or not value[:2].isdigit() or not value[3:].isdigit() or int(value[:2]) > 23 or int(value[3:]) > 59: raise ValueError(key + " must use HH:MM")
            result[key] = value
    if ("quiet_hours_start" in result) != ("quiet_hours_end" in result): raise ValueError("quiet hours start and end must be updated together")
    if result.get("quiet_hours_start") and result.get("quiet_hours_start") == result.get("quiet_hours_end"):
        raise ValueError("quiet hours start and end must be different")
    if "recipient_user_ids" in result:
        recipients = result["recipient_user_ids"]
        if not isinstance(recipients, list) or len(recipients) > 100:
            raise ValueError("recipient_user_ids must be a list containing at most 100 user IDs")
        normalized = []
        for user_id in recipients:
            if not isinstance(user_id, str) or not user_id.strip() or len(user_id.strip()) > 128:
                raise ValueError("recipient_user_ids must contain non-empty user IDs of at most 128 characters")
            value = user_id.strip()
            if value in normalized:
                raise ValueError("recipient_user_ids must not contain duplicates")
            normalized.append(value)
        result["recipient_user_ids"] = normalized
    if "channels_enabled" in result:
        channels = result["channels_enabled"]
        if not isinstance(channels, dict) or set(channels) - {"in_app", "email", "sms", "webhook"} or any(not isinstance(v, bool) for v in channels.values()): raise ValueError("channels_enabled must contain boolean channel flags")
        result["channels_enabled"] = {**{"in_app": True, "email": True, "sms": True, "webhook": False}, **channels}
    if "enabled" in result and not isinstance(result["enabled"], bool): raise ValueError("enabled must be boolean")
    return result

def _bounds(now: datetime, frequency: str, tz_name: str):
    local = now.astimezone(ZoneInfo(tz_name))
    if frequency == "hourly": start = local.replace(minute=0, second=0, microsecond=0); end = start + timedelta(hours=1)
    elif frequency == "daily": start = local.replace(hour=0, minute=0, second=0, microsecond=0); end = start + timedelta(days=1)
    elif frequency == "weekly": start = (local - timedelta(days=local.weekday())).replace(hour=0, minute=0, second=0, microsecond=0); end = start + timedelta(days=7)
    else: raise ValueError("realtime frequency has no digest window")
    return start.astimezone(timezone.utc), end.astimezone(timezone.utc)

def record_digest_event(session: Session, *, tenant_id: str, recipient: str, event_id: str, event_type: str, amount, currency: str, outcome: str, payload=None, occurred_at=None):
    """Persist immutable digest membership; replayed events cannot double count."""
    if not tenant_id or not recipient or not event_id:
        raise ValueError("tenant_id, recipient and stable event_id are required")
    # PostgreSQL advisory locks serialize duplicate deliveries and concurrent
    # first inserts for the same tenant/recipient/window without process-local locks.
    bind = session.get_bind()
    if bind.dialect.name == "postgresql":
        event_lock = f"digest-event:{tenant_id}:{recipient}:{event_id}"
        session.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:lock_key, 0))"), {"lock_key": event_lock})
    existing = session.query(NotificationDigestItem).filter_by(
        tenant_id=tenant_id, event_id=event_id, recipient=recipient,
    ).one_or_none()
    if existing is not None:
        return session.query(NotificationDigest).filter_by(
            id=existing.digest_id, tenant_id=tenant_id,
        ).one_or_none()
    normalized_currency = str(currency or "").upper()
    if len(normalized_currency) != 3 or not normalized_currency.isalpha():
        raise ValueError("currency must be a three-letter ISO code")
    value = Decimal(str(amount))
    if not value.is_finite() or value < 0:
        raise ValueError("amount must be a non-negative decimal")
    if value > Decimal("9999999999999999.9999") or value != value.quantize(Decimal("0.0001")):
        raise ValueError("amount exceeds the supported precision for a transaction digest")
    settings = get_or_create_settings(session, tenant_id)
    if not settings.enabled or settings.digest_frequency == "realtime" or not settings.channels_enabled.get("email", True):
        return None
    occurred_at = occurred_at or utc_now()
    start, end = _bounds(occurred_at, settings.digest_frequency, settings.timezone)
    window_lock = f"digest-window:{tenant_id}:{recipient}:{settings.digest_frequency}:{start.isoformat()}:{normalized_currency}"
    if bind.dialect.name == "postgresql":
        session.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:lock_key, 0))"), {"lock_key": window_lock})
    digest = session.query(NotificationDigest).filter_by(
        tenant_id=tenant_id, recipient=recipient, frequency=settings.digest_frequency,
        window_start=start, currency=normalized_currency,
    ).with_for_update().one_or_none()
    if digest is None:
        digest = NotificationDigest(
            tenant_id=tenant_id, recipient=recipient, frequency=settings.digest_frequency,
            currency=normalized_currency, window_start=start, window_end=end,
        )
        session.add(digest)
        session.flush()
    if digest.currency != normalized_currency:
        raise ValueError("one digest cannot combine currencies")
    if digest.status not in {"collecting", "ready"}:
        raise ValueError("digest window is already queued")
    session.add(NotificationDigestItem(
        digest_id=digest.id, tenant_id=tenant_id, event_id=event_id, recipient=recipient,
        amount=value, currency=normalized_currency, outcome=str(outcome)[:24],
        event_type=str(event_type)[:96], occurred_at=occurred_at,
        payload=payload if isinstance(payload, dict) else {},
    ))
    digest.event_count += 1
    next_total = Decimal(str(digest.total_amount or 0)) + value
    if next_total > Decimal("99999999999999999999.9999"):
        raise ValueError("digest total exceeds supported monetary precision")
    digest.total_amount = next_total
    if str(outcome).lower() in {"failed", "rejected", "error", "mismatch"}:
        digest.failed_count += 1
    elif str(outcome).lower() in {"success", "successful", "completed", "delivered"}:
        digest.successful_count += 1
    if digest.highest_amount is None or value > Decimal(str(digest.highest_amount)):
        digest.highest_amount, digest.highest_event_id = value, event_id
    digest.updated_at = utc_now()
    session.flush()
    return digest

def build_digest_message(session: Session, digest: NotificationDigest):
    items = session.query(NotificationDigestItem).filter_by(tenant_id=digest.tenant_id, digest_id=digest.id).order_by(NotificationDigestItem.occurred_at.asc()).all()
    if not items: raise ValueError("empty digest cannot be dispatched")
    subject = "PesaGuard " + digest.frequency + " transaction summary"
    reported_count = sum(1 for item in items if item.event_type == "transaction.received")
    lines = [
        "Transaction summary for " + digest.tenant_id,
        "Period: " + digest.window_start.isoformat() + " to " + digest.window_end.isoformat(),
        "Transaction events: " + str(digest.event_count),
        "Provider-reported transactions: " + str(reported_count),
        "Confirmed completed: " + str(digest.successful_count),
        "Failed or exception events: " + str(digest.failed_count),
        "Total volume: " + digest.currency + " " + format(Decimal(str(digest.total_amount)), ".2f"),
    ]
    if digest.highest_amount is not None: lines.append("Highest transaction: " + digest.currency + " " + format(Decimal(str(digest.highest_amount)), ".2f"))
    lines.append("Open PesaGuard to review the full transaction ledger.")
    return subject, "\n".join(lines)

def queue_due_digests(session: Session, *, provider_factory, now=None, limit=100):
    """Queue closed digest windows through the existing durable communications outbox."""
    from pesaguard_backend_pipeline.communications.application.notification_service import NotificationService
    from pesaguard_backend_pipeline.communications.core.enums import CommunicationChannel, CommunicationPriority
    from pesaguard_backend_pipeline.communications.core.interfaces import NotificationRequest
    now = now or utc_now()
    rows = session.query(NotificationDigest).filter(
        NotificationDigest.status.in_(("collecting", "ready")),
        NotificationDigest.window_end <= now,
        or_(NotificationDigest.next_attempt_at.is_(None), NotificationDigest.next_attempt_at <= now),
    ).order_by(NotificationDigest.window_end.asc()).with_for_update(skip_locked=True).limit(limit).all()
    queued = 0
    for digest in rows:
        try:
            subject, message = build_digest_message(session, digest)
            digest.attempt_count += 1
            notification = NotificationService(session, provider_factory()).enqueue(NotificationRequest(tenant_id=digest.tenant_id, recipient=digest.recipient, message=message, channel=CommunicationChannel.EMAIL, priority=CommunicationPriority.BULK, template_id="transaction.digest", idempotency_key="digest:" + digest.id + ":email", variables={"purpose": "transactional", "subject": subject, "digest_id": digest.id}, correlation_id=digest.id))
            digest.notification_id, digest.status, digest.queued_at = notification.id, "queued", now
            digest.next_attempt_at = None
            digest.failure_reason = None
            digest.updated_at = now
            queued += 1
        except Exception as exc:
            # Provider/configuration failures leave the closed digest retryable with bounded backoff.
            delay = min(3600, 30 * (2 ** min(max(digest.attempt_count - 1, 0), 7)))
            digest.status = "ready"
            digest.failure_reason = type(exc).__name__
            digest.next_attempt_at = now + timedelta(seconds=delay)
            digest.updated_at = now
    session.flush()
    return queued

class RedisTenantRateLimiter:
    """Atomic tenant/channel fixed-window quota; no process-local counters."""
    SCRIPT = "local n=redis.call('INCR',KEYS[1]); if n==1 then redis.call('EXPIRE',KEYS[1],ARGV[1]) end; return {n,redis.call('TTL',KEYS[1])}"
    def __init__(self, redis_client): self.redis = redis_client
    def acquire(self, *, tenant_id: str, channel: str, limit: int, priority="normal", window_seconds=3600):
        if priority == "critical":
            return {"allowed": True, "reason": "critical_priority_override", "remaining": 0}
        if limit <= 0:
            return {"allowed": priority == "critical", "reason": "critical_limit_override" if priority == "critical" else "tenant_limit_disabled", "remaining": 0}
        timestamp = int(utc_now().timestamp())
        bucket = timestamp // window_seconds
        expires_in = max(1, window_seconds - (timestamp % window_seconds))
        key = "pesaguard:notification-quota:" + tenant_id + ":" + channel + ":" + str(bucket)
        try:
            count, ttl = self.redis.eval(self.SCRIPT, 1, key, expires_in); count, ttl = int(count), max(int(ttl), 0)
            allowed = count <= limit or priority == "critical"
            reason = "allowed" if count <= limit else "critical_limit_override" if priority == "critical" else "tenant_hourly_limit"
            return {"allowed": allowed, "reason": reason, "remaining": max(limit-count, 0), "retry_after_seconds": ttl}
        except Exception:
            if priority == "critical": return {"allowed": True, "reason": "redis_unavailable_critical_override", "remaining": 0}
            return {"allowed": False, "reason": "rate_limiter_unavailable_fail_closed", "remaining": 0, "retry_after_seconds": window_seconds}
