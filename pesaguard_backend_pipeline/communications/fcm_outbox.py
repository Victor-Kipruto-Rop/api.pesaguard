"""Durable, user-targeted FCM delivery outbox.

Business-event producers must call enqueue_fcm_push in the same database
transaction as the event/outcome they are notifying about. A recipient is
always an explicit user_id; this module deliberately does not broadcast to
every member of a tenant.
"""
from __future__ import annotations

import hashlib
import logging
import os
import socket
import sys
import uuid
from datetime import datetime, timedelta, timezone
from typing import Callable

from sqlalchemy import CheckConstraint, Column, DateTime, Index, Integer, String, UniqueConstraint
from sqlalchemy.orm import Session

_bare_name = "communications.fcm_outbox"
_qualified_name = "pesaguard_backend_pipeline.communications.fcm_outbox"
if __name__ == _bare_name:
    sys.modules[_qualified_name] = sys.modules[__name__]
else:
    sys.modules[_bare_name] = sys.modules[__name__]

from pesaguard_backend_pipeline.models import Base
from .firebase_push import SUPPORTED_EVENTS, send_user_push

logger = logging.getLogger(__name__)


class FcmPushOutboxEntry(Base):
    __tablename__ = "fcm_push_outbox"
    __table_args__ = (
        UniqueConstraint("tenant_id", "user_id", "event_id", name="uq_fcm_push_tenant_user_event"),
        CheckConstraint("status IN ('pending', 'leased', 'retrying', 'completed', 'dead_letter')", name="ck_fcm_push_outbox_status"),
        CheckConstraint("attempt_count >= 0 AND max_attempts > 0", name="ck_fcm_push_outbox_attempts"),
        Index("ix_fcm_push_outbox_due", "status", "available_at"),
        Index("ix_fcm_push_outbox_lease", "lease_expires_at"),
        Index("ix_fcm_push_outbox_tenant_user", "tenant_id", "user_id", "created_at"),
    )

    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(128), nullable=False)
    user_id = Column(String(128), nullable=False)
    event_type = Column(String(64), nullable=False)
    event_id = Column(String(128), nullable=False)
    status = Column(String(16), nullable=False, default="pending", server_default="pending")
    attempt_count = Column(Integer, nullable=False, default=0, server_default="0")
    max_attempts = Column(Integer, nullable=False, default=5, server_default="5")
    available_at = Column(DateTime(timezone=True), nullable=False)
    leased_by = Column(String(128), nullable=True)
    lease_expires_at = Column(DateTime(timezone=True), nullable=True)
    last_error = Column(String(500), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False)
    completed_at = Column(DateTime(timezone=True), nullable=True)


def enqueue_fcm_push(
    session: Session, *, tenant_id: str, user_id: str,
    event_type: str, event_id: str, max_attempts: int = 5,
) -> FcmPushOutboxEntry:
    """Add an idempotent FCM intent to the caller's current transaction."""
    if event_type not in SUPPORTED_EVENTS:
        raise ValueError("Unsupported FCM event type")
    values = (tenant_id, user_id, event_id)
    if any(not isinstance(value, str) or not value.strip() for value in values):
        raise ValueError("tenant_id, user_id and event_id are required")
    if not 1 <= int(max_attempts) <= 20:
        raise ValueError("max_attempts must be between 1 and 20")
    tenant_id, user_id, event_id = (value.strip() for value in values)
    event_id = event_id[:128]
    existing = session.query(FcmPushOutboxEntry).filter_by(
        tenant_id=tenant_id, user_id=user_id, event_id=event_id
    ).one_or_none()
    if existing is not None:
        if existing.event_type != event_type:
            raise ValueError("event_id already exists with a different event_type")
        return existing
    identity = hashlib.sha256(
        f"{tenant_id}\0{user_id}\0{event_id}".encode("utf-8")
    ).hexdigest()
    entry = FcmPushOutboxEntry(
        id=f"fcm_{identity[:32]}", tenant_id=tenant_id, user_id=user_id,
        event_type=event_type, event_id=event_id, status="pending",
        attempt_count=0, max_attempts=int(max_attempts),
        available_at=datetime.now(timezone.utc),
        created_at=datetime.now(timezone.utc),
    )
    session.add(entry)
    return entry


def _retry_delay(attempt: int) -> int:
    base = max(1, int(os.getenv("PESAGUARD_FCM_RETRY_BASE_SECONDS", "10")))
    ceiling = max(base, int(os.getenv("PESAGUARD_FCM_RETRY_MAX_SECONDS", "900")))
    return min(ceiling, base * (2 ** max(0, attempt - 1)))


def process_fcm_push_outbox_once(
    session: Session, *, sender: Callable = send_user_push,
    worker_id: str | None = None, limit: int = 50,
    lease_seconds: int = 120,
) -> dict[str, int]:
    """Claim due entries, send, then persist completion/retry/dead-letter state."""
    worker_id = worker_id or f"{socket.gethostname()}-{uuid.uuid4().hex[:8]}"
    now = datetime.now(timezone.utc)
    entries = (
        session.query(FcmPushOutboxEntry)
        .filter(
            FcmPushOutboxEntry.status.in_([ "pending", "retrying", "leased" ]),
            FcmPushOutboxEntry.available_at <= now,
            ((FcmPushOutboxEntry.status != "leased") | (FcmPushOutboxEntry.lease_expires_at <= now)),
        )
        .order_by(FcmPushOutboxEntry.available_at, FcmPushOutboxEntry.created_at)
        .with_for_update(skip_locked=True)
        .limit(max(1, min(int(limit), 500)))
        .all()
    )
    for entry in entries:
        entry.status = "leased"
        entry.leased_by = worker_id
        entry.lease_expires_at = now + timedelta(seconds=max(30, lease_seconds))
        entry.attempt_count += 1
    session.commit()

    counts = {"claimed": len(entries), "sent": 0, "retried": 0, "dead_lettered": 0}
    for entry in entries:
        try:
            sender(
                session, tenant_id=entry.tenant_id, user_id=entry.user_id,
                event_type=entry.event_type, event_id=entry.event_id,
            )
            entry.status = "completed"
            entry.completed_at = datetime.now(timezone.utc)
            entry.last_error = None
            counts["sent"] += 1
        except Exception as exc:
            session.rollback()
            # Re-fetch after rollback; the lease was committed before delivery.
            entry = session.query(FcmPushOutboxEntry).filter_by(id=entry.id).one()
            safe_error = f"{type(exc).__name__}: FCM delivery failed"[:500]
            entry.last_error = safe_error
            if entry.attempt_count >= entry.max_attempts:
                entry.status = "dead_letter"
                entry.lease_expires_at = None
                counts["dead_lettered"] += 1
                logger.error("FCM outbox entry %s exhausted retries", entry.id)
            else:
                entry.status = "retrying"
                entry.available_at = datetime.now(timezone.utc) + timedelta(
                    seconds=_retry_delay(entry.attempt_count)
                )
                entry.lease_expires_at = None
                counts["retried"] += 1
        else:
            entry.leased_by = None
            entry.lease_expires_at = None
        session.commit()
    return counts
