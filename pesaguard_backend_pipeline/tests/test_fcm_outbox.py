from datetime import datetime, timedelta, timezone

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from pesaguard_backend_pipeline.communications.fcm_outbox import (
    FcmPushOutboxEntry,
    enqueue_fcm_push,
    process_fcm_push_outbox_once,
)


def _session():
    engine = create_engine("sqlite:///:memory:")
    FcmPushOutboxEntry.__table__.create(engine)
    return sessionmaker(bind=engine, expire_on_commit=False)()


def test_enqueue_is_idempotent_per_tenant_user_and_event():
    session = _session()
    first = enqueue_fcm_push(
        session, tenant_id="tenant-a", user_id="user-a",
        event_type="transaction_received", event_id="event-1",
    )
    session.commit()
    duplicate = enqueue_fcm_push(
        session, tenant_id="tenant-a", user_id="user-a",
        event_type="transaction_received", event_id="event-1",
    )
    other_user = enqueue_fcm_push(
        session, tenant_id="tenant-a", user_id="user-b",
        event_type="transaction_received", event_id="event-1",
    )
    session.commit()

    assert duplicate.id == first.id
    assert other_user.id != first.id
    assert session.query(FcmPushOutboxEntry).count() == 2
    session.close()


def test_worker_marks_successful_delivery_completed():
    session = _session()
    enqueue_fcm_push(
        session, tenant_id="tenant-a", user_id="user-a",
        event_type="reconciliation_exception", event_id="event-2",
    )
    session.commit()
    calls = []

    def sender(_session, **kwargs):
        calls.append(kwargs)
        return {"attempted": 1, "sent": 1, "invalid": 0}

    result = process_fcm_push_outbox_once(session, sender=sender, worker_id="test-worker")

    row = session.query(FcmPushOutboxEntry).one()
    assert result == {"claimed": 1, "sent": 1, "retried": 0, "dead_lettered": 0}
    assert row.status == "completed"
    assert row.completed_at is not None
    assert calls[0]["tenant_id"] == "tenant-a"
    assert calls[0]["user_id"] == "user-a"
    session.close()


def test_worker_retries_transient_delivery_failure():
    session = _session()
    enqueue_fcm_push(
        session, tenant_id="tenant-a", user_id="user-a",
        event_type="security_alert", event_id="event-3", max_attempts=2,
    )
    session.commit()

    def sender(_session, **kwargs):
        raise RuntimeError("secret-bearing provider detail must not be persisted")

    first = process_fcm_push_outbox_once(session, sender=sender, worker_id="test-worker")
    row = session.query(FcmPushOutboxEntry).one()
    assert first["retried"] == 1
    assert row.status == "retrying"
    assert "secret-bearing" not in (row.last_error or "")

    row.available_at = datetime.now(timezone.utc) - timedelta(seconds=1)
    session.commit()
    second = process_fcm_push_outbox_once(session, sender=sender, worker_id="test-worker")
    row = session.query(FcmPushOutboxEntry).one()
    assert second["dead_lettered"] == 1
    assert row.status == "dead_letter"
    session.close()
