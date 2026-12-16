"""Read-only production observations from the authenticated C2B callback inbox."""
from datetime import datetime, timedelta, timezone

import sqlalchemy as sa

SOURCE = "production-payment-receipt"
IDS = ("webhooks", "transaction-ingestion", "transaction-processing", "background-processing")
WINDOW = timedelta(seconds=120)
OVERDUE = timedelta(minutes=5)
_INBOX = sa.table(
    "mpesa_callback_inbox_events", sa.column("environment"), sa.column("organization_id"),
    sa.column("integration_id"), sa.column("status"), sa.column("attempt_count", sa.Integer),
    *[sa.column(key, sa.DateTime(timezone=True)) for key in
      ("received_at", "processed_at", "available_at", "lease_expires_at")],
)
c = _INBOX.c
now_arg, recent, overdue = (sa.bindparam(key, type_=sa.DateTime(timezone=True)) for key in ("now", "recent", "overdue"))
scope = sa.and_(c.environment == "production", c.organization_id.is_not(None),
                c.organization_id != "", c.integration_id.is_not(None), c.integration_id != "", c.received_at <= now_arg)
receipt = sa.select(c.received_at).where(
    scope, c.received_at > recent, c.status.in_(("pending", "processing", "retrying", "processed"))
).order_by(c.received_at.desc()).limit(1).scalar_subquery()
finished = sa.select(c.processed_at).where(
    scope, c.status == "processed", c.attempt_count > 0, c.processed_at >= c.received_at,
    c.processed_at > recent, c.processed_at <= now_arg,
).order_by(c.processed_at.desc()).limit(1).scalar_subquery()
stalled = sa.exists(sa.select(1).select_from(_INBOX).where(
    scope, c.received_at <= overdue,
    sa.or_(sa.and_(c.status.in_(("pending", "retrying")), c.available_at <= overdue),
           sa.and_(c.status == "processing",
                   sa.or_(c.lease_expires_at.is_(None), c.lease_expires_at <= now_arg))),
))
failure = sa.exists(sa.select(1).select_from(_INBOX).where(
    scope, c.status == "dead_letter", c.processed_at >= c.received_at,
    c.processed_at > recent, c.processed_at <= now_arg,
))
READ = sa.select(receipt, finished, sa.or_(stalled, failure))


def read_payment_evidence(session_factory, *, environment, now=None):
    """Query only aggregate timestamps and backlog flags; never transmit payment data."""
    if environment != "production":
        return {}
    instant = now or datetime.now(timezone.utc)
    try:
        with session_factory() as session:
            if session.get_bind().dialect.name == "postgresql":
                session.execute(sa.text("SET TRANSACTION READ ONLY"))
                session.execute(sa.text("SET LOCAL statement_timeout = '250ms'"))
            received, completed, behind = session.execute(
                READ, {"now": instant, "recent": instant - WINDOW, "overdue": instant - OVERDUE}
            ).one()
    except sa.exc.SQLAlchemyError:
        return {}
    result = {}
    for key in IDS:
        processing = key in {"transaction-processing", "background-processing"}
        raw = (instant if behind else completed) if processing else received
        if raw is None:
            continue
        stamp = raw.astimezone(timezone.utc) if raw.tzinfo else raw.replace(tzinfo=timezone.utc)
        epoch = int(stamp.timestamp())
        bucket = datetime.fromtimestamp(epoch - epoch % 30, timezone.utc)
        expiry = bucket + WINDOW
        if stamp <= instant < expiry:
            result[key] = {"id": key, "status": "degraded" if processing and behind else "operational",
                           "verified": True, "source": SOURCE, "environment": environment,
                           "observedAt": bucket.isoformat(), "validUntil": expiry.isoformat()}
    return result
