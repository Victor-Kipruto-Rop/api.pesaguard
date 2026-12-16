"""Read-only evidence of durable production reconciliation and scheduled dispatch."""
from datetime import datetime, timedelta, timezone

import sqlalchemy as sa

RUN_SOURCE = "production-reconciliation-run"
SCHEDULER_SOURCE = "production-scheduler-execution"
LOOKBACK = timedelta(minutes=15)
STALL = timedelta(minutes=5)
CAP = 120
TABLE = sa.table("tenant_workflow_records", sa.column("domain"), sa.column("status"),
                 sa.column("organization_id"), sa.column("created_by"), sa.column("updated_by"),
                 sa.column("created_at", sa.DateTime(timezone=True)), sa.column("updated_at", sa.DateTime(timezone=True)),
                 sa.column("payload", sa.JSON))
c = TABLE.c
p = c.payload


def _time(value, db=False):
    try:
        t = value if isinstance(value, datetime) else datetime.fromisoformat(value.replace("Z", "+00:00"))
        if t.tzinfo is None:
            return t.replace(tzinfo=timezone.utc) if db else None
        return t.astimezone(timezone.utc)
    except (ValueError, AttributeError, TypeError):
        return None


def _valid_count(value):
    return type(value) is int and value > 0


def read_reconciliation_evidence(session_factory, *, environment, now=None):
    if environment != "production":
        return {}
    now = _time(now or datetime.now(timezone.utc))
    if now is None:
        return {}
    cutoff = now - LOOKBACK
    try:
        with session_factory() as session:
            if session.get_bind().dialect.name == "postgresql":
                session.execute(sa.text("SET TRANSACTION READ ONLY"))
                session.execute(sa.text("SET LOCAL statement_timeout = '350ms'"))
            if session.scalar(sa.select(sa.literal(1)).select_from(TABLE).where(
                    c.domain == "reconciliation_run", c.status.in_(("requested", "queued", "running")),
                    c.updated_at <= now - STALL).limit(1)) is not None:
                return {}
            rows = session.execute(sa.select(
                c.status, c.created_at, c.updated_at,
                c.created_by == "workflow_scheduler", c.updated_by == "workflow_scheduler",
                p["execution_status"].as_string(), p["completed_at"].as_string(),
                p["snapshot_created_at"].as_string(), p["schedule_id"].as_string(),
                p["scheduled_for"].as_string(), p["input_scope"]["scope_status"].as_string(),
                p["input_scope"]["transaction_count"], p["progress"]["transactions_attempted"],
                p["progress"]["pending_remaining"],
            ).where(c.domain == "reconciliation_run", c.updated_at > cutoff, c.updated_at <= now,
                    c.organization_id.is_not(None), c.organization_id != "",
                    p["input_scope"]["organization_id"].as_string() == c.organization_id
            ).order_by(c.updated_at.desc()).limit(CAP)).all()
    except (sa.exc.SQLAlchemyError, ValueError):
        return {}
    if len(rows) >= CAP:
        return {}
    last_failure = max((_time(row[2], db=True) for row in rows if row[0] == "failed"), default=cutoff)
    best = {}
    for (state, created, updated, from_scheduler, worker_updated, execution, completed, dispatched,
         schedule_id, due, scope, total, attempted, pending) in rows:
        created, updated = _time(created, db=True), _time(updated, db=True)
        if not created or not updated or not created <= updated <= now or scope != "validated" or not _valid_count(total):
            continue
        completed = _time(completed)
        if (state == execution == "completed" and worker_updated
                and completed is not None and last_failure < completed <= now
                and abs((completed - updated).total_seconds()) <= 5
                and _valid_count(attempted) and attempted == total and type(pending) is int and pending == 0):
            best["reconciliation"] = max(best.get("reconciliation", completed), completed)
        dispatched, due = _time(dispatched), _time(due)
        if (state in {"queued", "running", "completed"} and from_scheduler and schedule_id
                and dispatched is not None and due is not None and due <= dispatched <= now
                and last_failure < dispatched and dispatched - due <= STALL
                and abs((dispatched - created).total_seconds()) <= 30):
            best["workflow-scheduler"] = max(best.get("workflow-scheduler", dispatched), dispatched)
    return {
        key: {"id": key, "source": RUN_SOURCE if key == "reconciliation" else SCHEDULER_SOURCE,
              "status": "operational", "verified": True, "environment": environment,
              "observedAt": now.isoformat(), "validUntil": min(now + timedelta(seconds=120), event + LOOKBACK).isoformat()}
        for key, event in best.items()
    }
