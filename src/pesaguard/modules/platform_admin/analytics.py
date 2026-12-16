"""Database aggregates for explicitly authorized platform operators."""

from datetime import UTC, datetime, time, timedelta
from decimal import Decimal

from sqlalchemy import func

from pesaguard_backend_pipeline.models import ImportJob, ReconciliationMatch, Transaction


def transaction_summary(session, now: datetime, days: int = 30) -> dict:
    start = datetime.combine(now.date(), time.min, tzinfo=UTC) - timedelta(days=days - 1)
    states = dict(session.query(Transaction.status, func.count(Transaction.id)).group_by(Transaction.status).all())
    amounts = session.query(Transaction.currency, func.sum(Transaction.trans_amount)).group_by(Transaction.currency).all()
    recent = session.query(Transaction).filter(Transaction.created_at >= start, Transaction.created_at <= now)
    timestamp = Transaction.created_at
    if session.get_bind().dialect.name == "postgresql":
        timestamp = func.timezone("UTC", timestamp)
    day = func.date(timestamp)
    rows = recent.with_entities(day, Transaction.status, func.count(Transaction.id)).group_by(day, Transaction.status).all()
    trend = {}
    for offset in range(days):
        date = start + timedelta(days=offset)
        trend[date.date().isoformat()] = {"timestamp": date.isoformat(), "successful": 0, "failed": 0, "pending": 0}
    for date, status, count in rows:
        bucket = "successful" if status == "RECONCILED" else "failed" if status in {"FAILED", "REJECTED"} else "pending"
        trend[str(date)][bucket] += count
    sources = recent.with_entities(Transaction.provider, func.count(Transaction.id)).group_by(Transaction.provider).all()
    return {
        "total": sum(states.values()),
        "today": sum(trend[now.date().isoformat()][key] for key in ("successful", "failed", "pending")),
        "recent_30_days": sum(point[key] for point in trend.values() for key in ("successful", "failed", "pending")),
        "successful_total": states.get("RECONCILED", 0),
        "failed_total": states.get("FAILED", 0) + states.get("REJECTED", 0),
        "amount_by_currency": {currency: format(amount, ".2f") for currency, amount in amounts},
        "trend": list(trend.values()),
        "payment_methods": dict(sources),
    }


def processing_metrics(session, now: datetime, days: int) -> dict:
    start = datetime.combine(now.date(), time.min, tzinfo=UTC) - timedelta(days=days - 1)
    query = session.query(ReconciliationMatch).filter(ReconciliationMatch.created_at >= start, ReconciliationMatch.created_at <= now)
    count, total_ms, maximum_ms = query.with_entities(
        func.count(ReconciliationMatch.id), func.sum(ReconciliationMatch.processing_latency_ms),
        func.max(ReconciliationMatch.processing_latency_ms),
    ).one()
    outcomes = query.with_entities(ReconciliationMatch.status, func.count(ReconciliationMatch.id)).group_by(ReconciliationMatch.status).all()
    jobs = session.query(ImportJob.status, func.count(ImportJob.id)).filter(
        ImportJob.created_at >= start, ImportJob.created_at <= now,
    ).group_by(ImportJob.status).all()
    return {
        "as_of": now.isoformat(), "window_start": start.isoformat(), "days": days,
        "reconciliation": {
            "records": count,
            "average_ms": format(total_ms / Decimal(count), ".3f") if count else None,
            "maximum_ms": format(maximum_ms, ".3f") if count else None,
            "outcomes": dict(outcomes),
        },
        "imports": dict(jobs),
    }
