"""Bounded transaction-outbox publishing and retry handling."""

from __future__ import annotations

import logging
from typing import Any, Dict, List

logger = logging.getLogger("pesaguard.transactions.outbox")


def drain_transaction_outbox(limit: int = 100) -> Dict[str, Any]:
    """Publish a bounded durable outbox batch and retain failures for replay."""
    from pesaguard_backend_pipeline.data_protection import unprotect_payload
    from pesaguard_backend_pipeline.event_store import EventStore
    from pesaguard_backend_pipeline.producer import publish_transaction_batch_results
    from pesaguard.workers import rq_tasks

    store = EventStore(database_url=rq_tasks.DATABASE_URL)
    claimed = store.claim_outbox_batch(limit=limit)
    published = 0
    failed = 0

    rows_by_topic: Dict[str, List[tuple[dict, dict]]] = {}
    for row in claimed:
        try:
            payload = unprotect_payload(row["payload"] or {})
            rows_by_topic.setdefault(row["topic"], []).append((row, payload))
        except Exception as exc:
            failed += 1
            _record_outbox_failure(store, row, exc)

    for topic, topic_rows in rows_by_topic.items():
        try:
            outcomes = publish_transaction_batch_results(
                topic,
                [payload for _, payload in topic_rows],
            )
        except Exception as exc:
            logger.error(
                "Transaction outbox batch publish failed (topic=%s, error_type=%s).",
                topic,
                type(exc).__name__,
            )
            outcomes = [False] * len(topic_rows)
            failure_reason = exc
        else:
            failure_reason = "batch delivery failed"
        if len(outcomes) != len(topic_rows):
            logger.error(
                "Transaction outbox publisher returned an invalid result count "
                "for topic=%s: expected=%s actual=%s",
                topic,
                len(topic_rows),
                len(outcomes),
            )
            outcomes = list(outcomes[: len(topic_rows)])
            outcomes.extend([False] * (len(topic_rows) - len(outcomes)))
        for (row, _), delivered in zip(topic_rows, outcomes):
            if delivered:
                store.mark_outbox_published(row["id"])
                published += 1
            else:
                failed += 1
                _record_outbox_failure(store, row, failure_reason)

    return {
        "status": "ok" if failed == 0 else "partial_failure",
        "claimed": len(claimed),
        "published": published,
        "failed": failed,
    }


def _record_outbox_failure(store: Any, row: dict, error: Any) -> None:
    from metrics import record_event_retry, record_pipeline_event
    from pesaguard.workers.rq_tasks import OUTBOX_MAX_ATTEMPTS

    safe_error_code = (
        f"outbox_{type(error).__name__.lower()}_failed"
        if isinstance(error, BaseException)
        else "outbox_delivery_failed"
    )
    tenant_id = row.get("tenant_id")
    if row["attempts"] >= OUTBOX_MAX_ATTEMPTS:
        store.mark_outbox_dead_lettered(row["id"], safe_error_code)
        if tenant_id:
            record_pipeline_event("dead_lettered", tenant_id=tenant_id)
        logger.error(
            "Transaction outbox row moved to dead letter after %s attempts: row=%s",
            row["attempts"],
            row["id"],
        )
    else:
        retry_seconds = min(30 * (2 ** max(row["attempts"] - 1, 0)), 3600)
        store.mark_outbox_failed(
            row["id"],
            safe_error_code,
            retry_seconds=retry_seconds,
        )
        record_event_retry()
        if tenant_id:
            record_pipeline_event("retried", tenant_id=tenant_id)
    logger.error(
        "Transaction outbox publish failed (row_id=%s, error_code=%s).",
        row["id"],
        safe_error_code,
    )
