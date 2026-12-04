"""Tenant-scoped dead-letter replay queue and worker handler."""

from __future__ import annotations

import logging
import os
from datetime import datetime, timezone

from pesaguard.infrastructure.cache.redis import create_redis_client

logger = logging.getLogger("pesaguard.transactions.dead_letter")


def enqueue_dead_letter_replay(dead_letter_id: str, tenant_id: str) -> dict[str, str]:
    """Queue an identifier-only replay job on the transaction worker queue."""
    import redis
    import rq

    from pesaguard.workers.rq_tasks import REDIS_URL, RQ_QUEUE_NAME

    queue = rq.Queue(
        name=RQ_QUEUE_NAME,
        connection=create_redis_client(
            REDIS_URL,
            socket_connect_timeout=5,
            socket_timeout=5,
        ),
    )
    job = queue.enqueue(
        replay_dead_letter_job,
        dead_letter_id,
        tenant_id,
        job_timeout=60,
    )
    return {"status": "queued", "job_id": job.id}


def replay_dead_letter_job(dead_letter_id: str, tenant_id: str) -> None:
    """Load and decrypt a dead-letter only inside the worker process."""
    from pesaguard_backend_pipeline.data_protection import unprotect_payload
    from pesaguard_backend_pipeline.models import DeadLetter
    from pesaguard_backend_pipeline.producer import publish_transaction_event
    from pesaguard.infrastructure.database import create_session_factory
    from pesaguard.workers.rq_tasks import _task_db_engine

    session_factory = create_session_factory(_task_db_engine)
    with session_factory() as session:
        entry = session.query(DeadLetter).filter(
            DeadLetter.id == dead_letter_id,
            DeadLetter.tenant_id == tenant_id,
        ).first()
        if entry is None or entry.replay_status not in {"queued", "replaying"}:
            return
        entry.replay_status = "replaying"
        session.commit()
        try:
            publish_transaction_event(
                os.getenv("KAFKA_TOPIC_TRANSACTIONS", "pesaguard.transactions.raw"),
                unprotect_payload(entry.payload or {}),
            )
            entry.replay_status = "published"
            entry.processed = True
            entry.processed_at = datetime.now(timezone.utc)
            session.commit()
        except Exception as exc:
            entry.replay_status = "failed"
            entry.error_detail = str(exc)[:2000]
            session.commit()
            raise
