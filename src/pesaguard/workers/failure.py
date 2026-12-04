"""Shared RQ terminal-failure persistence and observability."""

from __future__ import annotations

import logging
from datetime import datetime, timezone

from pesaguard.infrastructure.observability.tracing import capture_exception

logger = logging.getLogger("pesaguard.background_tasks")


def handle_job_failure(job, connection, error_type, value, traceback) -> None:
    """Persist terminal RQ failures and report them to observability."""
    from pesaguard.workers.rq_tasks import RQ_QUEUE_NAME, TaskSessionLocal

    job_id = getattr(job, "id", "unknown")
    func_name = getattr(job, "func_name", "unknown")
    args = getattr(job, "args", [])

    logger.error(
        "CRITICAL: Async job failed permanently. Job ID: %s, Function: %s, Error: %s",
        job_id,
        func_name,
        value,
        exc_info=(error_type, value, traceback),
    )

    try:
        from pesaguard_backend_pipeline.models import DeadLetter

        session = TaskSessionLocal()
        try:
            payload = (
                args[1]
                if len(args) > 1 and isinstance(args[1], dict)
                else {"raw_args": str(args)}
            )
            dead_letter = DeadLetter(
                id=f"dlq_job_{job_id}",
                tenant_id=(
                    payload.get("tenant_id", "default")
                    if isinstance(payload, dict)
                    else "default"
                ),
                reason="background_job_failed",
                error_detail=f"Job {func_name} failed: {str(value)}",
                payload=payload,
                created_at=datetime.now(timezone.utc),
            )
            session.add(dead_letter)
            session.commit()
            logger.info(
                "Successfully recorded job failure %s to DeadLetter table.",
                job_id,
            )
        except Exception as exc:
            logger.exception(
                "Failed writing job failure %s to DeadLetter table: %s",
                job_id,
                exc,
            )
            session.rollback()
        finally:
            session.close()
    except Exception as exc:
        logger.error(
            "Could not import DeadLetter model for failure handling: %s",
            exc,
        )

    capture_exception(
        value,
        operation="background_job_failure",
        extra={
            "job_id": job_id,
            "func_name": func_name,
            "queue": RQ_QUEUE_NAME,
        },
    )
