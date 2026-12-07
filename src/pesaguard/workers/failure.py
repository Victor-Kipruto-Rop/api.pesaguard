"""Shared RQ terminal-failure persistence and observability."""

from __future__ import annotations

import logging

from pesaguard.infrastructure.observability.tracing import capture_exception

logger = logging.getLogger("pesaguard.background_tasks")


def handle_job_failure(job, connection, error_type, value, traceback) -> None:
    """Record a sanitized terminal failure in RQ metadata and observability."""
    from pesaguard.workers.rq_tasks import RQ_QUEUE_NAME

    job_id = getattr(job, "id", "unknown")
    func_name = getattr(job, "func_name", "unknown")
    safe_error_type = getattr(error_type, "__name__", "unknown")

    logger.error(
        "Async job failed permanently (job_id=%s, function=%s, error_type=%s).",
        job_id,
        func_name,
        safe_error_type,
    )

    metadata = getattr(job, "meta", None)
    if isinstance(metadata, dict):
        metadata["terminal_failure"] = {
            "code": "BACKGROUND_JOB_FAILED",
            "error_type": safe_error_type,
        }
        try:
            job.save_meta()
        except Exception as exc:
            logger.error(
                "Could not persist terminal job metadata (job_id=%s, error_type=%s).",
                job_id,
                type(exc).__name__,
            )

    capture_exception(
        RuntimeError("background_job_failed"),
        operation="background_job_failure",
        extra={
            "job_id": job_id,
            "func_name": func_name,
            "queue": RQ_QUEUE_NAME,
            "error_type": safe_error_type,
        },
    )
