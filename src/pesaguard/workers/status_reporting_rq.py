"""Record aggregate RQ completion evidence without reading job or tenant payloads."""

from __future__ import annotations

import logging
import os

from rq import Worker

logger = logging.getLogger("pesaguard.rq_status")


def progress_key(queue_name: str) -> str:
    environment = os.getenv("PESAGUARD_ENVIRONMENT", "development").strip().lower()
    return f"pesaguard:status:rq-progress:{environment}:{queue_name}"


class StatusReportingWorker(Worker):
    """Publish completion timestamps after RQ has finalized each job outcome."""

    def _record_outcome(self, queue_name: str, outcome: str) -> None:
        try:
            seconds, _microseconds = self.connection.time()
            key = progress_key(queue_name)
            with self.connection.pipeline() as pipeline:
                pipeline.hset(key, f"last_{outcome}_at", int(seconds))
                pipeline.expire(key, 600)
                pipeline.execute()
        except Exception as exc:
            # Monitoring must never alter business job completion or expose job data.
            logger.warning("RQ status evidence write failed (%s).", type(exc).__name__)

    def handle_job_success(self, job, queue, started_job_registry):
        result = super().handle_job_success(job, queue, started_job_registry)
        self._record_outcome(queue.name, "success")
        return result

    def handle_job_failure(self, job, queue, started_job_registry=None, exc_string=""):
        result = super().handle_job_failure(job, queue, started_job_registry, exc_string)
        self._record_outcome(queue.name, "failure")
        return result
