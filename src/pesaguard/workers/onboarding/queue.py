"""RQ producer and failure handling for onboarding submissions."""

from __future__ import annotations

import hashlib
import logging
from datetime import datetime, timezone
from typing import Any, Dict

from pesaguard.infrastructure.cache.redis import create_redis_client

logger = logging.getLogger("pesaguard.onboarding.queue")


def enqueue_onboarding_submission(
    tenant_id: str,
    organization_id: str,
    submission_id: str,
    *,
    revision_id: str | None = None,
) -> Dict[str, Any]:
    """Queue an identifier-only application submission with a stable job ID."""
    try:
        import redis
        import rq

        from pesaguard.workers.rq_tasks import REDIS_URL, RQ_QUEUE_NAME
    except ImportError:
        logger.error("RQ or Redis is unavailable for onboarding submission.")
        return {"status": "failed", "error": "queue_unavailable"}

    job_key = f"{tenant_id}\0{organization_id}\0{submission_id}"
    if revision_id is not None:
        job_key += f"\0{revision_id}"
    identity = hashlib.sha256(job_key.encode("utf-8")).hexdigest()[:32]
    job_id = f"onboarding-submission-{identity}"
    try:
        connection = create_redis_client(
            REDIS_URL,
            socket_connect_timeout=5,
            socket_timeout=5,
        )
        queue = rq.Queue(name=RQ_QUEUE_NAME, connection=connection)
        existing = queue.fetch_job(job_id)
        if existing is not None:
            status = existing.get_status(refresh=True)
            if status in {"queued", "started", "deferred", "scheduled"}:
                return {"status": "queued", "job_id": job_id, "queue": RQ_QUEUE_NAME}
            existing.delete()

        enqueue_kwargs: Dict[str, Any] = {
            "job_id": job_id,
            "job_timeout": 60,
        }
        retry = getattr(rq, "Retry", None)
        if retry is not None:
            enqueue_kwargs["retry"] = retry(max=3, interval=[10, 30, 60])
            callback = getattr(rq, "Callback", None)
            if callback is not None:
                enqueue_kwargs["on_failure"] = callback(
                    handle_onboarding_submission_failure
                )
        queue.enqueue(
            "api_core_jobs.process_onboarding_submission",
            tenant_id,
            organization_id,
            submission_id,
            *((revision_id,) if revision_id is not None else ()),
            **enqueue_kwargs,
        )
        return {"status": "queued", "job_id": job_id, "queue": RQ_QUEUE_NAME}
    except Exception as exc:
        logger.error(
            "Failed to queue onboarding submission (tenant_id=%s, organization_id=%s, error_type=%s).",
            tenant_id,
            organization_id,
            type(exc).__name__,
        )
        return {"status": "failed", "error": "queue_unavailable"}


def handle_onboarding_submission_failure(
    job,
    connection,
    error_type,
    error_value,
    traceback,
) -> None:
    """Expose terminal submission failures for safe user retries."""
    from pesaguard.workers.rq_tasks import TaskSessionLocal, handle_job_failure

    args = getattr(job, "args", [])
    if len(args) == 3 and all(isinstance(value, str) for value in args):
        tenant_id, organization_id, submission_id = args[:3]
        try:
            from pesaguard_backend_pipeline.models import OnboardingSubmission, OrganizationApproval

            with TaskSessionLocal() as session:
                submission = session.query(OnboardingSubmission).filter_by(
                    id=submission_id,
                    tenant_id=tenant_id,
                    organization_id=organization_id,
                ).with_for_update().first()
                if (
                    submission is not None
                    and submission.status == "queued"
                    and not (submission.metadata_json or {}).get("applicant_receipt_revision_id")
                ):
                    submission.status = "queue_failed"
                    submission.updated_at = datetime.now(timezone.utc)
                    workflow = session.query(OrganizationApproval).filter_by(
                        id=submission.activation_workflow_id,
                        tenant_id=tenant_id,
                        organization_id=organization_id,
                    ).with_for_update().first()
                    if workflow is not None and workflow.status == "pending":
                        workflow.status = "cancelled"
                    session.commit()
        except Exception as exc:
            logger.error(
                "Could not persist onboarding submission job failure (submission_id=%s, error_type=%s).",
                submission_id,
                type(exc).__name__,
            )
    handle_job_failure(job, connection, error_type, error_value, traceback)
