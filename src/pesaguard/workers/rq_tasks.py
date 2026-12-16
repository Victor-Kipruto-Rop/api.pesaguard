"""RQ task handlers and queue producers retained behind legacy import adapters."""

from __future__ import annotations

import sys
from pathlib import Path

_REPOSITORY_ROOT = Path(__file__).resolve().parents[3]
_PIPELINE_ROOT = _REPOSITORY_ROOT / "pesaguard_backend_pipeline"
for _import_root in (_REPOSITORY_ROOT, _PIPELINE_ROOT):
    if str(_import_root) not in sys.path:
        sys.path.insert(0, str(_import_root))

from pesaguard_backend_pipeline.environment import required_env

import logging
import os

from pesaguard.infrastructure.database import (
    create_database_engine,
    create_session_factory,
)
from pesaguard.infrastructure.observability.tracing import init_sentry
from pesaguard.workers import failure as _failure_handler
from pesaguard.workers.ingestion import queue as _ingestion_queue
from pesaguard.workers.mpesa import queue as _mpesa_queue
from pesaguard.workers.notifications import event_queue as _notification_event_queue
from pesaguard.workers.onboarding import queue as _onboarding_queue
from pesaguard.workers.reconciliation import queue as _reconciliation_queue
from pesaguard.workers.reporting import reports as _reporting_worker
from pesaguard.workers.transactions import (
    dead_letter as _dead_letter_worker,
    event_queue as _transaction_event_queue,
    outbox as _transaction_outbox_worker,
    outbox_queue as _transaction_outbox_queue,
)

logger = logging.getLogger("pesaguard.background_tasks")

init_sentry(service="background_worker", provider="redis_rq")

REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")
RQ_QUEUE_NAME = os.getenv("RQ_QUEUE_NAME", "transaction_events")
DATABASE_URL = required_env("DATABASE_URL")
OUTBOX_MAX_ATTEMPTS = max(1, int(os.getenv("OUTBOX_MAX_ATTEMPTS", "5")))

# Global thread-safe engine for task-level database persistence
_task_db_engine = create_database_engine(
    DATABASE_URL,
    pool_size=int(os.getenv("DB_POOL_SIZE", "5")),
    max_overflow=int(os.getenv("DB_MAX_OVERFLOW", "10")),
    connect_timeout=None,
    sqlite_pool_mode="sqlalchemy_default",
)
TaskSessionLocal = create_session_factory(_task_db_engine)

try:
    from metrics import instrument_engine_query_timing
    instrument_engine_query_timing(_task_db_engine)
except Exception:
    logger.debug("Task DB engine query timing instrumentation skipped.", exc_info=True)


handle_job_failure = _failure_handler.handle_job_failure


enqueue_transaction_event = _transaction_event_queue.enqueue_transaction_event


enqueue_reconciliation_request = _reconciliation_queue.enqueue_reconciliation_request

enqueue_reconciliation_batch_run = (
    _reconciliation_queue.enqueue_reconciliation_batch_run
)


enqueue_mpesa_verification = _mpesa_queue.enqueue_mpesa_verification


enqueue_onboarding_submission = _onboarding_queue.enqueue_onboarding_submission
handle_onboarding_submission_failure = (
    _onboarding_queue.handle_onboarding_submission_failure
)


enqueue_batch_import_drain = _ingestion_queue.enqueue_batch_import_drain


_publish_transaction_event = _transaction_event_queue.publish_transaction_event_job


replay_dead_letter_job = _dead_letter_worker.replay_dead_letter_job


drain_transaction_outbox = _transaction_outbox_worker.drain_transaction_outbox
_record_outbox_failure = _transaction_outbox_worker._record_outbox_failure


enqueue_transaction_outbox_drain = (
    _transaction_outbox_queue.enqueue_transaction_outbox_drain
)


enqueue_notification_event = _notification_event_queue.enqueue_notification_event
_process_notification_event = _notification_event_queue._process_notification_event


generate_reports = _reporting_worker.generate_reports
