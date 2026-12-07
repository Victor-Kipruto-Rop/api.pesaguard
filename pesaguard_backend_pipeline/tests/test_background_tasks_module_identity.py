import importlib


def test_terminal_job_failure_redacts_exception_and_arguments(caplog, monkeypatch):
    failure_handler = importlib.import_module("pesaguard.workers.failure")
    captured = {}

    class Job:
        id = "job-safe-id"
        func_name = "process_sensitive_payload"
        args = [{"credential": "must-not-persist"}]
        meta = {"tenant_id": "tenant-a"}

        def save_meta(self):
            captured["metadata"] = dict(self.meta)

    monkeypatch.setattr(
        failure_handler,
        "capture_exception",
        lambda error, **kwargs: captured.update(error=error, extra=kwargs["extra"]),
    )
    failure_handler.handle_job_failure(
        Job(),
        None,
        RuntimeError,
        RuntimeError("secret-token-123"),
        None,
    )

    assert "secret-token-123" not in caplog.text
    assert "must-not-persist" not in repr(captured)
    assert captured["metadata"]["terminal_failure"] == {
        "code": "BACKGROUND_JOB_FAILED",
        "error_type": "RuntimeError",
    }
    assert str(captured["error"]) == "background_job_failed"
    assert captured["extra"]["error_type"] == "RuntimeError"


def test_legacy_background_tasks_imports_are_the_canonical_module():
    canonical_module = importlib.import_module("pesaguard.workers.rq_tasks")
    notification_queue = importlib.import_module(
        "pesaguard.workers.notifications.event_queue"
    )
    transaction_outbox_queue = importlib.import_module(
        "pesaguard.workers.transactions.outbox_queue"
    )
    dead_letter_worker = importlib.import_module(
        "pesaguard.workers.transactions.dead_letter"
    )
    reporting_worker = importlib.import_module("pesaguard.workers.reporting.reports")
    failure_handler = importlib.import_module("pesaguard.workers.failure")
    ingestion_queue = importlib.import_module("pesaguard.workers.ingestion.queue")
    mpesa_queue = importlib.import_module("pesaguard.workers.mpesa.queue")
    onboarding_queue = importlib.import_module("pesaguard.workers.onboarding.queue")

    for module_name in (
        "background_tasks",
        "pesaguard_backend_pipeline.background_tasks",
    ):
        legacy_module = importlib.import_module(module_name)
        assert legacy_module is canonical_module

    for task_name in (
        "_publish_transaction_event",
        "drain_transaction_outbox",
        "replay_dead_letter_job",
        "enqueue_reconciliation_request",
        "enqueue_mpesa_verification",
        "enqueue_onboarding_submission",
        "enqueue_batch_import_drain",
        "enqueue_notification_event",
        "enqueue_batch_import_drain",
        "enqueue_transaction_outbox_drain",
        "generate_reports",
    ):
        assert hasattr(canonical_module, task_name)
    assert canonical_module._process_notification_event is (
        notification_queue._process_notification_event
    )
    assert canonical_module.replay_dead_letter_job is (
        dead_letter_worker.replay_dead_letter_job
    )
    assert canonical_module.generate_reports is reporting_worker.generate_reports
    assert canonical_module.handle_job_failure is failure_handler.handle_job_failure
    assert canonical_module.enqueue_notification_event is (
        notification_queue.enqueue_notification_event
    )
    assert canonical_module.enqueue_transaction_outbox_drain is (
        transaction_outbox_queue.enqueue_transaction_outbox_drain
    )
    assert canonical_module.enqueue_batch_import_drain is (
        ingestion_queue.enqueue_batch_import_drain
    )
    assert canonical_module.enqueue_mpesa_verification is (
        mpesa_queue.enqueue_mpesa_verification
    )
    assert canonical_module.enqueue_onboarding_submission is (
        onboarding_queue.enqueue_onboarding_submission
    )
    assert canonical_module.handle_onboarding_submission_failure is (
        onboarding_queue.handle_onboarding_submission_failure
    )
