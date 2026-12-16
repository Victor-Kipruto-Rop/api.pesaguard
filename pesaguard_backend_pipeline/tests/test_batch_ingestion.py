import csv
import importlib
import io
from datetime import datetime, timedelta, timezone

import batch_ingestion
import pytest
from action_audit import Base as AuditBase
from batch_ingestion import (
    BatchImportDraftConflictError,
    BatchImportError,
    BatchImportIdempotencyConflictError,
    BatchImportService,
    ObjectStorage,
)
from event_store import ProcessResult
from logging_utils import get_correlation_id
from models import Base, Organization, UserAccount
from pesaguard.modules.audit.action_audit import ActionAuditEntry
from pesaguard_backend_pipeline.communications.models import (
    CommunicationNotification,
    CommunicationOutboxEntry,
)
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from workflow_models import TenantWorkflowRecord


def test_legacy_batch_ingestion_import_uses_transaction_module():
    legacy = importlib.import_module("batch_ingestion")
    canonical = importlib.import_module(
        "pesaguard.modules.transactions.application.batch_ingestion"
    )
    assert legacy.BatchImportService is canonical.BatchImportService


class FakeIngestionService:
    adapters = {"bank": object(), "csv": object()}

    def __init__(self):
        self.calls = []

    def ingest(self, provider, payload, *, tenant_id, organization_id, source_job_id=None):
        self.calls.append((provider, payload, tenant_id, organization_id, source_job_id))
        if payload.get("transaction_id") == "bad":
            raise ValueError("invalid transaction")
        return type("Result", (), {"result": ProcessResult.STORED})()


def _submit(service, session, **kwargs):
    tenant_id = kwargs["tenant_id"]
    organization_id = kwargs.get("organization_id")
    if organization_id is None:
        existing = session.query(Organization.id).filter_by(
            tenant_id=tenant_id,
            status="active",
        ).all()
        if len(existing) == 1:
            organization_id = existing[0][0]
        elif not existing:
            organization_id = f"test-org-{tenant_id}"
            session.add(Organization(
                id=organization_id,
                tenant_id=tenant_id,
                name=f"Test organization {tenant_id}",
                slug=f"test-org-{tenant_id}",
                status="active",
                settings={},
            ))
            session.flush()
        else:
            raise AssertionError("test import must select an explicit organization")
    kwargs["organization_id"] = organization_id
    return BatchImportService.submit(service, session, **kwargs)


def _csv_content():
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=["transaction_id", "amount", "account_id"])
    writer.writeheader()
    writer.writerow({"transaction_id": "bank-1", "amount": "10.00", "account_id": "acct-1"})
    writer.writerow({"transaction_id": "bad", "amount": "1.00", "account_id": "acct-1"})
    return output.getvalue().encode()


def test_submit_and_process_tracks_batch_counters(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 'imports.db'}")
    Base.metadata.create_all(engine)
    AuditBase.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, expire_on_commit=False)
    service = BatchImportService(FakeIngestionService(), ObjectStorage(str(tmp_path / "objects")))
    worker_correlation_ids = []
    monkeypatch.setattr(
        batch_ingestion.logger,
        "info",
        lambda *args, **kwargs: worker_correlation_ids.append(get_correlation_id()),
    )

    with Session() as session:
        job = _submit(service, session,
            tenant_id="tenant-a",
            source="bank",
            filename="statement.csv",
            content=_csv_content(),
            correlation_id="request-correlation-1",
        )
        assert job.status == "queued"
        processed = service.process(session, job.id, tenant_id="tenant-a")
        assert processed.status == "failed"
        assert processed.records_received == 2
        assert processed.records_valid == 1
        assert processed.records_failed == 1
        assert processed.completed_at is not None
        assert processed.current_stage == "failed"
        assert [stage["stage"] for stage in processed.pipeline_stage_history] == [
            "opening_file",
            "processing_records",
            "persisting_results",
            "failed",
        ]
        assert all(stage["started_at"] for stage in processed.pipeline_stage_history)
        assert processed.pipeline_stage_history[-1]["completed_at"] is not None
        assert processed.error_summary[0]["record"] == 2
        assert worker_correlation_ids == [
            "request-correlation-1",
            "request-correlation-1",
        ]
        findings = session.query(TenantWorkflowRecord).filter_by(tenant_id="tenant-a", domain="data_quality_finding").all()
        assert len(findings) == 1
        assert findings[0].payload["source"] == "batch_import"
        assert findings[0].payload["finding_code"] == "IMPORT_RECORD_INVALID"
        assert findings[0].payload["failed_record_count"] == 1
        assert "record" not in findings[0].payload
        import_audit = session.query(ActionAuditEntry).filter_by(
            tenant_id="tenant-a",
            resource_type="transaction_import",
            resource_id=job.id,
        ).all()
        assert {
            "import.created",
            "import.processing_started",
            "import.processing_completed",
        } <= {entry.action for entry in import_audit}
        completed_event = next(
            entry for entry in import_audit
            if entry.action == "import.processing_completed"
        )
        assert completed_event.outcome == "failure"
        assert completed_event.details["records_received"] == 2


def test_stale_import_lease_is_recovered_without_interrupting_a_live_worker(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'import-leases.db'}")
    Base.metadata.create_all(engine)
    AuditBase.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, expire_on_commit=False)
    service = BatchImportService(
        FakeIngestionService(),
        ObjectStorage(str(tmp_path / "objects")),
    )
    now = datetime.now(timezone.utc)
    with Session() as session:
        stale = _submit(
            service,
            session,
            tenant_id="tenant-a",
            source="bank",
            filename="stale.csv",
            content=b"transaction_id,amount,account_id\nstale,1.00,acct-1\n",
        )
        live = _submit(
            service,
            session,
            tenant_id="tenant-a",
            source="bank",
            filename="live.csv",
            content=b"transaction_id,amount,account_id\nlive,2.00,acct-1\n",
        )
        stale.status = "running"
        stale.started_at = now - timedelta(seconds=batch_ingestion.IMPORT_WORKER_LEASE_SECONDS + 1)
        stale.last_heartbeat_at = stale.started_at
        stale.pipeline_stage_history = [{
            "stage": "processing_records",
            "started_at": stale.started_at.isoformat(),
            "completed_at": None,
        }]
        live.status = "running"
        live.started_at = now
        live.last_heartbeat_at = now
        session.commit()

        assert service.recover_stale_jobs(session, now=now) == 1
        assert stale.status == "failed"
        assert stale.retryable is True
        assert stale.error_summary[-1]["code"] == "IMPORT_WORKER_LEASE_EXPIRED"
        assert stale.pipeline_stage_history[-1]["stage"] == "failed"
        assert live.status == "running"
    engine.dispose()


def test_import_does_not_run_after_uploader_account_is_disabled(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'inactive-import-owner.db'}")
    Base.metadata.create_all(engine)
    AuditBase.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, expire_on_commit=False)
    ingestion = FakeIngestionService()
    service = BatchImportService(ingestion, ObjectStorage(str(tmp_path / "objects")))
    with Session() as session:
        session.add(UserAccount(
            id="disabled-importer",
            tenant_id="tenant-a",
            username="Disabled importer",
            email="disabled@example.com",
            status="disabled",
            attributes={"email_verified": True},
        ))
        session.commit()
        job = _submit(
            service,
            session,
            tenant_id="tenant-a",
            source="bank",
            filename="disabled-owner.csv",
            content=_csv_content(),
            uploader_user_id="disabled-importer",
            file_size=len(_csv_content()),
        )

        processed = service.process(session, job.id, tenant_id="tenant-a")
        assert processed.status == "failed"
        assert processed.error_summary[-1]["code"] == "IMPORT_NOT_ELIGIBLE"
        assert ingestion.calls == []
    engine.dispose()


def test_submit_deduplicates_same_file_without_client_idempotency_key(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'deduplicated-imports.db'}")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, expire_on_commit=False)
    service = BatchImportService(
        FakeIngestionService(),
        ObjectStorage(str(tmp_path / "objects")),
    )

    with Session() as session:
        first = _submit(
            service,
            session,
            tenant_id="tenant-a",
            source="bank",
            filename="statement.csv",
            content=_csv_content(),
        )
        replay = _submit(
            service,
            session,
            tenant_id="tenant-a",
            source="bank",
            filename="statement.csv",
            content=_csv_content(),
        )

        assert replay.id == first.id
        assert replay.idempotent_replay is True
        assert session.query(batch_ingestion.ImportJob).count() == 1
    engine.dispose()


def test_submit_rejects_corrupted_utf8_csv_before_queueing(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'corrupted-import.db'}")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    service = BatchImportService(
        FakeIngestionService(),
        ObjectStorage(str(tmp_path / "objects")),
    )

    with Session() as session:
        with pytest.raises(BatchImportError, match="UTF-8"):
            _submit(
                service,
                session,
                tenant_id="tenant-a",
                source="bank",
                filename="statement.csv",
                content=b"\xff\xfe\x00\x01",
            )
        assert session.query(batch_ingestion.ImportJob).count() == 0
    engine.dispose()


def test_import_submission_queues_received_email_to_verified_uploader(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'import-received-email.db'}")
    Base.metadata.create_all(engine)
    AuditBase.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, expire_on_commit=False)
    service = BatchImportService(FakeIngestionService(), ObjectStorage(str(tmp_path / "objects")))

    with Session() as session:
        session.add_all([
            UserAccount(
                id="import-owner",
                tenant_id="tenant-a",
                username="Import owner",
                email="owner@example.com",
                attributes={"email_verified": True},
            ),
            UserAccount(
                id="import-uploader",
                tenant_id="tenant-a",
                username="Verified uploader",
                email="UPLOADER@EXAMPLE.COM",
                attributes={"email_verified": True},
            ),
            Organization(
                id="import-organization",
                tenant_id="tenant-a",
                name="Import tenant",
                slug="import-tenant",
                owner_user_id="import-owner",
                status="active",
                settings={},
            ),
        ])
        session.commit()
        job = _submit(service, session,
            tenant_id="tenant-a",
            source="bank",
            filename="statement.csv",
            content=_csv_content(),
            uploader_user_id="import-uploader",
            file_size=len(_csv_content()),
        )
        processed = service.process(session, job.id, tenant_id="tenant-a")

        notification = session.query(CommunicationNotification).filter_by(
            template_id="email.catalog.data_upload_received",
        ).one()
        validation_notification = session.query(CommunicationNotification).filter_by(
            template_id="email.catalog.data_validation_completed",
        ).one()
        outbox = session.query(CommunicationOutboxEntry).filter_by(
            notification_id=notification.id,
        ).one()
        validation_outbox = session.query(CommunicationOutboxEntry).filter_by(
            notification_id=validation_notification.id,
        ).one()
        assert notification.tenant_id == "tenant-a"
        assert notification.recipient == "uploader@example.com"
        assert notification.status == "queued"
        assert job.id in notification.metadata_json["text"]
        assert "statement.csv" in notification.metadata_json["text"]
        assert f"{len(_csv_content())} bytes" in notification.metadata_json["text"]
        assert outbox.status == "pending"
        assert processed.uploader_user_id == "import-uploader"
        assert validation_notification.recipient == "uploader@example.com"
        assert validation_notification.status == "queued"
        assert "Total records examined.: 2" in validation_notification.metadata_json["text"]
        assert "Some records were invalid (1)" in validation_notification.metadata_json["text"]
        assert validation_outbox.status == "pending"
        assert session.query(CommunicationOutboxEntry).count() == 3
    engine.dispose()


def test_technical_import_failure_can_be_retried_without_erasing_history(tmp_path):
    class FailOnceStorage(ObjectStorage):
        fail_next_open = False

        def open(self, object_key):
            if self.fail_next_open:
                self.fail_next_open = False
                raise OSError("temporary object-store outage")
            return super().open(object_key)

    engine = create_engine(f"sqlite:///{tmp_path / 'retry-import.db'}")
    Base.metadata.create_all(engine)
    AuditBase.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, expire_on_commit=False)
    storage = FailOnceStorage(str(tmp_path / "objects"))
    service = BatchImportService(FakeIngestionService(), storage)

    with Session() as session:
        session.add(UserAccount(
            id="test-user",
            username="test-user",
            tenant_id="tenant-a",
            roles=["analyst"],
            permissions=[],
            status="active",
        ))
        session.flush()
        original = _submit(
            service,
            session,
            tenant_id="tenant-a",
            source="bank",
            filename="statement.csv",
            content=b"transaction_id,amount,account_id\nbank-1,10.00,acct-1\n",
        )
        storage.fail_next_open = True
        failed = service.process(session, original.id, tenant_id="tenant-a")
        assert failed.status == "failed"
        assert failed.retryable is True

        retry = service.retry(
            session,
            original.id,
            tenant_id="tenant-a",
            organization_id="test-org-tenant-a",
            actor_id="test-user",
        )
        assert retry.status == "queued"
        assert retry.retry_of_import_id == original.id
        assert failed.error_summary

        completed = service.process(session, retry.id, tenant_id="tenant-a")
        assert completed.status == "completed"
        assert completed.records_valid == 1
        assert session.query(batch_ingestion.ImportJob).count() == 2
    engine.dispose()


def test_terminal_import_outcomes_queue_catalog_emails_for_verified_owner(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'import-email-outcomes.db'}")
    Base.metadata.create_all(engine)
    AuditBase.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, expire_on_commit=False)
    service = BatchImportService(FakeIngestionService(), ObjectStorage(str(tmp_path / "objects")))
    successful_csv = (
        b"transaction_id,amount,account_id\n"
        b"bank-2,10.00,acct-1\n"
    )

    with Session() as session:
        session.add_all([
            UserAccount(
                id="import-owner",
                tenant_id="tenant-a",
                username="Import owner",
                email="OWNER@EXAMPLE.COM",
                attributes={"email_verified": True},
            ),
            Organization(
                id="import-organization",
                tenant_id="tenant-a",
                name="Import tenant",
                slug="import-tenant",
                owner_user_id="import-owner",
                status="active",
                settings={},
            ),
        ])
        session.commit()
        completed = _submit(service, session,
            tenant_id="tenant-a",
            source="bank",
            filename="complete.csv",
            content=successful_csv,
        )
        service.process(session, completed.id, tenant_id="tenant-a")
        failed = _submit(service, session,
            tenant_id="tenant-a",
            source="bank",
            filename="failed.csv",
            content=_csv_content(),
        )
        service.process(session, failed.id, tenant_id="tenant-a")

        notifications = session.query(CommunicationNotification).order_by(
            CommunicationNotification.template_id,
        ).all()
        assert [item.template_id for item in notifications] == [
            "email.catalog.data_import_completed",
            "email.catalog.data_import_failed",
        ]
        assert all(item.recipient == "owner@example.com" for item in notifications)
        assert all(item.status == "queued" for item in notifications)
        assert session.query(CommunicationOutboxEntry).count() == 2
        failure_email = next(
            item for item in notifications
            if item.template_id == "email.catalog.data_import_failed"
        )
        assert "IMPORT_RECORD_INVALID" in failure_email.metadata_json["text"]
        assert "invalid transaction" not in failure_email.metadata_json["text"]
    engine.dispose()


def test_column_mapping_is_tenant_validated_and_pinned_to_import_job(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'mapped-imports.db'}")
    Base.metadata.create_all(engine)
    AuditBase.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, expire_on_commit=False)
    service = BatchImportService(FakeIngestionService(), ObjectStorage(str(tmp_path / "objects")))
    mapping = TenantWorkflowRecord(
        id="mapping-a",
        tenant_id="tenant-a",
        organization_id="test-org-tenant-a",
        domain="column_mapping",
        status="draft",
        title="Bank CSV mapping",
        payload={
            "source": "bank_csv",
            "fields": {
                "provider_transaction_id": "Receipt",
                "amount": "Paid",
                "currency": "Currency",
                "transaction_time": "Completed",
                "account_id": "Account",
                "phone_number": "Phone",
                "status": "State",
            },
            "timestamp_format": "dd/MM/yyyy",
            "decimal_separator": ".",
            "thousands_separator": ",",
        },
        version=1,
        created_by="user-a",
        updated_by="user-a",
    )
    csv_content = (
        b"Receipt,Paid,Currency,Completed,Account,Phone,State\n"
        b"TX-001,\"1,234.50\",KES,02/01/2026,acct-1,0712345678,COMPLETED\n"
    )

    with Session() as session:
        session.add(mapping)
        session.commit()
        with pytest.raises(BatchImportError, match="correlation ID is invalid"):
            _submit(service, session,
                tenant_id="tenant-a",
                source="bank",
                filename="statement.csv",
                content=csv_content,
                correlation_id="request correlation contains spaces",
            )
        with pytest.raises(BatchImportError, match="not found"):
            _submit(service, session,
                tenant_id="tenant-b",
                source="bank",
                filename="statement.csv",
                content=csv_content,
                column_mapping_id="mapping-a",
            )
        job = _submit(service, session,
            tenant_id="tenant-a",
            source="bank",
            filename="statement.csv",
            content=csv_content,
            correlation_id="request-correlation-1",
            column_mapping_id="mapping-a",
            column_mapping_version=1,
            idempotency_key="mapped-import-key",
        )
        assert job.column_mapping_id == "mapping-a"
        assert job.column_mapping_version == 1
        assert job.submission_correlation_id == "request-correlation-1"
        replay = _submit(service, session,
            tenant_id="tenant-a",
            source="bank",
            filename="statement.csv",
            content=csv_content,
            correlation_id="request-correlation-2",
            column_mapping_id="mapping-a",
            column_mapping_version=1,
            idempotency_key="mapped-import-key",
        )
        assert replay.id == job.id
        assert replay.idempotent_replay is True
        assert replay.submission_correlation_id == "request-correlation-1"
        with pytest.raises(BatchImportIdempotencyConflictError):
            _submit(service, session,
                tenant_id="tenant-a",
                source="bank",
                filename="statement.csv",
                content=csv_content.replace(b"1,234.50", b"1,235.50"),
                column_mapping_id="mapping-a",
                idempotency_key="mapped-import-key",
            )
        mapping.payload = {
            **mapping.payload,
            "fields": {
                "provider_transaction_id": "Changed Receipt",
                "amount": "Changed Amount",
                "currency": "Changed Currency",
                "transaction_time": "Changed Timestamp",
            },
        }
        mapping.version = 2
        session.commit()
        with pytest.raises(BatchImportDraftConflictError, match="changed"):
            _submit(service, session,
                tenant_id="tenant-a",
                source="bank",
                filename="statement.csv",
                content=csv_content,
                column_mapping_id="mapping-a",
                column_mapping_version=1,
                idempotency_key="new-mapped-import-key",
            )
        with pytest.raises(BatchImportIdempotencyConflictError):
            _submit(service, session,
                tenant_id="tenant-a",
                source="bank",
                filename="statement.csv",
                content=csv_content,
                column_mapping_id="mapping-a",
                idempotency_key="mapped-import-key",
            )

        result = service.process(session, job.id, tenant_id="tenant-a")
        assert result.status == "completed"
        assert result.column_mapping_version == 1
        provider, normalized, tenant, organization_id, source_job_id = service.ingestion_service.calls[0]
        assert provider == "bank"
        assert tenant == "tenant-a"
        assert organization_id == "test-org-tenant-a"
        assert source_job_id == job.id
        assert normalized == {
            "provider_transaction_id": "TX-001",
            "amount": "1234.50",
            "currency": "KES",
            "transaction_time": "2026-01-02T00:00:00+00:00",
            "account_id": "acct-1",
            "phone_number": "0712345678",
            "status": "COMPLETED",
        }
    engine.dispose()


def test_selected_blocking_validation_rule_is_snapshotted_and_blocks_rows(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'rule-imports.db'}")
    Base.metadata.create_all(engine)
    AuditBase.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, expire_on_commit=False)
    service = BatchImportService(FakeIngestionService(), ObjectStorage(str(tmp_path / "objects")))
    rule = TenantWorkflowRecord(
        id="rule-blocking",
        tenant_id="tenant-a",
        organization_id="test-org-tenant-a",
        domain="validation_rule",
        status="draft",
        title="Positive amount",
        payload={
            "source": "bank",
            "field": "amount",
            "condition": "positive_decimal",
            "severity": "blocking",
        },
        version=1,
        created_by="user-a",
        updated_by="user-a",
    )
    csv_content = (
        b"transaction_id,amount\n"
        b"accepted,100.00\n"
        b"rejected,0\n"
    )

    with Session() as session:
        session.add(rule)
        session.commit()
        with pytest.raises(BatchImportError, match="Idempotency-Key"):
            _submit(service, session,
                tenant_id="tenant-a",
                source="bank",
                filename="statement.csv",
                content=csv_content,
                validation_rule_ids=["rule-blocking"],
            )
        job = _submit(service, session,
            tenant_id="tenant-a",
            source="bank",
            filename="statement.csv",
            content=csv_content,
            validation_rule_ids=["rule-blocking"],
            validation_rule_versions=[1],
            idempotency_key="rule-import-key",
        )
        assert job.validation_rule_snapshots == [{
            "id": "rule-blocking",
            "version": 1,
            "payload": rule.payload,
        }]
        replay = _submit(service, session,
            tenant_id="tenant-a",
            source="bank",
            filename="statement.csv",
            content=csv_content,
            validation_rule_ids=["rule-blocking"],
            validation_rule_versions=[1],
            idempotency_key="rule-import-key",
        )
        assert replay.id == job.id
        assert replay.idempotent_replay is True

        rule.version = 2
        session.commit()
        with pytest.raises(BatchImportDraftConflictError, match="changed"):
            _submit(service, session,
                tenant_id="tenant-a",
                source="bank",
                filename="statement.csv",
                content=csv_content,
                validation_rule_ids=["rule-blocking"],
                validation_rule_versions=[1],
                idempotency_key="new-rule-import-key",
            )
        with pytest.raises(BatchImportIdempotencyConflictError):
            _submit(service, session,
                tenant_id="tenant-a",
                source="bank",
                filename="statement.csv",
                content=csv_content,
                validation_rule_ids=["rule-blocking"],
                idempotency_key="rule-import-key",
            )

        processed = service.process(session, job.id, tenant_id="tenant-a")
        assert processed.status == "failed"
        assert processed.records_received == 2
        assert processed.records_valid == 1
        assert processed.records_failed == 1
        assert len(service.ingestion_service.calls) == 1
        finding = session.query(TenantWorkflowRecord).filter_by(
            tenant_id="tenant-a",
            domain="data_quality_finding",
        ).one()
        assert finding.payload["finding_code"] == "VALIDATION_RULE_BLOCKED"
        assert finding.payload["severity"] == "blocking"
        assert finding.payload["sample_record_numbers"] == [2]
        assert "sample_value" not in finding.payload
        assert "amount" not in finding.payload
    engine.dispose()


def test_selected_review_rules_quarantine_rows_while_warnings_ingest(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'review-rule-imports.db'}")
    Base.metadata.create_all(engine)
    AuditBase.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, expire_on_commit=False)
    service = BatchImportService(FakeIngestionService(), ObjectStorage(str(tmp_path / "objects")))
    rules = [
        TenantWorkflowRecord(
            id=f"rule-{severity}",
            tenant_id="tenant-a",
            organization_id="test-org-tenant-a",
            domain="validation_rule",
            status="draft",
            title=f"{severity.title()} amount",
            payload={
                "source": "bank",
                "field": "amount",
                "condition": "positive_decimal",
                "severity": severity,
            },
            version=1,
            created_by="user-a",
            updated_by="user-a",
        )
        for severity in ("review", "warning")
    ]

    with Session() as session:
        session.add_all(rules)
        session.commit()
        job = _submit(service, session,
            tenant_id="tenant-a",
            source="bank",
            filename="statement.csv",
            content=b"transaction_id,amount\nneeds-review,0\n",
            validation_rule_ids=["rule-review", "rule-warning"],
            idempotency_key="review-rule-key",
        )
        replay = _submit(service, session,
            tenant_id="tenant-a",
            source="bank",
            filename="statement.csv",
            content=b"transaction_id,amount\nneeds-review,0\n",
            validation_rule_ids=["rule-warning", "rule-review"],
            idempotency_key="review-rule-key",
        )
        assert replay.id == job.id
        assert replay.idempotent_replay is True
        processed = service.process(session, job.id, tenant_id="tenant-a")
        assert processed.status == "completed"
        assert processed.records_valid == 0
        assert processed.records_review_required == 1
        assert processed.records_failed == 0
        assert len(service.ingestion_service.calls) == 0
        quarantined = session.query(batch_ingestion.QuarantineRecord).one()
        assert quarantined.source_import_id == job.id
        assert quarantined.source_record_number == 1
        assert quarantined.status == "quarantined"
        assert quarantined.quality_rule_version == "batch-import-v1"
        assert quarantined.payload == {"transaction_id": "needs-review", "amount": "0"}
        assert quarantined.normalized_payload == quarantined.payload
        findings = session.query(TenantWorkflowRecord).filter_by(
            tenant_id="tenant-a",
            domain="data_quality_finding",
        ).all()
        assert {
            (finding.payload["finding_code"], finding.payload["severity"])
            for finding in findings
        } == {
            ("VALIDATION_RULE_REVIEW", "review"),
            ("VALIDATION_RULE_WARNING", "warning"),
        }
        assert all(finding.payload["affected_record_count"] == 1 for finding in findings)
        assert all("failed_record_count" not in finding.payload for finding in findings)
    engine.dispose()


def test_review_and_duplicate_outcomes_have_separate_counters(tmp_path):
    from types import SimpleNamespace

    class DuplicateAwareIngestionService(FakeIngestionService):
        def ingest(self, provider, payload, **kwargs):
            self.calls.append((provider, payload, kwargs["tenant_id"], kwargs["organization_id"], kwargs.get("source_job_id")))
            result = (
                ProcessResult.DUPLICATE
                if payload.get("transaction_id") == "already-seen"
                else ProcessResult.STORED
            )
            return SimpleNamespace(result=result)

    engine = create_engine(f"sqlite:///{tmp_path / 'import-outcome-counters.db'}")
    Base.metadata.create_all(engine)
    AuditBase.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, expire_on_commit=False)
    service = BatchImportService(
        DuplicateAwareIngestionService(),
        ObjectStorage(str(tmp_path / "objects")),
    )
    with Session() as session:
        session.add(TenantWorkflowRecord(
            id="review-rule",
            tenant_id="tenant-a",
            organization_id="test-org-tenant-a",
            domain="validation_rule",
            status="draft",
            title="Review non-positive amounts",
            payload={
                "source": "bank",
                "field": "amount",
                "condition": "positive_decimal",
                "severity": "review",
            },
            version=1,
            created_by="user-a",
            updated_by="user-a",
        ))
        session.commit()
        job = _submit(
            service,
            session,
            tenant_id="tenant-a",
            source="bank",
            filename="statement.csv",
            content=(
                b"transaction_id,amount,account_id\n"
                b"already-seen,10.00,acct-1\n"
                b"needs-review,0.00,acct-1\n"
            ),
            validation_rule_ids=["review-rule"],
            idempotency_key="separate-import-outcomes",
        )

        processed = service.process(session, job.id, tenant_id="tenant-a")

        assert processed.status == "completed"
        assert processed.records_received == 2
        assert processed.records_valid == 0
        assert processed.records_failed == 0
        assert processed.records_duplicates == 1
        assert processed.records_review_required == 1
    engine.dispose()


def test_selected_validation_rules_must_belong_to_tenant_and_import_source(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'rule-scope.db'}")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, expire_on_commit=False)
    service = BatchImportService(FakeIngestionService(), ObjectStorage(str(tmp_path / "objects")))
    rules = [
        TenantWorkflowRecord(
            id="rule-other-tenant",
            tenant_id="tenant-b",
            domain="validation_rule",
            status="draft",
            title="Other tenant",
            payload={"source": "bank", "field": "amount", "condition": "positive_decimal", "severity": "blocking"},
            version=1,
            created_by="user-b",
            updated_by="user-b",
        ),
        TenantWorkflowRecord(
            id="rule-other-source",
            tenant_id="tenant-a",
            organization_id="test-org-tenant-a",
            domain="validation_rule",
            status="draft",
            title="Other source",
            payload={"source": "mpesa", "field": "amount", "condition": "positive_decimal", "severity": "blocking"},
            version=1,
            created_by="user-a",
            updated_by="user-a",
        ),
    ]

    with Session() as session:
        session.add_all(rules)
        session.commit()
        with pytest.raises(BatchImportError, match="not found"):
            _submit(service, session,
                tenant_id="tenant-a",
                source="bank",
                filename="statement.csv",
                content=b"transaction_id,amount\nTX-1,10\n",
                validation_rule_ids=["rule-other-tenant"],
            )
        with pytest.raises(BatchImportError, match="source does not match"):
            _submit(service, session,
                tenant_id="tenant-a",
                source="bank",
                filename="statement.csv",
                content=b"transaction_id,amount\nTX-1,10\n",
                validation_rule_ids=["rule-other-source"],
            )
    engine.dispose()


def test_submit_rejects_unsupported_formats_and_sources(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'imports.db'}")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, expire_on_commit=False)
    service = BatchImportService(FakeIngestionService(), ObjectStorage(str(tmp_path / "objects")))
    with Session() as session:
        try:
            _submit(service, session, tenant_id="tenant-a", source="bank", filename="statement.exe", content=b"x")
        except BatchImportError as exc:
            assert "format" in str(exc)
        else:
            raise AssertionError("unsupported formats must be rejected")
        try:
            _submit(service, session, tenant_id="tenant-a", source="unknown", filename="statement.csv", content=b"a\n")
        except BatchImportError as exc:
            assert "source" in str(exc)
        else:
            raise AssertionError("unsupported sources must be rejected")


@pytest.mark.parametrize("filename", ["statement.json", "statement.xlsx", "statement.parquet"])
def test_v1_batch_imports_reject_unbounded_resource_formats(tmp_path, filename):
    engine = create_engine(f"sqlite:///{tmp_path / 'v1-formats.db'}")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, expire_on_commit=False)
    service = BatchImportService(FakeIngestionService(), ObjectStorage(str(tmp_path / "objects")))

    with Session() as session:
        with pytest.raises(BatchImportError, match="format"):
            _submit(service, session,
                tenant_id="tenant-a",
                source="bank",
                filename=filename,
                content=b"not-processed",
            )
    engine.dispose()


def test_submit_streams_file_in_bounded_chunks_and_rejects_pdf(tmp_path):
    class RecordingStream(io.BytesIO):
        def __init__(self, value):
            super().__init__(value)
            self.read_sizes = []

        def read(self, size=-1):
            self.read_sizes.append(size)
            return super().read(size)

    content = b"transaction_id,amount,account_id\n" + b"x,1.00,acct\n" * 10000
    stream = RecordingStream(content)
    engine = create_engine(f"sqlite:///{tmp_path / 'stream-imports.db'}")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, expire_on_commit=False)
    service = BatchImportService(FakeIngestionService(), ObjectStorage(str(tmp_path / "objects")))

    with Session() as session:
        job = _submit(service, session,
            tenant_id="tenant-a",
            source="bank",
            filename="statement.csv",
            content=stream,
        )
        assert job.status == "queued"
        assert stream.read_sizes
        assert all(size == 64 * 1024 for size in stream.read_sizes)

        try:
            _submit(service, session,
                tenant_id="tenant-a",
                source="bank",
                filename="statement.pdf",
                content=b"%PDF",
            )
        except BatchImportError as exc:
            assert "format" in str(exc)
        else:
            raise AssertionError("PDF files must be rejected as unsupported")


def test_submit_rejects_files_over_configured_byte_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(batch_ingestion, "MAX_IMPORT_BYTES", 3)
    engine = create_engine(f"sqlite:///{tmp_path / 'oversize-import.db'}")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, expire_on_commit=False)
    service = BatchImportService(FakeIngestionService(), ObjectStorage(str(tmp_path / "objects")))

    with Session() as session:
        with pytest.raises(BatchImportError, match="size limit"):
            _submit(service, session,
                tenant_id="tenant-a",
                source="bank",
                filename="statement.csv",
                content=b"a,b\n",
            )
    engine.dispose()


def test_submit_rejects_files_over_configured_record_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(batch_ingestion, "MAX_IMPORT_RECORDS", 1)
    engine = create_engine(f"sqlite:///{tmp_path / 'record-limit-import.db'}")
    Base.metadata.create_all(engine)
    AuditBase.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, expire_on_commit=False)
    service = BatchImportService(FakeIngestionService(), ObjectStorage(str(tmp_path / "objects")))
    content = b"transaction_id,amount,account_id\none,1.00,acct\ntwo,2.00,acct\n"

    with Session() as session:
        with pytest.raises(BatchImportError, match="maximum record limit"):
            _submit(service, session,
                tenant_id="tenant-a",
                source="bank",
                filename="statement.csv",
                content=content,
            )
        assert session.query(batch_ingestion.ImportJob).count() == 0
    engine.dispose()


def test_running_import_cannot_be_claimed_by_another_worker(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'running-imports.db'}")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, expire_on_commit=False)
    ingestion = FakeIngestionService()
    service = BatchImportService(ingestion, ObjectStorage(str(tmp_path / "objects")))

    with Session() as session:
        job = _submit(service, session,
            tenant_id="tenant-a",
            source="bank",
            filename="statement.csv",
            content=_csv_content(),
        )
        job.status = "running"
        session.commit()

        result = service.process(session, job.id, tenant_id="tenant-a")

        assert result.status == "running"
        assert ingestion.calls == []
