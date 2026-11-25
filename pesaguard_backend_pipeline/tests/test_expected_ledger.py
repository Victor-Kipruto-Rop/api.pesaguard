import io
from datetime import UTC, datetime
from decimal import Decimal

import pytest
from action_audit import ActionAuditEntry
from action_audit import Base as AuditBase
from base_connector import ConnectorConfigurationError, ConnectorRegistry
from batch_ingestion import BatchImportError, ObjectStorage
from expected_ledger import (
    ExpectedLedgerConnector,
    ExpectedLedgerImportService,
    IdempotencyConflictError,
)
from models import Base, ExpectedLedgerEntry
from r2_storage import R2StorageError
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker


def _csv(*rows):
    content = ["expected_reference,amount,currency,payer_phone,expected_at"]
    content.extend(rows)
    return ("\n".join(content) + "\n").encode()


def _service(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'expected-ledger.db'}")
    Base.metadata.create_all(engine)
    AuditBase.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, expire_on_commit=False)
    service = ExpectedLedgerImportService(ObjectStorage(str(tmp_path / "objects")))
    return engine, Session, service


def test_preview_validates_versioned_csv_without_persisting_rows(tmp_path):
    engine, Session, service = _service(tmp_path)
    content = _csv(
        "invoice-1,12.30,KES,0712345678,2026-03-01T12:00:00+03:00",
        "invoice-1,12.30,KES,0712345678,2026-03-01T12:00:00+03:00",
        "invoice-2,12.345,KES,0712345678,2026-03-01T12:00:00+03:00",
    )

    result = service.preview(filename="ledger.csv", content=io.BytesIO(content))

    assert result["schema_version"] == "1"
    assert result["records_received"] == 3
    assert result["records_accepted"] == 1
    assert result["records_rejected"] == 2
    assert result["errors"] == [
        {"row": 3, "code": "duplicate_reference"},
        {"row": 4, "code": "invalid_amount"},
    ]
    with Session() as session:
        assert session.query(ExpectedLedgerEntry).count() == 0
        assert session.query(ActionAuditEntry).count() == 0
    engine.dispose()


def test_submit_is_idempotent_and_rejects_reused_key_for_different_file(tmp_path):
    engine, Session, service = _service(tmp_path)
    content = _csv("invoice-1,12.30,KES,0712345678,2026-03-01T12:00:00+03:00")

    with Session() as session:
        original, replayed = service.submit(
            session,
            tenant_id="tenant-a",
            filename="ledger.csv",
            content=io.BytesIO(content),
            idempotency_key="request-1",
        )
        replay, is_replay = service.submit(
            session,
            tenant_id="tenant-a",
            filename="ledger.csv",
            content=io.BytesIO(content),
            idempotency_key="request-1",
        )
        assert replayed is False
        assert is_replay is True
        assert replay.id == original.id
        assert (
            session.query(ActionAuditEntry)
            .filter_by(
                tenant_id="tenant-a",
                resource_type="expected_ledger_import",
            )
            .count()
            == 1
        )

        with pytest.raises(IdempotencyConflictError):
            service.submit(
                session,
                tenant_id="tenant-a",
                filename="ledger.csv",
                content=_csv(
                    "invoice-2,20.00,KES,0712345678,2026-03-01T12:00:00+03:00"
                ),
                idempotency_key="request-1",
            )
    engine.dispose()


def test_submit_is_scoped_by_tenant_and_accepts_same_key_for_different_tenants(tmp_path):
    engine, Session, service = _service(tmp_path)
    content = _csv(
        "invoice-golden-1,125.50,KES,254712345678,2026-11-24T09:15:00+03:00"
    )

    with Session() as session:
        tenant_a_job, tenant_a_replay = service.submit(
            session,
            tenant_id="tenant-a",
            filename="merchant-ledger.csv",
            content=io.BytesIO(content),
            idempotency_key="shared-synthetic-key",
        )
        tenant_b_job, tenant_b_replay = service.submit(
            session,
            tenant_id="tenant-b",
            filename="merchant-ledger.csv",
            content=io.BytesIO(content),
            idempotency_key="shared-synthetic-key",
        )

        assert tenant_a_replay is False
        assert tenant_b_replay is False
        assert tenant_a_job.id != tenant_b_job.id
        assert tenant_a_job.tenant_id == "tenant-a"
        assert tenant_b_job.tenant_id == "tenant-b"

        tenant_b_processed = service.process(
            session,
            tenant_b_job.id,
            tenant_id="tenant-b",
        )
        assert tenant_b_processed.status == "completed"
        assert tenant_b_processed.records_valid == 1

        with pytest.raises(BatchImportError):
            service.process(
                session,
                tenant_a_job.id,
                tenant_id="tenant-b",
            )
    engine.dispose()


def test_processing_persists_only_valid_rows_and_connector_is_tenant_scoped(tmp_path):
    engine, Session, service = _service(tmp_path)
    event_time = datetime(2026, 3, 1, 9, 0, tzinfo=UTC)
    content = _csv(
        "invoice-1,12.30,KES,0712345678,2026-03-01T12:00:00+03:00",
        "invoice-1,12.30,KES,0712345678,2026-03-01T12:00:00+03:00",
        "invoice-2,12.345,KES,0712345678,2026-03-01T12:00:00+03:00",
    )
    with Session() as session:
        job, _ = service.submit(
            session,
            tenant_id="tenant-a",
            filename="ledger.csv",
            content=content,
            idempotency_key="tenant-a-import",
        )
        processed = service.process(session, job.id, tenant_id="tenant-a")
        assert processed.status == "completed"
        assert processed.records_received == 3
        assert processed.records_valid == 1
        assert processed.records_failed == 2
        assert processed.error_summary == [
            {"row": 3, "code": "duplicate_reference"},
            {"row": 4, "code": "invalid_amount"},
        ]
        assert (
            session.query(ActionAuditEntry)
            .filter_by(
                tenant_id="tenant-a",
                resource_type="expected_ledger_import",
            )
            .count()
            == 2
        )

    connector = ConnectorRegistry(session_factory=Session).get_connector("tenant-a")
    assert isinstance(connector, ExpectedLedgerConnector)
    assert connector is not None
    candidates = connector.fetch_candidate_records(
        since_minutes=15,
        amount=Decimal("12.30"),
        phone_number="254712345678",
        tolerance=Decimal("0.01"),
        event_timestamp=event_time,
    )
    assert candidates == [
        {
            "internal_ref": "invoice-1",
            "reference": "invoice-1",
            "amount": Decimal("12.30"),
            "phone_number": "254712345678",
            "timestamp": event_time.isoformat(),
            "status": "pending",
            "tenant_id": "tenant-a",
            "currency": "KES",
        }
    ]
    with pytest.raises(ConnectorConfigurationError):
        ExpectedLedgerConnector("tenant-b", Session).fetch_candidate_records()
    engine.dispose()


def test_expected_ledger_requires_timezone_and_csv_contract(tmp_path):
    engine, _Session, service = _service(tmp_path)
    with pytest.raises(BatchImportError):
        service.preview(
            filename="ledger.txt",
            content=b"expected_reference,amount,currency,payer_phone,expected_at\n",
        )
    result = service.preview(
        filename="ledger.csv",
        content=_csv("invoice-1,12.30,KES,0712345678,2026-03-01T12:00:00"),
    )
    assert result["records_rejected"] == 1
    assert result["errors"] == [{"row": 2, "code": "expected_at_timezone_required"}]
    invalid_currency = service.preview(
        filename="ledger.csv",
        content=_csv("invoice-2,12.30,,0712345678,2026-03-01T12:00:00+03:00"),
    )
    assert invalid_currency["errors"] == [{"row": 2, "code": "invalid_currency"}]
    engine.dispose()


def test_storage_failure_is_reported_as_failed_job_without_leaking_provider_details(tmp_path):
    engine, Session, service = _service(tmp_path)
    content = _csv("invoice-1,12.30,KES,0712345678,2026-03-01T12:00:00+03:00")
    with Session() as session:
        job, _ = service.submit(
            session,
            tenant_id="tenant-a",
            filename="ledger.csv",
            content=content,
            idempotency_key="storage-failure",
        )

        class FailingStorage(ObjectStorage):
            def open(self, _object_key):
                raise R2StorageError("sanitized storage failure")

        failed = ExpectedLedgerImportService(FailingStorage(str(tmp_path / "objects"))).process(
            session,
            job.id,
            tenant_id="tenant-a",
        )

        assert failed.status == "failed"
        assert failed.error_summary == [{"row": 0, "code": "storage_unavailable"}]
        assert "sanitized storage failure" not in str(failed.error_summary)
    engine.dispose()
