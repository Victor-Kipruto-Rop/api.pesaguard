import csv
import io
import importlib

import pytest

import batch_ingestion
from action_audit import Base as AuditBase
from batch_ingestion import BatchImportError, BatchImportService, ObjectStorage
from event_store import ProcessResult
from models import Base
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

    def ingest(self, provider, payload, *, tenant_id):
        self.calls.append((provider, payload, tenant_id))
        if payload.get("transaction_id") == "bad":
            raise ValueError("invalid transaction")
        return type("Result", (), {"result": ProcessResult.STORED})()


def _csv_content():
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=["transaction_id", "amount", "account_id"])
    writer.writeheader()
    writer.writerow({"transaction_id": "bank-1", "amount": "10.00", "account_id": "acct-1"})
    writer.writerow({"transaction_id": "bad", "amount": "1.00", "account_id": "acct-1"})
    return output.getvalue().encode()


def test_submit_and_process_tracks_batch_counters(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'imports.db'}")
    Base.metadata.create_all(engine)
    AuditBase.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, expire_on_commit=False)
    service = BatchImportService(FakeIngestionService(), ObjectStorage(str(tmp_path / "objects")))

    with Session() as session:
        job = service.submit(
            session,
            tenant_id="tenant-a",
            source="bank",
            filename="statement.csv",
            content=_csv_content(),
        )
        assert job.status == "queued"
        processed = service.process(session, job.id, tenant_id="tenant-a")
        assert processed.status == "failed"
        assert processed.records_received == 2
        assert processed.records_valid == 1
        assert processed.records_failed == 1
        assert processed.completed_at is not None
        assert processed.error_summary[0]["record"] == 2
        findings = session.query(TenantWorkflowRecord).filter_by(tenant_id="tenant-a", domain="data_quality_finding").all()
        assert len(findings) == 1
        assert findings[0].payload["source"] == "batch_import"
        assert findings[0].payload["finding_code"] == "IMPORT_RECORD_INVALID"
        assert findings[0].payload["failed_record_count"] == 1
        assert "record" not in findings[0].payload


def test_submit_rejects_unsupported_formats_and_sources(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'imports.db'}")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, expire_on_commit=False)
    service = BatchImportService(FakeIngestionService(), ObjectStorage(str(tmp_path / "objects")))
    with Session() as session:
        try:
            service.submit(session, tenant_id="tenant-a", source="bank", filename="statement.exe", content=b"x")
        except BatchImportError as exc:
            assert "format" in str(exc)
        else:
            raise AssertionError("unsupported formats must be rejected")
        try:
            service.submit(session, tenant_id="tenant-a", source="unknown", filename="statement.csv", content=b"a\n")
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
            service.submit(
                session,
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
        job = service.submit(
            session,
            tenant_id="tenant-a",
            source="bank",
            filename="statement.csv",
            content=stream,
        )
        assert job.status == "queued"
        assert stream.read_sizes
        assert all(size == 64 * 1024 for size in stream.read_sizes)

        try:
            service.submit(
                session,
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
            service.submit(
                session,
                tenant_id="tenant-a",
                source="bank",
                filename="statement.csv",
                content=b"a,b\n",
            )
    engine.dispose()


def test_process_stops_at_configured_record_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(batch_ingestion, "MAX_IMPORT_RECORDS", 1)
    engine = create_engine(f"sqlite:///{tmp_path / 'record-limit-import.db'}")
    Base.metadata.create_all(engine)
    AuditBase.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, expire_on_commit=False)
    service = BatchImportService(FakeIngestionService(), ObjectStorage(str(tmp_path / "objects")))
    content = b"transaction_id,amount,account_id\none,1.00,acct\ntwo,2.00,acct\n"

    with Session() as session:
        job = service.submit(
            session,
            tenant_id="tenant-a",
            source="bank",
            filename="statement.csv",
            content=content,
        )
        result = service.process(session, job.id, tenant_id="tenant-a")

        assert result.status == "failed"
        assert result.records_received == 1
        assert result.records_valid == 1
        assert result.error_summary[-1]["error"] == "import exceeds the maximum record limit"
    engine.dispose()


def test_running_import_cannot_be_claimed_by_another_worker(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'running-imports.db'}")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, expire_on_commit=False)
    ingestion = FakeIngestionService()
    service = BatchImportService(ingestion, ObjectStorage(str(tmp_path / "objects")))

    with Session() as session:
        job = service.submit(
            session,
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