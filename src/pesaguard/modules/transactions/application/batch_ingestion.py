"""Durable file-import jobs built on top of the provider ingestion boundary."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import logging
import mimetypes
import os
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, BinaryIO, Dict, Iterator, Mapping, Optional

from action_audit import ActionAuditRecord, persist_audit_event
from pesaguard.core.config.environment import runtime_environment
from pesaguard.modules.transactions.application.ingestion import IngestionError, IngestionService
from models import ImportJob
from partitioning import raw_object_partition
from sqlalchemy.exc import SQLAlchemyError
from workflow_models import TenantWorkflowRecord

V1_SUPPORTED_FORMATS = {"csv"}
SUPPORTED_FORMATS = V1_SUPPORTED_FORMATS | {"json"}
MAX_IMPORT_BYTES = int(os.getenv("PESAGUARD_IMPORT_MAX_BYTES", str(50 * 1024 * 1024)))
MAX_IMPORT_RECORDS = int(os.getenv("PESAGUARD_IMPORT_MAX_RECORDS", "250000"))
logger = logging.getLogger("pesaguard.batch_import")


class BatchImportError(ValueError):
    """Raised when an import cannot be safely submitted or parsed."""


class ObjectStorage:
    """Local development storage or durable shared Cloudflare R2 storage."""

    def __init__(self, root: Optional[str] = None):
        environment = runtime_environment()
        if root is not None:
            if environment in {"production", "staging"}:
                raise BatchImportError("local import storage is not allowed in production or staging")
            self.backend = "local"
            self.root: Optional[Path] = Path(root)
            self._r2 = None
            return

        backend = os.getenv("PESAGUARD_IMPORT_STORAGE_BACKEND", "").strip().lower()
        if not backend:
            backend = "r2" if environment in {"production", "staging"} else "local"
        if backend == "local":
            if environment in {"production", "staging"}:
                raise BatchImportError("local import storage is not allowed in production or staging")
            self.backend = "local"
            self.root = Path(os.getenv("PESAGUARD_IMPORT_OBJECT_STORAGE", "var/imports"))
            self._r2 = None
        elif backend == "r2":
            from r2_storage import R2ObjectStore

            self.backend = "r2"
            self.root = None
            self._r2 = R2ObjectStore()
        else:
            raise BatchImportError("PESAGUARD_IMPORT_STORAGE_BACKEND must be local or r2")

    def put(
        self,
        tenant_id: str,
        job_id: str,
        filename: str,
        content: bytes | BinaryIO,
        *,
        source: str = "unknown",
        observed_at: Any = None,
    ) -> str:
        object_key = f"{raw_object_partition(tenant_id, source, observed_at)}/{job_id}/{filename}"
        object_key = self._validate_key(object_key)
        if self.backend == "r2":
            with tempfile.SpooledTemporaryFile(max_size=8 * 1024 * 1024, mode="w+b") as temporary:
                self._copy_bounded(content, temporary)
                temporary.seek(0)
                content_type = mimetypes.guess_type(filename)[0] or "application/octet-stream"
                self._r2.put_stream(object_key, temporary, content_type)
        else:
            destination = self._local_path(object_key)
            destination.parent.mkdir(parents=True, exist_ok=True)
            temporary = destination.with_name(f".{destination.name}.{uuid.uuid4().hex}.tmp")
            try:
                with temporary.open("xb") as target:
                    self._copy_bounded(content, target)
                os.replace(temporary, destination)
            finally:
                temporary.unlink(missing_ok=True)
        return object_key

    def open(self, object_key: str) -> BinaryIO:
        if self.backend == "r2":
            return self._r2.open_stream(self._validate_key(object_key))
        path = self._local_path(object_key)
        if not path.is_file():
            raise BatchImportError("import object is not available")
        return path.open("rb")

    def get(self, object_key: str) -> bytes:
        with self.open(object_key) as stream:
            return stream.read()

    def delete(self, object_key: str) -> None:
        if self.backend == "r2":
            self._r2.delete(self._validate_key(object_key))
            return
        self._local_path(object_key).unlink(missing_ok=True)

    @staticmethod
    def _copy_bounded(content: bytes | BinaryIO, target: BinaryIO) -> int:
        stream = io.BytesIO(content) if isinstance(content, bytes) else content
        total_bytes = 0
        while True:
            chunk = stream.read(64 * 1024)
            if not chunk:
                break
            if not isinstance(chunk, bytes):
                raise BatchImportError("import file stream must be binary")
            total_bytes += len(chunk)
            if total_bytes > MAX_IMPORT_BYTES:
                raise BatchImportError("import file is empty or exceeds the size limit")
            target.write(chunk)
        if total_bytes == 0:
            raise BatchImportError("import file is empty or exceeds the size limit")
        return total_bytes

    def _local_path(self, object_key: str) -> Path:
        if self.root is None:
            raise BatchImportError("local import storage is unavailable")
        root = self.root.resolve()
        path = (root / self._validate_key(object_key)).resolve()
        if root not in path.parents:
            raise BatchImportError("import object key is invalid")
        return path

    @staticmethod
    def _validate_key(object_key: str) -> str:
        if (
            not isinstance(object_key, str)
            or not object_key
            or object_key.startswith(("/", "\\"))
            or any(part in {"", ".", ".."} for part in object_key.replace("\\", "/").split("/"))
        ):
            raise BatchImportError("import object key is invalid")
        return object_key


def _format_for(filename: str) -> str:
    suffix = Path(filename).suffix.lower().lstrip(".")
    if suffix not in SUPPORTED_FORMATS:
        raise BatchImportError(f"unsupported import format: {suffix or 'unknown'}")
    return suffix


def _safe_filename(filename: str) -> str:
    name = Path(filename or "").name
    if not name or name in {".", ".."} or len(name) > 255:
        raise BatchImportError("a valid filename is required")
    return name


def _records_from_stream(filename: str, content: BinaryIO) -> Iterator[Mapping[str, Any]]:
    file_format = _format_for(filename)
    if file_format == "csv":
        text_stream = io.TextIOWrapper(content, encoding="utf-8-sig", newline="")
        reader = csv.DictReader(text_stream)
        if not reader.fieldnames:
            raise BatchImportError("CSV file must contain a header row")
        yield from reader
        return
    if file_format == "json":
        try:
            document = json.load(io.TextIOWrapper(content, encoding="utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise BatchImportError("JSON file is invalid") from exc
        records = document.get("records") if isinstance(document, dict) else document
        if not isinstance(records, list):
            raise BatchImportError("JSON file must contain an array or a records array")
        for record in records:
            if not isinstance(record, Mapping):
                raise BatchImportError("JSON records must be objects")
            yield record
        return
    if file_format == "xlsx":
        try:
            from openpyxl import load_workbook
        except ImportError as exc:
            raise BatchImportError("XLSX imports require the openpyxl package") from exc
        workbook = load_workbook(content, read_only=True, data_only=True)
        try:
            sheet = workbook.active
            rows = sheet.iter_rows(values_only=True)
            headers = [str(value).strip() if value is not None else "" for value in next(rows, ())]
            if not headers or not any(headers):
                raise BatchImportError("XLSX file must contain a header row")
            for values in rows:
                yield {header: value for header, value in zip(headers, values) if header}
        finally:
            workbook.close()
        return
    try:
        import pyarrow.parquet as parquet
    except ImportError as exc:
        raise BatchImportError("Parquet imports require the pyarrow package") from exc
    table = parquet.read_table(content)
    yield from table.to_pylist()


def _records_from_bytes(filename: str, content: bytes) -> Iterator[Mapping[str, Any]]:
    yield from _records_from_stream(filename, io.BytesIO(content))



def _persist_import_quality_findings(
    session: Any,
    job: ImportJob,
    failure_counts: Mapping[str, int],
    sample_records: Mapping[str, list[int]],
) -> None:
    """Persist aggregated, retry-safe import validation findings without row payloads."""
    for code, count in failure_counts.items():
        if count <= 0:
            continue
        digest = hashlib.sha256(f"{job.tenant_id}:{job.id}:{code}".encode("utf-8")).hexdigest()[:32]
        finding_id = f"dq_{digest}"
        record = session.get(TenantWorkflowRecord, finding_id)
        now = datetime.now(timezone.utc)
        previous_payload = dict(record.payload or {}) if record is not None else {}
        previous_samples = previous_payload.get("sample_record_numbers", [])
        payload = {
            "source": "batch_import",
            "finding_code": code,
            "import_id": job.id,
            "source_name": job.source,
            "failed_record_count": max(int(previous_payload.get("failed_record_count", 0)), int(count)),
            "sample_record_numbers": sorted(set(
                [int(value) for value in previous_samples if isinstance(value, int)]
                + [int(value) for value in sample_records.get(code, []) if isinstance(value, int)]
            ))[:10],
            "severity": "warning" if code != "IMPORT_FILE_PROCESSING_FAILED" else "high",
        }
        is_new = record is None
        if is_new:
            record = TenantWorkflowRecord(
                id=finding_id,
                tenant_id=job.tenant_id,
                domain="data_quality_finding",
                status="open",
                title=("Import quality: " + code.replace("_", " ").lower())[:200],
                description="Aggregated import validation finding. Inspect the import job's bounded error summary for operator context.",
                payload=payload,
                created_by="batch_import_worker",
                updated_by="batch_import_worker",
            )
            session.add(record)
            session.flush()
        else:
            record.payload = payload
            record.updated_by = "batch_import_worker"
            record.updated_at = now
            record.version += 1
        audit = ActionAuditRecord(
            tenant_id=job.tenant_id,
            actor="batch_import_worker",
            actor_id="batch_import_worker",
            actor_type="system",
            action="configuration.created" if is_new else "configuration.updated",
            category="operations",
            outcome="success",
            resource_type="data_quality_finding",
            resource_id=finding_id,
            idempotency_key=f"import-quality:{finding_id}:{record.version}",
            details={
                "source": "batch_import",
                "import_id": job.id,
                "finding_code": code,
                "failed_record_count": int(count),
            },
        )
        persist_audit_event(session, audit, event_type="workflow.data_quality_finding")


class BatchImportService:
    """Submit and process bounded files through the shared ingestion service."""

    def __init__(self, ingestion_service: IngestionService, storage: Optional[ObjectStorage] = None):
        self.ingestion_service = ingestion_service
        self.storage = storage or ObjectStorage()

    def submit(
        self,
        session: Any,
        *,
        tenant_id: str,
        source: str,
        filename: str,
        content: bytes | BinaryIO,
    ) -> ImportJob:
        tenant = str(tenant_id or "").strip()
        if not tenant:
            raise BatchImportError("tenant context is required")
        safe_name = _safe_filename(filename)
        v1_format = _format_for(safe_name)
        if v1_format not in V1_SUPPORTED_FORMATS:
            raise BatchImportError(f"unsupported import format: {v1_format}")
        file_format = _format_for(safe_name)
        provider = str(source or "").strip().lower()
        if provider not in self.ingestion_service.adapters:
            raise BatchImportError(f"unsupported import source: {source}")
        job_id = f"imp_{uuid.uuid4().hex}"
        object_key = self.storage.put(tenant, job_id, safe_name, content, source=provider)
        job = ImportJob(
            id=job_id,
            tenant_id=tenant,
            source=provider,
            filename=safe_name,
            file_format=file_format,
            object_key=object_key,
            status="queued",
        )
        session.add(job)
        try:
            session.commit()
        except SQLAlchemyError:
            session.rollback()
            try:
                self.storage.delete(object_key)
            except Exception as cleanup_error:
                logger.error(
                    "Failed cleaning up unclaimed import object error_type=%s",
                    type(cleanup_error).__name__,
                )
            raise
        return job

    def process(self, session: Any, import_id: str, *, tenant_id: Optional[str] = None) -> ImportJob:
        query = session.query(ImportJob).filter(ImportJob.id == import_id)
        if tenant_id is not None:
            query = query.filter(ImportJob.tenant_id == tenant_id)
        job = query.with_for_update().first()
        if job is None:
            raise BatchImportError("import job not found")
        if job.source == "expected_ledger":
            raise BatchImportError("expected-ledger imports require their dedicated processor")
        if job.status != "queued":
            return job
        job.status = "running"
        job.started_at = datetime.now(timezone.utc)
        session.commit()
        errors = list(job.error_summary or [])
        failure_counts: Dict[str, int] = {}
        sample_records: Dict[str, list[int]] = {}

        def record_failure(code: str) -> None:
            failure_counts[code] = failure_counts.get(code, 0) + 1
            samples = sample_records.setdefault(code, [])
            if len(samples) < 10:
                samples.append(max(1, int(job.records_received)))

        try:
            with self.storage.open(job.object_key) as content:
                records = _records_from_stream(job.filename, content)
                for record in records:
                    if job.records_received >= MAX_IMPORT_RECORDS:
                        raise BatchImportError("import exceeds the maximum record limit")
                    job.records_received += 1
                    try:
                        result = self.ingestion_service.ingest(job.source, record, tenant_id=job.tenant_id)
                        if result.result.value in {"stored", "duplicate"}:
                            job.records_valid += 1
                        else:
                            job.records_failed += 1
                            record_failure("IMPORT_PERSISTENCE_FAILED")
                            if len(errors) < 20:
                                errors.append({"record": job.records_received, "error": "transaction persistence failed"})
                    except (IngestionError, ValueError, TypeError) as exc:
                        job.records_failed += 1
                        record_failure("IMPORT_RECORD_INVALID")
                        if len(errors) < 20:
                            errors.append({"record": job.records_received, "error": str(exc)[:500]})
                    if job.records_received % 100 == 0:
                        session.commit()
            job.status = "completed" if job.records_failed == 0 else "failed"
        except Exception as exc:
            job.status = "failed"
            record_failure("IMPORT_FILE_PROCESSING_FAILED")
            if len(errors) < 20:
                errors.append({"record": job.records_received, "error": str(exc)[:500]})
        job.error_summary = errors
        job.completed_at = datetime.now(timezone.utc)
        _persist_import_quality_findings(session, job, failure_counts, sample_records)
        session.commit()
        return job


def process_batch_import_job(import_id: str, database_url: Optional[str] = None) -> Dict[str, Any]:
    """Worker entry point for RQ/cron scheduled imports."""
    from event_store import EventStore
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    url = database_url or os.getenv("DATABASE_URL")
    if not url:
        raise BatchImportError("DATABASE_URL is required for batch processing")
    engine = create_engine(url, connect_args={"check_same_thread": False} if url.startswith("sqlite") else {})
    session_factory = sessionmaker(bind=engine, expire_on_commit=False)
    with session_factory() as session:
        queued = session.query(ImportJob).filter(ImportJob.id == import_id).first()
        if queued is not None and queued.source == "expected_ledger":
            from expected_ledger import ExpectedLedgerImportService

            job = ExpectedLedgerImportService().process(session, import_id)
        else:
            service = BatchImportService(IngestionService(EventStore(database_url=url)))
            job = service.process(session, import_id)
        return {"import_id": job.id, "status": job.status, "records_received": job.records_received}


def process_queued_imports(database_url: Optional[str] = None, limit: int = 10) -> Dict[str, Any]:
    """Bounded scheduler entry point for daily and historical import runs."""
    from event_store import EventStore
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    url = database_url or os.getenv("DATABASE_URL")
    if not url:
        raise BatchImportError("DATABASE_URL is required for scheduled imports")
    engine = create_engine(url, connect_args={"check_same_thread": False} if url.startswith("sqlite") else {})
    session_factory = sessionmaker(bind=engine, expire_on_commit=False)
    processed = []
    with session_factory() as session:
        service = BatchImportService(IngestionService(EventStore(database_url=url)))
        jobs = session.query(ImportJob).filter(ImportJob.status == "queued").order_by(ImportJob.created_at).limit(max(1, min(int(limit), 100))).all()
        for queued in jobs:
            if queued.source == "expected_ledger":
                from expected_ledger import ExpectedLedgerImportService

                job = ExpectedLedgerImportService().process(session, queued.id)
            else:
                job = service.process(session, queued.id)
            processed.append({"import_id": job.id, "status": job.status})
    return {"processed": processed, "count": len(processed)}