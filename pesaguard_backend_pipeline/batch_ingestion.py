"""Durable file-import jobs built on top of the provider ingestion boundary."""

from __future__ import annotations

import csv
import io
import json
import logging
import os
import tempfile
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, Mapping, Optional

from ingestion import IngestionError, IngestionService
from models import ImportJob
from partitioning import raw_object_partition
from sqlalchemy import and_, or_
from sqlalchemy.exc import SQLAlchemyError


SUPPORTED_FORMATS = {"csv", "json", "xlsx", "parquet"}
MAX_IMPORT_BYTES = int(os.getenv("PESAGUARD_IMPORT_MAX_BYTES", str(50 * 1024 * 1024)))
MAX_IMPORT_RECORDS = int(os.getenv("PESAGUARD_IMPORT_MAX_RECORDS", "250000"))
IMPORT_JOB_LEASE_SECONDS = max(60, int(os.getenv("PESAGUARD_IMPORT_JOB_LEASE_SECONDS", "600")))
logger = logging.getLogger("pesaguard.batch_ingestion")


class BatchImportError(ValueError):
    """Raised when an import cannot be safely submitted or parsed."""


class ObjectStorage:
    """Small local object-store boundary used by development and tests.

    Production deployments can replace this class with an S3-compatible
    implementation without changing import job or parsing behavior.
    """

    def __init__(self, root: Optional[str] = None):
        self.root = Path(root or os.getenv("PESAGUARD_IMPORT_OBJECT_STORAGE", "var/imports"))

    def _path_for(self, object_key: str) -> Path:
        root = self.root.resolve()
        destination = (root / object_key).resolve()
        try:
            if os.path.commonpath((str(root), str(destination))) != str(root):
                raise BatchImportError("import object path is outside storage root")
        except ValueError as exc:
            raise BatchImportError("import object path is outside storage root") from exc
        return destination

    def put(self, tenant_id: str, job_id: str, filename: str, content: bytes, *, source: str = "unknown", observed_at: Any = None) -> str:
        object_key = f"{raw_object_partition(tenant_id, source, observed_at)}/{job_id}/{filename}"
        destination = self._path_for(object_key)
        destination.parent.mkdir(parents=True, exist_ok=True)
        temporary_path = None
        try:
            with tempfile.NamedTemporaryFile(dir=destination.parent, prefix=".upload-", delete=False) as temporary:
                temporary_path = Path(temporary.name)
                temporary.write(content)
                temporary.flush()
                os.fsync(temporary.fileno())
            os.replace(temporary_path, destination)
        except OSError as exc:
            if temporary_path is not None:
                temporary_path.unlink(missing_ok=True)
            raise BatchImportError("import object could not be stored") from exc
        return object_key

    def get(self, object_key: str) -> bytes:
        path = self._path_for(object_key)
        if not path.is_file():
            raise BatchImportError("import object is not available")
        try:
            return path.read_bytes()
        except OSError as exc:
            raise BatchImportError("import object could not be read") from exc

    def open(self, object_key: str):
        """Open one stored object for incremental worker parsing."""
        path = self._path_for(object_key)
        if not path.is_file():
            raise BatchImportError("import object is not available")
        try:
            return path.open("rb")
        except OSError as exc:
            raise BatchImportError("import object could not be read") from exc

    def delete(self, object_key: str) -> None:
        path = self._path_for(object_key)
        try:
            path.unlink(missing_ok=True)
        except OSError:
            logger.exception("Failed to clean up uncommitted import object")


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


def _preview_value(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False, default=str)[:200]
    return str(value)[:200]


def _records_from_stream(filename: str, stream) -> Iterator[Mapping[str, Any]]:
    file_format = _format_for(filename)
    if file_format == "csv":
        text_stream = io.TextIOWrapper(stream, encoding="utf-8-sig", newline="")
        try:
            reader = csv.DictReader(text_stream)
            if not reader.fieldnames:
                raise BatchImportError("CSV file must contain a header row")
            yield from reader
        except UnicodeDecodeError as exc:
            raise BatchImportError("CSV file must be UTF-8 encoded") from exc
        finally:
            text_stream.detach()
        return
    if file_format == "json":
        try:
            document = json.loads(stream.read(MAX_IMPORT_BYTES + 1).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise BatchImportError("JSON file is invalid") from exc
        if stream.tell() > MAX_IMPORT_BYTES:
            raise BatchImportError("JSON file exceeds the size limit")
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
        workbook = load_workbook(stream, read_only=True, data_only=True)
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
    parquet_file = parquet.ParquetFile(stream)
    for batch in parquet_file.iter_batches(batch_size=1000):
        yield from batch.to_pylist()


def _records_from_bytes(filename: str, content: bytes) -> Iterator[Mapping[str, Any]]:
    if len(content) > MAX_IMPORT_BYTES:
        raise BatchImportError("import file exceeds the size limit")
    yield from _records_from_stream(filename, io.BytesIO(content))


class BatchImportService:
    """Submit and process bounded files through the shared ingestion service."""

    def __init__(self, ingestion_service: IngestionService, storage: Optional[ObjectStorage] = None):
        self.ingestion_service = ingestion_service
        self.storage = storage or ObjectStorage()

    def preview(self, *, source: str, filename: str, content: bytes) -> Dict[str, Any]:
        safe_name = _safe_filename(filename)
        _format_for(safe_name)
        if not content or len(content) > MAX_IMPORT_BYTES:
            raise BatchImportError("import file is empty or exceeds the size limit")
        provider = str(source or "").strip().lower()
        if provider not in self.ingestion_service.adapters:
            raise BatchImportError(f"unsupported import source: {source}")

        records = _records_from_bytes(safe_name, content)
        sample: list[Mapping[str, Any]] = []
        try:
            for _ in range(5):
                record = next(records, None)
                if record is None:
                    break
                sample.append(record)
        finally:
            close_records = getattr(records, "close", None)
            if callable(close_records):
                close_records()
        if not sample:
            raise BatchImportError("import file must contain at least one data record")

        source_headers = list(sample[0])[:50]
        headers = [str(header)[:128] for header in source_headers]
        if not headers:
            raise BatchImportError("import preview requires at least one field")
        return {
            "headers": headers,
            "rows": [
                {
                    header: _preview_value(record.get(source_header))
                    for source_header, header in zip(source_headers, headers)
                }
                for record in sample
            ],
        }

    def submit(
        self,
        session: Any,
        *,
        tenant_id: str,
        source: str,
        filename: str,
        content: bytes,
    ) -> ImportJob:
        tenant = str(tenant_id or "").strip()
        if not tenant:
            raise BatchImportError("tenant context is required")
        if not content or len(content) > MAX_IMPORT_BYTES:
            raise BatchImportError("import file is empty or exceeds the size limit")
        safe_name = _safe_filename(filename)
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
            self.storage.delete(object_key)
            logger.exception("Failed to persist import job metadata")
            raise
        return job

    def process(self, session: Any, import_id: str, *, tenant_id: Optional[str] = None) -> ImportJob:
        query = session.query(ImportJob).filter(ImportJob.id == import_id)
        if tenant_id is not None:
            query = query.filter(ImportJob.tenant_id == tenant_id)
        job = query.first()
        if job is None:
            raise BatchImportError("import job not found")
        if job.status == "completed":
            return job

        now = datetime.now(timezone.utc)
        claim_filter = query.filter(
            or_(
                ImportJob.status.in_(("queued", "failed")),
                and_(
                    ImportJob.status == "running",
                    or_(ImportJob.lease_expires_at.is_(None), ImportJob.lease_expires_at <= now),
                ),
            )
        )
        claimed = claim_filter.update(
            {
                ImportJob.status: "running",
                ImportJob.attempts: ImportJob.attempts + 1,
                ImportJob.records_received: 0,
                ImportJob.records_valid: 0,
                ImportJob.records_failed: 0,
                ImportJob.error_summary: [],
                ImportJob.started_at: now,
                ImportJob.completed_at: None,
                ImportJob.lease_expires_at: now + timedelta(seconds=IMPORT_JOB_LEASE_SECONDS),
            },
            synchronize_session=False,
        )
        session.commit()
        if claimed != 1:
            current = query.first()
            if current is None:
                raise BatchImportError("import job not found")
            if current.status == "completed":
                return current
            if current.status == "running":
                raise BatchImportError("import job is already running")
            raise BatchImportError(f"import job cannot be processed from status {current.status}")
        session.expire_all()
        job = query.first()
        if job is None:
            raise BatchImportError("import job not found")
        errors = []
        try:
            with self.storage.open(job.object_key) as object_stream:
                records = _records_from_stream(job.filename, object_stream)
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
                            if len(errors) < 20:
                                error = (
                                    "record quarantined by data-quality gate"
                                    if result.result.value == "quarantined"
                                    else "transaction persistence failed"
                                )
                                errors.append({"record": job.records_received, "error": error})
                    except (IngestionError, ValueError, TypeError) as exc:
                        job.records_failed += 1
                        if len(errors) < 20:
                            errors.append({"record": job.records_received, "error": str(exc)[:500]})
                    if job.records_received % 100 == 0:
                        job.lease_expires_at = datetime.now(timezone.utc) + timedelta(seconds=IMPORT_JOB_LEASE_SECONDS)
                        session.commit()
            job.status = "completed" if job.records_failed == 0 else "failed"
            job.lease_expires_at = None
        except Exception as exc:
            logger.exception("Import job %s failed", import_id)
            session.rollback()
            job = query.first()
            if job is None:
                raise BatchImportError("import job disappeared while processing") from exc
            job.status = "failed"
            job.lease_expires_at = None
            errors = list(job.error_summary or [])
            if len(errors) < 20:
                errors.append({"record": job.records_received, "error": str(exc)[:500]})
        job.error_summary = errors
        job.completed_at = datetime.now(timezone.utc)
        session.commit()
        return job


def process_batch_import_job(import_id: str, database_url: Optional[str] = None) -> Dict[str, Any]:
    """Worker entry point for RQ/cron scheduled imports."""
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from event_store import EventStore

    url = database_url or os.getenv("DATABASE_URL")
    if not url:
        raise BatchImportError("DATABASE_URL is required for batch processing")
    engine = create_engine(url, connect_args={"check_same_thread": False} if url.startswith("sqlite") else {})
    session_factory = sessionmaker(bind=engine, expire_on_commit=False)
    with session_factory() as session:
        service = BatchImportService(IngestionService(EventStore(database_url=url)))
        job = service.process(session, import_id)
        return {"import_id": job.id, "status": job.status, "records_received": job.records_received}


def process_queued_imports(database_url: Optional[str] = None, limit: int = 10) -> Dict[str, Any]:
    """Bounded scheduler entry point for daily and historical import runs."""
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from event_store import EventStore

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
            job = service.process(session, queued.id)
            processed.append({"import_id": job.id, "status": job.status})
    return {"processed": processed, "count": len(processed)}