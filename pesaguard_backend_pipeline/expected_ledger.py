"""Tenant-scoped CSV import and reconciliation access for expected payments."""

from __future__ import annotations

import csv
import hashlib
import io
import logging
import re
import tempfile
import uuid
from collections.abc import Iterator, Mapping
from datetime import UTC, datetime, timedelta
from decimal import Decimal, InvalidOperation
from typing import Any, BinaryIO

from action_audit import ActionAuditRecord, persist_audit_event
from base_connector import BaseConnector, ConnectorConfigurationError
from batch_ingestion import (
    MAX_IMPORT_RECORDS,
    BatchImportError,
    ObjectStorage,
    _safe_filename,
)
from models import ExpectedLedgerEntry, ImportJob
from normalization import NormalizationError, normalize_currency, normalize_phone
from r2_storage import R2StorageError
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

logger = logging.getLogger("pesaguard.expected_ledger")

EXPECTED_LEDGER_SCHEMA_VERSION = "1"
EXPECTED_LEDGER_FIELDS = frozenset(
    {
        "expected_reference",
        "amount",
        "currency",
        "payer_phone",
        "expected_at",
    }
)
_AMOUNT_PATTERN = re.compile(r"^(?:0|[1-9][0-9]*)(?:\.[0-9]{1,2})?$")
_KENYAN_MOBILE_PATTERN = re.compile(r"^254[71][0-9]{8}$")
_MAX_PREVIEW_ROWS = 10
_MAX_ERROR_ROWS = 20
_COMMIT_EVERY = 100


class IdempotencyConflictError(BatchImportError):
    """Raised when an idempotency key is reused for different content."""


class ExpectedLedgerRowError(ValueError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _spool_and_hash(content: bytes | BinaryIO) -> tuple[BinaryIO, str]:
    spool = tempfile.SpooledTemporaryFile(max_size=8 * 1024 * 1024, mode="w+b")  # noqa: SIM115
    try:
        ObjectStorage._copy_bounded(content, spool)
        spool.seek(0)
        digest = hashlib.sha256()
        while chunk := spool.read(64 * 1024):
            digest.update(chunk)
        spool.seek(0)
        return spool, digest.hexdigest()
    except (BatchImportError, OSError):
        spool.close()
        raise


def _idempotency_digest(value: str) -> str:
    key = str(value or "").strip()
    if (
        not key
        or len(key) > 255
        or any(ord(char) < 32 or ord(char) == 127 for char in key)
    ):
        raise BatchImportError("a valid Idempotency-Key header is required")
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def _iter_csv_rows(content: BinaryIO) -> Iterator[tuple[int, Mapping[str, Any]]]:
    text_stream = io.TextIOWrapper(content, encoding="utf-8-sig", newline="")
    try:
        reader = csv.DictReader(text_stream)
        headers = [str(header or "").strip() for header in (reader.fieldnames or [])]
        if not headers or len(headers) != len(set(headers)):
            raise BatchImportError(
                "expected-ledger CSV must have unique column headers"
            )
        if set(headers) != EXPECTED_LEDGER_FIELDS:
            raise BatchImportError(
                "expected-ledger CSV columns must be expected_reference, amount, currency, payer_phone, expected_at"
            )
        reader.fieldnames = headers
        for row_number, row in enumerate(reader, start=2):
            if None in row:
                yield row_number, {"__row_error__": "wrong_column_count"}
            elif not any(str(value or "").strip() for value in row.values()):
                continue
            else:
                yield row_number, row
    except (csv.Error, UnicodeDecodeError) as exc:
        raise BatchImportError(
            "expected-ledger CSV is malformed or is not valid UTF-8"
        ) from exc
    finally:
        try:
            text_stream.detach()
        except ValueError:
            pass


def _normalize_row(row: Mapping[str, Any]) -> dict[str, Any]:
    if row.get("__row_error__"):
        raise ExpectedLedgerRowError(str(row["__row_error__"]))
    reference = str(row.get("expected_reference") or "").strip()
    if not reference or len(reference) > 128:
        raise ExpectedLedgerRowError("invalid_reference")

    amount_text = str(row.get("amount") or "").strip()
    if not _AMOUNT_PATTERN.fullmatch(amount_text):
        raise ExpectedLedgerRowError("invalid_amount")
    try:
        amount = Decimal(amount_text)
    except InvalidOperation as exc:
        raise ExpectedLedgerRowError("invalid_amount") from exc
    if not amount.is_finite() or amount <= 0 or amount >= Decimal(10000000000000000):
        raise ExpectedLedgerRowError("invalid_amount")
    if amount != amount.quantize(Decimal("0.01")):
        raise ExpectedLedgerRowError("invalid_amount")

    raw_currency = str(row.get("currency") or "").strip()
    if not raw_currency:
        raise ExpectedLedgerRowError("invalid_currency")
    try:
        currency = normalize_currency(raw_currency)
    except NormalizationError as exc:
        raise ExpectedLedgerRowError("invalid_currency") from exc
    if not re.fullmatch(r"[A-Z]{3}", currency):
        raise ExpectedLedgerRowError("invalid_currency")

    try:
        phone = normalize_phone(row.get("payer_phone"))
    except NormalizationError as exc:
        raise ExpectedLedgerRowError("invalid_payer_phone") from exc
    phone_digits = phone.lstrip("+")
    if not _KENYAN_MOBILE_PATTERN.fullmatch(phone_digits):
        raise ExpectedLedgerRowError("invalid_payer_phone")

    raw_timestamp = str(row.get("expected_at") or "").strip()
    try:
        expected_at = datetime.fromisoformat(raw_timestamp)
    except (TypeError, ValueError) as exc:
        raise ExpectedLedgerRowError("invalid_expected_at") from exc
    if expected_at.tzinfo is None or expected_at.utcoffset() is None:
        raise ExpectedLedgerRowError("expected_at_timezone_required")

    return {
        "expected_reference": reference,
        "expected_amount": amount,
        "currency": currency,
        "payer_phone": phone_digits,
        "expected_at": expected_at.astimezone(UTC),
    }


def _validate_idempotency_header(content: BinaryIO) -> None:
    iterator = _iter_csv_rows(content)
    try:
        if next(iterator, None) is None:
            raise BatchImportError(
                "expected-ledger CSV must contain at least one record"
            )
    finally:
        iterator.close()
        content.seek(0)


class ExpectedLedgerImportService:
    """Preview, persist, and process expected-ledger CSV files in bounded streams."""

    def __init__(self, storage: ObjectStorage | None = None):
        self.storage = storage or ObjectStorage()

    def preview(self, *, filename: str, content: bytes | BinaryIO) -> dict[str, Any]:
        safe_name = _safe_filename(filename)
        if not safe_name.lower().endswith(".csv"):
            raise BatchImportError("expected-ledger imports require a CSV file")
        spool, _ = _spool_and_hash(content)
        received = accepted = rejected = 0
        seen_references: set[str] = set()
        preview_rows: list[dict[str, Any]] = []
        errors: list[dict[str, Any]] = []
        try:
            for row_number, row in _iter_csv_rows(spool):
                if received >= MAX_IMPORT_RECORDS:
                    raise BatchImportError("import exceeds the maximum record limit")
                received += 1
                try:
                    normalized = _normalize_row(row)
                    reference = normalized["expected_reference"]
                    if reference in seen_references:
                        raise ExpectedLedgerRowError("duplicate_reference")
                    seen_references.add(reference)
                    accepted += 1
                    if len(preview_rows) < _MAX_PREVIEW_ROWS:
                        preview_rows.append(
                            {
                                "row": row_number,
                                "expected_reference": reference,
                                "amount": str(normalized["expected_amount"]),
                                "currency": normalized["currency"],
                                "expected_at": normalized["expected_at"].isoformat(),
                            }
                        )
                except ExpectedLedgerRowError as exc:
                    rejected += 1
                    if len(errors) < _MAX_ERROR_ROWS:
                        errors.append({"row": row_number, "code": exc.code})
        finally:
            spool.close()
        if received == 0:
            raise BatchImportError(
                "expected-ledger CSV must contain at least one record"
            )
        return {
            "schema_version": EXPECTED_LEDGER_SCHEMA_VERSION,
            "records_received": received,
            "records_accepted": accepted,
            "records_rejected": rejected,
            "preview": preview_rows,
            "errors": errors,
        }

    def submit(
        self,
        session: Any,
        *,
        tenant_id: str,
        filename: str,
        content: bytes | BinaryIO,
        idempotency_key: str,
        actor_id: str = "api",
    ) -> tuple[ImportJob, bool]:
        tenant = str(tenant_id or "").strip()
        if not tenant:
            raise BatchImportError("tenant context is required")
        safe_name = _safe_filename(filename)
        if not safe_name.lower().endswith(".csv"):
            raise BatchImportError("expected-ledger imports require a CSV file")
        key_digest = _idempotency_digest(idempotency_key)
        spool, content_digest = _spool_and_hash(content)
        object_key: str | None = None
        try:
            _validate_idempotency_header(spool)
            existing = self._existing_job(session, tenant, key_digest)
            if existing is not None:
                if existing.content_sha256 != content_digest:
                    raise IdempotencyConflictError(
                        "Idempotency-Key was already used with different file content"
                    )
                return existing, True

            job_id = f"imp_{uuid.uuid4().hex}"
            object_key = self.storage.put(
                tenant,
                job_id,
                safe_name,
                spool,
                source="expected-ledger",
            )
            job = ImportJob(
                id=job_id,
                tenant_id=tenant,
                source="expected_ledger",
                filename=safe_name,
                file_format="csv",
                object_key=object_key,
                idempotency_key=key_digest,
                content_sha256=content_digest,
                status="queued",
            )
            session.add(job)
            try:
                persist_audit_event(
                    session,
                    ActionAuditRecord(
                        tenant_id=tenant,
                        actor=actor_id,
                        actor_id=actor_id,
                        actor_type="user" if actor_id != "api" else "service",
                        action="import.created",
                        category="operations",
                        outcome="success",
                        resource_type="expected_ledger_import",
                        resource_id=job_id,
                        idempotency_key=f"expected-ledger-import-created:{job_id}",
                        details={
                            "schema_version": EXPECTED_LEDGER_SCHEMA_VERSION,
                            "file_format": "csv",
                            "content_sha256": content_digest,
                        },
                    ),
                    event_type="expected_ledger.import_created",
                )
                session.commit()
            except IntegrityError:
                session.rollback()
                self._delete_unclaimed(object_key)
                existing = self._existing_job(session, tenant, key_digest)
                if existing is None:
                    raise
                if existing.content_sha256 != content_digest:
                    raise IdempotencyConflictError(
                        "Idempotency-Key was already used with different file content"
                    )
                return existing, True
            except SQLAlchemyError:
                session.rollback()
                self._delete_unclaimed(object_key)
                raise
            return job, False
        finally:
            spool.close()

    def process(
        self, session: Any, import_id: str, *, tenant_id: str | None = None
    ) -> ImportJob:
        query = session.query(ImportJob).filter(
            ImportJob.id == import_id,
            ImportJob.source == "expected_ledger",
        )
        if tenant_id is not None:
            query = query.filter(ImportJob.tenant_id == tenant_id)
        job = query.with_for_update().first()
        if job is None:
            raise BatchImportError("expected-ledger import job not found")
        if job.status != "queued":
            return job

        job.status = "running"
        job.started_at = datetime.now(UTC)
        session.commit()
        errors: list[dict[str, Any]] = []
        seen_references: set[str] = set()
        try:
            with self.storage.open(job.object_key) as content:
                for row_number, row in _iter_csv_rows(content):
                    if job.records_received >= MAX_IMPORT_RECORDS:
                        raise BatchImportError(
                            "import exceeds the maximum record limit"
                        )
                    job.records_received += 1
                    try:
                        normalized = _normalize_row(row)
                        reference = normalized["expected_reference"]
                        if reference in seen_references:
                            raise ExpectedLedgerRowError("duplicate_reference")
                        seen_references.add(reference)
                        entry = ExpectedLedgerEntry(
                            id=f"exp_{uuid.uuid4().hex}",
                            tenant_id=job.tenant_id,
                            import_id=job.id,
                            row_number=row_number,
                            **normalized,
                        )
                        try:
                            with session.begin_nested():
                                session.add(entry)
                                session.flush()
                        except IntegrityError:
                            job.records_failed += 1
                            if len(errors) < _MAX_ERROR_ROWS:
                                errors.append(
                                    {"row": row_number, "code": "duplicate_reference"}
                                )
                        else:
                            job.records_valid += 1
                    except ExpectedLedgerRowError as exc:
                        job.records_failed += 1
                        if len(errors) < _MAX_ERROR_ROWS:
                            errors.append({"row": row_number, "code": exc.code})
                    if job.records_received % _COMMIT_EVERY == 0:
                        session.commit()
        except (BatchImportError, OSError, R2StorageError) as exc:
            session.rollback()
            job = (
                session.query(ImportJob)
                .filter(
                    ImportJob.id == import_id,
                    ImportJob.tenant_id == job.tenant_id,
                    ImportJob.source == "expected_ledger",
                )
                .with_for_update()
                .first()
            )
            if job is None:
                raise BatchImportError("expected-ledger import job not found") from exc
            session.query(ExpectedLedgerEntry).filter(
                ExpectedLedgerEntry.tenant_id == job.tenant_id,
                ExpectedLedgerEntry.import_id == job.id,
            ).delete(synchronize_session=False)
            job.records_valid = 0
            job.records_failed = max(1, job.records_failed)
            job.status = "failed"
            errors = [
                {
                    "row": job.records_received,
                    "code": "invalid_file"
                    if isinstance(exc, BatchImportError)
                    else "storage_unavailable",
                }
            ]
        except SQLAlchemyError:
            session.rollback()
            raise

        job.error_summary = errors
        job.completed_at = datetime.now(UTC)
        if job.status == "running":
            job.status = "completed"
        persist_audit_event(
            session,
            ActionAuditRecord(
                tenant_id=job.tenant_id,
                actor="expected_ledger_worker",
                actor_id="expected_ledger_worker",
                actor_type="system",
                action="import.completed"
                if job.status == "completed"
                else "import.failed",
                category="operations",
                outcome="success" if job.status == "completed" else "failure",
                resource_type="expected_ledger_import",
                resource_id=job.id,
                idempotency_key=f"expected-ledger-import-finished:{job.id}",
                details={
                    "records_received": job.records_received,
                    "records_accepted": job.records_valid,
                    "records_rejected": job.records_failed,
                    "error_codes": sorted(
                        {
                            str(item.get("code"))
                            for item in errors
                            if isinstance(item, dict) and item.get("code")
                        }
                    ),
                },
            ),
            event_type="expected_ledger.import_finished",
        )
        session.commit()
        return job

    @staticmethod
    def _existing_job(
        session: Any, tenant_id: str, key_digest: str
    ) -> ImportJob | None:
        return (
            session.query(ImportJob)
            .filter(
                ImportJob.tenant_id == tenant_id,
                ImportJob.source == "expected_ledger",
                ImportJob.idempotency_key == key_digest,
            )
            .first()
        )

    def _delete_unclaimed(self, object_key: str) -> None:
        try:
            self.storage.delete(object_key)
        except (BatchImportError, OSError, R2StorageError) as exc:
            logger.error(
                "Failed cleaning up unclaimed expected-ledger object error_type=%s",
                type(exc).__name__,
            )


class ExpectedLedgerConnector(BaseConnector):
    """Bounded, tenant-scoped candidate query over completed expected-ledger imports."""

    def __init__(self, tenant_id: str, session_factory: Any):
        self.tenant_id = tenant_id
        self.session_factory = session_factory

    def fetch_recent_records(self, since_minutes: int = 15) -> list[dict[str, Any]]:
        return self.fetch_candidate_records(since_minutes=since_minutes)

    def fetch_candidate_records(
        self,
        since_minutes: int = 15,
        amount: Decimal | None = None,
        phone_number: str | None = None,
        tolerance: Decimal | None = None,
        limit: int = 500,
        event_timestamp: datetime | None = None,
    ) -> list[dict[str, Any]]:
        from sqlalchemy import and_

        bounded_since = max(1, min(int(since_minutes), 10080))
        bounded_limit = max(1, min(int(limit), 5000))
        with self.session_factory() as session:
            has_completed_import = (
                session.query(ImportJob.id)
                .filter(
                    ImportJob.tenant_id == self.tenant_id,
                    ImportJob.source == "expected_ledger",
                    ImportJob.status == "completed",
                    ImportJob.records_valid > 0,
                )
                .first()
            )
            if has_completed_import is None:
                raise ConnectorConfigurationError(
                    "Expected-ledger data is not available for this tenant"
                )

            timestamp = event_timestamp or datetime.now(UTC)
            if timestamp.tzinfo is None or timestamp.utcoffset() is None:
                raise ValueError("event timestamp must be timezone-aware")
            delta = timedelta(minutes=bounded_since)
            conditions = [
                ExpectedLedgerEntry.tenant_id == self.tenant_id,
                ExpectedLedgerEntry.expected_at >= timestamp - delta,
                ExpectedLedgerEntry.expected_at <= timestamp + delta,
            ]
            if amount is not None and tolerance is not None:
                conditions.append(
                    ExpectedLedgerEntry.expected_amount.between(
                        max(Decimal(0), amount - tolerance),
                        amount + tolerance,
                    )
                )
            if phone_number:
                phone_digits = re.sub(r"\D", "", str(phone_number))
                conditions.append(ExpectedLedgerEntry.payer_phone == phone_digits)
            entries = (
                session.query(ExpectedLedgerEntry)
                .filter(and_(*conditions))
                .order_by(
                    ExpectedLedgerEntry.expected_at.desc(), ExpectedLedgerEntry.id.asc()
                )
                .limit(bounded_limit)
                .all()
            )
            records = []
            for entry in entries:
                record_time = entry.expected_at
                if record_time.tzinfo is None or record_time.utcoffset() is None:
                    record_time = record_time.replace(tzinfo=UTC)
                else:
                    record_time = record_time.astimezone(UTC)
                records.append(
                    {
                        "internal_ref": entry.expected_reference,
                        "reference": entry.expected_reference,
                        "amount": Decimal(entry.expected_amount),
                        "phone_number": entry.payer_phone,
                        "timestamp": record_time.isoformat(),
                        "status": "pending",
                        "tenant_id": entry.tenant_id,
                        "currency": entry.currency,
                    }
                )
            return records
