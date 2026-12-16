"""Tenant-scoped CSV import and reconciliation access for expected payments."""

from __future__ import annotations

import csv
import hashlib
import io
import logging
import re
import tempfile
import uuid
import zipfile
from collections.abc import Callable, Iterator, Mapping
from datetime import UTC, date, datetime, time, timedelta
from decimal import Decimal, InvalidOperation
from typing import Any, BinaryIO
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from action_audit import ActionAuditRecord, persist_audit_event
from base_connector import BaseConnector, ConnectorConfigurationError
from batch_ingestion import (
    MAX_IMPORT_RETRIES,
    MAX_IMPORT_RECORDS,
    BatchImportError,
    ImportJobIneligibleError,
    ObjectStorage,
    _safe_filename,
)
from models import ExpectedLedgerEntry, ExpectedPaymentChange, ImportJob, Organization, UserAccount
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
_MAX_ERROR_ROWS = 1000
_COMMIT_EVERY = 100
_MAX_XLSX_EXPANDED_BYTES = 64 * 1024 * 1024
_EXPECTED_LEDGER_ALIASES = {
    "expected_reference": ("expectedreference", "reference", "invoicereference", "invoice", "accountreference"),
    "amount": ("amount", "expectedamount", "total"),
    "currency": ("currency", "currencycode"),
    "payer_phone": ("payerphone", "phonenumber", "phone", "msisdn", "customerphone"),
    "expected_at": ("expectedat", "expecteddate", "date", "transactiondate", "timestamp", "paymentdate"),
}
_NAIROBI = ZoneInfo("Africa/Nairobi")
_UTC = ZoneInfo("UTC")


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


def _header_names(values: Any) -> list[str]:
    headers = [str(value or "").strip() for value in (values or [])]
    if (
        not headers
        or len(headers) > 200
        or any(not header or len(header) > 200 for header in headers)
        or len(headers) != len(set(headers))
    ):
        raise BatchImportError("The worksheet must have unique, non-empty column headers.")
    return headers


def _suggest_mapping(headers: list[str]) -> dict[str, str | None]:
    normalized_headers: dict[str, str] = {}
    ambiguous_headers: set[str] = set()
    for header in headers:
        normalized = re.sub(r"[^a-z0-9]", "", header.casefold())
        if normalized in normalized_headers:
            ambiguous_headers.add(normalized)
        else:
            normalized_headers[normalized] = header
    return {
        field: next(
            (
                normalized_headers[alias]
                for alias in aliases
                if alias in normalized_headers and alias not in ambiguous_headers
            ),
            None,
        )
        for field, aliases in _EXPECTED_LEDGER_ALIASES.items()
    }


def _resolve_column_mapping(
    headers: list[str],
    column_mapping: Mapping[str, Any] | None,
) -> dict[str, str]:
    if column_mapping is None:
        candidate = _suggest_mapping(headers)
        if any(value is None for value in candidate.values()):
            raise BatchImportError(
                "Choose a column for each required field: expected reference, amount, currency, payer phone, and expected date."
            )
        mapping = {field: str(value) for field, value in candidate.items()}
    else:
        if set(column_mapping) != EXPECTED_LEDGER_FIELDS:
            raise BatchImportError(
                "Column mapping must include every required expected-ledger field."
            )
        if any(
            not isinstance(header, str) or header not in headers
            for header in column_mapping.values()
        ):
            raise BatchImportError("Column mapping references a missing worksheet column.")
        mapping = {field: str(column_mapping[field]) for field in EXPECTED_LEDGER_FIELDS}
    if len(set(mapping.values())) != len(mapping):
        raise BatchImportError("Each expected-ledger field must use a different column.")
    return mapping


def _csv_headers(content: BinaryIO) -> list[str]:
    text_stream = io.TextIOWrapper(content, encoding="utf-8-sig", newline="")
    try:
        try:
            return _header_names(next(csv.reader(text_stream), None))
        except csv.Error as exc:
            raise BatchImportError("Expected-ledger CSV headers are malformed.") from exc
    except UnicodeDecodeError as exc:
        raise BatchImportError("Expected-ledger CSV must be valid UTF-8.") from exc
    finally:
        try:
            text_stream.detach()
        except ValueError:
            pass


def _xlsx_headers(content: BinaryIO) -> list[str]:
    workbook = _load_xlsx(content)
    try:
        worksheet = workbook.active
        if worksheet is None:
            raise BatchImportError("The XLSX workbook has no active worksheet.")
        row = next(worksheet.iter_rows(min_row=1, max_row=1, values_only=True), None)
        return _header_names(row)
    finally:
        workbook.close()


def _load_xlsx(content: BinaryIO):
    content.seek(0)
    try:
        with zipfile.ZipFile(content) as archive:
            if sum(item.file_size for item in archive.infolist()) > _MAX_XLSX_EXPANDED_BYTES:
                raise BatchImportError("XLSX workbook expands beyond the supported size limit.")
        content.seek(0)
        from openpyxl import load_workbook

        return load_workbook(content, read_only=True, data_only=True)
    except BatchImportError:
        raise
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        raise BatchImportError("Expected-ledger XLSX is malformed or unreadable.") from exc


def _detect_headers(filename: str, content: BinaryIO) -> list[str]:
    content.seek(0)
    if filename.lower().endswith(".csv"):
        headers = _csv_headers(content)
    elif filename.lower().endswith(".xlsx"):
        headers = _xlsx_headers(content)
    else:
        raise BatchImportError("Expected-ledger imports support CSV and XLSX files.")
    content.seek(0)
    return headers


def _iter_csv_rows(
    content: BinaryIO,
    column_mapping: Mapping[str, str],
) -> Iterator[tuple[int, Mapping[str, Any]]]:
    text_stream = io.TextIOWrapper(content, encoding="utf-8-sig", newline="")
    try:
        reader = csv.DictReader(text_stream)
        headers = _header_names(reader.fieldnames)
        if set(column_mapping.values()) - set(headers):
            raise BatchImportError("Column mapping references a missing CSV header.")
        reader.fieldnames = headers
        for row_number, row in enumerate(reader, start=2):
            if None in row:
                yield row_number, {"__row_error__": "wrong_column_count"}
            elif not any(str(value or "").strip() for value in row.values()):
                continue
            else:
                yield row_number, {
                    field: row[header]
                    for field, header in column_mapping.items()
                }
    except (csv.Error, UnicodeDecodeError) as exc:
        raise BatchImportError("Expected-ledger CSV is malformed or is not valid UTF-8.") from exc
    finally:
        try:
            text_stream.detach()
        except ValueError:
            pass


def _iter_xlsx_rows(
    content: BinaryIO,
    column_mapping: Mapping[str, str],
) -> Iterator[tuple[int, Mapping[str, Any]]]:
    workbook = _load_xlsx(content)
    try:
        worksheet = workbook.active
        if worksheet is None:
            raise BatchImportError("The XLSX workbook has no active worksheet.")
        rows = worksheet.iter_rows(values_only=True)
        headers = _header_names(next(rows, None))
        if set(column_mapping.values()) - set(headers):
            raise BatchImportError("Column mapping references a missing worksheet column.")
        header_indexes = {header: index for index, header in enumerate(headers)}
        for row_number, values in enumerate(rows, start=2):
            if row_number > MAX_IMPORT_RECORDS + 1:
                raise BatchImportError("Import exceeds the maximum record limit.")
            if values is None or not any(value is not None and str(value).strip() for value in values):
                continue
            if len(values) > len(headers) and any(value is not None for value in values[len(headers):]):
                yield row_number, {"__row_error__": "wrong_column_count"}
                continue
            yield row_number, {
                field: values[header_indexes[header]] if header_indexes[header] < len(values) else None
                for field, header in column_mapping.items()
            }
    finally:
        workbook.close()


def _iter_file_rows(
    filename: str,
    content: BinaryIO,
    column_mapping: Mapping[str, str],
) -> Iterator[tuple[int, Mapping[str, Any]]]:
    content.seek(0)
    if filename.lower().endswith(".csv"):
        yield from _iter_csv_rows(content, column_mapping)
    elif filename.lower().endswith(".xlsx"):
        yield from _iter_xlsx_rows(content, column_mapping)
    else:
        raise BatchImportError("Expected-ledger imports support CSV and XLSX files.")
    content.seek(0)


def _configured_timezone(timezone_name: str) -> ZoneInfo:
    if not isinstance(timezone_name, str) or not timezone_name.strip():
        raise BatchImportError("A valid organization timezone is required.")
    try:
        return ZoneInfo(timezone_name.strip())
    except (ValueError, ZoneInfoNotFoundError) as exc:
        raise BatchImportError("The organization timezone configuration is invalid.") from exc


def resolve_expected_ledger_timezone(organization: Organization | None) -> str:
    settings = (
        organization.settings
        if organization is not None and isinstance(organization.settings, dict)
        else {}
    )
    configured = settings.get("time_zone") or settings.get("timezone")
    if configured:
        return _configured_timezone(configured).key

    profile = settings.get("business_profile")
    profile = profile if isinstance(profile, dict) else {}
    onboarding = settings.get("onboarding_state")
    onboarding = onboarding if isinstance(onboarding, dict) else {}
    country = next(
        (
            str(value).strip().casefold()
            for value in (
                settings.get("country"),
                settings.get("country_code"),
                profile.get("country"),
                onboarding.get("country"),
            )
            if isinstance(value, str) and value.strip()
        ),
        "",
    )
    currency = str(
        settings.get("default_currency") or settings.get("currency") or ""
    ).strip().upper()
    if country in {"kenya", "ke", "ken"} or currency == "KES":
        return _NAIROBI.key
    return _UTC.key


def _parse_expected_at(raw_timestamp: Any, default_timezone: ZoneInfo) -> datetime:
    if isinstance(raw_timestamp, datetime):
        expected_at = raw_timestamp
    elif isinstance(raw_timestamp, date):
        expected_at = datetime.combine(raw_timestamp, time.min)
    else:
        timestamp = str(raw_timestamp or "").strip()
        if not timestamp:
            raise ExpectedLedgerRowError("invalid_expected_at")
        try:
            if re.fullmatch(r"\d{4}-\d{2}-\d{2}", timestamp):
                expected_at = datetime.combine(date.fromisoformat(timestamp), time.min)
            else:
                iso_timestamp = (
                    f"{timestamp[:-1]}+00:00"
                    if timestamp.endswith(("Z", "z"))
                    else timestamp
                )
                expected_at = datetime.fromisoformat(iso_timestamp)
        except ValueError as exc:
            raise ExpectedLedgerRowError("invalid_expected_at") from exc

    if expected_at.tzinfo is None or expected_at.utcoffset() is None:
        localized = expected_at.replace(tzinfo=default_timezone)
        if (
            localized.astimezone(UTC).astimezone(default_timezone).replace(tzinfo=None)
            != expected_at
        ):
            raise ExpectedLedgerRowError("invalid_expected_at")
        expected_at = localized
    return expected_at


def _normalize_row(
    row: Mapping[str, Any],
    default_timezone: ZoneInfo = _UTC,
) -> dict[str, Any]:
    if row.get("__row_error__"):
        raise ExpectedLedgerRowError(str(row["__row_error__"]))
    reference = str(row.get("expected_reference") or "").strip()
    if not reference or len(reference) > 128:
        raise ExpectedLedgerRowError("invalid_reference")
    if any(ord(char) < 32 or ord(char) == 127 for char in reference):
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

    expected_at = _parse_expected_at(row.get("expected_at"), default_timezone)

    expected_date = expected_at.date()
    return {
        "expected_reference": reference,
        "expected_reference_normalized": reference.upper(),
        "expected_amount": amount,
        "currency": currency,
        "payer_phone": phone_digits,
        "expected_at": expected_at.astimezone(UTC),
        "due_at": expected_date,
    }


def _validate_idempotency_header(
    filename: str,
    content: BinaryIO,
    column_mapping: Mapping[str, str],
) -> None:
    iterator = _iter_file_rows(filename, content, column_mapping)
    try:
        if next(iterator, None) is None:
            raise BatchImportError("Expected-ledger file must contain at least one record.")
    finally:
        iterator.close()
        content.seek(0)


class ExpectedLedgerImportService:
    """Preview, persist, and process organization-scoped expected-ledger files."""

    def __init__(self, storage: ObjectStorage | None = None):
        self.storage = storage or ObjectStorage()

    def detect_columns(
        self, *, filename: str, content: bytes | BinaryIO
    ) -> dict[str, Any]:
        safe_name = _safe_filename(filename)
        spool, _ = _spool_and_hash(content)
        try:
            headers = _detect_headers(safe_name, spool)
            suggested_mapping = _suggest_mapping(headers)
            return {
                "filename": safe_name,
                "file_format": safe_name.rsplit(".", 1)[-1].lower(),
                "columns": headers,
                "required_fields": sorted(EXPECTED_LEDGER_FIELDS),
                "suggested_mapping": suggested_mapping,
                "mapping_complete": all(
                    value is not None for value in suggested_mapping.values()
                ),
            }
        finally:
            spool.close()

    def preview(
        self,
        *,
        filename: str,
        content: bytes | BinaryIO,
        column_mapping: Mapping[str, Any] | None = None,
        existing_reference_lookup: Callable[[set[str]], set[str]] | None = None,
        default_timezone: str = "UTC",
    ) -> dict[str, Any]:
        safe_name = _safe_filename(filename)
        interpreted_timezone = _configured_timezone(default_timezone)
        spool, _ = _spool_and_hash(content)
        received = accepted = rejected = 0
        duplicates = 0
        seen_references: set[str] = set()
        preview_rows: list[dict[str, Any]] = []
        errors: list[dict[str, Any]] = []
        errors_truncated = False
        try:
            headers = _detect_headers(safe_name, spool)
            resolved_mapping = _resolve_column_mapping(headers, column_mapping)
            existing_references: set[str] = set()
            if existing_reference_lookup is not None:
                candidate_references: set[str] = set()
                candidate_rows = 0
                for _, candidate_row in _iter_file_rows(
                    safe_name, spool, resolved_mapping
                ):
                    if candidate_rows >= MAX_IMPORT_RECORDS:
                        raise BatchImportError("Import exceeds the maximum record limit.")
                    candidate_rows += 1
                    try:
                        candidate_references.add(
                            _normalize_row(
                                candidate_row, interpreted_timezone
                            )["expected_reference_normalized"]
                        )
                    except ExpectedLedgerRowError:
                        continue
                existing_references = existing_reference_lookup(candidate_references)

            for row_number, row in _iter_file_rows(safe_name, spool, resolved_mapping):
                if received >= MAX_IMPORT_RECORDS:
                    raise BatchImportError("Import exceeds the maximum record limit.")
                received += 1
                try:
                    normalized = _normalize_row(row, interpreted_timezone)
                    reference = normalized["expected_reference"]
                    normalized_reference = normalized["expected_reference_normalized"]
                    is_duplicate = (
                        normalized_reference in seen_references
                        or normalized_reference in existing_references
                    )
                    seen_references.add(normalized_reference)
                    if is_duplicate:
                        raise ExpectedLedgerRowError("duplicate_reference")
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
                    if exc.code == "duplicate_reference":
                        duplicates += 1
                    else:
                        rejected += 1
                    if len(errors) < _MAX_ERROR_ROWS:
                        errors.append({"row": row_number, "code": exc.code})
                    else:
                        errors_truncated = True
        finally:
            spool.close()
        if received == 0:
            raise BatchImportError("Expected-ledger file must contain at least one record.")
        return {
            "schema_version": EXPECTED_LEDGER_SCHEMA_VERSION,
            "file_format": safe_name.rsplit(".", 1)[-1].lower(),
            "columns": headers,
            "column_mapping": resolved_mapping,
            "records_received": received,
            "records_accepted": accepted,
            "records_rejected": rejected,
            "records_duplicates": duplicates,
            "preview": preview_rows,
            "errors": errors,
            "errors_truncated": errors_truncated,
            "interpreted_timezone": interpreted_timezone.key,
        }

    def submit(
        self,
        session: Any,
        *,
        tenant_id: str,
        filename: str,
        content: bytes | BinaryIO,
        idempotency_key: str,
        organization_id: str | None = None,
        column_mapping: Mapping[str, Any] | None = None,
        actor_id: str = "api",
        expected_at_timezone: str = "UTC",
    ) -> tuple[ImportJob, bool]:
        tenant = str(tenant_id or "").strip()
        if not tenant:
            raise BatchImportError("tenant context is required")
        organization = str(organization_id or "").strip()
        if not organization:
            raise BatchImportError("organization context is required")
        if session.query(Organization.id).filter_by(
            id=organization,
            tenant_id=tenant,
        ).first() is None:
            raise BatchImportError("organization context is not valid for this tenant")
        safe_name = _safe_filename(filename)
        interpreted_timezone = _configured_timezone(expected_at_timezone)
        key_digest = _idempotency_digest(idempotency_key)
        if organization_id:
            key_digest = hashlib.sha256(
                f"{organization_id}:{key_digest}".encode("utf-8")
            ).hexdigest()
        spool, content_digest = _spool_and_hash(content)
        object_key: str | None = None
        try:
            headers = _detect_headers(safe_name, spool)
            resolved_mapping = _resolve_column_mapping(headers, column_mapping)
            _validate_idempotency_header(safe_name, spool, resolved_mapping)
            existing = self._existing_job(session, tenant, key_digest)
            if existing is not None:
                if (
                    existing.content_sha256 != content_digest
                    or (existing.column_mapping_snapshot or {}) != resolved_mapping
                    or (
                        existing.expected_at_timezone is not None
                        and existing.expected_at_timezone != interpreted_timezone.key
                    )
                ):
                    raise IdempotencyConflictError(
                        "Idempotency-Key was already used with different file content or column mapping."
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
                organization_id=organization,
                uploader_user_id=actor_id if actor_id != "api" else "system:api",
                source="expected_ledger",
                filename=safe_name,
                file_format=safe_name.rsplit(".", 1)[-1].lower(),
                object_key=object_key,
                idempotency_key=key_digest,
                content_sha256=content_digest,
                column_mapping_snapshot=resolved_mapping,
                expected_at_timezone=interpreted_timezone.key,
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
                            "file_format": job.file_format,
                            "mapped_fields": sorted(resolved_mapping),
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
                if (
                    existing.content_sha256 != content_digest
                    or (existing.column_mapping_snapshot or {}) != resolved_mapping
                    or (
                        existing.expected_at_timezone is not None
                        and existing.expected_at_timezone != interpreted_timezone.key
                    )
                ):
                    raise IdempotencyConflictError(
                        "Idempotency-Key was already used with different file content or column mapping."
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

        now = datetime.now(UTC)
        worker_id = uuid.uuid4().hex
        claimed = query.filter(ImportJob.status == "queued").update(
            {
                ImportJob.status: "running",
                ImportJob.current_stage: "processing_records",
                ImportJob.started_at: now,
                ImportJob.last_heartbeat_at: now,
                ImportJob.worker_id: worker_id,
            },
            synchronize_session=False,
        )
        if claimed != 1:
            session.rollback()
            existing = query.populate_existing().first()
            if existing is None:
                raise BatchImportError("expected-ledger import job not found")
            return existing
        session.commit()
        job = query.filter(
            ImportJob.status == "running",
            ImportJob.worker_id == worker_id,
        ).populate_existing().one_or_none()
        if job is None:
            raise BatchImportError("expected-ledger import claim could not be loaded")
        errors: list[dict[str, Any]] = []
        seen_references: set[str] = set()
        try:
            if not isinstance(job.organization_id, str) or not job.organization_id.strip():
                raise ImportJobIneligibleError("expected-payment import organization scope is required")
            organization = session.query(Organization).filter_by(
                id=job.organization_id,
                tenant_id=job.tenant_id,
                status="active",
            ).one_or_none()
            if organization is None:
                raise ImportJobIneligibleError("expected-payment import organization is inactive or unavailable")
            interpreted_timezone = _configured_timezone(
                job.expected_at_timezone
                or resolve_expected_ledger_timezone(organization)
            )
            job.expected_at_timezone = interpreted_timezone.key
            if job.uploader_user_id and not job.uploader_user_id.startswith("system:"):
                uploader = session.query(UserAccount.id).filter_by(
                    id=job.uploader_user_id,
                    tenant_id=job.tenant_id,
                    status="active",
                ).one_or_none()
                if uploader is None:
                    raise ImportJobIneligibleError("expected-payment import owner is inactive or unavailable")
            with self.storage.open(job.object_key) as content:
                column_mapping = _resolve_column_mapping(
                    _detect_headers(job.filename, content),
                    job.column_mapping_snapshot,
                )
                for row_number, row in _iter_file_rows(
                    job.filename, content, column_mapping
                ):
                    if job.records_received >= MAX_IMPORT_RECORDS:
                        raise BatchImportError(
                            "import exceeds the maximum record limit"
                        )
                    job.records_received += 1
                    try:
                        normalized = _normalize_row(row, interpreted_timezone)
                        normalized_reference = normalized["expected_reference_normalized"]
                        if normalized_reference in seen_references:
                            raise ExpectedLedgerRowError("duplicate_reference")
                        seen_references.add(normalized_reference)
                        entry = ExpectedLedgerEntry(
                            id=f"exp_{uuid.uuid4().hex}",
                            tenant_id=job.tenant_id,
                            organization_id=job.organization_id,
                            import_id=job.id,
                            row_number=row_number,
                            source_type="import",
                            source_reference=job.id,
                            **normalized,
                        )
                        try:
                            with session.begin_nested():
                                session.add(entry)
                                session.flush()
                                session.add(ExpectedPaymentChange(
                                    tenant_id=entry.tenant_id,
                                    organization_id=entry.organization_id,
                                    expected_payment_id=entry.id,
                                    actor_id="expected_ledger_import_worker",
                                    action="created",
                                    reason=f"Imported from expected-payment source {job.id} row {row_number}",
                                    previous_values=None,
                                    new_values={
                                        "reference": entry.expected_reference,
                                        "expected_amount": str(entry.expected_amount),
                                        "currency": entry.currency,
                                        "expected_at": entry.expected_at.isoformat(),
                                        "due_at": entry.due_at.isoformat(),
                                        "source_type": entry.source_type,
                                        "source_reference": entry.source_reference,
                                        "import_id": entry.import_id,
                                        "row_number": entry.row_number,
                                    },
                                ))
                        except IntegrityError:
                            job.records_duplicates += 1
                            if len(errors) < _MAX_ERROR_ROWS:
                                errors.append(
                                    {"row": row_number, "code": "duplicate_reference"}
                                )
                        else:
                            job.records_valid += 1
                    except ExpectedLedgerRowError as exc:
                        if exc.code == "duplicate_reference":
                            job.records_duplicates += 1
                        else:
                            job.records_failed += 1
                        if len(errors) < _MAX_ERROR_ROWS:
                            errors.append({"row": row_number, "code": exc.code})
                    if job.records_received % _COMMIT_EVERY == 0:
                        job.last_heartbeat_at = datetime.now(UTC)
                        job.worker_id = worker_id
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
            session.query(ExpectedPaymentChange).filter(
                ExpectedPaymentChange.tenant_id == job.tenant_id,
                ExpectedPaymentChange.expected_payment_id.in_(
                    session.query(ExpectedLedgerEntry.id).filter(
                        ExpectedLedgerEntry.tenant_id == job.tenant_id,
                        ExpectedLedgerEntry.import_id == job.id,
                    )
                ),
            ).delete(synchronize_session=False)
            session.query(ExpectedLedgerEntry).filter(
                ExpectedLedgerEntry.tenant_id == job.tenant_id,
                ExpectedLedgerEntry.import_id == job.id,
            ).delete(synchronize_session=False)
            job.records_valid = 0
            job.retryable = (
                isinstance(exc, (OSError, R2StorageError))
                and job.retry_count < MAX_IMPORT_RETRIES
            )
            job.status = "failed"
            errors = [
                {
                    "row": job.records_received,
                    "code": (
                        "storage_unavailable"
                        if isinstance(exc, (OSError, R2StorageError))
                        else "not_eligible"
                        if isinstance(exc, ImportJobIneligibleError)
                        else "invalid_file"
                    ),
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
    """Bounded candidate query over tenant-scoped expected payment records."""

    def __init__(
        self,
        tenant_id: str,
        session_factory: Any,
        *,
        import_id: str | None = None,
        organization_id: str | None = None,
        date_tolerance_days: int | None = None,
    ):
        self.tenant_id = tenant_id
        self.session_factory = session_factory
        self.import_id = import_id
        self.organization_id = organization_id
        self.date_tolerance_days = date_tolerance_days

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
            availability_query = session.query(ExpectedLedgerEntry.id).filter(
                ExpectedLedgerEntry.tenant_id == self.tenant_id,
                ExpectedLedgerEntry.cancelled_at.is_(None),
            )
            if self.import_id:
                availability_query = availability_query.filter(
                    ExpectedLedgerEntry.import_id == self.import_id
                )
            if self.organization_id:
                availability_query = availability_query.filter(
                    ExpectedLedgerEntry.organization_id == self.organization_id
                )
            if availability_query.first() is None:
                raise ConnectorConfigurationError(
                    "Expected-payment records are not available for this tenant"
                )

            timestamp = event_timestamp or datetime.now(UTC)
            if timestamp.tzinfo is None or timestamp.utcoffset() is None:
                raise ValueError("event timestamp must be timezone-aware")
            delta = timedelta(minutes=bounded_since)
            conditions = [
                ExpectedLedgerEntry.tenant_id == self.tenant_id,
                ExpectedLedgerEntry.cancelled_at.is_(None),
            ]
            if self.import_id:
                conditions.append(ExpectedLedgerEntry.import_id == self.import_id)
            if self.organization_id:
                conditions.append(
                    ExpectedLedgerEntry.organization_id == self.organization_id
                )
            if self.date_tolerance_days is None:
                conditions.extend((
                    ExpectedLedgerEntry.expected_at >= timestamp - delta,
                    ExpectedLedgerEntry.expected_at <= timestamp + delta,
                ))
            else:
                tolerance_days = max(0, min(int(self.date_tolerance_days), 3))
                local_date = timestamp.astimezone(_NAIROBI).date()
                lower_bound = datetime.combine(
                    local_date - timedelta(days=tolerance_days),
                    time.min,
                    tzinfo=_NAIROBI,
                ).astimezone(UTC)
                upper_bound = datetime.combine(
                    local_date + timedelta(days=tolerance_days + 1),
                    time.min,
                    tzinfo=_NAIROBI,
                ).astimezone(UTC)
                conditions.extend((
                    ExpectedLedgerEntry.expected_at >= lower_bound,
                    ExpectedLedgerEntry.expected_at < upper_bound,
                ))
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
                        "payment_method": entry.payment_method,
                    }
                )
            return records
