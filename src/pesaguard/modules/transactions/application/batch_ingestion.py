"""Durable file-import jobs built on top of the provider ingestion boundary."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import logging
import mimetypes
import os
import re
import tempfile
import uuid
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, BinaryIO, Dict, Iterator, Mapping, Optional

from communications.urls import app_url
from pesaguard_backend_pipeline.action_audit import ActionAuditRecord, persist_audit_event
from pesaguard_backend_pipeline.logging_utils import correlation_context
from pesaguard_backend_pipeline.models import ImportJob, Organization, QuarantineRecord, UserAccount
from pesaguard_backend_pipeline.partitioning import raw_object_partition
from sqlalchemy import and_, or_
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from pesaguard_backend_pipeline.workflow_models import TenantWorkflowRecord

from pesaguard.core.config.environment import runtime_environment
from pesaguard.infrastructure.database import create_database_engine, create_session_factory
from pesaguard.infrastructure.storage.r2 import R2StorageError
from pesaguard.modules.transactions.application.ingestion import (
    IngestionError,
    IngestionService,
)
from pesaguard.modules.transactions.application.validation_rules import (
    validate_validation_rule_payload,
    validation_rule_matches,
)

V1_SUPPORTED_FORMATS = {"csv"}
SUPPORTED_FORMATS = V1_SUPPORTED_FORMATS | {"json"}
MAX_IMPORT_BYTES = int(os.getenv("PESAGUARD_IMPORT_MAX_BYTES", str(50 * 1024 * 1024)))
MAX_IMPORT_RECORDS = int(os.getenv("PESAGUARD_IMPORT_MAX_RECORDS", "250000"))
MAX_IMPORT_RETRIES = max(0, min(int(os.getenv("PESAGUARD_IMPORT_MAX_RETRIES", "3")), 5))
IMPORT_WORKER_LEASE_SECONDS = 900
logger = logging.getLogger("pesaguard.batch_import")


class BatchImportError(ValueError):
    """Raised when an import cannot be safely submitted or parsed."""


class ImportJobIneligibleError(BatchImportError):
    """Raised when a queued import's owner or organization is no longer eligible."""


class UnsupportedImportFormatError(BatchImportError):
    """Raised when an upload format is not accepted for new imports."""

    def __init__(self, file_format: str):
        super().__init__(f"unsupported import format: {file_format}")
        self.file_format = file_format


class BatchImportIdempotencyConflictError(BatchImportError):
    """Raised when an import key is reused for different content or mapping."""


class BatchImportDraftConflictError(BatchImportError):
    """Raised when a selected draft no longer matches its expected version."""


class BatchImportRetryNotAllowedError(BatchImportError):
    """Raised when an import is not eligible for a technical retry."""


class BatchImportRetryUnavailableError(BatchImportError):
    """Raised when retry content or its history cannot be safely recovered."""


class ImportStorageUnavailableError(OSError):
    """Raised when a previously stored import object cannot be read."""


class ColumnMappingRowError(ValueError):
    """Raised when a source row cannot be converted by its pinned mapping."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _quarantine_import_row(
    session,
    *,
    job: ImportJob,
    record_number: int,
    raw_record: Mapping[str, Any],
    normalized_record: Mapping[str, Any] | None,
    failure_codes: list[str],
    severity: str,
) -> QuarantineRecord:
    raw_snapshot = json.loads(json.dumps(dict(raw_record), ensure_ascii=False, default=str))
    normalized_snapshot = (
        json.loads(json.dumps(dict(normalized_record), ensure_ascii=False, default=str))
        if normalized_record is not None else None
    )
    raw_digest = hashlib.sha256(json.dumps(
        raw_snapshot, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")).hexdigest()
    codes = sorted(set(failure_codes)) or ["IMPORT_RECORD_INVALID"]
    stable_identity = hashlib.sha256(
        f"{job.tenant_id}:{job.id}:{record_number}:{raw_digest}:{','.join(codes)}".encode("utf-8")
    ).hexdigest()
    quarantine_id = "q_" + stable_identity[:24]
    existing = session.query(QuarantineRecord).filter_by(id=quarantine_id).one_or_none()
    if existing is not None:
        return existing
    transaction_id = next((
        str(normalized_snapshot[key]).strip()
        for key in ("provider_transaction_id", "transaction_id", "TransID", "trans_id")
        if normalized_snapshot and normalized_snapshot.get(key) not in (None, "")
    ), None)
    issue = QuarantineRecord(
        id=quarantine_id,
        tenant_id=job.tenant_id,
        organization_id=job.organization_id,
        source_type=job.source,
        source_import_id=job.id,
        source_record_number=record_number,
        quality_rule_version="batch-import-v1",
        transaction_id=transaction_id,
        provider_id=job.source,
        lineage_id=None,
        reason=", ".join(codes),
        failure_rule=", ".join(codes),
        payload=raw_snapshot,
        payload_sha256=raw_digest,
        normalized_payload=normalized_snapshot,
        rejection_context={
            "severity": severity,
            "failure_codes": codes,
            "quality_rule_version": "batch-import-v1",
            "column_mapping_id": job.column_mapping_id,
            "column_mapping_version": job.column_mapping_version,
            "validation_rule_snapshots": job.validation_rule_snapshots or [],
        },
        status="quarantined",
    )
    session.add(issue)
    session.flush()
    return issue


def _validated_column_mapping(value: Any) -> Dict[str, Any]:
    if not isinstance(value, dict):
        raise BatchImportError("column mapping draft is invalid")
    source = value.get("source")
    fields = value.get("fields")
    required = {
        "provider_transaction_id",
        "amount",
        "currency",
        "transaction_time",
    }
    optional = {"account_id", "phone_number", "status"}
    if (
        not isinstance(source, str)
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._ -]{0,63}", source.strip())
        or not isinstance(fields, dict)
        or not required.issubset(fields)
        or set(fields) - required - optional
    ):
        raise BatchImportError("column mapping draft is invalid")
    normalized_fields: Dict[str, str] = {}
    source_columns = set()
    for field_name, column_name in fields.items():
        if (
            not isinstance(column_name, str)
            or not column_name.strip()
            or len(column_name.strip()) > 128
            or any(ord(character) < 32 for character in column_name)
        ):
            raise BatchImportError("column mapping draft is invalid")
        normalized_column = column_name.strip()
        if normalized_column.casefold() in source_columns:
            raise BatchImportError("column mapping draft is invalid")
        source_columns.add(normalized_column.casefold())
        normalized_fields[field_name] = normalized_column
    timestamp_format = value.get("timestamp_format")
    decimal_separator = value.get("decimal_separator")
    thousands_separator = value.get("thousands_separator")
    if (
        not isinstance(timestamp_format, str)
        or timestamp_format not in {"iso8601", "dd/MM/yyyy", "MM/dd/yyyy", "yyyy-MM-dd"}
        or not isinstance(decimal_separator, str)
        or decimal_separator not in {".", ","}
        or not isinstance(thousands_separator, str)
        or thousands_separator not in {"", ",", ".", " "}
        or thousands_separator == decimal_separator
    ):
        raise BatchImportError("column mapping draft is invalid")
    return {
        "source": source.strip(),
        "fields": normalized_fields,
        "timestamp_format": timestamp_format,
        "decimal_separator": decimal_separator,
        "thousands_separator": thousands_separator,
    }


def _validated_validation_rule_snapshots(value: Any, source: str) -> list[Dict[str, Any]]:
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > 10:
        raise BatchImportError("import validation rules are invalid")
    snapshots = []
    seen_ids = set()
    for snapshot in value:
        if not isinstance(snapshot, dict) or set(snapshot) != {"id", "version", "payload"}:
            raise BatchImportError("import validation rules are invalid")
        rule_id = snapshot.get("id")
        version = snapshot.get("version")
        if (
            not isinstance(rule_id, str)
            or not rule_id.strip()
            or len(rule_id) > 200
            or rule_id in seen_ids
            or not isinstance(version, int)
            or isinstance(version, bool)
            or version < 1
        ):
            raise BatchImportError("import validation rules are invalid")
        try:
            payload = validate_validation_rule_payload(snapshot.get("payload"))
        except ValueError as exc:
            raise BatchImportError("import validation rules are invalid") from exc
        if payload["source"].casefold() != source.casefold():
            raise BatchImportError("validation rule source does not match the import source")
        snapshots.append({"id": rule_id, "version": version, "payload": payload})
        seen_ids.add(rule_id)
    return snapshots


def _mapped_amount(value: Any, mapping: Mapping[str, Any]) -> str:
    text = str(value or "").strip()
    decimal_separator = mapping["decimal_separator"]
    thousands_separator = mapping["thousands_separator"]
    integer_text, separator, fraction_text = text.partition(decimal_separator)
    if (separator and decimal_separator in fraction_text) or (fraction_text and not fraction_text.isdigit()):
        raise ColumnMappingRowError("invalid_amount")
    sign = integer_text[:1] if integer_text.startswith(("+", "-")) else ""
    unsigned_integer = integer_text[len(sign):]
    if thousands_separator and thousands_separator in unsigned_integer:
        groups = unsigned_integer.split(thousands_separator)
        if not (
            1 <= len(groups[0]) <= 3
            and groups[0].isdigit()
            and all(len(group) == 3 and group.isdigit() for group in groups[1:])
        ):
            raise ColumnMappingRowError("invalid_amount")
        integer_digits = "".join(groups)
    else:
        if not re.fullmatch(r"\d+", unsigned_integer):
            raise ColumnMappingRowError("invalid_amount")
        integer_digits = unsigned_integer
    if separator and not fraction_text:
        raise ColumnMappingRowError("invalid_amount")
    normalized = sign + integer_digits
    if separator:
        normalized += "." + fraction_text
    try:
        amount = Decimal(normalized)
        if not amount.is_finite():
            raise InvalidOperation
    except (InvalidOperation, ValueError):
        raise ColumnMappingRowError("invalid_amount") from None
    return format(amount, "f")


def _mapped_timestamp(value: Any, mapping: Mapping[str, Any]) -> str:
    text = str(value or "").strip()
    try:
        if mapping["timestamp_format"] == "iso8601":
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        else:
            date_format = {
                "dd/MM/yyyy": "%d/%m/%Y",
                "MM/dd/yyyy": "%m/%d/%Y",
                "yyyy-MM-dd": "%Y-%m-%d",
            }[mapping["timestamp_format"]]
            parsed = datetime.strptime(text, date_format)
    except (ValueError, OverflowError):
        raise ColumnMappingRowError("invalid_transaction_time") from None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat()


def _apply_column_mapping(
    row: Mapping[str, Any],
    mapping: Mapping[str, Any],
) -> Dict[str, Any]:
    fields = mapping["fields"]
    normalized_row: Dict[str, Any] = {}
    for key, value in row.items():
        if key is None:
            continue
        normalized_key = str(key).strip()
        if normalized_key in normalized_row:
            raise ColumnMappingRowError("duplicate_source_column")
        normalized_row[normalized_key] = value
    if any(column not in normalized_row for column in fields.values()):
        raise ColumnMappingRowError("mapped_source_column_missing")
    reference = str(normalized_row[fields["provider_transaction_id"]] or "").strip()
    if not reference or len(reference) > 200:
        raise ColumnMappingRowError("invalid_provider_transaction_id")
    currency = str(normalized_row[fields["currency"]] or "").strip()
    if not re.fullmatch(r"[A-Za-z]{3}", currency):
        raise ColumnMappingRowError("invalid_currency")

    mapped = {
        "provider_transaction_id": reference,
        "amount": _mapped_amount(normalized_row[fields["amount"]], mapping),
        "currency": currency.upper(),
        "transaction_time": _mapped_timestamp(
            normalized_row[fields["transaction_time"]],
            mapping,
        ),
    }
    for canonical_field in ("account_id", "phone_number", "status"):
        column = fields.get(canonical_field)
        if column is not None:
            mapped[canonical_field] = normalized_row[column]
    return mapped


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
            from pesaguard.infrastructure.storage.r2 import R2ObjectStore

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
            raise ImportStorageUnavailableError("import object is not available")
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
        raise UnsupportedImportFormatError(suffix or "unknown")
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


def _validate_csv_stream(content: BinaryIO) -> None:
    content.seek(0)
    text_stream = io.TextIOWrapper(content, encoding="utf-8-sig", newline="")
    try:
        reader = csv.reader(text_stream, strict=True)
        headers = next(reader, None)
        if (
            not headers
            or len(headers) > 200
            or any(not header.strip() or "\x00" in header for header in headers)
            or len({header.strip().casefold() for header in headers}) != len(headers)
        ):
            raise BatchImportError("CSV must have unique, non-empty UTF-8 column headers.")
        record_count = 0
        for row in reader:
            if not row:
                continue
            if len(row) != len(headers) or any("\x00" in value for value in row):
                raise BatchImportError("CSV contains a malformed row.")
            if not any(value.strip() for value in row):
                continue
            record_count += 1
            if record_count > MAX_IMPORT_RECORDS:
                raise BatchImportError("Import exceeds the maximum record limit.")
        if record_count == 0:
            raise BatchImportError("CSV must contain at least one transaction record.")
    except (csv.Error, UnicodeDecodeError) as exc:
        raise BatchImportError("CSV is malformed or must be valid UTF-8.") from exc
    finally:
        try:
            text_stream.detach()
        except ValueError:
            pass
        content.seek(0)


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
        count_field = (
            "affected_record_count"
            if code in {"VALIDATION_RULE_REVIEW", "VALIDATION_RULE_WARNING"}
            else "failed_record_count"
        )
        payload = {
            "source": "batch_import",
            "finding_origin": "system_generated",
            "review_required": code == "IMPORT_FILE_PROCESSING_FAILED",
            "review_status": "pending" if code == "IMPORT_FILE_PROCESSING_FAILED" else "not_required",
            "automated_risk_is_proven_fraud": False,
            "finding_code": code,
            "import_id": job.id,
            "source_name": job.source,
            "quality_rule_versions": [
                {"id": item["id"], "version": item["version"]}
                for item in (job.validation_rule_snapshots or [])
                if isinstance(item, dict) and isinstance(item.get("id"), str)
                and isinstance(item.get("version"), int)
            ],
            count_field: max(int(previous_payload.get(count_field, 0)), int(count)),
            "sample_record_numbers": sorted(set(
                [int(value) for value in previous_samples if isinstance(value, int)]
                + [int(value) for value in sample_records.get(code, []) if isinstance(value, int)]
            ))[:10],
            "severity": {
                "VALIDATION_RULE_BLOCKED": "blocking",
                "VALIDATION_RULE_REVIEW": "review",
                "VALIDATION_RULE_WARNING": "warning",
            }.get(code, "warning" if code != "IMPORT_FILE_PROCESSING_FAILED" else "high"),
        }
        is_new = record is None
        if is_new:
            record = TenantWorkflowRecord(
                id=finding_id,
                tenant_id=job.tenant_id,
                organization_id=job.organization_id,
                domain="data_quality_finding",
                status="open",
                title=("Import quality: " + code.replace("_", " ").lower())[:200],
                description="Aggregated import validation finding with affected record ordinals only; source row values are not retained.",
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
                "affected_record_count": int(count),
            },
        )
        persist_audit_event(session, audit, event_type="workflow.data_quality_finding")


def _queue_import_validation_email(
    session: Any,
    job: ImportJob,
    failure_counts: Mapping[str, int],
    organization: Organization,
) -> None:
    if not job.uploader_user_id or job.completed_at is None:
        return
    account = session.query(UserAccount).filter_by(
        id=job.uploader_user_id,
        tenant_id=job.tenant_id,
    ).first()
    attributes = account.attributes if account and isinstance(account.attributes, dict) else {}
    if (
        account is None
        or attributes.get("email_verified") is not True
        or not isinstance(account.email, str)
        or account.status != "active"
    ):
        return

    safe_categories = {
        "IMPORT_FILE_PROCESSING_FAILED": "File processing failed",
        "IMPORT_PERSISTENCE_FAILED": "Some records could not be saved",
        "IMPORT_RECORD_INVALID": "Some records were invalid",
        "VALIDATION_RULE_BLOCKED": "Some records did not pass validation",
        "VALIDATION_RULE_REVIEW": "Some records need review",
        "VALIDATION_RULE_WARNING": "Some records have warnings",
    }
    categories = [
        f"{safe_categories[code]} ({count})"
        for code, count in sorted(failure_counts.items())
        if code in safe_categories and count > 0
    ]
    warning_count = sum(
        failure_counts.get(code, 0)
        for code in ("VALIDATION_RULE_REVIEW", "VALIDATION_RULE_WARNING")
    )
    from pesaguard_backend_pipeline.communications.email_catalog import (
        queue_catalog_email_for_account,
    )

    try:
        with session.begin_nested():
            queue_catalog_email_for_account(
                session,
                key="data_validation_completed",
                tenant_id=job.tenant_id,
                account=account,
                event_id=job.id,
                event_timestamp=job.completed_at,
                idempotency_key=f"email-catalog:data-validation-completed:{job.id}",
                template_variables={"filename": job.filename},
                details={
                    "organization_name": organization.name,
                    "upload_reference": job.id,
                    "filename": job.filename,
                    "validation_timestamp": job.completed_at,
                    "total_records_examined": job.records_received,
                    "accepted_records": job.records_valid,
                    "rejected_records": job.records_failed,
                    "warning_count": warning_count,
                    "validation_categories": (
                        ", ".join(categories) if categories
                        else "No validation issues were found."
                    ),
                    "overall_validation_result": (
                        "Review required" if job.records_failed else "Passed"
                    ),
                    "secure_detailed_validation_link": (
                        app_url("/dashboard")
                    ),
                },
            )
    except (ValueError, SQLAlchemyError) as exc:
        logger.error(
            "Import validation email could not be queued (import_id=%s, error_type=%s).",
            job.id,
            type(exc).__name__,
        )


def _queue_import_outcome_email(
    session: Any,
    job: ImportJob,
    failure_counts: Mapping[str, int],
) -> None:
    organization = session.query(Organization).filter_by(tenant_id=job.tenant_id).first()
    if organization is None:
        return
    _queue_import_validation_email(session, job, failure_counts, organization)
    if not organization.owner_user_id:
        return
    account = session.query(UserAccount).filter_by(
        id=organization.owner_user_id,
        tenant_id=job.tenant_id,
    ).first()
    attributes = account.attributes if account and isinstance(account.attributes, dict) else {}
    if (
        account is None
        or attributes.get("email_verified") is not True
        or not isinstance(account.email, str)
        or account.status != "active"
    ):
        return

    from pesaguard_backend_pipeline.communications.email_catalog import (
        queue_catalog_email_for_account,
    )

    started_at = job.started_at.isoformat() if job.started_at else "Unavailable"
    completed_at = job.completed_at.isoformat() if job.completed_at else "Unavailable"
    common_details = {
        "organization_name": organization.name,
        "batch_id": job.id,
        "upload_reference": job.id,
    }
    if job.status == "completed":
        warning_count = sum(
            failure_counts.get(code, 0)
            for code in ("VALIDATION_RULE_REVIEW", "VALIDATION_RULE_WARNING")
        )
        key = "data_import_completed"
        details = {
            **common_details,
            "filename": job.filename,
            "import_start_and_completion_timestamps": f"Started {started_at}; completed {completed_at}.",
            "records_processed": job.records_received,
            "records_successfully_imported": job.records_valid,
            "records_skipped_or_rejected": job.records_failed,
            "warning_count": warning_count,
            "import_status": job.status,
            "next_processing_stage": "Reconciliation is a separate step and has not been run by this import.",
        }
    elif job.status == "failed":
        safe_codes = {
            "IMPORT_FILE_PROCESSING_FAILED",
            "IMPORT_PERSISTENCE_FAILED",
            "IMPORT_RECORD_INVALID",
            "VALIDATION_RULE_BLOCKED",
            "VALIDATION_RULE_REVIEW",
            "VALIDATION_RULE_WARNING",
        }
        failure_category = ", ".join(sorted(failure_counts.keys() & safe_codes)) or "IMPORT_FAILED"
        key = "data_import_failed"
        details = {
            **common_details,
            "failure_timestamp": job.completed_at,
            "processing_stage": "File processing" if "IMPORT_FILE_PROCESSING_FAILED" in failure_counts else "Record validation and processing",
            "safe_failure_category": failure_category,
            "retry_status": "No automatic retry was scheduled.",
            "whether_records_were_committed": (
                "Some records may already have been committed."
                if job.records_valid
                else "No valid records were committed."
            ),
            "recommended_corrective_action": "Review the import details in the dashboard and contact support if you need help.",
            "support_reference": job.id,
        }
    else:
        return

    try:
        with session.begin_nested():
            queue_catalog_email_for_account(
                session,
                key=key,
                tenant_id=job.tenant_id,
                account=account,
                event_id=job.id,
                details=details,
                event_timestamp=job.completed_at,
                idempotency_key=f"email-catalog:{key}:{job.id}",
            )
    except (ValueError, SQLAlchemyError) as exc:
        logger.error(
            "Import outcome email could not be queued (import_id=%s, error_type=%s).",
            job.id,
            type(exc).__name__,
        )


def _queue_import_received_email(
    session: Any,
    job: ImportJob,
    *,
    uploader_user_id: str,
    file_size: int,
) -> None:
    organization = session.query(Organization).filter_by(
        tenant_id=job.tenant_id,
    ).first()
    account = session.query(UserAccount).filter_by(
        id=uploader_user_id,
        tenant_id=job.tenant_id,
    ).first()
    attributes = account.attributes if account and isinstance(account.attributes, dict) else {}
    if (
        organization is None
        or account is None
        or attributes.get("email_verified") is not True
        or not isinstance(account.email, str)
        or account.status != "active"
    ):
        return

    from pesaguard_backend_pipeline.communications.email_catalog import (
        queue_catalog_email_for_account,
    )

    queue_catalog_email_for_account(
        session,
        key="data_upload_received",
        tenant_id=job.tenant_id,
        account=account,
        event_id=job.id,
        event_timestamp=job.created_at,
        idempotency_key=f"email-catalog:data-upload-received:{job.id}",
        details={
            "organization_name": organization.name,
            "uploader_name": account.username,
            "upload_reference": job.id,
            "filename": job.filename,
            "file_format": job.file_format.upper(),
            "file_size": f"{file_size} bytes",
            "upload_timestamp": job.created_at,
            "initial_upload_status": "Queued for validation.",
            "validation_status_pending": "Pending.",
            "expected_next_processing_stage": (
                "File validation followed by transaction processing."
            ),
        },
    )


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
        correlation_id: Optional[str] = None,
        column_mapping_id: Optional[str] = None,
        column_mapping_version: Optional[int] = None,
        validation_rule_ids: Optional[list[str]] = None,
        validation_rule_versions: Optional[list[int]] = None,
        idempotency_key: Optional[str] = None,
        organization_id: Optional[str] = None,
        uploader_user_id: Optional[str] = None,
        file_size: Optional[int] = None,
    ) -> ImportJob:
        tenant = str(tenant_id or "").strip()
        if not tenant:
            raise BatchImportError("tenant context is required")
        if organization_id is not None and (
            not isinstance(organization_id, str)
            or not organization_id.strip()
            or len(organization_id.strip()) > 128
        ):
            raise BatchImportError("organization context is invalid")
        normalized_organization_id = organization_id.strip() if organization_id else None
        if uploader_user_id is None:
            if file_size is not None:
                raise BatchImportError("file size requires an authenticated uploader")
            normalized_uploader_id = None
        else:
            if (
                not isinstance(uploader_user_id, str)
                or not uploader_user_id.strip()
                or len(uploader_user_id.strip()) > 255
                or not isinstance(file_size, int)
                or isinstance(file_size, bool)
                or file_size < 0
            ):
                raise BatchImportError("authenticated uploader and file size are invalid")
            normalized_uploader_id = uploader_user_id.strip()
        submission_correlation_id = None
        if correlation_id is not None:
            if (
                not isinstance(correlation_id, str)
                or not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", correlation_id.strip())
            ):
                raise BatchImportError("submission correlation ID is invalid")
            submission_correlation_id = correlation_id.strip()
        safe_name = _safe_filename(filename)
        v1_format = _format_for(safe_name)
        if v1_format not in V1_SUPPORTED_FORMATS:
            raise UnsupportedImportFormatError(v1_format)
        file_format = _format_for(safe_name)
        provider = str(source or "").strip().lower()
        if provider not in self.ingestion_service.adapters:
            raise BatchImportError(f"unsupported import source: {source}")
        mapping_id = str(column_mapping_id or "").strip()
        if column_mapping_version is not None and not mapping_id:
            raise BatchImportError("column mapping version requires a selected mapping draft")
        mapping_record = None
        mapping_snapshot = None
        mapping_version = None
        if mapping_id:
            if len(mapping_id) > 200:
                raise BatchImportError("column mapping draft was not found")
            mapping_record = session.query(TenantWorkflowRecord).filter_by(
                id=mapping_id,
                tenant_id=tenant,
                organization_id=normalized_organization_id,
                domain="column_mapping",
                status="draft",
            ).with_for_update().first()
            if mapping_record is None:
                raise BatchImportError("column mapping draft was not found")
            if column_mapping_version is not None and (
                not isinstance(column_mapping_version, int)
                or isinstance(column_mapping_version, bool)
                or column_mapping_version < 1
                or mapping_record.version != column_mapping_version
            ):
                raise BatchImportDraftConflictError(
                    "column mapping draft changed; refresh and select it again"
                )
            mapping_snapshot = _validated_column_mapping(mapping_record.payload)
            mapping_version = mapping_record.version
            if (
                not isinstance(mapping_version, int)
                or isinstance(mapping_version, bool)
                or mapping_version < 1
            ):
                raise BatchImportError("column mapping draft version is invalid")
        raw_rule_ids = validation_rule_ids or []
        expected_rule_versions = validation_rule_versions
        if (
            not isinstance(raw_rule_ids, list)
            or len(raw_rule_ids) > 10
            or any(not isinstance(rule_id, str) or not rule_id.strip() or len(rule_id) > 200 for rule_id in raw_rule_ids)
            or len({rule_id.strip() for rule_id in raw_rule_ids}) != len(raw_rule_ids)
        ):
            raise BatchImportError("select at most 10 distinct validation-rule drafts")
        if expected_rule_versions is not None and (
            not isinstance(expected_rule_versions, list)
            or len(expected_rule_versions) != len(raw_rule_ids)
            or any(
                not isinstance(version, int)
                or isinstance(version, bool)
                or version < 1
                for version in expected_rule_versions
            )
        ):
            raise BatchImportError("validation-rule versions must match the selected drafts")
        rule_snapshots = []
        for index, rule_id in enumerate(raw_rule_ids):
            rule_record = session.query(TenantWorkflowRecord).filter_by(
                id=rule_id.strip(),
                tenant_id=tenant,
                organization_id=normalized_organization_id,
                domain="validation_rule",
                status="draft",
            ).with_for_update().first()
            if rule_record is None:
                raise BatchImportError("validation rule draft was not found")
            try:
                rule_payload = validate_validation_rule_payload(rule_record.payload)
            except ValueError as exc:
                raise BatchImportError("validation rule draft is invalid") from exc
            if rule_payload["source"].casefold() != provider.casefold():
                raise BatchImportError("validation rule source does not match the import source")
            if (
                not isinstance(rule_record.version, int)
                or isinstance(rule_record.version, bool)
                or rule_record.version < 1
            ):
                raise BatchImportError("validation rule draft version is invalid")
            if (
                expected_rule_versions is not None
                and rule_record.version != expected_rule_versions[index]
            ):
                raise BatchImportDraftConflictError(
                    "validation rule draft changed; refresh and select it again"
                )
            rule_snapshots.append({
                "id": rule_record.id,
                "version": rule_record.version,
                "payload": rule_payload,
            })
        rule_snapshots.sort(key=lambda snapshot: snapshot["id"])
        if (mapping_id or rule_snapshots) and idempotency_key is None:
            raise BatchImportError("mapped or validation-rule imports require an Idempotency-Key header")
        key_digest = None
        if idempotency_key is not None:
            key = str(idempotency_key).strip()
            if (
                not key
                or len(key) > 255
                or any(ord(char) < 32 or ord(char) == 127 for char in key)
            ):
                raise BatchImportError("a valid Idempotency-Key header is required")
            key_digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
            if normalized_organization_id:
                key_digest = hashlib.sha256(
                    f"{normalized_organization_id}:{key_digest}".encode("utf-8")
                ).hexdigest()
        if normalized_organization_id is None:
            raise BatchImportError("organization context is invalid")
        organization = session.query(Organization.id).filter_by(
            id=normalized_organization_id,
            tenant_id=tenant,
            status="active",
        ).one_or_none()
        if organization is None:
            raise BatchImportError("organization context is inactive or unavailable")
        job_id = f"imp_{uuid.uuid4().hex}"
        object_key = self.storage.put(tenant, job_id, safe_name, content, source=provider)
        try:
            digest = hashlib.sha256()
            with self.storage.open(object_key) as stored_content:
                _validate_csv_stream(stored_content)
                stored_content.seek(0)
                while chunk := stored_content.read(64 * 1024):
                    digest.update(chunk)
            content_digest = digest.hexdigest()
        except Exception:
            self._delete_unclaimed_object(object_key)
            raise

        dedupe_payload = json.dumps(
            {
                "organization_id": normalized_organization_id,
                "source": provider,
                "content_sha256": content_digest,
                "column_mapping_id": mapping_id or None,
                "column_mapping_version": mapping_version,
                "column_mapping": mapping_snapshot,
                "validation_rules": rule_snapshots,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        dedupe_key = hashlib.sha256(dedupe_payload.encode("utf-8")).hexdigest()
        if key_digest is None:
            key_digest = dedupe_key

        existing = session.query(ImportJob).filter_by(
            tenant_id=tenant,
            source=provider,
            idempotency_key=key_digest,
        ).first()
        if existing is not None:
            self._delete_unclaimed_object(object_key)
            if (
                existing.content_sha256 != content_digest
                or existing.column_mapping_id != (mapping_id or None)
                or existing.column_mapping_version != mapping_version
                or _validated_validation_rule_snapshots(
                    existing.validation_rule_snapshots,
                    provider,
                ) != rule_snapshots
            ):
                raise BatchImportIdempotencyConflictError(
                    "Idempotency-Key was already used for a different import request"
                )
            existing.idempotent_replay = True
            return existing

        existing = session.query(ImportJob).filter_by(
            tenant_id=tenant,
            source=provider,
            dedupe_key=dedupe_key,
        ).first()
        if existing is not None:
            self._delete_unclaimed_object(object_key)
            existing.idempotent_replay = True
            return existing

        job = ImportJob(
            id=job_id,
            tenant_id=tenant,
            organization_id=normalized_organization_id,
            source=provider,
            filename=safe_name,
            file_format=file_format,
            object_key=object_key,
            idempotency_key=key_digest,
            content_sha256=content_digest,
            dedupe_key=dedupe_key,
            submission_correlation_id=submission_correlation_id,
            column_mapping_id=mapping_id or None,
            column_mapping_version=mapping_version,
            column_mapping_snapshot=mapping_snapshot,
            validation_rule_snapshots=rule_snapshots or None,
            uploader_user_id=normalized_uploader_id,
            status="queued",
        )
        job.idempotent_replay = False
        session.add(job)
        try:
            session.flush()
            persist_audit_event(
                session,
                ActionAuditRecord(
                    tenant_id=tenant,
                    actor=normalized_uploader_id or "batch_import_worker",
                    actor_id=normalized_uploader_id or "batch_import_worker",
                    actor_type="user" if normalized_uploader_id else "system",
                    action="import.created",
                    category="operations",
                    resource_type="transaction_import",
                    resource_id=job.id,
                    idempotency_key=f"import-created:{job.id}",
                    details={
                        "reason": "Transaction import submitted for processing.",
                        "source": provider,
                        "file_format": file_format,
                        "file_size_bytes": file_size,
                        "organization_id": normalized_organization_id,
                    },
                ),
                event_type="import.created",
            )
            if normalized_uploader_id is not None and file_size is not None:
                try:
                    _queue_import_received_email(
                        session,
                        job,
                        uploader_user_id=normalized_uploader_id,
                        file_size=file_size,
                    )
                except (ValueError, SQLAlchemyError) as exc:
                    session.rollback()
                    self._delete_unclaimed_object(object_key)
                    logger.error(
                        "Import receipt email could not be queued (import_id=%s, error_type=%s).",
                        job.id,
                        type(exc).__name__,
                    )
                    raise
            session.commit()
        except IntegrityError:
            session.rollback()
            self._delete_unclaimed_object(object_key)
            existing = session.query(ImportJob).filter_by(
                tenant_id=tenant,
                source=provider,
                idempotency_key=key_digest,
            ).first()
            if existing is not None:
                if (
                    existing.content_sha256 != content_digest
                    or existing.column_mapping_id != (mapping_id or None)
                    or existing.column_mapping_version != mapping_version
                    or _validated_validation_rule_snapshots(
                        existing.validation_rule_snapshots,
                        provider,
                    ) != rule_snapshots
                ):
                    raise BatchImportIdempotencyConflictError(
                        "Idempotency-Key was already used for a different import request"
                    )
                existing.idempotent_replay = True
                return existing
            existing = session.query(ImportJob).filter_by(
                tenant_id=tenant,
                source=provider,
                dedupe_key=dedupe_key,
            ).first()
            if existing is None:
                raise
            existing.idempotent_replay = True
            return existing
        except SQLAlchemyError:
            session.rollback()
            self._delete_unclaimed_object(object_key)
            raise
        return job

    def _delete_unclaimed_object(self, object_key: str) -> None:
        try:
            self.storage.delete(object_key)
        except Exception as cleanup_error:
            logger.error(
                "Failed cleaning up unclaimed import object error_type=%s",
                type(cleanup_error).__name__,
            )

    def retry(
        self,
        session: Any,
        import_id: str,
        *,
        tenant_id: str,
        organization_id: str,
        actor_id: str,
    ) -> ImportJob:
        original = (
            session.query(ImportJob)
            .filter(
                ImportJob.id == import_id,
                ImportJob.tenant_id == tenant_id,
                ImportJob.organization_id == organization_id,
            )
            .with_for_update()
            .one_or_none()
        )
        if original is None:
            raise BatchImportError("import job not found")
        if original.status != "failed" or not original.retryable:
            raise BatchImportRetryNotAllowedError(
                "Only failed imports with a retryable technical error can be retried."
            )

        root_id = original.retry_of_import_id or original.id
        root = session.query(ImportJob).filter_by(
            id=root_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
        ).one_or_none()
        if root is None:
            raise BatchImportRetryUnavailableError(
                "import retry history is unavailable"
            )
        previous_attempts = (
            session.query(ImportJob)
            .filter(
                ImportJob.tenant_id == tenant_id,
                ImportJob.retry_of_import_id == root_id,
            )
            .order_by(ImportJob.retry_count.desc(), ImportJob.id.asc())
            .all()
        )
        for attempt in previous_attempts:
            if attempt.status in {"queued", "running", "completed"} or not attempt.retryable:
                attempt.idempotent_replay = True
                return attempt
        if len(previous_attempts) >= MAX_IMPORT_RETRIES:
            raise BatchImportRetryNotAllowedError(
                "The maximum number of technical retries has been reached."
            )

        retry_id = f"imp_{uuid.uuid4().hex}"
        with self.storage.open(original.object_key) as original_content:
            object_key = self.storage.put(
                tenant_id,
                retry_id,
                original.filename,
                original_content,
                source=original.source,
            )
        copied_digest = hashlib.sha256()
        try:
            with self.storage.open(object_key) as copied_content:
                while chunk := copied_content.read(64 * 1024):
                    copied_digest.update(chunk)
            if (
                original.content_sha256
                and copied_digest.hexdigest() != original.content_sha256
            ):
                raise BatchImportRetryUnavailableError(
                    "stored import content failed its integrity check"
                )
        except Exception:
            self._delete_unclaimed_object(object_key)
            raise
        attempt_number = len(previous_attempts) + 1
        retry_key = hashlib.sha256(
            f"import-retry:{root_id}:{attempt_number}".encode("utf-8")
        ).hexdigest()
        retry_dedupe_key = hashlib.sha256(
            f"{original.dedupe_key or original.content_sha256}:retry:{attempt_number}".encode("utf-8")
        ).hexdigest()
        retry_job = ImportJob(
            id=retry_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
            source=original.source,
            filename=original.filename,
            file_format=original.file_format,
            object_key=object_key,
            idempotency_key=retry_key,
            content_sha256=original.content_sha256,
            dedupe_key=retry_dedupe_key,
            uploader_user_id=actor_id,
            submission_correlation_id=original.submission_correlation_id,
            column_mapping_id=original.column_mapping_id,
            column_mapping_version=original.column_mapping_version,
            column_mapping_snapshot=original.column_mapping_snapshot,
            validation_rule_snapshots=original.validation_rule_snapshots,
            retry_of_import_id=root_id,
            retry_count=attempt_number,
            status="queued",
        )
        session.add(retry_job)
        try:
            persist_audit_event(
                session,
                ActionAuditRecord(
                    tenant_id=tenant_id,
                    actor=actor_id,
                    actor_id=actor_id,
                    actor_type="user",
                    action="import.retry_requested",
                    category="operations",
                    outcome="success",
                    resource_type="transaction_import",
                    resource_id=retry_id,
                    idempotency_key=f"import-retry-requested:{retry_id}",
                    details={
                        "retry_of_import_id": root_id,
                        "retry_count": attempt_number,
                        "source": original.source,
                    },
                ),
                event_type="import.retry_requested",
            )
            session.commit()
        except SQLAlchemyError:
            session.rollback()
            self._delete_unclaimed_object(object_key)
            raise
        retry_job.idempotent_replay = False
        return retry_job

    def process(self, session: Any, import_id: str, *, tenant_id: Optional[str] = None) -> ImportJob:
        query = session.query(ImportJob).filter(ImportJob.id == import_id)
        if tenant_id is not None:
            query = query.filter(ImportJob.tenant_id == tenant_id)
        job = query.first()
        if job is None:
            raise BatchImportError("import job not found")
        if job.source == "expected_ledger":
            raise BatchImportError("expected-ledger imports require their dedicated processor")
        if job.status != "queued":
            return job

        now = datetime.now(timezone.utc)
        worker_id = uuid.uuid4().hex
        claim_query = session.query(ImportJob).filter(
            ImportJob.id == import_id,
            ImportJob.status == "queued",
        )
        if tenant_id is not None:
            claim_query = claim_query.filter(ImportJob.tenant_id == tenant_id)
        claimed = claim_query.update(
            {
                ImportJob.status: "running",
                ImportJob.current_stage: "opening_file",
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
                raise BatchImportError("import job not found")
            return existing
        persist_audit_event(
            session,
            ActionAuditRecord(
                tenant_id=job.tenant_id,
                actor="batch_import_worker",
                actor_id=worker_id,
                actor_type="worker",
                action="import.processing_started",
                category="operations",
                resource_type="transaction_import",
                resource_id=job.id,
                idempotency_key=f"import-processing-started:{job.id}:{worker_id}",
                details={
                    "reason": "Import worker claimed the queued job.",
                    "previous_status": "queued",
                    "new_status": "running",
                },
            ),
            event_type="import.processing_started",
        )
        session.commit()
        job = session.query(ImportJob).filter(
            ImportJob.id == import_id,
            ImportJob.worker_id == worker_id,
            ImportJob.status == "running",
        ).populate_existing().one_or_none()
        if job is None:
            raise BatchImportError("import claim could not be loaded")

        with correlation_context(job.submission_correlation_id):
            return self._process_queued_job(session, job, worker_id=worker_id)

    def recover_stale_jobs(
        self,
        session: Any,
        *,
        now: Optional[datetime] = None,
        limit: int = 100,
    ) -> int:
        """Mark expired worker leases failed so they can be explicitly retried."""
        now = now or datetime.now(timezone.utc)
        stale_before = now - timedelta(seconds=IMPORT_WORKER_LEASE_SECONDS)
        stale_jobs = (
            session.query(ImportJob)
            .filter(
                ImportJob.status == "running",
                or_(
                    ImportJob.last_heartbeat_at <= stale_before,
                    and_(
                        ImportJob.last_heartbeat_at.is_(None),
                        ImportJob.started_at <= stale_before,
                    ),
                    and_(
                        ImportJob.last_heartbeat_at.is_(None),
                        ImportJob.started_at.is_(None),
                        ImportJob.created_at <= stale_before,
                    ),
                ),
            )
            .order_by(ImportJob.created_at)
            .with_for_update(skip_locked=True)
            .limit(max(1, min(int(limit), 500)))
            .all()
        )
        for job in stale_jobs:
            job.status = "failed"
            job.current_stage = "failed"
            job.completed_at = now
            job.retryable = job.retry_count < MAX_IMPORT_RETRIES
            errors = (
                list(job.error_summary)
                if isinstance(job.error_summary, list)
                else []
            )
            if len(errors) < 20:
                errors.append({
                    "record": max(0, int(job.records_received or 0)),
                    "code": "IMPORT_WORKER_LEASE_EXPIRED",
                })
            job.error_summary = errors
            history = (
                list(job.pipeline_stage_history)
                if isinstance(job.pipeline_stage_history, list)
                else []
            )
            if history and isinstance(history[-1], dict) and history[-1].get("completed_at") is None:
                history[-1] = {**history[-1], "completed_at": now.isoformat()}
            history.append({
                "stage": "failed",
                "started_at": now.isoformat(),
                "completed_at": now.isoformat(),
            })
            job.pipeline_stage_history = history[-8:]
            persist_audit_event(
                session,
                ActionAuditRecord(
                    tenant_id=job.tenant_id,
                    actor="batch_import_worker",
                    actor_id="batch_import_worker",
                    actor_type="worker",
                    action="import.worker_lease_expired",
                    category="operations",
                    outcome="failure",
                    severity="warning",
                    resource_type="transaction_import",
                    resource_id=job.id,
                    idempotency_key=f"import-worker-lease-expired:{job.id}",
                    details={
                        "reason": "Import worker lease expired before completion.",
                        "previous_status": "running",
                        "new_status": "failed",
                        "retryable": job.retryable,
                    },
                ),
                event_type="import.worker_lease_expired",
            )
        if stale_jobs:
            session.commit()
        return len(stale_jobs)

    def _process_queued_job(
        self,
        session: Any,
        job: ImportJob,
        *,
        worker_id: str,
    ) -> ImportJob:
        stored_history = job.pipeline_stage_history
        allowed_stages = {
            "opening_file",
            "processing_records",
            "persisting_results",
            "completed",
            "failed",
        }
        if (
            not isinstance(stored_history, list)
            or len(stored_history) > 8
            or any(
                not isinstance(entry, dict)
                or set(entry) != {"stage", "started_at", "completed_at"}
                or not isinstance(entry.get("stage"), str)
                or entry.get("stage") not in allowed_stages
                for entry in stored_history
            )
        ):
            raise BatchImportError("import pipeline stage history is invalid")
        stage_history = list(stored_history)

        def enter_stage(stage: str, *, terminal: bool = False) -> None:
            now = datetime.now(timezone.utc)
            if stage_history and stage_history[-1].get("completed_at") is None:
                stage_history[-1] = {
                    **stage_history[-1],
                    "completed_at": now.isoformat(),
                }
            stage_history.append({
                "stage": stage,
                "started_at": now.isoformat(),
                "completed_at": now.isoformat() if terminal else None,
            })
            job.current_stage = stage
            job.pipeline_stage_history = stage_history[-8:]

        enter_stage("opening_file")
        session.commit()
        logger.info("Import worker started import_id=%s", job.id)
        errors = list(job.error_summary or [])
        failure_counts: Dict[str, int] = {}
        sample_records: Dict[str, list[int]] = {}
        processing_failed = False
        retryable_failure = False

        def record_failure(code: str) -> None:
            failure_counts[code] = failure_counts.get(code, 0) + 1
            samples = sample_records.setdefault(code, [])
            if len(samples) < 10:
                samples.append(max(1, int(job.records_received)))

        try:
            if not isinstance(job.organization_id, str) or not job.organization_id.strip():
                raise BatchImportError("import job organization scope is required")
            organization_id = job.organization_id.strip()
            organization = session.query(Organization.id).filter_by(
                id=organization_id,
                tenant_id=job.tenant_id,
                status="active",
            ).one_or_none()
            if organization is None:
                raise ImportJobIneligibleError("import job organization is inactive or unavailable")
            if job.uploader_user_id and not job.uploader_user_id.startswith("system:"):
                uploader = session.query(UserAccount.id).filter_by(
                    id=job.uploader_user_id,
                    tenant_id=job.tenant_id,
                    status="active",
                ).one_or_none()
                if uploader is None:
                    raise ImportJobIneligibleError("import owner account is inactive or unavailable")
            with self.storage.open(job.object_key) as content:
                enter_stage("processing_records")
                session.commit()
                records = _records_from_stream(job.filename, content)
                mapping_snapshot = None
                if job.column_mapping_id is not None:
                    if (
                        job.column_mapping_version is None
                        or not isinstance(job.column_mapping_version, int)
                        or isinstance(job.column_mapping_version, bool)
                        or job.column_mapping_version < 1
                    ):
                        raise BatchImportError("import column mapping version is invalid")
                    mapping_snapshot = _validated_column_mapping(job.column_mapping_snapshot)
                rule_snapshots = _validated_validation_rule_snapshots(
                    job.validation_rule_snapshots,
                    job.source,
                )
                for record in records:
                    if job.records_received >= MAX_IMPORT_RECORDS:
                        raise BatchImportError("import exceeds the maximum record limit")
                    job.records_received += 1
                    ingest_record = None
                    try:
                        ingest_record = (
                            _apply_column_mapping(record, mapping_snapshot)
                            if mapping_snapshot is not None
                            else record
                        )
                        rule_failure_codes = set()
                        blocking_failure = False
                        for snapshot in rule_snapshots:
                            rule = snapshot["payload"]
                            raw_value = ingest_record.get(rule["field"])
                            value = "" if raw_value is None else str(raw_value)
                            if validation_rule_matches(rule["condition"], value):
                                continue
                            severity_code = {
                                "blocking": "VALIDATION_RULE_BLOCKED",
                                "review": "VALIDATION_RULE_REVIEW",
                                "warning": "VALIDATION_RULE_WARNING",
                            }[rule["severity"]]
                            rule_failure_codes.add(severity_code)
                            blocking_failure = blocking_failure or rule["severity"] == "blocking"
                        for code in sorted(rule_failure_codes):
                            record_failure(code)
                        if blocking_failure:
                            job.records_failed += 1
                            _quarantine_import_row(
                                session,
                                job=job,
                                record_number=job.records_received,
                                raw_record=record,
                                normalized_record=ingest_record,
                                failure_codes=sorted(rule_failure_codes),
                                severity="blocking",
                            )
                            if len(errors) < 20:
                                errors.append({
                                    "record": job.records_received,
                                    "code": "VALIDATION_RULE_BLOCKED",
                                })
                            continue
                        needs_review = "VALIDATION_RULE_REVIEW" in rule_failure_codes
                        if needs_review:
                            job.records_review_required += 1
                            _quarantine_import_row(
                                session,
                                job=job,
                                record_number=job.records_received,
                                raw_record=record,
                                normalized_record=ingest_record,
                                failure_codes=sorted(rule_failure_codes),
                                severity="review",
                            )
                            if len(errors) < 20:
                                errors.append({
                                    "record": job.records_received,
                                    "code": "VALIDATION_RULE_REVIEW",
                                })
                            continue
                        result = self.ingestion_service.ingest(
                            job.source,
                            ingest_record,
                            tenant_id=job.tenant_id,
                            organization_id=organization_id,
                            source_job_id=job.id,
                        )
                        if result.result.value == "duplicate":
                            job.records_duplicates += 1
                            record_failure("IMPORT_DUPLICATE")
                            _quarantine_import_row(
                                session,
                                job=job,
                                record_number=job.records_received,
                                raw_record=record,
                                normalized_record=ingest_record,
                                failure_codes=["IMPORT_DUPLICATE"],
                                severity="duplicate",
                            )
                            if len(errors) < 20:
                                errors.append({
                                    "record": job.records_received,
                                    "code": "IMPORT_DUPLICATE",
                                })
                        elif result.result.value == "stored":
                            job.records_valid += 1
                        elif result.result.value == "quarantined":
                            job.records_failed += 1
                            record_failure("DATA_QUALITY_REJECTED")
                            _quarantine_import_row(
                                session,
                                job=job,
                                record_number=job.records_received,
                                raw_record=record,
                                normalized_record=ingest_record,
                                failure_codes=["DATA_QUALITY_REJECTED"],
                                severity="blocking",
                            )
                        else:
                            job.records_failed += 1
                            record_failure("IMPORT_PERSISTENCE_FAILED")
                            if len(errors) < 20:
                                errors.append({
                                    "record": job.records_received,
                                    "code": "IMPORT_PERSISTENCE_FAILED",
                                })
                    except (IngestionError, ValueError, TypeError) as exc:
                        job.records_failed += 1
                        record_failure("IMPORT_RECORD_INVALID")
                        failure_code = (
                            exc.code
                            if isinstance(exc, ColumnMappingRowError)
                            else "IMPORT_RECORD_INVALID"
                        )
                        _quarantine_import_row(
                            session,
                            job=job,
                            record_number=job.records_received,
                            raw_record=record,
                            normalized_record=ingest_record,
                            failure_codes=[failure_code.upper()],
                            severity="blocking",
                        )
                        if len(errors) < 20:
                            errors.append({
                                "record": job.records_received,
                                "code": failure_code.upper(),
                            })
                    if job.records_received % 100 == 0:
                        job.last_heartbeat_at = datetime.now(timezone.utc)
                        job.worker_id = worker_id
                        session.commit()
        except ImportJobIneligibleError:
            processing_failed = True
            record_failure("IMPORT_NOT_ELIGIBLE")
            if len(errors) < 20:
                errors.append({
                    "record": job.records_received,
                    "code": "IMPORT_NOT_ELIGIBLE",
                })
        except BatchImportError:
            processing_failed = True
            record_failure("IMPORT_FILE_PROCESSING_FAILED")
            if len(errors) < 20:
                errors.append({
                    "record": job.records_received,
                    "code": "IMPORT_FILE_INVALID",
                })
        except (OSError, R2StorageError, SQLAlchemyError) as exc:
            processing_failed = True
            retryable_failure = True
            record_failure("IMPORT_TECHNICAL_FAILURE")
            logger.error(
                "Import processing failed import_id=%s error_type=%s",
                job.id,
                type(exc).__name__,
            )
            if isinstance(exc, SQLAlchemyError):
                session.rollback()
                job = (
                    session.query(ImportJob)
                    .filter_by(id=job.id, tenant_id=job.tenant_id)
                    .with_for_update()
                    .one_or_none()
                )
                if job is None:
                    raise BatchImportError("import job not found after processing failure") from exc
                errors = list(job.error_summary or [])
            if len(errors) < 20:
                errors.append({
                    "record": job.records_received,
                    "code": "IMPORT_TECHNICAL_FAILURE",
                })
        except Exception as exc:
            processing_failed = True
            retryable_failure = True
            record_failure("IMPORT_TECHNICAL_FAILURE")
            logger.error(
                "Unexpected import processing failure import_id=%s error_type=%s",
                job.id,
                type(exc).__name__,
            )
            if len(errors) < 20:
                errors.append({
                    "record": job.records_received,
                    "code": "IMPORT_TECHNICAL_FAILURE",
                })
        job.error_summary = errors
        enter_stage("persisting_results")
        session.commit()
        _persist_import_quality_findings(session, job, failure_counts, sample_records)
        job.status = "failed" if processing_failed or job.records_failed > 0 else "completed"
        job.retryable = retryable_failure and job.retry_count < MAX_IMPORT_RETRIES
        job.completed_at = datetime.now(timezone.utc)
        enter_stage("failed" if job.status == "failed" else "completed", terminal=True)
        _queue_import_outcome_email(session, job, failure_counts)
        persist_audit_event(
            session,
            ActionAuditRecord(
                tenant_id=job.tenant_id,
                actor="batch_import_worker",
                actor_id="batch_import_worker",
                actor_type="worker",
                action="import.processing_completed",
                category="operations",
                outcome="failure" if job.status == "failed" else "success",
                severity="warning" if job.status == "failed" else "info",
                resource_type="transaction_import",
                resource_id=job.id,
                idempotency_key=f"import-processing-completed:{job.id}",
                details={
                    "reason": "Import processing reached a terminal state.",
                    "status": job.status,
                    "records_received": int(job.records_received or 0),
                    "records_valid": int(job.records_valid or 0),
                    "records_failed": int(job.records_failed or 0),
                    "records_duplicates": int(job.records_duplicates or 0),
                    "records_review_required": int(job.records_review_required or 0),
                },
            ),
            event_type="import.processing_completed",
        )
        session.commit()
        logger.info(
            "Import worker completed import_id=%s status=%s records_received=%d records_failed=%d",
            job.id,
            job.status,
            job.records_received,
            job.records_failed,
        )
        return job


def process_batch_import_job(import_id: str, database_url: Optional[str] = None) -> Dict[str, Any]:
    """Worker entry point for RQ/cron scheduled imports."""
    from pesaguard_backend_pipeline.event_store import EventStore

    url = database_url or os.getenv("DATABASE_URL")
    if not url:
        raise BatchImportError("DATABASE_URL is required for batch processing")
    engine = create_database_engine(
        url,
        pool_size=5,
        max_overflow=10,
        pool_pre_ping=False,
        connect_timeout=None,
        sqlite_pool_mode="sqlalchemy_default",
    )
    session_factory = create_session_factory(engine)
    event_store = None
    try:
        with session_factory() as session:
            event_store = EventStore(database_url=url)
            service = BatchImportService(IngestionService(event_store))
            service.recover_stale_jobs(session)
            queued = session.query(ImportJob).filter(ImportJob.id == import_id).first()
            if queued is not None and queued.source == "expected_ledger":
                from expected_ledger import ExpectedLedgerImportService

                job = ExpectedLedgerImportService().process(session, import_id)
            else:
                job = service.process(session, import_id)
            return {
                "import_id": job.id,
                "status": job.status,
                "records_received": job.records_received,
            }
    finally:
        if event_store is not None and event_store.engine is not None:
            event_store.engine.dispose()
        engine.dispose()


def process_queued_imports(database_url: Optional[str] = None, limit: int = 10) -> Dict[str, Any]:
    """Bounded scheduler entry point for daily and historical import runs."""
    from pesaguard_backend_pipeline.event_store import EventStore
    from pesaguard.workers.ingestion.status_evidence import (
        is_technical_import_failure, record_import_outcomes,
    )

    url = database_url or os.getenv("DATABASE_URL")
    if not url:
        raise BatchImportError("DATABASE_URL is required for scheduled imports")
    engine = create_database_engine(
        url,
        pool_size=5,
        max_overflow=10,
        pool_pre_ping=False,
        connect_timeout=None,
        sqlite_pool_mode="sqlalchemy_default",
    )
    session_factory = create_session_factory(engine)
    event_store = EventStore(database_url=url)
    processed = []
    status_observations = []
    try:
        with session_factory() as session:
            service = BatchImportService(IngestionService(event_store))
            stale_recovered = service.recover_stale_jobs(session)
            if stale_recovered:
                status_observations.append({"technical_failure": True})
            jobs = (
                session.query(ImportJob)
                .filter(ImportJob.status == "queued")
                .order_by(ImportJob.created_at)
                .limit(max(1, min(int(limit), 100)))
                .all()
            )
            for queued in jobs:
                if queued.source == "expected_ledger":
                    from expected_ledger import ExpectedLedgerImportService

                    job = ExpectedLedgerImportService().process(session, queued.id)
                else:
                    job = service.process(session, queued.id)
                processed.append({"import_id": job.id, "status": job.status})
                technical_failure = is_technical_import_failure(job.error_summary)
                status_observations.append({"status": job.status, "technical_failure": technical_failure})
        record_import_outcomes(status_observations)
        return {"processed": processed, "count": len(processed)}
    finally:
        if event_store.engine is not None:
            event_store.engine.dispose()
        engine.dispose()
