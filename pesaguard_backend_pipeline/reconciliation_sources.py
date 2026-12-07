"""Tenant-scoped source discovery and preflight validation for reconciliation runs."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import and_, case, func, or_

from models import ExpectedLedgerEntry, ImportJob, ProcessedTransaction, Transaction

UTC = timezone.utc
TIMEZONE_NAME = "Africa/Nairobi"
ELIGIBLE_TRANSACTION_STATUSES = ("received", "validated", "stored")
MAX_RECONCILIATION_TRANSACTIONS = 5000
MAX_DATASETS = 100


def _parse_aware_datetime(value: Any, field: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} is required")
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"{field} must be an ISO-8601 timestamp with timezone") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(f"{field} must include a timezone")
    return parsed.astimezone(UTC)


def parse_reconciliation_period(
    start_value: Any,
    end_value: Any,
    *,
    now: datetime | None = None,
) -> tuple[datetime, datetime]:
    start_at = _parse_aware_datetime(start_value, "start_at")
    end_at = _parse_aware_datetime(end_value, "end_at")
    instant = (now or datetime.now(UTC)).astimezone(UTC)
    if start_at > end_at:
        raise ValueError("start_at must be earlier than or equal to end_at")
    if end_at > instant:
        raise ValueError("The reconciliation period cannot include future records")
    if end_at - start_at > timedelta(days=90):
        raise ValueError("Reconciliation periods cannot exceed 90 days")
    return start_at, end_at


def _parse_matching_configuration(value: Any) -> dict[str, Any]:
    if value is None:
        value = {}
    if not isinstance(value, dict):
        raise ValueError("matching_configuration must be an object")
    allowed = {
        "date_tolerance_days",
        "amount_tolerance",
        "reference_normalization",
        "duplicate_handling",
        "partial_matching",
    }
    if set(value) - allowed:
        raise ValueError("matching_configuration contains unsupported options")

    date_tolerance_days = value.get("date_tolerance_days", 0)
    if (
        not isinstance(date_tolerance_days, int)
        or isinstance(date_tolerance_days, bool)
        or date_tolerance_days not in {0, 1, 2, 3}
    ):
        raise ValueError("date_tolerance_days must be 0, 1, 2, or 3")

    fixed_options = {
        "amount_tolerance": "exact",
        "reference_normalization": "trim_case_insensitive",
        "duplicate_handling": "flag",
        "partial_matching": "preserve_unresolved",
    }
    for key, expected in fixed_options.items():
        supplied = value.get(key, expected)
        if supplied != expected:
            raise ValueError(f"{key} is not supported by the reconciliation engine")

    return {"date_tolerance_days": date_tolerance_days, **fixed_options}


def _parse_selection(payload: Any, *, now: datetime | None = None) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValueError("A reconciliation selection object is required")
    start_at, end_at = parse_reconciliation_period(
        payload.get("start_at"),
        payload.get("end_at"),
        now=now,
    )

    provider_account_id = payload.get("provider_account_id")
    if (
        not isinstance(provider_account_id, str)
        or not provider_account_id.strip()
        or len(provider_account_id.strip()) > 128
    ):
        raise ValueError("provider_account_id must identify an available M-Pesa source")
    expected_ledger_import_id = payload.get("expected_ledger_import_id")
    if (
        not isinstance(expected_ledger_import_id, str)
        or not expected_ledger_import_id.strip()
        or len(expected_ledger_import_id.strip()) > 128
    ):
        raise ValueError("expected_ledger_import_id must identify an available internal dataset")

    return {
        "start_at": start_at,
        "end_at": end_at,
        "provider_account_id": provider_account_id.strip(),
        "expected_ledger_import_id": expected_ledger_import_id.strip(),
        "matching_configuration": _parse_matching_configuration(
            payload.get("matching_configuration")
        ),
    }


def _transaction_period_filter(start_at: datetime, end_at: datetime):
    return or_(
        and_(
            ProcessedTransaction.id.is_not(None),
            ProcessedTransaction.received_at >= start_at,
            ProcessedTransaction.received_at <= end_at,
        ),
        and_(
            ProcessedTransaction.id.is_(None),
            Transaction.created_at >= start_at,
            Transaction.created_at <= end_at,
        ),
    )


def list_reconciliation_sources(
    session,
    tenant_id: str,
    *,
    organization_id: str | None = None,
    start_at: datetime,
    end_at: datetime,
) -> dict[str, Any]:
    """Return bounded M-Pesa account and expected-ledger import summaries."""
    eligible = and_(
        ProcessedTransaction.id.is_not(None),
        ProcessedTransaction.reconciliation_status == "pending",
        ProcessedTransaction.status.in_(ELIGIBLE_TRANSACTION_STATUSES),
    )
    already_reconciled = or_(
        ProcessedTransaction.reconciliation_status == "completed",
        Transaction.status == "RECONCILED",
    )
    account_query = (
        session.query(
            Transaction.provider_account_id,
            Transaction.business_short_code,
            Transaction.currency,
            func.count(Transaction.id),
            func.sum(case((eligible, 1), else_=0)),
            func.sum(case((already_reconciled, 1), else_=0)),
            func.max(func.coalesce(ProcessedTransaction.received_at, Transaction.created_at)),
            func.sum(case((ProcessedTransaction.id.is_(None), 1), else_=0)),
        )
        .outerjoin(
            ProcessedTransaction,
            and_(
                ProcessedTransaction.tenant_id == Transaction.tenant_id,
                ProcessedTransaction.provider_account_id == Transaction.provider_account_id,
                ProcessedTransaction.daraja_trans_id == Transaction.trans_id,
            ),
        )
        .filter(
            Transaction.tenant_id == tenant_id,
            Transaction.provider == "mpesa",
            _transaction_period_filter(start_at, end_at),
        )
    )
    if organization_id:
        account_query = account_query.filter(
            Transaction.organization_id == organization_id
        )
    account_rows = (
        account_query
        .group_by(
            Transaction.provider_account_id,
            Transaction.business_short_code,
            Transaction.currency,
        )
        .order_by(Transaction.provider_account_id.asc(), Transaction.business_short_code.asc())
        .all()
    )

    accounts: dict[str, dict[str, Any]] = {}
    for (
        provider_account_id,
        shortcode,
        currency,
        available_count,
        eligible_count,
        reconciled_count,
        latest_recorded_at,
        missing_processed_count,
    ) in account_rows:
        account_id = str(provider_account_id or "").strip()
        if not account_id:
            continue
        account = accounts.setdefault(account_id, {
            "provider_account_id": account_id,
            "business_shortcodes": set(),
            "currencies": set(),
            "available_transaction_count": 0,
            "eligible_transaction_count": 0,
            "already_reconciled_count": 0,
            "ineligible_transaction_count": 0,
            "missing_processing_record_count": 0,
            "latest_persisted_at": None,
        })
        if shortcode:
            account["business_shortcodes"].add(str(shortcode))
        account["currencies"].add(str(currency).upper())
        available = int(available_count or 0)
        eligible_total = int(eligible_count or 0)
        reconciled_total = int(reconciled_count or 0)
        account["available_transaction_count"] += available
        account["eligible_transaction_count"] += eligible_total
        account["already_reconciled_count"] += reconciled_total
        account["ineligible_transaction_count"] += max(0, available - eligible_total - reconciled_total)
        account["missing_processing_record_count"] += int(missing_processed_count or 0)
        if latest_recorded_at is not None and (
            account["latest_persisted_at"] is None
            or latest_recorded_at > account["latest_persisted_at"]
        ):
            account["latest_persisted_at"] = latest_recorded_at

    mpesa_sources = []
    for account in accounts.values():
        latest_recorded_at = account.pop("latest_persisted_at")
        account["business_shortcodes"] = sorted(account["business_shortcodes"])
        account["currencies"] = sorted(account["currencies"])
        account["currency"] = (
            account["currencies"][0] if len(account["currencies"]) == 1 else None
        )
        account["latest_persisted_at"] = (
            latest_recorded_at.isoformat() if latest_recorded_at else None
        )
        mpesa_sources.append(account)

    job_query = session.query(ImportJob).filter(
        ImportJob.tenant_id == tenant_id,
        ImportJob.source == "expected_ledger",
    )
    if organization_id:
        job_query = job_query.filter(ImportJob.organization_id == organization_id)
    jobs = (
        job_query.order_by(ImportJob.created_at.desc(), ImportJob.id.asc())
        .limit(MAX_DATASETS + 1)
        .all()
    )
    dataset_ids = [job.id for job in jobs[:MAX_DATASETS]]
    entry_stats: dict[str, dict[str, Any]] = {}
    if dataset_ids:
        rows = (
            session.query(
                ExpectedLedgerEntry.import_id,
                ExpectedLedgerEntry.currency,
                func.count(ExpectedLedgerEntry.id),
                func.min(ExpectedLedgerEntry.expected_at),
                func.max(ExpectedLedgerEntry.expected_at),
            )
            .join(
                ImportJob,
                and_(
                    ImportJob.id == ExpectedLedgerEntry.import_id,
                    ImportJob.tenant_id == ExpectedLedgerEntry.tenant_id,
                ),
            )
            .filter(
                ExpectedLedgerEntry.tenant_id == tenant_id,
                ImportJob.source == "expected_ledger",
                ExpectedLedgerEntry.import_id.in_(dataset_ids),
            )
            .group_by(ExpectedLedgerEntry.import_id, ExpectedLedgerEntry.currency)
            .all()
        )
        for import_id, currency, count, first_at, last_at in rows:
            entry = entry_stats.setdefault(str(import_id), {
                "count": 0,
                "currencies": set(),
                "first_at": None,
                "last_at": None,
            })
            entry["count"] += int(count or 0)
            entry["currencies"].add(str(currency).upper())
            if first_at is not None and (entry["first_at"] is None or first_at < entry["first_at"]):
                entry["first_at"] = first_at
            if last_at is not None and (entry["last_at"] is None or last_at > entry["last_at"]):
                entry["last_at"] = last_at

    internal_datasets = []
    for job in jobs[:MAX_DATASETS]:
        stats = entry_stats.get(job.id, {})
        valid_count = int(stats.get("count", 0))
        currencies = sorted(stats.get("currencies", set()))
        first_at = stats.get("first_at")
        last_at = stats.get("last_at")
        internal_datasets.append({
            "import_id": job.id,
            "dataset_name": job.filename,
            "source_file": job.filename,
            "imported_at": (
                job.completed_at.isoformat()
                if job.completed_at else job.created_at.isoformat() if job.created_at else None
            ),
            "status": job.status,
            "record_count": int(job.records_received or 0),
            "valid_record_count": valid_count,
            "invalid_record_count": int(job.records_failed or 0),
            "currencies": currencies,
            "date_coverage": {
                "start_at": first_at.isoformat() if first_at else None,
                "end_at": last_at.isoformat() if last_at else None,
            },
            "selectable": job.status == "completed" and valid_count > 0,
        })

    return {
        "tenant_id": tenant_id,
        "timezone": TIMEZONE_NAME,
        "generated_at": datetime.now(UTC).isoformat(),
        "period": {"start_at": start_at.isoformat(), "end_at": end_at.isoformat()},
        "mpesa_sources": mpesa_sources,
        "internal_datasets": internal_datasets,
        "dataset_total": len(jobs),
        "datasets_truncated": len(jobs) > MAX_DATASETS,
    }


def validate_reconciliation_selection(
    session,
    tenant_id: str,
    payload: Any,
    *,
    organization_id: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Independently verify tenant ownership, eligibility, dates, currency, and rules."""
    errors: list[dict[str, str]] = []
    warnings: list[dict[str, str]] = []
    try:
        selection = _parse_selection(payload, now=now)
    except ValueError as exc:
        return {
            "ready": False,
            "errors": [{"code": "invalid_selection", "message": str(exc)}],
            "warnings": warnings,
            "summary": None,
        }

    sources = list_reconciliation_sources(
        session,
        tenant_id,
        organization_id=organization_id,
        start_at=selection["start_at"],
        end_at=selection["end_at"],
    )
    mpesa = next(
        (
            source for source in sources["mpesa_sources"]
            if source["provider_account_id"] == selection["provider_account_id"]
        ),
        None,
    )
    if mpesa is None:
        errors.append({
            "code": "mpesa_source_not_found",
            "message": "The selected M-Pesa source is not available for this tenant and period.",
        })
        mpesa_eligible_count = 0
        mpesa_currency_set: set[str] = set()
    else:
        mpesa_eligible_count = int(mpesa["eligible_transaction_count"])
        mpesa_currency_set = set(mpesa["currencies"]) if mpesa_eligible_count else set()
        if mpesa_eligible_count == 0:
            errors.append({
                "code": "no_eligible_transactions",
                "message": "No eligible M-Pesa transactions are available in this period.",
            })
        elif mpesa_eligible_count > MAX_RECONCILIATION_TRANSACTIONS:
            errors.append({
                "code": "transaction_limit_exceeded",
                "message": "More than 5,000 transactions are eligible. Choose a shorter period.",
            })

    job_query = session.query(ImportJob).filter(
        ImportJob.id == selection["expected_ledger_import_id"],
        ImportJob.tenant_id == tenant_id,
        ImportJob.source == "expected_ledger",
    )
    if organization_id:
        job_query = job_query.filter(ImportJob.organization_id == organization_id)
    job = job_query.one_or_none()
    if job is None:
        errors.append({
            "code": "internal_dataset_not_found",
            "message": "The selected internal dataset is not available for this tenant.",
        })
        dataset_summary = None
        internal_currency_set: set[str] = set()
        internal_selected_count = 0
    elif job.status != "completed":
        errors.append({
            "code": "internal_dataset_not_ready",
            "message": "The selected internal dataset has not completed validation and import.",
        })
        dataset_summary = None
        internal_currency_set = set()
        internal_selected_count = 0
    else:
        matching = selection["matching_configuration"]
        tolerance = timedelta(days=matching["date_tolerance_days"])
        lower_bound = selection["start_at"] - tolerance
        upper_bound = selection["end_at"] + tolerance
        aggregate = (
            session.query(
                ExpectedLedgerEntry.currency,
                func.count(ExpectedLedgerEntry.id),
                func.min(ExpectedLedgerEntry.expected_at),
                func.max(ExpectedLedgerEntry.expected_at),
            )
            .filter(
                ExpectedLedgerEntry.tenant_id == tenant_id,
                ExpectedLedgerEntry.import_id == job.id,
                ExpectedLedgerEntry.expected_at >= lower_bound,
                ExpectedLedgerEntry.expected_at <= upper_bound,
            )
            .group_by(ExpectedLedgerEntry.currency)
            .all()
        )
        internal_selected_count = sum(int(count or 0) for _, count, _, _ in aggregate)
        internal_currency_set = {str(currency).upper() for currency, _, _, _ in aggregate}
        if int(job.records_valid or 0) <= 0 or internal_selected_count <= 0:
            errors.append({
                "code": "no_valid_internal_records",
                "message": "The selected internal dataset has no valid records in the reconciliation period.",
            })
        if len(internal_currency_set) > 1:
            errors.append({
                "code": "mixed_internal_currencies",
                "message": "The selected internal records contain multiple currencies and cannot be matched safely.",
            })
        dataset_summary = {
            "import_id": job.id,
            "dataset_name": job.filename,
            "source_file": job.filename,
            "status": job.status,
            "record_count": int(job.records_received or 0),
            "valid_record_count": int(job.records_valid or 0),
            "invalid_record_count": int(job.records_failed or 0),
            "selected_record_count": internal_selected_count,
            "currencies": sorted(internal_currency_set),
            "date_coverage": {
                "start_at": min(
                    (row[2] for row in aggregate if row[2] is not None),
                    default=None,
                ).isoformat() if any(row[2] is not None for row in aggregate) else None,
                "end_at": max(
                    (row[3] for row in aggregate if row[3] is not None),
                    default=None,
                ).isoformat() if any(row[3] is not None for row in aggregate) else None,
            },
        }

    if mpesa_eligible_count and internal_selected_count:
        if len(mpesa_currency_set) != 1 or len(internal_currency_set) != 1:
            errors.append({
                "code": "currency_compatibility_unavailable",
                "message": "Currency compatibility cannot be established for all selected records.",
            })
        elif mpesa_currency_set != internal_currency_set:
            errors.append({
                "code": "currency_mismatch",
                "message": "M-Pesa transactions and internal records must use the same currency.",
            })

    if mpesa is not None and int(mpesa["ineligible_transaction_count"]) > 0:
        warnings.append({
            "code": "ineligible_transactions_excluded",
            "message": (
                f'{mpesa["ineligible_transaction_count"]} transaction records are excluded because '
                "they are already reconciled, unprocessed, or in an unsupported state."
            ),
        })

    summary = {
        "period": {
            "start_at": selection["start_at"].isoformat(),
            "end_at": selection["end_at"].isoformat(),
            "timezone": TIMEZONE_NAME,
        },
        "mpesa": (
            {
                "provider_account_id": mpesa["provider_account_id"],
                "business_shortcodes": mpesa["business_shortcodes"],
                "available_transaction_count": mpesa["available_transaction_count"],
                "eligible_transaction_count": mpesa["eligible_transaction_count"],
                "selected_transaction_count": mpesa_eligible_count,
                "already_reconciled_count": mpesa["already_reconciled_count"],
                "ineligible_transaction_count": mpesa["ineligible_transaction_count"],
                "currencies": sorted(mpesa_currency_set),
                "latest_persisted_at": mpesa["latest_persisted_at"],
            }
            if mpesa else None
        ),
        "internal": dataset_summary,
        "matching_configuration": selection["matching_configuration"],
    }
    return {
        "ready": not errors,
        "errors": errors,
        "warnings": warnings,
        "summary": summary,
        "selected_transaction_count": mpesa_eligible_count,
        "selection": {
            "start_at": selection["start_at"].isoformat(),
            "end_at": selection["end_at"].isoformat(),
            "provider_account_id": selection["provider_account_id"],
            "expected_ledger_import_id": selection["expected_ledger_import_id"],
            "matching_configuration": selection["matching_configuration"],
        },
    }


def select_reconciliation_transaction_ids(
    session,
    tenant_id: str,
    organization_id: str,
    selection: dict[str, Any],
) -> list[str]:
    """Freeze the exact eligible transaction set for an auditable run."""
    start_at = _parse_aware_datetime(selection["start_at"], "start_at")
    end_at = _parse_aware_datetime(selection["end_at"], "end_at")
    query = session.query(Transaction.id).join(
        ProcessedTransaction,
        and_(
            ProcessedTransaction.tenant_id == Transaction.tenant_id,
            ProcessedTransaction.provider_account_id == Transaction.provider_account_id,
            ProcessedTransaction.daraja_trans_id == Transaction.trans_id,
        ),
    ).filter(
        Transaction.tenant_id == tenant_id,
        Transaction.organization_id == organization_id,
        Transaction.provider == "mpesa",
        Transaction.provider_account_id == selection["provider_account_id"],
        ProcessedTransaction.reconciliation_status == "pending",
        ProcessedTransaction.status.in_(ELIGIBLE_TRANSACTION_STATUSES),
        ProcessedTransaction.received_at >= start_at,
        ProcessedTransaction.received_at <= end_at,
    ).order_by(ProcessedTransaction.received_at.asc(), Transaction.id.asc())
    transaction_ids = [row[0] for row in query.limit(MAX_RECONCILIATION_TRANSACTIONS + 1).all()]
    if not transaction_ids or len(transaction_ids) > MAX_RECONCILIATION_TRANSACTIONS:
        raise ValueError("the validated reconciliation input set changed; validate the selection again")
    return transaction_ids


def expected_ledger_snapshot_digest(
    session,
    tenant_id: str,
    organization_id: str,
    import_id: str,
) -> tuple[int, str]:
    """Fingerprint the selected immutable import evidence in stable row order."""
    rows = session.query(ExpectedLedgerEntry).join(
        ImportJob,
        and_(
            ImportJob.tenant_id == ExpectedLedgerEntry.tenant_id,
            ImportJob.id == ExpectedLedgerEntry.import_id,
        ),
    ).filter(
        ExpectedLedgerEntry.tenant_id == tenant_id,
        ExpectedLedgerEntry.import_id == import_id,
        ImportJob.organization_id == organization_id,
        ImportJob.source == "expected_ledger",
        ImportJob.status == "completed",
    ).order_by(ExpectedLedgerEntry.id.asc()).all()
    facts = [
        {
            "id": row.id,
            "reference": row.expected_reference,
            "amount": str(row.expected_amount),
            "currency": row.currency,
            "payer_phone": row.payer_phone,
            "expected_at": _as_utc(row.expected_at).isoformat(),
        }
        for row in rows
    ]
    encoded = json.dumps(facts, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return len(facts), hashlib.sha256(encoded).hexdigest()


def _as_utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
