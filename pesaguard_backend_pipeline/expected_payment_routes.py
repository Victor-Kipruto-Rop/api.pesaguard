"""Organization-owner APIs for expected payments and transaction-backed allocations."""

from __future__ import annotations

import logging
import re
import uuid
from datetime import UTC, date, datetime, time, timedelta
from decimal import Decimal
from typing import Any, Callable
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from flask import Blueprint, jsonify, request
from sqlalchemy import Numeric, case, cast, func, or_
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm.exc import StaleDataError

from auth_rbac import get_current_user, require_auth
from batch_ingestion import BatchImportError
from expected_ledger import resolve_expected_ledger_timezone
from models import (
    ExpectedLedgerEntry,
    ExpectedPaymentAllocation,
    ExpectedPaymentChange,
    Organization,
    OrganizationMembership,
    Transaction,
)
from normalization import NormalizationError, normalize_phone
from workflow_models import ManualMatchAssociation

logger = logging.getLogger("pesaguard.expected_payments")
_AMOUNT_PATTERN = re.compile(r"^(?:0|[1-9][0-9]*)(?:\.[0-9]{1,2})?$")
_PAYMENT_FIELDS = {
    "reference",
    "customer_name",
    "payer_phone",
    "customer_account_id",
    "expected_amount",
    "currency",
    "payment_method",
    "expected_at",
    "due_at",
    "description",
    "internal_notes",
    "expected_account_reference",
    "expected_bill_reference",
    "expected_transaction_reference",
}
_PAYMENT_METHODS = {
    "mpesa": "mpesa",
    "bank_transfer": "bank_transfer",
    "cash": "cash",
    "card": "card",
    "other": "other",
}
_SORT_FIELDS = {
    "reference": ExpectedLedgerEntry.expected_reference_normalized,
    "expectedAt": ExpectedLedgerEntry.expected_at,
    "expectedAmount": ExpectedLedgerEntry.expected_amount,
    "dueAt": ExpectedLedgerEntry.due_at,
    "receivedAmount": None,
    "updatedAt": ExpectedLedgerEntry.updated_at,
}


def _iso(value: Any) -> str | None:
    return value.isoformat() if value is not None else None


def _actor_id(user: Any) -> str:
    return str(getattr(user, "user_id", "") or "").strip()


def _membership_scope(
    session: Any,
    *,
    owner_required: bool,
) -> tuple[str, str, str] | None:
    user = get_current_user()
    tenant_id = str(getattr(user, "tenant_id", "") or "").strip()
    organization_id = str(getattr(user, "organization_id", "") or "").strip()
    actor_id = _actor_id(user)
    if not tenant_id or not organization_id or not actor_id:
        return None
    membership_query = session.query(OrganizationMembership.id).filter_by(
        tenant_id=tenant_id,
        organization_id=organization_id,
        user_id=actor_id,
        active=True,
    ).first()
    if owner_required:
        membership_query = session.query(OrganizationMembership.id).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
            user_id=actor_id,
            active=True,
            role="owner",
        ).first()
    if membership_query is None:
        return None
    organization_exists = session.query(Organization.id).filter_by(
        tenant_id=tenant_id,
        id=organization_id,
    ).first()
    if organization_exists is None:
        return None
    return tenant_id, organization_id, actor_id


def _owner_scope(session: Any) -> tuple[str, str, str] | None:
    return _membership_scope(session, owner_required=True)


def _read_scope(session: Any) -> tuple[str, str, str] | None:
    return _membership_scope(session, owner_required=False)


def _parse_amount(value: Any) -> Decimal:
    if not isinstance(value, (str, int, Decimal)) or isinstance(value, bool):
        raise ValueError("expected_amount must be a decimal string.")
    raw = str(value).strip()
    if not _AMOUNT_PATTERN.fullmatch(raw):
        raise ValueError("expected_amount must be positive with up to two decimal places.")
    amount = Decimal(raw)
    if not amount.is_finite() or amount <= 0 or amount >= Decimal("10000000000000000"):
        raise ValueError("expected_amount must be within the supported positive range.")
    return amount.quantize(Decimal("0.01"))


def _parse_date(value: Any, field: str) -> date:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} is required and must be an ISO date.")
    try:
        return date.fromisoformat(value.strip())
    except ValueError as exc:
        raise ValueError(f"{field} must be an ISO date.") from exc


def _parse_expected_at(value: Any, default_timezone: ZoneInfo) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("expected_at is required and must be an ISO date or timestamp.")
    raw = value.strip()
    try:
        parsed = datetime.fromisoformat(
            raw[:-1] + "+00:00" if raw.endswith(("Z", "z")) else raw
        )
    except ValueError as exc:
        raise ValueError("expected_at must be an ISO date or timestamp.") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        localized = parsed.replace(tzinfo=default_timezone)
        if (
            localized.astimezone(UTC).astimezone(default_timezone).replace(tzinfo=None)
            != parsed
        ):
            raise ValueError("expected_at is not a valid local time in the organization timezone.")
        parsed = localized
    return parsed.astimezone(UTC)


def _clean_optional_text(payload: dict[str, Any], key: str, limit: int) -> str | None:
    value = payload.get(key)
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{key} must be a string.")
    cleaned = value.strip()
    if len(cleaned) > limit:
        raise ValueError(f"{key} exceeds the maximum length.")
    if any(ord(char) < 32 and char not in "\t\n" for char in cleaned):
        raise ValueError(f"{key} contains unsupported control characters.")
    return cleaned or None


def _snapshot(payment: ExpectedLedgerEntry) -> dict[str, Any]:
    return {
        "reference": payment.expected_reference,
        "customer_name": payment.customer_name,
        "payer_phone": payment.payer_phone,
        "customer_account_id": payment.customer_account_id,
        "expected_amount": str(payment.expected_amount),
        "currency": payment.currency,
        "payment_method": payment.payment_method,
        "expected_at": _iso(payment.expected_at),
        "due_at": _iso(payment.due_at),
        "description": payment.description,
        "internal_notes": payment.internal_notes,
        "expected_account_reference": payment.expected_account_reference,
        "expected_bill_reference": payment.expected_bill_reference,
        "expected_transaction_reference": payment.expected_transaction_reference,
        "cancelled_at": _iso(payment.cancelled_at),
        "cancel_reason": payment.cancel_reason,
        "source_type": payment.source_type,
        "source_reference": payment.source_reference,
    }


def _allocation_totals(session: Any, payment: ExpectedLedgerEntry) -> Decimal:
    allocated = session.query(
        func.coalesce(func.sum(ExpectedPaymentAllocation.allocated_amount), 0)
    ).filter(
        ExpectedPaymentAllocation.tenant_id == payment.tenant_id,
        ExpectedPaymentAllocation.organization_id == payment.organization_id,
        ExpectedPaymentAllocation.expected_payment_id == payment.id,
    ).scalar() or Decimal("0.00")
    reviewed_matches = session.query(
        func.coalesce(func.sum(cast(ManualMatchAssociation.amount, Numeric(18, 2))), 0)
    ).join(
        Transaction,
        (Transaction.tenant_id == ManualMatchAssociation.tenant_id)
        & (Transaction.id == ManualMatchAssociation.transaction_id),
    ).filter(
        ManualMatchAssociation.tenant_id == payment.tenant_id,
        ManualMatchAssociation.expected_ledger_entry_id == payment.id,
        Transaction.organization_id == payment.organization_id,
    ).scalar() or Decimal("0.00")
    return Decimal(allocated) + Decimal(reviewed_matches)


def _payment_state(payment: ExpectedLedgerEntry, received: Decimal) -> str:
    if payment.cancelled_at is not None:
        return "cancelled"
    if received > payment.expected_amount:
        return "overpaid"
    if received == payment.expected_amount:
        return "paid"
    if received > 0:
        return "partially_paid"
    return "pending"


def _serialize_payment(
    session: Any,
    payment: ExpectedLedgerEntry,
    *,
    detail: bool = False,
    include_internal_notes: bool = True,
) -> dict[str, Any]:
    received = _allocation_totals(session, payment)
    result = {
        "id": payment.id,
        "reference": payment.expected_reference,
        "customer_name": payment.customer_name,
        "payer_phone": payment.payer_phone,
        "customer_account_id": payment.customer_account_id,
        "expected_amount": str(payment.expected_amount),
        "received_amount": str(received),
        "overpayment_amount": str(max(Decimal("0.00"), received - payment.expected_amount)),
        "outstanding_amount": str(max(Decimal("0.00"), payment.expected_amount - received)),
        "currency": payment.currency,
        "payment_method": payment.payment_method,
        "expected_at": _iso(payment.expected_at),
        "due_at": _iso(payment.due_at),
        "description": payment.description,
        "internal_notes": payment.internal_notes if include_internal_notes else None,
        "expected_account_reference": payment.expected_account_reference,
        "expected_bill_reference": payment.expected_bill_reference,
        "expected_transaction_reference": payment.expected_transaction_reference,
        "status": _payment_state(payment, received),
        "source": payment.source_type,
        "source_reference": payment.source_reference,
        "import_id": payment.import_id,
        "version": payment.version,
        "created_at": _iso(payment.created_at),
        "updated_at": _iso(payment.updated_at),
        "cancelled_at": _iso(payment.cancelled_at),
        "cancel_reason": payment.cancel_reason,
        "transactions": [],
        "activity": [],
        "has_allocations": received > 0,
    }
    if detail:
        allocations = session.query(ExpectedPaymentAllocation).filter_by(
            tenant_id=payment.tenant_id,
            organization_id=payment.organization_id,
            expected_payment_id=payment.id,
        ).order_by(ExpectedPaymentAllocation.created_at.asc(), ExpectedPaymentAllocation.id.asc()).all()
        result["transactions"] = [{
            "id": allocation.transaction_id,
            "receipt": allocation.transaction_reference,
            "amount": str(allocation.allocated_amount),
            "currency": allocation.currency,
            "paid_at": _iso(allocation.created_at),
            "evidence": "reconciled_transaction",
        } for allocation in allocations]
        reviewed_matches = session.query(
            ManualMatchAssociation,
            Transaction,
        ).join(
            Transaction,
            (Transaction.tenant_id == ManualMatchAssociation.tenant_id)
            & (Transaction.id == ManualMatchAssociation.transaction_id),
        ).filter(
            ManualMatchAssociation.tenant_id == payment.tenant_id,
            ManualMatchAssociation.expected_ledger_entry_id == payment.id,
            Transaction.organization_id == payment.organization_id,
        ).order_by(
            ManualMatchAssociation.created_at.asc(),
            ManualMatchAssociation.id.asc(),
        ).all()
        result["transactions"].extend({
            "id": association.transaction_id,
            "receipt": association.transaction_reference,
            "amount": str(Decimal(association.amount)),
            "currency": association.currency,
            "paid_at": _iso(association.created_at),
            "evidence": "reviewed_manual_match",
        } for association, _transaction in reviewed_matches)
        history = session.query(ExpectedPaymentChange).filter_by(
            tenant_id=payment.tenant_id,
            organization_id=payment.organization_id,
            expected_payment_id=payment.id,
        ).order_by(ExpectedPaymentChange.created_at.asc(), ExpectedPaymentChange.id.asc()).all()
        result["activity"] = [{
            "action": item.action,
            "actor": item.actor_id,
            "at": _iso(item.created_at),
            "reason": item.reason,
            "previous_values": item.previous_values,
            "new_values": item.new_values,
        } for item in history]
    return result


def _append_change(
    session: Any,
    payment: ExpectedLedgerEntry,
    actor_id: str,
    action: str,
    *,
    reason: str | None = None,
    previous: dict[str, Any] | None = None,
) -> None:
    session.add(ExpectedPaymentChange(
        tenant_id=payment.tenant_id,
        organization_id=payment.organization_id,
        expected_payment_id=payment.id,
        actor_id=actor_id,
        action=action,
        reason=reason,
        previous_values=previous,
        new_values=_snapshot(payment),
    ))


def _payment_query(session: Any, tenant_id: str, organization_id: str, payment_id: str):
    return session.query(ExpectedLedgerEntry).filter_by(
        id=payment_id,
        tenant_id=tenant_id,
        organization_id=organization_id,
    )


def _payment_summary(
    session: Any,
    tenant_id: str,
    organization_id: str,
    *,
    start_at: datetime | None,
    end_at: datetime | None,
    currency: str,
    timezone: ZoneInfo,
) -> dict[str, Any]:
    allocated = session.query(
        func.coalesce(func.sum(ExpectedPaymentAllocation.allocated_amount), 0)
    ).filter(
        ExpectedPaymentAllocation.tenant_id == tenant_id,
        ExpectedPaymentAllocation.organization_id == organization_id,
        ExpectedPaymentAllocation.expected_payment_id == ExpectedLedgerEntry.id,
    ).correlate(ExpectedLedgerEntry).scalar_subquery()
    reviewed_matches = session.query(
        func.coalesce(func.sum(cast(ManualMatchAssociation.amount, Numeric(18, 2))), 0)
    ).join(
        Transaction,
        (Transaction.tenant_id == ManualMatchAssociation.tenant_id)
        & (Transaction.id == ManualMatchAssociation.transaction_id),
    ).filter(
        ManualMatchAssociation.tenant_id == tenant_id,
        ManualMatchAssociation.expected_ledger_entry_id == ExpectedLedgerEntry.id,
        Transaction.organization_id == organization_id,
    ).correlate(ExpectedLedgerEntry).scalar_subquery()
    records_query = (
        session.query(
            ExpectedLedgerEntry.id.label("id"),
            ExpectedLedgerEntry.currency.label("currency"),
            ExpectedLedgerEntry.expected_amount.label("expected"),
            ExpectedLedgerEntry.due_at.label("due_at"),
            ExpectedLedgerEntry.cancelled_at.label("cancelled_at"),
            (allocated + reviewed_matches).label("received"),
        )
        .filter(
            ExpectedLedgerEntry.tenant_id == tenant_id,
            ExpectedLedgerEntry.organization_id == organization_id,
        )
    )
    records_query = records_query.filter(ExpectedLedgerEntry.currency == currency)
    if start_at is not None:
        records_query = records_query.filter(ExpectedLedgerEntry.expected_at >= start_at)
    if end_at is not None:
        records_query = records_query.filter(ExpectedLedgerEntry.expected_at < end_at)
    records = records_query.subquery()
    active = records.c.cancelled_at.is_(None)
    today = datetime.now(UTC).astimezone(timezone).date()
    overdue = (records.c.cancelled_at.is_(None)) & (
        records.c.due_at < today
    ) & (
        records.c.received < records.c.expected
    )
    overdue_partial = overdue & (records.c.received > 0)
    overdue_pending = overdue & (records.c.received == 0)
    row = session.query(
        func.coalesce(func.sum(case((active, 1), else_=0)), 0),
        func.coalesce(func.sum(case((active, records.c.expected), else_=0)), 0),
        func.coalesce(func.sum(case((active, records.c.received), else_=0)), 0),
        func.coalesce(func.sum(case((records.c.cancelled_at.is_not(None), 1), else_=0)), 0),
        func.coalesce(func.sum(case((
            active & (records.c.received == 0),
            1,
        ), else_=0)), 0),
        func.coalesce(func.sum(case((
            active & (records.c.received > 0)
            & (records.c.received < records.c.expected),
            1,
        ), else_=0)), 0),
        func.coalesce(func.sum(case((
            active & (records.c.received == records.c.expected),
            1,
        ), else_=0)), 0),
        func.coalesce(func.sum(case((
            active & (records.c.received > records.c.expected),
            1,
        ), else_=0)), 0),
        func.coalesce(func.sum(case((overdue, 1), else_=0)), 0),
        func.coalesce(func.sum(case((
            active & (records.c.received < records.c.expected),
            records.c.expected - records.c.received,
        ), else_=0)), 0),
        func.coalesce(func.sum(case((
            active & (records.c.received > records.c.expected),
            records.c.received - records.c.expected,
        ), else_=0)), 0),
        func.coalesce(func.sum(case((
            overdue,
            records.c.expected - records.c.received,
        ), else_=0)), 0),
        func.coalesce(func.sum(case((overdue_pending, 1), else_=0)), 0),
        func.coalesce(func.sum(case((overdue_partial, 1), else_=0)), 0),
        func.coalesce(func.sum(case((
            active & (records.c.received > 0)
            & (records.c.received < records.c.expected),
            records.c.received,
        ), else_=0)), 0),
    ).select_from(records).one()
    return {
        "total_count": int(row[0] or 0),
        "total_expected": str(row[1] or Decimal("0.00")),
        "total_received": str(row[2] or Decimal("0.00")),
        "cancelled_count": int(row[3] or 0),
        "pending_count": int(row[4] or 0),
        "partial_count": int(row[5] or 0),
        "paid_count": int(row[6] or 0),
        "overpaid_count": int(row[7] or 0),
        "overdue_count": int(row[8] or 0),
        "outstanding": str(row[9] or Decimal("0.00")),
        "overpayment": str(row[10] or Decimal("0.00")),
        "overdue_outstanding": str(row[11] or Decimal("0.00")),
        "overdue_pending_count": int(row[12] or 0),
        "overdue_partial_count": int(row[13] or 0),
        "partial_received": str(row[14] or Decimal("0.00")),
        "unmatched_count": int(row[4] or 0),
    }


def _local_date_bounds(
    date_from: str | None,
    date_to: str | None,
    timezone: ZoneInfo,
) -> tuple[datetime | None, datetime | None]:
    try:
        first_day = date.fromisoformat(date_from) if date_from else None
        last_day = date.fromisoformat(date_to) if date_to else None
    except ValueError as exc:
        raise ValueError("invalid_date_range") from exc
    if first_day is not None and last_day is not None and first_day > last_day:
        raise ValueError("invalid_date_range")
    start_at = (
        datetime.combine(first_day, time.min, tzinfo=timezone).astimezone(UTC)
        if first_day else None
    )
    end_at = (
        datetime.combine(last_day + timedelta(days=1), time.min, tzinfo=timezone).astimezone(UTC)
        if last_day else None
    )
    return start_at, end_at


def _bucket_date(value: date, granularity: str) -> date:
    if granularity == "week":
        return value - timedelta(days=value.weekday())
    if granularity == "month":
        return value.replace(day=1)
    return value


def _bucket_end(value: date, granularity: str) -> date:
    if granularity == "week":
        return value + timedelta(days=6)
    if granularity == "month":
        next_month = (value.replace(day=28) + timedelta(days=4)).replace(day=1)
        return next_month - timedelta(days=1)
    return value


def _money_string(value: Decimal) -> str:
    return f"{value.quantize(Decimal('0.01')):.2f}"


def _payment_trend(
    session: Any,
    tenant_id: str,
    organization_id: str,
    *,
    start_at: datetime | None,
    end_at: datetime | None,
    currency: str,
    granularity: str,
    timezone: ZoneInfo,
) -> list[dict[str, Any]]:
    allocated = session.query(
        func.coalesce(func.sum(ExpectedPaymentAllocation.allocated_amount), 0)
    ).filter(
        ExpectedPaymentAllocation.tenant_id == tenant_id,
        ExpectedPaymentAllocation.organization_id == organization_id,
        ExpectedPaymentAllocation.expected_payment_id == ExpectedLedgerEntry.id,
    ).correlate(ExpectedLedgerEntry).scalar_subquery()
    reviewed_matches = session.query(
        func.coalesce(func.sum(cast(ManualMatchAssociation.amount, Numeric(18, 2))), 0)
    ).join(
        Transaction,
        (Transaction.tenant_id == ManualMatchAssociation.tenant_id)
        & (Transaction.id == ManualMatchAssociation.transaction_id),
    ).filter(
        ManualMatchAssociation.tenant_id == tenant_id,
        ManualMatchAssociation.expected_ledger_entry_id == ExpectedLedgerEntry.id,
        Transaction.organization_id == organization_id,
    ).correlate(ExpectedLedgerEntry).scalar_subquery()
    query = session.query(
        ExpectedLedgerEntry.expected_at,
        ExpectedLedgerEntry.expected_amount,
        ExpectedLedgerEntry.due_at,
        ExpectedLedgerEntry.cancelled_at,
        (allocated + reviewed_matches).label("received"),
    ).filter(
        ExpectedLedgerEntry.tenant_id == tenant_id,
        ExpectedLedgerEntry.organization_id == organization_id,
        ExpectedLedgerEntry.currency == currency,
        ExpectedLedgerEntry.cancelled_at.is_(None),
    )
    if start_at is not None:
        query = query.filter(ExpectedLedgerEntry.expected_at >= start_at)
    if end_at is not None:
        query = query.filter(ExpectedLedgerEntry.expected_at < end_at)

    buckets: dict[date, dict[str, Any]] = {}
    today = datetime.now(UTC).astimezone(timezone).date()
    for payment in query.order_by(ExpectedLedgerEntry.expected_at.asc()).yield_per(1000):
        expected_at = payment.expected_at
        if expected_at.tzinfo is None or expected_at.utcoffset() is None:
            expected_at = expected_at.replace(tzinfo=UTC)
        local_date = expected_at.astimezone(timezone).date()
        period_start = _bucket_date(local_date, granularity)
        bucket = buckets.setdefault(period_start, {
            "expected": Decimal("0.00"),
            "received": Decimal("0.00"),
            "outstanding": Decimal("0.00"),
            "expected_count": 0,
            "fully_paid_count": 0,
            "partially_paid_count": 0,
            "pending_count": 0,
            "overdue_count": 0,
        })
        expected = Decimal(payment.expected_amount)
        received = Decimal(payment.received or 0)
        difference = expected - received
        bucket["expected"] += expected
        bucket["received"] += received
        bucket["outstanding"] += max(Decimal("0.00"), difference)
        bucket["expected_count"] += 1
        if received >= expected:
            bucket["fully_paid_count"] += 1
        elif received > 0:
            bucket["partially_paid_count"] += 1
        else:
            bucket["pending_count"] += 1
        if payment.due_at < today and received < expected:
            bucket["overdue_count"] += 1

    return [{
        "bucket_start": period_start.isoformat(),
        "bucket_end": _bucket_end(period_start, granularity).isoformat(),
        "currency": currency,
        "expected_amount": _money_string(bucket["expected"]),
        "received_amount": _money_string(bucket["received"]),
        "outstanding_amount": _money_string(bucket["outstanding"]),
        "expected_count": bucket["expected_count"],
        "fully_paid_count": bucket["fully_paid_count"],
        "partially_paid_count": bucket["partially_paid_count"],
        "pending_count": bucket["pending_count"],
        "overdue_count": bucket["overdue_count"],
    } for period_start, bucket in sorted(buckets.items())]


def _parse_payment_fields(
    payload: dict[str, Any],
    *,
    creating: bool,
    default_timezone: ZoneInfo = ZoneInfo("UTC"),
) -> dict[str, Any]:
    unknown = set(payload) - _PAYMENT_FIELDS - ({"version"} if not creating else set())
    if unknown:
        raise ValueError("Request contains unsupported fields.")
    required = {"reference", "expected_amount", "currency", "expected_at", "payer_phone"}
    if creating and not required.issubset(payload):
        raise ValueError("reference, expected_amount, currency, expected_at, and payer_phone are required.")

    fields: dict[str, Any] = {}
    if "reference" in payload:
        reference = _clean_optional_text(payload, "reference", 128)
        if not reference:
            raise ValueError("reference is required.")
        if any(ord(char) < 32 or ord(char) == 127 for char in reference):
            raise ValueError("reference contains unsupported control characters.")
        fields["expected_reference"] = reference
        fields["expected_reference_normalized"] = reference.upper()
        if len(fields["expected_reference_normalized"]) > 128:
            raise ValueError("reference is too long after normalization.")
    if "expected_amount" in payload:
        fields["expected_amount"] = _parse_amount(payload["expected_amount"])
    if "currency" in payload:
        currency = _clean_optional_text(payload, "currency", 3)
        if not currency or not re.fullmatch(r"[A-Za-z]{3}", currency):
            raise ValueError("currency must be a three-letter ISO currency code.")
        fields["currency"] = currency.upper()
    if "payment_method" in payload:
        method = _clean_optional_text(payload, "payment_method", 32)
        normalized_method = _PAYMENT_METHODS.get((method or "").casefold())
        if normalized_method is None:
            raise ValueError("payment_method must be one of mpesa, bank_transfer, cash, card, or other.")
        fields["payment_method"] = normalized_method
    elif creating:
        fields["payment_method"] = "mpesa"
    if "expected_at" in payload:
        fields["expected_at"] = _parse_expected_at(payload["expected_at"], default_timezone)
    if "due_at" in payload:
        fields["due_at"] = _parse_date(payload["due_at"], "due_at")
    elif creating and "expected_at" in fields:
        fields["due_at"] = fields["expected_at"].astimezone(default_timezone).date()
    expected_local_date = (
        fields["expected_at"].astimezone(default_timezone).date()
        if "expected_at" in fields
        else None
    )
    if (
        "due_at" in fields
        and expected_local_date is not None
        and fields["due_at"] < expected_local_date
    ):
        raise ValueError("due_at cannot be before expected_at.")
    for key, limit in (
        ("customer_name", 200),
        ("payer_phone", 16),
        ("customer_account_id", 128),
        ("description", 500),
        ("internal_notes", 4000),
        ("expected_account_reference", 128),
        ("expected_bill_reference", 128),
        ("expected_transaction_reference", 128),
    ):
        if key in payload:
            fields[key] = _clean_optional_text(payload, key, limit)
    if creating and not fields.get("payer_phone"):
        raise ValueError("payer_phone is required.")
    if "payer_phone" in fields and fields["payer_phone"] is not None:
        try:
            normalized_phone = normalize_phone(fields["payer_phone"])
        except NormalizationError as exc:
            raise ValueError("payer_phone must be a valid phone number.") from exc
        if normalized_phone == "unknown":
            raise ValueError("payer_phone must be a valid phone number.")
        fields["payer_phone"] = normalized_phone.lstrip("+")
    return fields


def create_expected_payment_blueprint(session_factory: Callable[[], Any]) -> Blueprint:
    bp = Blueprint("expected_payments", __name__)

    @bp.get("/api/v1/expected-payments")
    @require_auth("read:transactions")
    def list_expected_payments():
        session = session_factory()
        try:
            scope = _read_scope(session)
            if scope is None:
                return jsonify({"error": "organization_owner_required"}), 403
            tenant_id, organization_id, _actor = scope
            organization = session.query(Organization).filter_by(
                tenant_id=tenant_id,
                id=organization_id,
            ).one_or_none()
            try:
                timezone = ZoneInfo(resolve_expected_ledger_timezone(organization))
            except (ValueError, ZoneInfoNotFoundError):
                logger.error("Expected payment organization timezone is invalid")
                return jsonify({"error": "organization_timezone_invalid"}), 503
            date_from = request.args.get("date_from")
            date_to = request.args.get("date_to")
            try:
                start_at, end_at = _local_date_bounds(date_from, date_to, timezone)
            except ValueError:
                return jsonify({"error": "invalid_date_range"}), 400
            granularity = request.args.get("granularity", "day").strip().lower()
            if granularity not in {"day", "week", "month"}:
                return jsonify({"error": "invalid_granularity"}), 400
            requested_currency = request.args.get("analytics_currency", "").strip().upper()
            if requested_currency and not re.fullmatch(r"[A-Z]{3}", requested_currency):
                return jsonify({"error": "invalid_currency"}), 400
            include_internal_notes = _owner_scope(session) is not None
            page = request.args.get("page", "1")
            per_page = request.args.get("per_page", "20")
            if not page.isdigit() or not per_page.isdigit() or int(page) < 1 or not 1 <= int(per_page) <= 100:
                return jsonify({"error": "invalid_pagination"}), 400
            page_number, page_size = int(page), int(per_page)
            query = session.query(ExpectedLedgerEntry).filter_by(
                tenant_id=tenant_id,
                organization_id=organization_id,
            )
            search = request.args.get("search", "").strip()
            if len(search) > 100:
                return jsonify({"error": "invalid_search"}), 400
            if search:
                escaped_search = search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
                pattern = f"%{escaped_search}%"
                query = query.filter(or_(
                    ExpectedLedgerEntry.expected_reference.ilike(pattern, escape="\\"),
                    ExpectedLedgerEntry.customer_name.ilike(pattern, escape="\\"),
                    ExpectedLedgerEntry.customer_account_id.ilike(pattern, escape="\\"),
                ))
            status = request.args.get("status", "").strip().lower()
            if status and status not in {
                "pending", "partially_paid", "paid", "overpaid", "cancelled", "overdue", "unmatched",
            }:
                return jsonify({"error": "invalid_status"}), 400
            allocated = session.query(
                func.coalesce(func.sum(ExpectedPaymentAllocation.allocated_amount), 0)
            ).filter(
                ExpectedPaymentAllocation.tenant_id == tenant_id,
                ExpectedPaymentAllocation.organization_id == organization_id,
                ExpectedPaymentAllocation.expected_payment_id == ExpectedLedgerEntry.id,
            ).correlate(ExpectedLedgerEntry).scalar_subquery()
            if status == "cancelled":
                query = query.filter(ExpectedLedgerEntry.cancelled_at.is_not(None))
            elif status == "overdue":
                query = query.filter(
                    ExpectedLedgerEntry.cancelled_at.is_(None),
                    ExpectedLedgerEntry.due_at < datetime.now(UTC).date(),
                    allocated < ExpectedLedgerEntry.expected_amount,
                )
            elif status == "unmatched":
                query = query.filter(
                    ExpectedLedgerEntry.cancelled_at.is_(None),
                    allocated == 0,
                )
            elif status:
                query = query.filter(ExpectedLedgerEntry.cancelled_at.is_(None))
                if status == "pending":
                    query = query.filter(allocated == 0)
                elif status == "partially_paid":
                    query = query.filter(
                        allocated > 0,
                        allocated < ExpectedLedgerEntry.expected_amount,
                    )
                elif status == "paid":
                    query = query.filter(allocated == ExpectedLedgerEntry.expected_amount)
                elif status == "overpaid":
                    query = query.filter(allocated > ExpectedLedgerEntry.expected_amount)
            if start_at is not None:
                query = query.filter(ExpectedLedgerEntry.expected_at >= start_at)
            if end_at is not None:
                query = query.filter(ExpectedLedgerEntry.expected_at < end_at)
            has_transactions = request.args.get("has_transactions")
            if has_transactions not in {None, "true", "false"}:
                return jsonify({"error": "invalid_transaction_filter"}), 400
            if has_transactions == "true":
                query = query.filter(allocated > 0)
            elif has_transactions == "false":
                query = query.filter(allocated == 0)
            sort = request.args.get("sort", "expectedAt")
            order_column = _SORT_FIELDS.get(sort)
            if sort == "receivedAmount":
                order_column = allocated
            if order_column is None:
                return jsonify({"error": "invalid_sort"}), 400
            direction = request.args.get("direction", "desc").lower()
            if direction not in {"asc", "desc"}:
                return jsonify({"error": "invalid_sort_direction"}), 400
            query = query.order_by(
                order_column.asc() if direction == "asc" else order_column.desc(),
                ExpectedLedgerEntry.id.asc(),
            )
            currency_query = session.query(ExpectedLedgerEntry.currency).filter_by(
                tenant_id=tenant_id,
                organization_id=organization_id,
            )
            if start_at is not None:
                currency_query = currency_query.filter(ExpectedLedgerEntry.expected_at >= start_at)
            if end_at is not None:
                currency_query = currency_query.filter(ExpectedLedgerEntry.expected_at < end_at)
            currencies = sorted({row[0] for row in currency_query.distinct().all()})
            organization_settings = organization.settings if isinstance(organization.settings, dict) else {}
            configured_currency = str(
                organization_settings.get("default_currency")
                or organization_settings.get("currency")
                or ""
            ).strip().upper()
            currency = requested_currency or (
                configured_currency
                if re.fullmatch(r"[A-Z]{3}", configured_currency)
                else (currencies[0] if currencies else "KES")
            )
            query = query.filter(ExpectedLedgerEntry.currency == currency)
            total = query.count()
            payments = query.offset((page_number - 1) * page_size).limit(page_size).all()
            items = [
                _serialize_payment(
                    session,
                    payment,
                    include_internal_notes=include_internal_notes,
                )
                for payment in payments
            ]
            return jsonify({
                "items": items,
                "page": page_number,
                "per_page": page_size,
                "total": total,
                "summary": _payment_summary(
                    session,
                    tenant_id,
                    organization_id,
                    start_at=start_at,
                    end_at=end_at,
                    currency=currency,
                    timezone=timezone,
                ),
                "trend": _payment_trend(
                    session,
                    tenant_id,
                    organization_id,
                    start_at=start_at,
                    end_at=end_at,
                    currency=currency,
                    granularity=granularity,
                    timezone=timezone,
                ),
                "analytics": {
                    "time_zone": timezone.key,
                    "currency": currency,
                    "currencies": sorted(set(currencies) | {currency}),
                    "granularity": granularity,
                },
            }), 200
        except SQLAlchemyError as exc:
            logger.error("Expected payment list failed (error_type=%s)", type(exc).__name__)
            return jsonify({"error": "expected_payments_unavailable"}), 503
        finally:
            session.close()

    @bp.post("/api/v1/expected-payments")
    @require_auth("manage:expected_payments")
    def create_expected_payment():
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"error": "invalid_json"}), 400
        session = session_factory()
        try:
            scope = _owner_scope(session)
            if scope is None:
                return jsonify({"error": "organization_owner_required"}), 403
            tenant_id, organization_id, actor_id = scope
            organization = session.query(Organization).filter_by(
                id=organization_id,
                tenant_id=tenant_id,
                status="active",
            ).one_or_none()
            if organization is None:
                return jsonify({"error": "organization_unavailable"}), 403
            try:
                default_timezone = ZoneInfo(resolve_expected_ledger_timezone(organization))
            except (BatchImportError, ValueError, ZoneInfoNotFoundError):
                logger.error("Expected payment organization timezone is invalid")
                return jsonify({"error": "organization_timezone_invalid"}), 503
            try:
                fields = _parse_payment_fields(
                    payload,
                    creating=True,
                    default_timezone=default_timezone,
                )
            except ValueError as exc:
                return jsonify({"error": "invalid_expected_payment", "message": str(exc)}), 400
            if fields["due_at"] < fields["expected_at"].astimezone(default_timezone).date():
                return jsonify({"error": "invalid_due_date"}), 400
            payment = ExpectedLedgerEntry(
                id=f"exp_{uuid.uuid4().hex}",
                tenant_id=tenant_id,
                organization_id=organization_id,
                import_id=None,
                row_number=1,
                source_type="manual",
                source_reference="manual",
                **fields,
            )
            session.add(payment)
            session.flush()
            _append_change(session, payment, actor_id, "created")
            session.commit()
            return jsonify(_serialize_payment(session, payment, detail=True)), 201
        except IntegrityError:
            session.rollback()
            return jsonify({
                "error": "duplicate_reference",
                "message": "An expected payment with this reference already exists in this organization.",
            }), 409
        except SQLAlchemyError as exc:
            logger.error("Expected payment create failed (error_type=%s)", type(exc).__name__)
            session.rollback()
            return jsonify({"error": "expected_payment_create_failed"}), 503
        finally:
            session.close()

    @bp.get("/api/v1/expected-payments/<payment_id>")
    @require_auth("read:transactions")
    def get_expected_payment(payment_id: str):
        session = session_factory()
        try:
            scope = _read_scope(session)
            if scope is None:
                return jsonify({"error": "organization_owner_required"}), 403
            tenant_id, organization_id, _actor = scope
            payment = _payment_query(session, tenant_id, organization_id, payment_id).first()
            if payment is None:
                return jsonify({"error": "expected_payment_not_found"}), 404
            return jsonify(_serialize_payment(
                session,
                payment,
                detail=True,
                include_internal_notes=_owner_scope(session) is not None,
            )), 200
        except SQLAlchemyError as exc:
            logger.error("Expected payment read failed (error_type=%s)", type(exc).__name__)
            return jsonify({"error": "expected_payment_unavailable"}), 503
        finally:
            session.close()

    @bp.patch("/api/v1/expected-payments/<payment_id>")
    @require_auth("manage:expected_payments")
    def update_expected_payment(payment_id: str):
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"error": "invalid_json"}), 400
        version = payload.get("version")
        if not isinstance(version, int) or isinstance(version, bool) or version < 1:
            return jsonify({"error": "version_required"}), 400
        session = session_factory()
        try:
            scope = _owner_scope(session)
            if scope is None:
                return jsonify({"error": "organization_owner_required"}), 403
            tenant_id, organization_id, actor_id = scope
            organization = session.query(Organization).filter_by(
                id=organization_id,
                tenant_id=tenant_id,
                status="active",
            ).one_or_none()
            if organization is None:
                return jsonify({"error": "organization_unavailable"}), 403
            try:
                default_timezone = ZoneInfo(resolve_expected_ledger_timezone(organization))
            except (BatchImportError, ValueError, ZoneInfoNotFoundError):
                logger.error("Expected payment organization timezone is invalid")
                return jsonify({"error": "organization_timezone_invalid"}), 503
            try:
                fields = _parse_payment_fields(
                    payload,
                    creating=False,
                    default_timezone=default_timezone,
                )
            except ValueError as exc:
                return jsonify({"error": "invalid_expected_payment", "message": str(exc)}), 400
            payment = _payment_query(
                session, tenant_id, organization_id, payment_id
            ).with_for_update().first()
            if payment is None:
                return jsonify({"error": "expected_payment_not_found"}), 404
            if payment.version != version:
                return jsonify({"error": "version_conflict"}), 409
            if payment.cancelled_at is not None:
                return jsonify({"error": "cancelled_payment_immutable"}), 409
            previous = _snapshot(payment)
            allocations_exist = _allocation_totals(session, payment) > 0
            locked_fields = {
                "expected_reference",
                "expected_reference_normalized",
                "expected_amount",
                "currency",
                "expected_at",
                "due_at",
            }
            if allocations_exist and locked_fields.intersection(fields):
                return jsonify({
                    "error": "payment_evidence_locks_terms",
                    "message": "Reference, amount, currency, and dates cannot change after payment evidence is allocated.",
                }), 409
            for key, value in fields.items():
                setattr(payment, key, value)
            if payment.due_at < payment.expected_at.astimezone(default_timezone).date():
                return jsonify({"error": "invalid_due_date"}), 400
            _append_change(session, payment, actor_id, "updated", previous=previous)
            session.commit()
            return jsonify(_serialize_payment(session, payment, detail=True)), 200
        except StaleDataError:
            session.rollback()
            return jsonify({"error": "version_conflict"}), 409
        except IntegrityError:
            session.rollback()
            return jsonify({"error": "duplicate_reference"}), 409
        except SQLAlchemyError as exc:
            logger.error("Expected payment update failed (error_type=%s)", type(exc).__name__)
            session.rollback()
            return jsonify({"error": "expected_payment_update_failed"}), 503
        finally:
            session.close()

    @bp.post("/api/v1/expected-payments/<payment_id>/cancel")
    @require_auth("manage:expected_payments")
    def cancel_expected_payment(payment_id: str):
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"error": "invalid_json"}), 400
        reason = payload.get("reason")
        version = payload.get("version")
        if not isinstance(reason, str) or not reason.strip() or len(reason.strip()) > 500:
            return jsonify({"error": "cancellation_reason_required"}), 400
        if not isinstance(version, int) or isinstance(version, bool) or version < 1:
            return jsonify({"error": "version_required"}), 400
        session = session_factory()
        try:
            scope = _owner_scope(session)
            if scope is None:
                return jsonify({"error": "organization_owner_required"}), 403
            tenant_id, organization_id, actor_id = scope
            payment = _payment_query(
                session, tenant_id, organization_id, payment_id
            ).with_for_update().first()
            if payment is None:
                return jsonify({"error": "expected_payment_not_found"}), 404
            if payment.version != version:
                return jsonify({"error": "version_conflict"}), 409
            if payment.cancelled_at is not None:
                return jsonify({"error": "already_cancelled"}), 409
            if _allocation_totals(session, payment) > 0:
                return jsonify({"error": "payment_has_received_evidence"}), 409
            previous = _snapshot(payment)
            payment.cancelled_at = datetime.now(UTC)
            payment.cancel_reason = reason.strip()
            _append_change(
                session,
                payment,
                actor_id,
                "cancelled",
                reason=reason.strip(),
                previous=previous,
            )
            session.commit()
            return jsonify(_serialize_payment(session, payment, detail=True)), 200
        except StaleDataError:
            session.rollback()
            return jsonify({"error": "version_conflict"}), 409
        except SQLAlchemyError as exc:
            logger.error("Expected payment cancellation failed (error_type=%s)", type(exc).__name__)
            session.rollback()
            return jsonify({"error": "expected_payment_cancel_failed"}), 503
        finally:
            session.close()

    @bp.post("/api/v1/expected-payments/<payment_id>/reopen")
    @require_auth("manage:expected_payments")
    def reopen_expected_payment(payment_id: str):
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"error": "invalid_json"}), 400
        version = payload.get("version")
        reason = payload.get("reason")
        if not isinstance(version, int) or isinstance(version, bool) or version < 1:
            return jsonify({"error": "version_required"}), 400
        if not isinstance(reason, str) or not reason.strip() or len(reason.strip()) > 500:
            return jsonify({"error": "reopen_reason_required"}), 400
        session = session_factory()
        try:
            scope = _owner_scope(session)
            if scope is None:
                return jsonify({"error": "organization_owner_required"}), 403
            tenant_id, organization_id, actor_id = scope
            payment = _payment_query(
                session, tenant_id, organization_id, payment_id
            ).with_for_update().first()
            if payment is None:
                return jsonify({"error": "expected_payment_not_found"}), 404
            if payment.version != version:
                return jsonify({"error": "version_conflict"}), 409
            if payment.cancelled_at is None or _allocation_totals(session, payment) > 0:
                return jsonify({"error": "payment_not_reopenable"}), 409
            previous = _snapshot(payment)
            payment.cancelled_at = None
            payment.cancel_reason = None
            _append_change(
                session,
                payment,
                actor_id,
                "reopened",
                reason=reason.strip(),
                previous=previous,
            )
            session.commit()
            return jsonify(_serialize_payment(session, payment, detail=True)), 200
        except StaleDataError:
            session.rollback()
            return jsonify({"error": "version_conflict"}), 409
        except SQLAlchemyError as exc:
            logger.error("Expected payment reopen failed (error_type=%s)", type(exc).__name__)
            session.rollback()
            return jsonify({"error": "expected_payment_reopen_failed"}), 503
        finally:
            session.close()

    @bp.post("/api/v1/expected-payments/<payment_id>/allocations")
    @require_auth("manage:expected_payments")
    def allocate_transaction(payment_id: str):
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict) or set(payload) != {"transaction_id", "amount"}:
            return jsonify({"error": "invalid_allocation"}), 400
        transaction_id = payload.get("transaction_id")
        if not isinstance(transaction_id, str) or not transaction_id.strip() or len(transaction_id) > 128:
            return jsonify({"error": "invalid_transaction_id"}), 400
        try:
            amount = _parse_amount(payload.get("amount"))
        except ValueError as exc:
            return jsonify({"error": "invalid_allocation", "message": str(exc)}), 400
        session = session_factory()
        try:
            scope = _owner_scope(session)
            if scope is None:
                return jsonify({"error": "organization_owner_required"}), 403
            tenant_id, organization_id, actor_id = scope
            payment = _payment_query(
                session, tenant_id, organization_id, payment_id
            ).with_for_update().first()
            if payment is None:
                return jsonify({"error": "expected_payment_not_found"}), 404
            if payment.cancelled_at is not None:
                return jsonify({"error": "cancelled_payment_immutable"}), 409
            transaction = session.query(Transaction).filter_by(
                id=transaction_id.strip(),
                tenant_id=tenant_id,
                organization_id=organization_id,
            ).with_for_update().first()
            if transaction is None:
                return jsonify({"error": "transaction_not_found"}), 404
            if transaction.status != "RECONCILED":
                return jsonify({"error": "transaction_not_confirmed"}), 409
            if transaction.currency != payment.currency:
                return jsonify({"error": "currency_mismatch"}), 400
            if amount > transaction.trans_amount:
                return jsonify({"error": "allocation_exceeds_transaction"}), 400
            manual_match = session.query(ManualMatchAssociation.id).filter_by(
                tenant_id=tenant_id,
                transaction_id=transaction.id,
            ).first()
            if manual_match is not None:
                return jsonify({"error": "transaction_already_associated"}), 409
            existing = session.query(ExpectedPaymentAllocation).filter_by(
                tenant_id=tenant_id,
                transaction_id=transaction.id,
            ).first()
            if existing is not None:
                if (
                    existing.organization_id == organization_id
                    and existing.expected_payment_id == payment.id
                    and existing.allocated_amount == amount
                ):
                    return jsonify(_serialize_payment(session, payment, detail=True)), 200
                return jsonify({"error": "transaction_already_allocated"}), 409
            previous = _snapshot(payment)
            allocation = ExpectedPaymentAllocation(
                tenant_id=tenant_id,
                organization_id=organization_id,
                expected_payment_id=payment.id,
                transaction_id=transaction.id,
                transaction_reference=transaction.provider_transaction_id or transaction.trans_id,
                allocated_amount=amount,
                currency=transaction.currency,
                created_by=actor_id,
            )
            session.add(allocation)
            session.flush()
            _append_change(
                session,
                payment,
                actor_id,
                "allocation_recorded",
                reason=f"Transaction {transaction.id} allocated",
                previous=previous,
            )
            session.commit()
            return jsonify(_serialize_payment(session, payment, detail=True)), 201
        except IntegrityError:
            session.rollback()
            return jsonify({"error": "transaction_already_allocated"}), 409
        except SQLAlchemyError as exc:
            logger.error("Expected payment allocation failed (error_type=%s)", type(exc).__name__)
            session.rollback()
            return jsonify({"error": "payment_allocation_failed"}), 503
        finally:
            session.close()

    return bp
