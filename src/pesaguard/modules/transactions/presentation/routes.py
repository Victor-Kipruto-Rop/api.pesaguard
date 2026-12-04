"""Tenant-scoped transaction HTTP routes shared by the API entry points."""

from __future__ import annotations

import csv
import hashlib
import json
import re
import tempfile
import uuid
from datetime import date, datetime, time, timedelta, timezone
from decimal import Decimal, InvalidOperation
from typing import Any, Callable

from flask import Blueprint, current_app, jsonify, request, send_file
from sqlalchemy import and_, func, or_
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from api_validation import ApiContractError, validate_transaction_create, validate_transaction_response
from auth_rbac import TENANT_ID_PATTERN, get_current_user, require_auth
from pesaguard_backend_pipeline.event_store import EventStore, ProcessResult
from pesaguard_backend_pipeline.data_protection import decrypt_value, unprotect_payload
from pesaguard_backend_pipeline.models import (
    Discrepancy,
    ExpectedLedgerEntry,
    FraudRiskAssessment,
    IdempotencyRecord,
    ImportJob,
    MpesaIntegration,
    MpesaCallbackInboxEvent,
    Organization,
    ProcessedTransaction,
    ReconciliationMatch,
    Transaction,
    TransactionEvent,
    TransactionReviewState,
)
from pesaguard_backend_pipeline.action_audit import ActionAuditRecord, persist_audit_event
from pesaguard_backend_pipeline.workflow_models import (
    ManualMatchAssociation,
    ReconciliationBatchRunItem,
    TenantWorkflowRecord,
)


def _tenant_context():
    user = get_current_user()
    requested_tenant = request.headers.get("X-Tenant-ID", "").strip()
    authenticated_tenant = str(getattr(user, "tenant_id", "") or "").strip()

    if authenticated_tenant and requested_tenant and requested_tenant != authenticated_tenant:
        return None, (jsonify({"error": "tenant_access_denied", "message": "Tenant access denied."}), 403)

    tenant_id = authenticated_tenant or requested_tenant
    if not tenant_id:
        return None, (jsonify({"error": "tenant_context_required", "message": "Tenant context is required."}), 400)
    if not TENANT_ID_PATTERN.fullmatch(tenant_id):
        return None, (jsonify({"error": "invalid_tenant_id", "message": "Tenant ID is invalid."}), 400)
    return tenant_id, None


def _organization_transaction_scope(session: Session, tenant_id: str) -> tuple[str | None, set[str] | None]:
    user = get_current_user()
    organization_id = str(getattr(user, "organization_id", "") or "").strip() if user is not None else ""
    if not organization_id:
        return None, None
    organization = session.query(Organization.id).filter(
        Organization.id == organization_id,
        Organization.tenant_id == tenant_id,
    ).first()
    if organization is None:
        return organization_id, set()
    account_ids = {
        str(row.shortcode)
        for row in session.query(MpesaIntegration.shortcode).filter(
            MpesaIntegration.organization_id == organization_id,
            MpesaIntegration.tenant_id == tenant_id,
        ).all()
        if str(row.shortcode).strip()
    }
    return organization_id, account_ids


def _apply_transaction_organization_scope(
    session: Session,
    tenant_id: str,
    query,
):
    _, account_ids = _organization_transaction_scope(session, tenant_id)
    if account_ids is None:
        return query
    if not account_ids:
        return query.filter(Transaction.provider_account_id == "__no_organization_accounts__")
    return query.filter(Transaction.provider_account_id.in_(sorted(account_ids)))


def _utc_isoformat(value: datetime) -> str:
    if value.tzinfo is None or value.utcoffset() is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


def _transaction_payload(
    transaction: Transaction,
    review_state: TransactionReviewState | None = None,
    c2b_details: dict | None = None,
) -> dict:
    review_updated_at = review_state.updated_at if review_state is not None else None
    reviewed_at = review_state.reviewed_at if review_state is not None else None
    return {
        "id": transaction.id,
        "tenant_id": transaction.tenant_id,
        "trans_id": transaction.trans_id,
        "status": transaction.status,
        "trans_amount": str(transaction.trans_amount),
        "currency": transaction.currency,
        "provider": transaction.provider,
        "created_at": _utc_isoformat(transaction.created_at),
        "review_state": review_state.review_state if review_state is not None else "open",
        "reviewed": review_state is not None and review_state.review_state != "open",
        "reviewed_at": _utc_isoformat(reviewed_at) if reviewed_at is not None else None,
        "review_updated_at": _utc_isoformat(review_updated_at) if review_updated_at is not None else None,
        "c2b_details": c2b_details,
    }


_TRANSACTION_EXPORT_HEADERS = [
    "Date and Time",
    "Amount",
    "Currency",
    "Transaction ID",
    "Status",
    "Source",
    "Anomaly type",
    "Discrepancy ID",
    "Severity",
    "Reviewed",
    "Receipt Number",
    "Internal PesaGuard Transaction ID",
    "Transaction Type",
    "Business Shortcode",
    "Account Reference",
    "Invoice Number",
    "Third-Party Reference",
    "Original Amount As Received",
    "Reported Organization Account Balance",
    "Customer Name",
    "Customer Phone (masked)",
    "Customer Identification Available",
    "Callback Received At",
    "Callback Processed At",
    "Callback Event Type",
    "Import Batch ID",
    "Payload Validation Result",
    "Duplicate Detection Result",
    "Raw Payload Reference",
    "Payload Hash",
    "Ingestion Status",
    "Ingestion Error Code",
    "Processing Status",
    "Reconciliation Status",
    "Matched Internal Record",
    "Discrepancy Status",
    "Risk Status",
    "Investigation Case Reference",
    "Last Processing Update",
    "Review State",
    "Reviewed At",
]


def _safe_csv_value(value: object) -> str:
    text = "" if value is None else str(value)
    if re.match(r"^[\t\r ]*[=+\-@]", text):
        return f"'{text}"
    return text


def _write_transaction_export_batch(
    session: Session,
    tenant_id: str,
    rows: list[Transaction],
    writer: Any,
) -> None:
    transaction_ids = [row.id for row in rows]
    review_states = {
        item.transaction_id: item
        for item in session.query(TransactionReviewState).filter(
            TransactionReviewState.tenant_id == tenant_id,
            TransactionReviewState.transaction_id.in_(transaction_ids),
        ).all()
    }
    c2b_details = _transaction_c2b_details(session, tenant_id, rows)

    for transaction in rows:
        details = c2b_details.get(transaction.id) or {}
        daraja = details.get("daraja") or {}
        processing = details.get("processing") or {}
        review_state = review_states.get(transaction.id)
        review_status = review_state.review_state if review_state is not None else "open"
        matched_record = processing.get("matched_internal_record")
        writer.writerow(_safe_csv_value(value) for value in [
            details.get("transaction_time_iso") or _utc_isoformat(transaction.created_at),
            str(transaction.trans_amount),
            transaction.currency,
            transaction.trans_id,
            transaction.status,
            daraja.get("source_provider") or transaction.provider,
            "",
            "",
            "",
            "Yes" if review_status != "open" else "No",
            transaction.trans_id,
            transaction.id,
            details.get("transaction_type"),
            details.get("business_short_code") or transaction.business_short_code,
            details.get("account_reference"),
            details.get("invoice_number"),
            details.get("third_party_reference"),
            details.get("amount_as_received"),
            details.get("reported_org_account_balance"),
            details.get("customer_name"),
            details.get("customer_phone_masked"),
            "Yes" if details.get("customer_identification_available") else "No",
            daraja.get("callback_received_at"),
            daraja.get("callback_processed_at"),
            daraja.get("callback_event_type"),
            daraja.get("import_batch_id"),
            daraja.get("payload_validation_result"),
            daraja.get("duplicate_detection_result"),
            daraja.get("raw_payload_reference"),
            daraja.get("payload_hash"),
            daraja.get("ingestion_status"),
            daraja.get("last_error_code"),
            processing.get("processing_status") or transaction.status,
            processing.get("reconciliation_status"),
            json.dumps(matched_record, sort_keys=True, separators=(",", ":")) if matched_record else "",
            processing.get("discrepancy_status"),
            processing.get("risk_status"),
            processing.get("investigation_case_reference"),
            processing.get("last_processing_update"),
            review_status,
            _utc_isoformat(review_state.reviewed_at) if review_state and review_state.reviewed_at else "",
        ])


def _transaction_export_response(
    session: Session,
    tenant_id: str,
    query,
    sort_column,
    sort_direction: str,
):
    output = tempfile.SpooledTemporaryFile(
        max_size=1_048_576,
        mode="w+",
        encoding="utf-8",
        newline="",
    )
    writer = csv.writer(output, lineterminator="\r\n")
    writer.writerow(_TRANSACTION_EXPORT_HEADERS)
    ordering = sort_column.asc() if sort_direction == "asc" else sort_column.desc()
    last_value = None
    last_id = None

    response = None
    try:
        while True:
            batch_query = query
            if last_id is not None:
                primary_comparison = sort_column < last_value if sort_direction == "desc" else sort_column > last_value
                batch_query = batch_query.filter(or_(
                    primary_comparison,
                    and_(sort_column == last_value, Transaction.id > last_id),
                ))
            rows = (
                batch_query.order_by(ordering, Transaction.id.asc())
                .limit(250)
                .all()
            )
            if not rows:
                break
            _write_transaction_export_batch(session, tenant_id, rows, writer)
            last_value = getattr(rows[-1], sort_column.key)
            last_id = rows[-1].id

        output.seek(0)
        file_response = send_file(
            output,
            mimetype="text/csv",
            as_attachment=True,
            download_name=f"pesaguard-transactions-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}.csv",
            conditional=False,
        )
        file_response.headers["Cache-Control"] = "private, no-store"
        file_response.headers["X-Content-Type-Options"] = "nosniff"
        file_response.call_on_close(output.close)
        response = file_response
        return file_response
    finally:
        if response is None:
            output.close()


def _source_text(payload: dict, *keys: str) -> str | None:
    for key in keys:
        value = payload.get(key)
        if isinstance(value, bool) or value is None:
            continue
        if isinstance(value, (str, int, float, Decimal)):
            text = str(value).strip()
            if text:
                return text[:512]
    return None


def _mask_customer_phone(value: str | None) -> str | None:
    if not value:
        return None
    if "*" in value:
        return value
    digits = re.sub(r"\D", "", value)
    if len(digits) < 8:
        return None
    masked = f"{digits[:4]}{'*' * max(1, len(digits) - 8)}{digits[-4:]}"
    return f"+{masked}" if value.strip().startswith("+") else masked


def _daraja_time_iso(value: str | None) -> str | None:
    if not value:
        return None
    try:
        local_time = datetime.strptime(value, "%Y%m%d%H%M%S")
    except ValueError:
        parsed = _parse_transaction_datetime(value)
        return _utc_isoformat(parsed) if parsed is not None else None
    east_africa_time = local_time.replace(tzinfo=timezone(timedelta(hours=3)))
    return _utc_isoformat(east_africa_time)


def _matched_record_reference(value: object) -> dict | None:
    if not isinstance(value, dict):
        return None
    reference = {
        key: str(value[key]).strip()[:255]
        for key in ("id", "record_id", "reference", "source", "status")
        if isinstance(value.get(key), (str, int))
        and not isinstance(value.get(key), bool)
        and str(value[key]).strip()
    }
    return reference or None


def _reconciliation_status(
    match: ReconciliationMatch | None,
    processed: ProcessedTransaction | None,
) -> str:
    status_map = {
        "MATCHED": "matched",
        "PARTIAL": "partial",
        "MISMATCH": "mismatch",
        "UNMATCHED": "unmatched",
        "DUPLICATE": "unmatched",
        "PENDING": "pending",
        "EXCEPTION": "failed",
    }
    if match is not None:
        return status_map.get(match.status, "failed")
    if processed is not None:
        return {
            "pending": "pending",
            "processing": "processing",
            "completed": "unmatched",
            "failed": "failed",
        }.get(processed.reconciliation_status, "pending")
    return "pending"


def _apply_reconciliation_status_filter(
    query,
    session: Session,
    tenant_id: str,
    status: str,
):
    match_statuses = {
        "matched": {"MATCHED"},
        "partial": {"PARTIAL"},
        "mismatch": {"MISMATCH"},
        "unmatched": {"UNMATCHED", "DUPLICATE"},
        "pending": {"PENDING"},
        "failed": {"EXCEPTION"},
    }
    match_query = session.query(ReconciliationMatch.id).filter(
        ReconciliationMatch.tenant_id == tenant_id,
        func.upper(ReconciliationMatch.transaction_id) == func.upper(Transaction.trans_id),
    )
    match_exists = match_query.exists()
    processed_query = session.query(ProcessedTransaction.id).filter(
        ProcessedTransaction.tenant_id == tenant_id,
        func.upper(ProcessedTransaction.provider_account_id) == func.upper(Transaction.provider_account_id),
        func.upper(ProcessedTransaction.daraja_trans_id) == func.upper(Transaction.trans_id),
    )

    if status in match_statuses:
        matching_reconciliation = match_query.filter(
            ReconciliationMatch.status.in_(match_statuses[status])
        ).exists()
        if status == "unmatched":
            completed_without_match = and_(
                ~match_exists,
                processed_query.filter(
                    ProcessedTransaction.reconciliation_status == "completed"
                ).exists(),
            )
            return query.filter(or_(matching_reconciliation, completed_without_match))
        if status == "failed":
            failed_processing = processed_query.filter(
                ProcessedTransaction.reconciliation_status == "failed"
            ).exists()
            return query.filter(or_(matching_reconciliation, failed_processing))
        if status == "pending":
            pending_processing = processed_query.filter(
                ProcessedTransaction.reconciliation_status.in_(("pending", "processing"))
            ).exists()
            no_processing_record = ~processed_query.exists()
            return query.filter(or_(
                matching_reconciliation,
                and_(~match_exists, or_(pending_processing, no_processing_record)),
            ))
        return query.filter(matching_reconciliation)

    processing_status = "processing" if status == "processing" else None
    if processing_status is not None:
        return query.filter(
            ~match_exists,
            processed_query.filter(
                ProcessedTransaction.reconciliation_status == processing_status
            ).exists(),
        )
    return query


def _transaction_c2b_details(
    session: Session,
    tenant_id: str,
    transactions: list[Transaction],
) -> dict[str, dict]:
    if not transactions:
        return {}

    transaction_ids = [transaction.id for transaction in transactions]
    receipt_ids = {transaction.trans_id.upper() for transaction in transactions}
    account_ids = {transaction.provider_account_id.upper() for transaction in transactions}

    callback_scopes = {
        f"{environment}:{transaction.provider_account_id}".lower()
        for transaction in transactions
        for environment in ("sandbox", "production", "legacy")
    }
    callback_events = session.query(MpesaCallbackInboxEvent).filter(
        MpesaCallbackInboxEvent.tenant_id == tenant_id,
        func.upper(MpesaCallbackInboxEvent.provider_transaction_id).in_(receipt_ids),
        func.lower(MpesaCallbackInboxEvent.provider_account_scope).in_(callback_scopes),
    ).order_by(
        MpesaCallbackInboxEvent.received_at.asc(),
        MpesaCallbackInboxEvent.id.asc(),
    ).all()
    processed_rows = session.query(ProcessedTransaction).filter(
        ProcessedTransaction.tenant_id == tenant_id,
        func.upper(ProcessedTransaction.daraja_trans_id).in_(receipt_ids),
        func.upper(ProcessedTransaction.provider_account_id).in_(account_ids),
    ).all()
    processed_by_scope_and_receipt = {
        (row.provider_account_id.upper(), row.daraja_trans_id.upper()): row
        for row in processed_rows
    }

    reconciliation_rows = session.query(ReconciliationMatch).filter(
        ReconciliationMatch.tenant_id == tenant_id,
        func.upper(ReconciliationMatch.transaction_id).in_(receipt_ids),
    ).all()
    reconciliation_by_receipt = {
        row.transaction_id.upper(): row
        for row in reconciliation_rows
    }

    discrepancies = session.query(Discrepancy).filter(
        Discrepancy.tenant_id == tenant_id,
        func.upper(Discrepancy.trans_id).in_(receipt_ids),
    ).order_by(Discrepancy.detected_at.asc()).all()
    discrepancies_by_receipt: dict[str, list[Discrepancy]] = {}
    for item in discrepancies:
        discrepancies_by_receipt.setdefault(item.trans_id.upper(), []).append(item)

    risk_rows = session.query(FraudRiskAssessment).filter(
        FraudRiskAssessment.tenant_id == tenant_id,
        FraudRiskAssessment.transaction_id.in_(set(transaction_ids) | receipt_ids),
    ).all()
    risk_by_transaction = {row.transaction_id: row for row in risk_rows}

    transaction_events = session.query(TransactionEvent).filter(
        TransactionEvent.tenant_id == tenant_id,
        or_(
            TransactionEvent.transaction_id.in_(transaction_ids),
            func.upper(TransactionEvent.trans_id).in_(receipt_ids),
        ),
    ).order_by(TransactionEvent.created_at.desc(), TransactionEvent.id.asc()).all()
    latest_event_by_id: dict[str, TransactionEvent] = {}
    latest_event_by_receipt: dict[str, TransactionEvent] = {}
    for event in transaction_events:
        if event.transaction_id in transaction_ids:
            latest_event_by_id.setdefault(event.transaction_id, event)
        latest_event_by_receipt.setdefault(event.trans_id.upper(), event)

    details_by_id: dict[str, dict] = {}
    for transaction in transactions:
        receipt = transaction.trans_id.upper()
        account = transaction.provider_account_id.upper()
        possible_scopes = {
            f"{environment}:{transaction.provider_account_id}".lower()
            for environment in ("sandbox", "production", "legacy")
        }
        callback = next(
            (
                event for event in callback_events
                if transaction.provider == "mpesa"
                and event.provider_transaction_id.upper() == receipt
                and event.provider_account_scope.lower() in possible_scopes
            ),
            None,
        )
        source_payload = (
            decrypt_value(callback.payload_ciphertext)
            if callback is not None
            else unprotect_payload(transaction.raw_payload)
        )
        if not isinstance(source_payload, dict):
            raise ValueError("Stored transaction source payload is invalid")

        first_name = _source_text(source_payload, "FirstName")
        middle_name = _source_text(source_payload, "MiddleName")
        last_name = _source_text(source_payload, "LastName")
        transaction_time = _source_text(source_payload, "TransTime") or transaction.trans_time
        customer_name = " ".join(
            part for part in (first_name, middle_name, last_name) if part
        ) or None
        raw_phone = _source_text(source_payload, "MSISDN")
        processed = processed_by_scope_and_receipt.get((account, receipt))
        reconciliation = reconciliation_by_receipt.get(receipt)
        risk = risk_by_transaction.get(transaction.id) or risk_by_transaction.get(transaction.trans_id)
        latest_event = latest_event_by_id.get(transaction.id) or latest_event_by_receipt.get(receipt)
        callback_status = callback.status if callback is not None else None
        processing_status = processed.status if processed is not None else transaction.status.lower()
        reconciliation_status = _reconciliation_status(reconciliation, processed)
        discrepancy_codes = list(dict.fromkeys(
            item.anomaly_type for item in discrepancies_by_receipt.get(receipt, [])
            if item.anomaly_type
        ))

        details_by_id[transaction.id] = {
            "transaction_type": _source_text(source_payload, "TransactionType"),
            "transaction_time": transaction_time,
            "transaction_time_iso": _daraja_time_iso(transaction_time),
            "business_short_code": _source_text(source_payload, "BusinessShortCode") or transaction.business_short_code,
            "account_reference": _source_text(source_payload, "BillRefNumber"),
            "invoice_number": _source_text(source_payload, "InvoiceNumber"),
            "third_party_reference": _source_text(source_payload, "ThirdPartyTransID"),
            "amount_as_received": _source_text(source_payload, "TransAmount"),
            "reported_org_account_balance": _source_text(source_payload, "OrgAccountBalance"),
            "customer_name": customer_name,
            "customer_phone_masked": _mask_customer_phone(raw_phone),
            "customer_identification_available": bool(
                customer_name or raw_phone or _source_text(source_payload, "BillRefNumber")
            ),
            "daraja": {
                "source_provider": "Safaricom Daraja" if transaction.provider == "mpesa" else transaction.provider,
                "callback_received_at": _utc_isoformat(callback.received_at) if callback is not None else None,
                "callback_processed_at": _utc_isoformat(callback.processed_at) if callback is not None and callback.processed_at else None,
                "callback_event_type": "C2B confirmation" if callback is not None else None,
                "import_batch_id": None,
                "payload_validation_result": (
                    "valid"
                    if callback_status == "processed" or callback is None
                    else "invalid"
                    if callback_status in {"quarantined", "dead_letter"}
                    else "pending"
                ),
                "duplicate_detection_result": "Idempotency enforced; duplicate outcomes are not separately recorded",
                "raw_payload_reference": callback.id if callback is not None else (latest_event.id if latest_event else None),
                "payload_hash": callback.payload_hash if callback is not None else (latest_event.payload_hash if latest_event else None),
                "ingestion_status": callback_status or processing_status,
                "last_error_code": callback.last_error_code if callback is not None else (
                    "processing_failed" if processed is not None and processed.status == "failed" else None
                ),
            },
            "processing": {
                "processing_status": transaction.status,
                "reconciliation_status": reconciliation_status,
                "matched_internal_record": _matched_record_reference(
                    reconciliation.matched_record if reconciliation is not None else None
                ),
                "discrepancy_status": ", ".join(discrepancy_codes) if discrepancy_codes else None,
                "risk_status": risk.risk_level if risk is not None else None,
                "investigation_case_reference": None,
                "last_processing_update": (
                    _utc_isoformat(latest_event.created_at)
                    if latest_event is not None
                    else _utc_isoformat(callback.processed_at)
                    if callback is not None and callback.processed_at is not None
                    else _utc_isoformat(transaction.created_at)
                ),
            },
        }
    return details_by_id


def _parse_transaction_datetime(value: str) -> datetime | None:
    if not value or len(value) > 64:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(timezone.utc)


def _parse_transaction_amount(value: str) -> Decimal | None:
    if not re.fullmatch(r"\d{1,16}(?:\.\d{1,2})?", value):
        return None
    try:
        parsed = Decimal(value)
    except InvalidOperation:
        return None
    if (
        not parsed.is_finite()
        or parsed < 0
        or parsed >= Decimal("10000000000000000")
        or parsed.as_tuple().exponent < -2
    ):
        return None
    return parsed


def _request_hash(payload: dict) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _reconciliation_payload(session: Session, tenant_id: str, transaction: Transaction) -> dict:
    match = session.query(ReconciliationMatch).filter(
        ReconciliationMatch.tenant_id == tenant_id,
        ReconciliationMatch.transaction_id == transaction.trans_id,
    ).one_or_none()
    processed = session.query(ProcessedTransaction).filter(
        ProcessedTransaction.tenant_id == tenant_id,
        ProcessedTransaction.provider_account_id == transaction.provider_account_id,
        ProcessedTransaction.daraja_trans_id == transaction.trans_id,
    ).one_or_none()
    status_map = {
        "MATCHED": "matched",
        "PARTIAL": "partial",
        "MISMATCH": "mismatch",
        "UNMATCHED": "unmatched",
        "DUPLICATE": "unmatched",
        "PENDING": "pending",
        "EXCEPTION": "failed",
    }
    if match is not None:
        status = status_map.get(match.status, "failed")
    elif processed is not None:
        status = {
            "pending": "pending",
            "processing": "processing",
            "completed": "unmatched",
            "failed": "failed",
        }.get(processed.reconciliation_status, "pending")
    else:
        status = "pending"

    discrepancies = session.query(Discrepancy).filter(
        Discrepancy.tenant_id == tenant_id,
        Discrepancy.trans_id == transaction.trans_id,
    ).order_by(Discrepancy.detected_at.asc()).limit(100).all()
    events = session.query(TransactionEvent).filter(
        TransactionEvent.tenant_id == tenant_id,
        or_(
            TransactionEvent.transaction_id == transaction.id,
            TransactionEvent.trans_id == transaction.trans_id,
        ),
    ).order_by(TransactionEvent.created_at.asc()).limit(100).all()
    return {
        "transaction_id": transaction.id,
        "status": status,
        "exceptions": [
            {
                "code": item.anomaly_type,
                "message": item.status,
                "severity": item.severity,
            }
            for item in discrepancies
        ],
        "history": [
            {
                "event_type": item.event_type,
                "from_state": item.from_state,
                "to_state": item.to_state,
                "created_at": (
                    item.created_at.replace(tzinfo=timezone.utc)
                    if item.created_at.tzinfo is None
                    else item.created_at
                ).isoformat(),
            }
            for item in events
        ],
    }


def _risk_score_payload(transaction_id: str, assessment: FraudRiskAssessment) -> dict:
    return {
        "transaction_id": transaction_id,
        "risk_score": float(assessment.risk_score),
        "risk_level": assessment.risk_level,
        "anomalies": list(assessment.reason_codes or []),
    }


def create_transaction_blueprint(
    event_store: EventStore,
    session_factory: Callable[[], Session],
    write_session_factory: Callable[[], Session] | None = None,
) -> Blueprint:
    """Create transaction endpoints using the supplied durable store and DB sessions."""
    blueprint = Blueprint("transaction_api", __name__, url_prefix="/api/v1")
    write_session_factory = write_session_factory or session_factory

    @blueprint.post("/transactions")
    @require_auth(required_permission="write:transactions")
    def create_transaction():
        tenant_id, error = _tenant_context()
        if error is not None:
            return error

        payload = request.get_json(silent=True)
        try:
            validate_transaction_create(payload)
        except ApiContractError as exc:
            return jsonify({"error": "invalid_request", "message": str(exc)}), 400

        idempotency_key = request.headers.get("Idempotency-Key", "").strip()
        if not idempotency_key or len(idempotency_key) > 255:
            return jsonify({"error": "invalid_idempotency_key", "message": "A valid Idempotency-Key header is required."}), 400

        provider_transaction_id = str(payload.get("provider_transaction_id") or payload.get("TransID") or "").strip()
        provider_account = str(payload.get("provider_account_id") or payload.get("BusinessShortCode") or "").strip()
        if not provider_transaction_id or not provider_account:
            return jsonify({
                "error": "invalid_request",
                "message": "provider_transaction_id and provider_account_id are required.",
            }), 400

        normalized = dict(payload)
        normalized.setdefault("TransID", provider_transaction_id)
        normalized.setdefault("BusinessShortCode", provider_account)
        result = event_store.mark_processed(
            normalized,
            tenant_id=tenant_id,
            idempotency_key_override=idempotency_key,
        )
        if result is ProcessResult.CONFLICT:
            return jsonify({
                "error": "conflicting_transaction_replay",
                "message": "The provider transaction ID already exists with different canonical facts; the event was quarantined for review.",
            }), 409
        if result is ProcessResult.ERROR:
            return jsonify({"error": "transaction_not_persisted", "message": "Transaction could not be persisted."}), 500

        response_payload = {
            "status": "accepted",
            "duplicate": result is ProcessResult.DUPLICATE,
            "idempotency_key": idempotency_key,
        }
        validate_transaction_response(response_payload)
        return jsonify(response_payload), 200

    @blueprint.get("/transactions/export")
    @blueprint.get("/transactions/search")
    @require_auth(required_permission="read:transactions")
    def search_transactions():
        tenant_id, error = _tenant_context()
        if error is not None:
            return error

        try:
            page = int(request.args.get("page", "1"))
            per_page = int(request.args.get("per_page", "20"))
        except ValueError:
            return jsonify({"error": "invalid_pagination", "message": "page and per_page must be integers."}), 400
        if page < 1 or per_page < 1 or per_page > 100:
            return jsonify({"error": "invalid_pagination", "message": "page must be positive and per_page must be between 1 and 100."}), 400

        sort = request.args.get("sort", "created_at:desc")
        sort_field, separator, sort_direction = sort.partition(":")
        sort_columns = {
            "created_at": Transaction.created_at,
            "status": Transaction.status,
            "trans_amount": Transaction.trans_amount,
            "trans_id": Transaction.trans_id,
        }
        if not separator or sort_field not in sort_columns or sort_direction not in {"asc", "desc"}:
            return jsonify({"error": "invalid_sort", "message": "sort must use an allowed field and asc or desc direction."}), 400

        status_filter = request.args.get("status", "").strip()
        allowed_statuses = {"RECEIVED", "VALIDATED", "PROCESSING", "RECONCILING", "RECONCILED", "FAILED", "REJECTED"}
        requested_statuses = [item.strip().upper() for item in status_filter.split(",") if item.strip()]
        if len(status_filter) > 200 or any(item not in allowed_statuses for item in requested_statuses):
            return jsonify({"error": "invalid_status_filter", "message": "status must contain supported transaction lifecycle states."}), 400

        filter_text = request.args.get("filter", "").strip()
        if len(filter_text) > 200:
            return jsonify({"error": "invalid_filter", "message": "filter must not exceed 200 characters."}), 400
        provider_filter = request.args.get("provider", "").strip()
        if len(provider_filter) > 64:
            return jsonify({"error": "invalid_provider_filter", "message": "provider must not exceed 64 characters."}), 400
        transaction_type_filter = request.args.get("transaction_type", "").strip()
        if len(transaction_type_filter) > 64:
            return jsonify({"error": "invalid_transaction_type_filter", "message": "transaction_type must not exceed 64 characters."}), 400
        reconciliation_status_filter = request.args.get("reconciliation_status", "").strip().lower()
        allowed_reconciliation_statuses = {
            "matched",
            "partial",
            "mismatch",
            "unmatched",
            "pending",
            "processing",
            "failed",
        }
        if reconciliation_status_filter and reconciliation_status_filter not in allowed_reconciliation_statuses:
            return jsonify({
                "error": "invalid_reconciliation_status_filter",
                "message": "reconciliation_status must be a supported reconciliation state.",
            }), 400
        start_at_raw = request.args.get("start_at", "").strip()
        end_at_raw = request.args.get("end_at", "").strip()
        start_at = _parse_transaction_datetime(start_at_raw) if start_at_raw else None
        end_at = _parse_transaction_datetime(end_at_raw) if end_at_raw else None
        if (start_at_raw and start_at is None) or (end_at_raw and end_at is None):
            return jsonify({
                "error": "invalid_date_filter",
                "message": "start_at and end_at must be timezone-aware ISO 8601 timestamps.",
            }), 400
        if start_at is not None and end_at is not None and start_at >= end_at:
            return jsonify({
                "error": "invalid_date_filter",
                "message": "start_at must be earlier than end_at.",
            }), 400
        min_amount_raw = request.args.get("min_amount", "").strip()
        max_amount_raw = request.args.get("max_amount", "").strip()
        min_amount = _parse_transaction_amount(min_amount_raw) if min_amount_raw else None
        max_amount = _parse_transaction_amount(max_amount_raw) if max_amount_raw else None
        if (min_amount_raw and min_amount is None) or (max_amount_raw and max_amount is None):
            return jsonify({
                "error": "invalid_amount_filter",
                "message": "Amount filters must be non-negative decimal values with at most two fractional digits.",
            }), 400
        if min_amount is not None and max_amount is not None and min_amount > max_amount:
            return jsonify({
                "error": "invalid_amount_filter",
                "message": "min_amount must not exceed max_amount.",
            }), 400

        session = session_factory()
        try:
            query = session.query(Transaction).filter(Transaction.tenant_id == tenant_id)
            query = _apply_transaction_organization_scope(session, tenant_id, query)
            if requested_statuses:
                query = query.filter(Transaction.status.in_(requested_statuses))
            if provider_filter:
                query = query.filter(Transaction.provider == provider_filter)
            if transaction_type_filter:
                query = query.filter(
                    func.lower(Transaction.raw_payload["TransactionType"].as_string())
                    == transaction_type_filter.lower()
                )
            if reconciliation_status_filter:
                query = _apply_reconciliation_status_filter(
                    query,
                    session,
                    tenant_id,
                    reconciliation_status_filter,
                )
            if start_at is not None:
                query = query.filter(Transaction.created_at >= start_at)
            if end_at is not None:
                query = query.filter(Transaction.created_at < end_at)
            if min_amount is not None:
                query = query.filter(Transaction.trans_amount >= min_amount)
            if max_amount is not None:
                query = query.filter(Transaction.trans_amount <= max_amount)
            if filter_text:
                escaped = filter_text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
                pattern = f"%{escaped}%"
                query = query.filter(or_(
                    Transaction.id.ilike(pattern, escape="\\"),
                    Transaction.trans_id.ilike(pattern, escape="\\"),
                    Transaction.provider_transaction_id.ilike(pattern, escape="\\"),
                    Transaction.external_reference.ilike(pattern, escape="\\"),
                    Transaction.provider.ilike(pattern, escape="\\"),
                    Transaction.status.ilike(pattern, escape="\\"),
                    Transaction.currency.ilike(pattern, escape="\\"),
                ))

            sort_column = sort_columns[sort_field]
            if request.path.endswith("/transactions/export"):
                try:
                    return _transaction_export_response(
                        session,
                        tenant_id,
                        query,
                        sort_column,
                        sort_direction,
                    )
                except ValueError:
                    current_app.logger.error("Transaction export source details could not be decrypted.")
                    return jsonify({
                        "error": "transaction_details_unavailable",
                        "message": "Transaction details are temporarily unavailable.",
                    }), 503
                except SQLAlchemyError as error:
                    current_app.logger.error(
                        "Transaction export failed (error_type=%s).",
                        type(error).__name__,
                    )
                    return jsonify({
                        "error": "transaction_export_unavailable",
                        "message": "The transaction export is temporarily unavailable.",
                    }), 503

            total = query.count()
            ordering = sort_column.asc() if sort_direction == "asc" else sort_column.desc()
            rows = (
                query.order_by(ordering, Transaction.id.asc())
                .offset((page - 1) * per_page)
                .limit(per_page)
                .all()
            )
            review_states = {
                item.transaction_id: item
                for item in session.query(TransactionReviewState).filter(
                    TransactionReviewState.tenant_id == tenant_id,
                    TransactionReviewState.transaction_id.in_([row.id for row in rows]),
                ).all()
            } if rows else {}
            try:
                c2b_details = _transaction_c2b_details(session, tenant_id, rows)
            except ValueError:
                current_app.logger.error("Transaction source details could not be decrypted.")
                return jsonify({
                    "error": "transaction_details_unavailable",
                    "message": "Transaction details are temporarily unavailable.",
                }), 503
            return jsonify({
                "items": [
                    _transaction_payload(
                        row,
                        review_states.get(row.id),
                        c2b_details.get(row.id),
                    )
                    for row in rows
                ],
                "page": page,
                "per_page": per_page,
                "total": total,
                "synced_at": datetime.now(timezone.utc).isoformat(),
            }), 200
        finally:
            session.close()

    @blueprint.get("/transactions/<transaction_id>/status")
    @require_auth(required_permission="read:transactions")
    def transaction_status(transaction_id: str):
        tenant_id, error = _tenant_context()
        if error is not None:
            return error

        session = session_factory()
        try:
            transaction_query = session.query(Transaction).filter(
                Transaction.id == transaction_id,
                Transaction.tenant_id == tenant_id,
            )
            transaction_query = _apply_transaction_organization_scope(session, tenant_id, transaction_query)
            transaction = transaction_query.one_or_none()
            if transaction is None:
                return jsonify({"error": "not_found", "message": "Transaction not found."}), 404
            return jsonify({
                "transaction_id": transaction.id,
                "status": transaction.status,
            }), 200
        finally:
            session.close()

    @blueprint.get("/transactions/<transaction_id>")
    @require_auth(required_permission="read:transactions")
    def get_transaction(transaction_id: str):
        tenant_id, error = _tenant_context()
        if error is not None:
            return error

        session = session_factory()
        try:
            transaction_query = session.query(Transaction).filter(
                Transaction.id == transaction_id,
                Transaction.tenant_id == tenant_id,
            )
            transaction_query = _apply_transaction_organization_scope(session, tenant_id, transaction_query)
            transaction = transaction_query.one_or_none()
            if transaction is None:
                return jsonify({"error": "not_found", "message": "Transaction not found."}), 404
            review_state = session.query(TransactionReviewState).filter_by(
                tenant_id=tenant_id,
                transaction_id=transaction.id,
            ).one_or_none()
            try:
                c2b_details = _transaction_c2b_details(session, tenant_id, [transaction])
            except ValueError:
                current_app.logger.error("Transaction source details could not be decrypted.")
                return jsonify({
                    "error": "transaction_details_unavailable",
                    "message": "Transaction details are temporarily unavailable.",
                }), 503
            return jsonify(
                _transaction_payload(
                    transaction,
                    review_state,
                    c2b_details.get(transaction.id),
                )
            ), 200
        finally:
            session.close()

    @blueprint.post("/transactions/<transaction_id>/review")
    @require_auth(required_permission="write:discrepancies")
    def update_transaction_review(transaction_id: str):
        tenant_id, error = _tenant_context()
        if error is not None:
            return error

        payload = request.get_json(silent=True)
        if not isinstance(payload, dict) or set(payload) != {"action"}:
            return jsonify({"error": "invalid_request", "message": "A JSON object with one supported action is required."}), 400
        target_states = {
            "mark_reviewed": "reviewed",
            "flag_disputed": "disputed",
            "mark_matched": "matched",
            "mark_unmatched": "unmatched",
        }
        action = payload.get("action")
        if action not in target_states:
            return jsonify({"error": "invalid_review_action", "message": "The requested transaction review action is not supported."}), 400

        idempotency_key = request.headers.get("Idempotency-Key", "").strip()
        if not idempotency_key or len(idempotency_key) > 255:
            return jsonify({"error": "invalid_idempotency_key", "message": "A valid Idempotency-Key header is required."}), 400

        request_payload = {"transaction_id": transaction_id, "action": action}
        request_digest = _request_hash(request_payload)
        provider = "transaction-review-api"
        session = write_session_factory()
        try:
            transaction_query = session.query(Transaction).filter(
                Transaction.id == transaction_id,
                Transaction.tenant_id == tenant_id,
            )
            transaction_query = _apply_transaction_organization_scope(session, tenant_id, transaction_query)
            transaction = transaction_query.with_for_update().one_or_none()
            if transaction is None:
                return jsonify({"error": "not_found", "message": "Transaction not found."}), 404

            existing_request = session.query(IdempotencyRecord).filter_by(
                tenant_id=tenant_id,
                provider=provider,
                idempotency_key=idempotency_key,
            ).one_or_none()
            if existing_request is not None:
                if existing_request.request_hash != request_digest:
                    return jsonify({"error": "idempotency_conflict", "message": "Idempotency-Key was reused with a different request."}), 409
                response_payload = dict(existing_request.response or {})
                response_payload["duplicate"] = True
                return jsonify(response_payload), 200

            review = session.query(TransactionReviewState).filter_by(
                tenant_id=tenant_id,
                transaction_id=transaction.id,
            ).with_for_update().one_or_none()
            previous_state = review.review_state if review is not None else "open"
            next_state = target_states[action]
            now = datetime.now(timezone.utc)
            if review is None:
                review = TransactionReviewState(
                    tenant_id=tenant_id,
                    transaction_id=transaction.id,
                    review_state=next_state,
                    reviewed_by_user_id=getattr(get_current_user(), "user_id", "unknown"),
                    reviewed_at=now,
                    updated_by_user_id=getattr(get_current_user(), "user_id", "unknown"),
                    updated_at=now,
                    created_at=now,
                )
                session.add(review)
            elif previous_state != next_state:
                review.review_state = next_state
                review.reviewed_by_user_id = getattr(get_current_user(), "user_id", "unknown")
                review.reviewed_at = now
                review.updated_by_user_id = getattr(get_current_user(), "user_id", "unknown")
                review.updated_at = now

            state_changed = previous_state != next_state
            reviewed_at = now if state_changed else review.reviewed_at
            if state_changed:
                actor = getattr(get_current_user(), "user_id", "unknown")
                event_key = hashlib.sha256(
                    f"{tenant_id}:{provider}:{idempotency_key}".encode("utf-8")
                ).hexdigest()
                session.add(TransactionEvent(
                    id=f"tre_{uuid.uuid4().hex}",
                    tenant_id=tenant_id,
                    transaction_id=transaction.id,
                    trans_id=transaction.trans_id,
                    event_key=f"review:{event_key}",
                    event_type="TRANSACTION_REVIEW_UPDATED",
                    from_state=previous_state,
                    to_state=next_state,
                    actor=actor,
                    reason=None,
                    payload_hash=request_digest,
                    correlation_id=request.headers.get("X-Correlation-ID"),
                    details={"action": action, "review_state": next_state},
                    created_at=now,
                ))

            response_payload = {
                "transaction_id": transaction.id,
                "review_state": next_state,
                "reviewed": True,
                "reviewed_at": _utc_isoformat(reviewed_at) if reviewed_at is not None else None,
                "duplicate": not state_changed,
            }
            session.add(IdempotencyRecord(
                id=f"txn_review_{hashlib.sha256(f'{tenant_id}:{idempotency_key}'.encode()).hexdigest()[:32]}",
                tenant_id=tenant_id,
                provider=provider,
                idempotency_key=idempotency_key,
                external_reference=transaction.trans_id,
                provider_transaction_id=hashlib.sha256(
                    f"{transaction.id}:{idempotency_key}".encode("utf-8")
                ).hexdigest(),
                request_hash=request_digest,
                response=response_payload,
            ))
            session.commit()
            return jsonify(response_payload), 200
        except IntegrityError:
            session.rollback()
            existing_request = session.query(IdempotencyRecord).filter_by(
                tenant_id=tenant_id,
                provider=provider,
                idempotency_key=idempotency_key,
            ).one_or_none()
            if existing_request is not None and existing_request.request_hash == request_digest:
                response_payload = dict(existing_request.response or {})
                response_payload["duplicate"] = True
                return jsonify(response_payload), 200
            return jsonify({"error": "transaction_review_conflict", "message": "Transaction review could not be updated safely. Please retry."}), 409
        except SQLAlchemyError:
            session.rollback()
            return jsonify({"error": "transaction_review_unavailable", "message": "Transaction review could not be saved."}), 503
        finally:
            session.close()

    @blueprint.post("/reconciliation/requests")
    @require_auth(required_permission="write:transactions")
    def request_reconciliation():
        tenant_id, error = _tenant_context()
        if error is not None:
            return error

        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"error": "invalid_request", "message": "A JSON object is required."}), 400
        transaction_id = str(payload.get("transaction_id") or "").strip()
        if not transaction_id or len(transaction_id) > 255:
            return jsonify({"error": "invalid_request", "message": "transaction_id is required."}), 400
        if set(payload) - {"transaction_id", "provider_account_id", "force"}:
            return jsonify({"error": "invalid_request", "message": "Request contains unsupported fields."}), 400
        if "force" in payload and type(payload["force"]) is not bool:
            return jsonify({"error": "invalid_request", "message": "force must be a boolean."}), 400
        if payload.get("force") is True:
            return jsonify({
                "error": "force_reconciliation_unsupported",
                "message": "Completed reconciliations cannot currently be forced to rerun.",
            }), 409

        idempotency_key = request.headers.get("Idempotency-Key", "").strip()
        if not idempotency_key or len(idempotency_key) > 255:
            return jsonify({"error": "invalid_idempotency_key", "message": "A valid Idempotency-Key header is required."}), 400

        session = write_session_factory()
        try:
            transaction = session.query(Transaction).filter(
                Transaction.id == transaction_id,
                Transaction.tenant_id == tenant_id,
            ).one_or_none()
            if transaction is None:
                return jsonify({"error": "not_found", "message": "Transaction not found."}), 404
            requested_account = payload.get("provider_account_id")
            if requested_account and str(requested_account) != transaction.provider_account_id:
                return jsonify({"error": "provider_account_mismatch", "message": "Provider account does not match the transaction."}), 409

            current = _reconciliation_payload(session, tenant_id, transaction)
            if current["status"] not in {"pending", "processing"}:
                return jsonify(current), 200

            request_digest = _request_hash(payload)
            record = session.query(IdempotencyRecord).filter_by(
                tenant_id=tenant_id,
                provider="reconciliation-api",
                idempotency_key=idempotency_key,
            ).one_or_none()
            if record is not None and record.request_hash != request_digest:
                return jsonify({"error": "idempotency_conflict", "message": "Idempotency-Key was reused with a different request."}), 409

            if record is None:
                record = IdempotencyRecord(
                    id=f"recon_req_{hashlib.sha256(f'{tenant_id}:{idempotency_key}'.encode()).hexdigest()[:24]}",
                    tenant_id=tenant_id,
                    provider="reconciliation-api",
                    idempotency_key=idempotency_key,
                    external_reference=transaction.trans_id,
                    provider_transaction_id=hashlib.sha256(
                        f"{transaction.id}:{idempotency_key}".encode("utf-8")
                    ).hexdigest(),
                    request_hash=request_digest,
                    response={"transaction_id": transaction.id, "status": "pending"},
                )
                session.add(record)
                try:
                    session.commit()
                except IntegrityError:
                    session.rollback()
                    record = session.query(IdempotencyRecord).filter_by(
                        tenant_id=tenant_id,
                        provider="reconciliation-api",
                        idempotency_key=idempotency_key,
                    ).one_or_none()
                    if record is None or record.request_hash != request_digest:
                        return jsonify({"error": "idempotency_conflict", "message": "Idempotency-Key conflicts with another request."}), 409

            from pesaguard.workers.reconciliation.queue import (
                enqueue_reconciliation_request,
            )

            queued = enqueue_reconciliation_request(tenant_id, transaction.id, idempotency_key)
            if queued.get("status") != "queued":
                return jsonify({"error": "queue_unavailable", "message": "Reconciliation could not be queued."}), 503
            response_payload = {
                "transaction_id": transaction.id,
                "status": "pending",
                "job_id": queued["job_id"],
            }
            record.response = response_payload
            session.commit()
            return jsonify(response_payload), 202
        except SQLAlchemyError:
            session.rollback()
            return jsonify({"error": "reconciliation_unavailable", "message": "Reconciliation could not be requested."}), 503
        finally:
            session.close()

    @blueprint.get("/reconciliation/results")
    @require_auth(required_permission="read:transactions")
    def search_reconciliation_results():
        tenant_id, error = _tenant_context()
        if error is not None:
            return error

        try:
            page = int(request.args.get("page", "1"))
            per_page = int(request.args.get("per_page", "25"))
        except ValueError:
            return jsonify({"error": "invalid_pagination", "message": "page and per_page must be integers."}), 400
        if page < 1 or per_page < 1 or per_page > 100:
            return jsonify({"error": "invalid_pagination", "message": "page must be positive and per_page must be between 1 and 100."}), 400

        status_filter = request.args.get("status", "").strip().upper()
        allowed_statuses = {"MATCHED", "UNMATCHED", "PARTIAL", "MISMATCH", "DUPLICATE", "PENDING", "EXCEPTION"}
        statuses = [value.strip() for value in status_filter.split(",") if value.strip()]
        if len(status_filter) > 200 or any(value not in allowed_statuses for value in statuses):
            return jsonify({"error": "invalid_status_filter", "message": "status contains an unsupported reconciliation outcome."}), 400

        transaction_filter = request.args.get("transaction_id", "").strip()
        if len(transaction_filter) > 200:
            return jsonify({"error": "invalid_filter", "message": "transaction_id must not exceed 200 characters."}), 400

        session = session_factory()
        try:
            query = session.query(ReconciliationMatch).filter(ReconciliationMatch.tenant_id == tenant_id)
            principal = get_current_user()
            explicit_marker = getattr(principal, "organization_id_explicit", None)
            should_apply_organization_scope = (
                explicit_marker is True
                or (
                    explicit_marker is None
                    and bool(str(getattr(principal, "organization_id", "") or "").strip())
                )
            )
            account_ids = None
            if should_apply_organization_scope:
                _, account_ids = _organization_transaction_scope(session, tenant_id)
            if account_ids is not None:
                scoped_transaction_ids = {
                    str(row.trans_id)
                    for row in (
                        session.query(Transaction.trans_id).filter(
                            Transaction.tenant_id == tenant_id,
                            Transaction.provider_account_id.in_(sorted(account_ids)),
                        ).all()
                        if account_ids
                        else []
                    )
                }
                if not scoped_transaction_ids:
                    query = query.filter(ReconciliationMatch.id == "__no_organization_reconciliation_records__")
                else:
                    query = query.filter(ReconciliationMatch.transaction_id.in_(sorted(scoped_transaction_ids)))
            if statuses:
                query = query.filter(ReconciliationMatch.status.in_(statuses))
            if transaction_filter:
                query = query.filter(ReconciliationMatch.transaction_id == transaction_filter)
            total = query.count()
            rows = (
                query.order_by(ReconciliationMatch.created_at.desc(), ReconciliationMatch.id.asc())
                .offset((page - 1) * per_page)
                .limit(per_page)
                .all()
            )
            transaction_ids = {item.transaction_id for item in rows}
            transactions_query = session.query(Transaction).filter(
                Transaction.tenant_id == tenant_id,
                Transaction.trans_id.in_(transaction_ids),
            )
            if account_ids is not None:
                transactions_query = transactions_query.filter(
                    Transaction.provider_account_id.in_(sorted(account_ids))
                    if account_ids
                    else Transaction.id == "__no_organization_transactions__"
                )
            transaction_records: dict[str, list[str]] = {}
            for transaction in transactions_query.all():
                transaction_records.setdefault(transaction.trans_id, []).append(transaction.id)
            items = [{
                "id": item.id,
                "transaction_id": item.transaction_id,
                "transaction_record_id": (
                    transaction_records[item.transaction_id][0]
                    if len(transaction_records.get(item.transaction_id, [])) == 1
                    else None
                ),
                "status": item.status,
                "match_score": float(item.match_score),
                "has_matched_record": item.matched_record is not None,
                "matching_rules": item.matching_rules or [],
                "match_timestamp": item.match_timestamp.isoformat() if item.match_timestamp else None,
                "engine_version": item.engine_version,
                "processing_latency_ms": float(item.processing_latency_ms),
                "created_at": item.created_at.isoformat() if item.created_at else None,
            } for item in rows]
            return jsonify({
                "items": items,
                "page": page,
                "per_page": per_page,
                "total": total,
                "total_pages": (total + per_page - 1) // per_page,
            }), 200
        finally:
            session.close()

    @blueprint.get("/reconciliation/summary")
    @require_auth(required_permission="read:transactions")
    def reconciliation_summary():
        tenant_id, error = _tenant_context()
        if error is not None:
            return error

        try:
            window_days = int(request.args.get("days", "30"))
        except ValueError:
            return jsonify({"error": "invalid_window", "message": "days must be 7, 30, or 90."}), 400
        if window_days not in {7, 30, 90}:
            return jsonify({"error": "invalid_window", "message": "days must be 7, 30, or 90."}), 400

        now = datetime.now(timezone.utc)
        end_date = now.date()
        start_date = end_date - timedelta(days=window_days - 1)
        start_at = datetime.combine(start_date, time.min, tzinfo=timezone.utc)
        end_at = now
        session = session_factory()
        try:
            query = session.query(ReconciliationMatch).filter(
                ReconciliationMatch.tenant_id == tenant_id,
                ReconciliationMatch.created_at >= start_at,
                ReconciliationMatch.created_at <= end_at,
            )
            principal = get_current_user()
            explicit_marker = getattr(principal, "organization_id_explicit", None)
            should_apply_organization_scope = (
                explicit_marker is True
                or (
                    explicit_marker is None
                    and bool(str(getattr(principal, "organization_id", "") or "").strip())
                )
            )
            account_ids = None
            if should_apply_organization_scope:
                _, account_ids = _organization_transaction_scope(session, tenant_id)
            if account_ids is not None:
                scoped_transaction_ids = {
                    str(row.trans_id)
                    for row in (
                        session.query(Transaction.trans_id).filter(
                            Transaction.tenant_id == tenant_id,
                            Transaction.provider_account_id.in_(sorted(account_ids)),
                        ).all()
                        if account_ids
                        else []
                    )
                }
                if not scoped_transaction_ids:
                    query = query.filter(ReconciliationMatch.id == "__no_organization_reconciliation_records__")
                else:
                    query = query.filter(ReconciliationMatch.transaction_id.in_(sorted(scoped_transaction_ids)))

            grouped = query.with_entities(
                func.date(ReconciliationMatch.created_at).label("record_date"),
                ReconciliationMatch.status,
                func.count(ReconciliationMatch.id),
                func.avg(ReconciliationMatch.processing_latency_ms),
            ).group_by(
                func.date(ReconciliationMatch.created_at),
                ReconciliationMatch.status,
            ).all()

            status_counts = {
                "MATCHED": 0,
                "UNMATCHED": 0,
                "PARTIAL": 0,
                "MISMATCH": 0,
                "DUPLICATE": 0,
                "PENDING": 0,
                "EXCEPTION": 0,
            }
            by_date: dict[str, dict[str, int | float]] = {}
            for record_date, status, count, average_latency in grouped:
                date_key = record_date.isoformat() if hasattr(record_date, "isoformat") else str(record_date)
                normalized_status = str(status).upper()
                if normalized_status not in status_counts:
                    continue
                status_counts[normalized_status] += int(count)
                day = by_date.setdefault(date_key, {key: 0 for key in status_counts})
                day[normalized_status] = int(count)
                if average_latency is not None:
                    day["average_latency_ms"] = round(float(average_latency), 3)

            series = []
            for offset in range(window_days):
                current_date = start_date + timedelta(days=offset)
                values = by_date.get(current_date.isoformat(), {})
                matched = int(values.get("MATCHED", 0))
                pending = int(values.get("PENDING", 0))
                total = sum(int(values.get(status, 0)) for status in status_counts if status != "PENDING")
                series.append({
                    "date": current_date.isoformat(),
                    "total": total,
                    "matched": matched,
                    "unmatched": int(values.get("UNMATCHED", 0)),
                    "partial": int(values.get("PARTIAL", 0)),
                    "discrepancies": sum(
                        int(values.get(status, 0))
                        for status in ("MISMATCH", "DUPLICATE", "EXCEPTION")
                    ),
                    "pending": pending,
                    "average_latency_ms": values.get("average_latency_ms"),
                })

            total = sum(count for status, count in status_counts.items() if status != "PENDING")
            return jsonify({
                "window_days": window_days,
                "from": start_at.isoformat(),
                "to": end_at.isoformat(),
                "total": total,
                "status_counts": status_counts,
                "match_rate": round(status_counts["MATCHED"] / total * 100, 2) if total else None,
                "series": series,
            }), 200
        except SQLAlchemyError:
            current_app.logger.exception("Reconciliation summary query failed")
            return jsonify({
                "error": "reconciliation_summary_unavailable",
                "message": "Reconciliation summary is temporarily unavailable.",
            }), 503
        finally:
            session.close()

    @blueprint.get("/reconciliation/<transaction_id>")
    @require_auth(required_permission="read:transactions")
    def get_reconciliation(transaction_id: str):
        tenant_id, error = _tenant_context()
        if error is not None:
            return error

        session = session_factory()
        try:
            transaction = session.query(Transaction).filter(
                Transaction.id == transaction_id,
                Transaction.tenant_id == tenant_id,
            ).one_or_none()
            if transaction is None:
                return jsonify({"error": "not_found", "message": "Transaction not found."}), 404
            return jsonify(_reconciliation_payload(session, tenant_id, transaction)), 200
        finally:
            session.close()

    @blueprint.post("/fraud/analyse")
    @require_auth(required_permission="write:transactions")
    def analyse_fraud():
        tenant_id, error = _tenant_context()
        if error is not None:
            return error

        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"error": "invalid_request", "message": "A JSON object is required."}), 400
        transaction_id = str(payload.get("transaction_id") or "").strip()
        if not transaction_id or len(transaction_id) > 255:
            return jsonify({"error": "invalid_request", "message": "transaction_id is required."}), 400
        if set(payload) - {"transaction_id", "features"}:
            return jsonify({"error": "invalid_request", "message": "Request contains unsupported fields."}), 400
        if payload.get("features") not in (None, {}):
            return jsonify({"error": "invalid_features", "message": "Risk features are derived from trusted transaction history."}), 400
        idempotency_key = request.headers.get("Idempotency-Key", "").strip()
        if not idempotency_key or len(idempotency_key) > 255:
            return jsonify({"error": "invalid_idempotency_key", "message": "A valid Idempotency-Key header is required."}), 400

        session = write_session_factory()
        try:
            transaction = session.query(Transaction).filter(
                Transaction.id == transaction_id,
                Transaction.tenant_id == tenant_id,
            ).one_or_none()
            if transaction is None:
                return jsonify({"error": "not_found", "message": "Transaction not found."}), 404

            request_digest = _request_hash(payload)
            record = session.query(IdempotencyRecord).filter_by(
                tenant_id=tenant_id,
                provider="fraud-analysis",
                idempotency_key=idempotency_key,
            ).one_or_none()
            if record is not None:
                if record.request_hash != request_digest:
                    return jsonify({"error": "idempotency_conflict", "message": "Idempotency-Key was reused with a different request."}), 409
                if record.response:
                    return jsonify(record.response), 200

            from fraud_risk_engine import assess_transaction, persist_assessment

            history_rows = session.query(Transaction).filter(
                Transaction.tenant_id == tenant_id,
                Transaction.provider_account_id == transaction.provider_account_id,
                Transaction.id != transaction.id,
            ).order_by(Transaction.created_at.desc()).limit(100).all()
            history = [
                {
                    "TransID": item.trans_id,
                    "TransAmount": item.trans_amount,
                    "MSISDN": item.msisdn,
                    "BusinessShortCode": item.business_short_code,
                    "TransTime": item.trans_time,
                }
                for item in history_rows
            ]
            transaction_data = {
                "TransID": transaction.trans_id,
                "TransAmount": transaction.trans_amount,
                "Currency": transaction.currency,
                "MSISDN": transaction.msisdn,
                "BusinessShortCode": transaction.business_short_code,
                "TransTime": transaction.trans_time,
            }
            decision = assess_transaction(transaction_data, history)
            assessment = persist_assessment(session, tenant_id, transaction.trans_id, decision)
            response_payload = _risk_score_payload(transaction.id, assessment)

            if record is None:
                record = IdempotencyRecord(
                    id=f"fraud_req_{hashlib.sha256(f'{tenant_id}:{idempotency_key}'.encode()).hexdigest()[:24]}",
                    tenant_id=tenant_id,
                    provider="fraud-analysis",
                    idempotency_key=idempotency_key,
                    external_reference=transaction.trans_id,
                    provider_transaction_id=hashlib.sha256(
                        f"{transaction.id}:{idempotency_key}".encode("utf-8")
                    ).hexdigest(),
                    request_hash=request_digest,
                )
                session.add(record)
            record.response = response_payload
            session.commit()
            return jsonify(response_payload), 200
        except SQLAlchemyError:
            session.rollback()
            return jsonify({"error": "risk_analysis_unavailable", "message": "Risk analysis could not be completed."}), 503
        finally:
            session.close()

    @blueprint.get("/manual-matching/candidates")
    @require_auth(required_permission="read:transactions")
    def search_manual_matching_candidates():
        tenant_id, error = _tenant_context()
        if error is not None:
            return error

        transaction_id = request.args.get("transaction_id", "").strip()
        if not transaction_id or len(transaction_id) > 200:
            return jsonify({
                "error": "invalid_transaction_id",
                "message": "A valid internal transaction ID is required.",
            }), 400
        try:
            page = int(request.args.get("page", "1"))
            per_page = int(request.args.get("per_page", "25"))
            window_hours = int(request.args.get("window_hours", "24"))
        except ValueError:
            return jsonify({
                "error": "invalid_pagination",
                "message": "page, per_page, and window_hours must be integers.",
            }), 400
        if page < 1 or per_page < 1 or per_page > 100 or not 1 <= window_hours <= 168:
            return jsonify({
                "error": "invalid_pagination",
                "message": "page must be positive, per_page must be between 1 and 100, and window_hours must be between 1 and 168.",
            }), 400

        session = session_factory()
        try:
            transaction_query = session.query(Transaction).filter(
                Transaction.tenant_id == tenant_id,
                Transaction.id == transaction_id,
            )
            transaction = transaction_query.one_or_none()
            if transaction is None:
                return jsonify({
                    "error": "not_found",
                    "message": "Transaction was not found.",
                }), 404

            transaction_time = transaction.created_at
            if transaction_time.tzinfo is None or transaction_time.utcoffset() is None:
                transaction_time = transaction_time.replace(tzinfo=timezone.utc)
            else:
                transaction_time = transaction_time.astimezone(timezone.utc)
            start_at = transaction_time - timedelta(hours=window_hours)
            end_at = transaction_time + timedelta(hours=window_hours)
            completed_import_ids = session.query(ImportJob.id).filter(
                ImportJob.tenant_id == tenant_id,
                ImportJob.source == "expected_ledger",
                ImportJob.status == "completed",
            )
            candidates_query = session.query(ExpectedLedgerEntry).filter(
                ExpectedLedgerEntry.tenant_id == tenant_id,
                ExpectedLedgerEntry.import_id.in_(completed_import_ids),
                ExpectedLedgerEntry.expected_at >= start_at,
                ExpectedLedgerEntry.expected_at <= end_at,
            )
            associated_candidate = session.query(ManualMatchAssociation.id).filter(
                ManualMatchAssociation.tenant_id == tenant_id,
                or_(
                    ManualMatchAssociation.transaction_id == transaction.id,
                    ManualMatchAssociation.expected_ledger_entry_id == ExpectedLedgerEntry.id,
                ),
            ).exists()
            candidates_query = candidates_query.filter(~associated_candidate)
            total = candidates_query.count()
            candidates = (
                candidates_query
                .order_by(ExpectedLedgerEntry.expected_at.asc(), ExpectedLedgerEntry.id.asc())
                .offset((page - 1) * per_page)
                .limit(per_page)
                .all()
            )

            items = [{
                "id": entry.id,
                "transaction_reference": transaction.trans_id,
                "transaction_amount": str(transaction.trans_amount),
                "transaction_currency": transaction.currency,
                "expected_reference": entry.expected_reference,
                "expected_amount": str(entry.expected_amount),
                "expected_currency": entry.currency,
                "expected_at": (
                    entry.expected_at.replace(tzinfo=timezone.utc)
                    if entry.expected_at.tzinfo is None or entry.expected_at.utcoffset() is None
                    else entry.expected_at.astimezone(timezone.utc)
                ).isoformat(),
                "review_note": "Time-window candidate only; an independent reviewer must approve its manual association.",
            } for entry in candidates]
            return jsonify({
                "items": items,
                "page": page,
                "per_page": per_page,
                "total": total,
                "window_hours": window_hours,
            })
        finally:
            session.close()

    @blueprint.get("/fraud/assessments")
    @require_auth(required_permission="read:transactions")
    def search_fraud_assessments():
        tenant_id, error = _tenant_context()
        if error is not None:
            return error
        try:
            page = int(request.args.get("page", "1"))
            per_page = int(request.args.get("per_page", "25"))
        except ValueError:
            return jsonify({"error": "invalid_pagination", "message": "page and per_page must be integers."}), 400
        if page < 1 or per_page < 1 or per_page > 100:
            return jsonify({"error": "invalid_pagination", "message": "page must be positive and per_page must be between 1 and 100."}), 400
        level_filter = request.args.get("status", "").strip().upper()
        allowed_levels = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
        levels = [value.strip() for value in level_filter.split(",") if value.strip()]
        if len(level_filter) > 100 or any(value not in allowed_levels for value in levels):
            return jsonify({"error": "invalid_status_filter", "message": "status contains an unsupported risk level."}), 400
        transaction_filter = request.args.get("transaction_id", "").strip()
        if len(transaction_filter) > 200:
            return jsonify({"error": "invalid_filter", "message": "transaction_id must not exceed 200 characters."}), 400
        session = session_factory()
        try:
            query = session.query(FraudRiskAssessment).filter(FraudRiskAssessment.tenant_id == tenant_id)
            if levels:
                query = query.filter(FraudRiskAssessment.risk_level.in_(levels))
            if transaction_filter:
                query = query.filter(FraudRiskAssessment.transaction_id == transaction_filter)
            total = query.count()
            rows = query.order_by(FraudRiskAssessment.created_at.desc(), FraudRiskAssessment.id.asc()).offset((page - 1) * per_page).limit(per_page).all()
            items = [{"id": item.id, "transaction_id": item.transaction_id, "risk_score": float(item.risk_score), "risk_level": item.risk_level, "action": item.action, "reason_codes": item.reason_codes or [], "model_version": item.model_version, "created_at": item.created_at.isoformat() if item.created_at else None} for item in rows]
            return jsonify({"items": items, "page": page, "per_page": per_page, "total": total, "total_pages": (total + per_page - 1) // per_page}), 200
        finally:
            session.close()

    @blueprint.get("/fraud/<transaction_id>")
    @require_auth(required_permission="read:transactions")
    def get_fraud_assessment(transaction_id: str):
        tenant_id, error = _tenant_context()
        if error is not None:
            return error

        session = session_factory()
        try:
            transaction = session.query(Transaction).filter(
                Transaction.tenant_id == tenant_id,
                or_(
                    Transaction.id == transaction_id,
                    Transaction.trans_id == transaction_id,
                ),
            ).one_or_none()
            if transaction is None:
                return jsonify({"error": "not_found", "message": "Transaction not found."}), 404
            assessment = session.query(FraudRiskAssessment).filter(
                FraudRiskAssessment.tenant_id == tenant_id,
                FraudRiskAssessment.transaction_id == transaction.trans_id,
            ).one_or_none()
            if assessment is None:
                return jsonify({"error": "not_found", "message": "Risk assessment not found."}), 404
            return jsonify(_risk_score_payload(transaction.id, assessment)), 200
        finally:
            session.close()

    return blueprint
