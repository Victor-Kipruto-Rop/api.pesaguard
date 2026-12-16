"""Tenant-scoped transaction HTTP routes shared by the API entry points."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import tempfile
import uuid
from datetime import date, datetime, time, timedelta, timezone
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from typing import Any, Callable

from flask import Blueprint, current_app, jsonify, request, send_file
from sqlalchemy import String, and_, case, cast, func, or_
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session, aliased

from api_validation import ApiContractError, validate_transaction_create, validate_transaction_response
from auth_rbac import AuthRBAC, TENANT_ID_PATTERN, get_current_user, require_auth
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
    OrganizationMembership,
    ProcessedTransaction,
    ReconciliationMatch,
    reconciliation_match_source,
    Transaction,
    TransactionEvent,
    TransactionReviewState,
)
from pesaguard_backend_pipeline.normalization import normalize_transaction_type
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
    organization_id, _ = _organization_transaction_scope(session, tenant_id)
    if organization_id is None:
        return query
    return query.filter(Transaction.organization_id == organization_id)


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
MAX_TRANSACTION_EXPORT_ROWS = 50000
MAX_RECONCILIATION_MATCH_EXPORT_ROWS = 50000
RECONCILIATION_MATCH_STATUSES = frozenset({
    "MATCHED", "UNMATCHED", "PARTIAL", "MISMATCH", "DUPLICATE",
    "PENDING", "EXCEPTION", "AMBIGUOUS",
})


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
    write_session_factory: Callable[[], Session],
    tenant_id: str,
    query,
    sort_column,
    sort_direction: str,
):
    row_count = query.count()
    if row_count > MAX_TRANSACTION_EXPORT_ROWS:
        return jsonify({
            "error": "export_row_limit_exceeded",
            "message": f"Narrow the filters to export at most {MAX_TRANSACTION_EXPORT_ROWS} transactions.",
        }), 413
    output = tempfile.SpooledTemporaryFile(
        max_size=1_048_576,
        mode="w+",
        encoding="utf-8",
        newline="",
    )
    header_stream = io.StringIO(newline="")
    csv.writer(header_stream, lineterminator="\r\n").writerow(_TRANSACTION_EXPORT_HEADERS)
    header_content = header_stream.getvalue()
    output.write(header_content)
    exported_size = len(header_content.encode("utf-8"))
    exported_count = 0
    data_period_start = None
    data_period_end = None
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
            if exported_count + len(rows) > MAX_TRANSACTION_EXPORT_ROWS:
                return jsonify({
                    "error": "export_row_limit_exceeded",
                    "message": f"Narrow the filters to export at most {MAX_TRANSACTION_EXPORT_ROWS} transactions.",
                }), 413
            batch_stream = io.StringIO(newline="")
            batch_writer = csv.writer(batch_stream, lineterminator="\r\n")
            _write_transaction_export_batch(session, tenant_id, rows, batch_writer)
            batch_content = batch_stream.getvalue()
            batch_size = len(batch_content.encode("utf-8"))
            if exported_size + batch_size > 20 * 1024 * 1024:
                return jsonify({
                    "error": "export_size_limit_exceeded",
                    "message": "The generated CSV exceeds the maximum permitted size.",
                }), 413
            output.write(batch_content)
            exported_size += batch_size
            exported_count += len(rows)
            for row in rows:
                created_at = getattr(row, "created_at", None)
                if created_at is not None:
                    if data_period_start is None or created_at < data_period_start:
                        data_period_start = created_at
                    if data_period_end is None or created_at > data_period_end:
                        data_period_end = created_at
            last_value = getattr(rows[-1], sort_column.key)
            last_id = rows[-1].id

        generated_at = datetime.now(timezone.utc)
        principal = get_current_user()
        user_id = str(
            getattr(principal, "user_id", None)
            or getattr(principal, "id", None)
            or getattr(principal, "client_id", None)
            or ""
        ).strip()
        if not user_id:
            return jsonify({
                "error": "authenticated_actor_required",
                "message": "A verified export requester could not be identified.",
            }), 403
        filters: dict[str, Any] = {
            key: request.args.get(key, "").strip() or None
            for key in (
                "status", "provider", "transaction_type",
                "reconciliation_status", "start_at", "end_at",
                "min_amount", "max_amount", "sort",
            )
        }
        filters["filter_present"] = bool(request.args.get("filter", "").strip())
        audit_session = write_session_factory()
        try:
            persist_audit_event(
                audit_session,
                ActionAuditRecord(
                    tenant_id=tenant_id,
                    actor=user_id,
                    actor_id=user_id,
                    actor_type="user",
                    action="report.export_generated",
                    category="operations",
                    outcome="success",
                    resource_type="transaction_export",
                    resource_id=f"export_{uuid.uuid4().hex}",
                    idempotency_key=f"transaction-export:{uuid.uuid4().hex}",
                    details={
                        "reason": "Authorized transaction report export generated.",
                        "filters": filters,
                        "period_start": (
                            data_period_start.isoformat()
                            if data_period_start is not None
                            else request.args.get("start_at") or None
                        ),
                        "period_end": (
                            data_period_end.isoformat()
                            if data_period_end is not None
                            else request.args.get("end_at") or None
                        ),
                        "generated_at": generated_at.isoformat(),
                        "row_count": exported_count,
                        "format": "csv",
                    },
                ),
                event_type="report.export_generated",
            )
            audit_session.commit()
        finally:
            audit_session.close()
        output.seek(0)
        file_response = send_file(
            output,
            mimetype="text/csv",
            as_attachment=True,
            download_name=f"pesaguard-transactions-{generated_at:%Y%m%dT%H%M%SZ}.csv",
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
        reconciliation_match_source(),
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

    reconciliation_rows = session.query(ReconciliationMatch, Transaction.id).join(
        Transaction, reconciliation_match_source(),
    ).filter(
        Transaction.id.in_([row.id for row in transactions]),
    ).order_by(ReconciliationMatch.match_timestamp.desc(), ReconciliationMatch.id.desc()).all()
    reconciliation_by_record = {}
    for match, source_id in reconciliation_rows:
        reconciliation_by_record.setdefault(source_id, match)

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
        if callback is not None:
            source_payload = decrypt_value(callback.payload_ciphertext)
        else:
            stored_payload = unprotect_payload(transaction.raw_payload)
            source_payload = (
                stored_payload.get("raw_payload")
                if isinstance(stored_payload, dict)
                and isinstance(stored_payload.get("raw_payload"), dict)
                else stored_payload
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
        reconciliation = reconciliation_by_record.get(transaction.id)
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


def _transaction_request_identity(
    *,
    tenant_id: str,
    organization_id: str,
    provider_account_id: str,
    provider: str,
    idempotency_key: str,
) -> str:
    identity = "\0".join(
        (tenant_id, organization_id, provider_account_id, provider, idempotency_key)
    )
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()


def _reconciliation_payload(session: Session, tenant_id: str, transaction: Transaction) -> dict:
    match = session.query(ReconciliationMatch).join(
        Transaction, reconciliation_match_source(),
    ).filter(
        ReconciliationMatch.tenant_id == tenant_id,
        Transaction.id == transaction.id,
    ).order_by(ReconciliationMatch.match_timestamp.desc(), ReconciliationMatch.id.desc()).first()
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


def _reconciliation_match_filters() -> dict:
    args = request.args
    try:
        page = int(args.get("page", "1"))
        per_page = int(args.get("per_page", "25"))
    except ValueError as exc:
        raise ValueError("page and per_page must be integers.") from exc
    if page < 1 or page > 1_000_000 or per_page < 1 or per_page > 100:
        raise ValueError("page must be positive and per_page must be between 1 and 100.")

    status_raw = args.get("status", "").strip()
    statuses = [value.strip().upper() for value in status_raw.split(",") if value.strip()]
    if (
        len(status_raw) > 200
        or len(statuses) > len(RECONCILIATION_MATCH_STATUSES)
        or any(status not in RECONCILIATION_MATCH_STATUSES for status in statuses)
    ):
        raise ValueError("status is not a supported reconciliation outcome.")
    statuses = list(dict.fromkeys(statuses))
    classification = args.get("match_type", "").strip().upper()
    if classification and classification not in {"EXACT", "PARTIAL", "OTHER"}:
        raise ValueError("match_type is not a supported match classification.")

    search = args.get("q", "").strip()
    rule = args.get("rule", "").strip()
    run_id = args.get("run_id", "").strip()
    source = args.get("source", "").strip()
    transaction_type = args.get("transaction_type", "").strip()
    provider = args.get("provider", "").strip().lower()
    age_min_days_raw = args.get("age_min_days", "").strip()
    if (
        len(search) > 200
        or len(rule) > 128
        or len(run_id) > 256
        or len(source) > 128
        or len(transaction_type) > 64
        or len(provider) > 64
    ):
        raise ValueError("A reconciliation match filter exceeds its maximum length.")
    if rule and not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", rule):
        raise ValueError("rule must be a valid matching-rule identifier.")
    if provider and not re.fullmatch(r"[a-z0-9._-]{1,64}", provider):
        raise ValueError("provider must be a valid provider identifier.")
    try:
        age_min_days = int(age_min_days_raw) if age_min_days_raw else None
    except ValueError as exc:
        raise ValueError("age_min_days must be an integer between 0 and 3650.") from exc
    if age_min_days is not None and not 0 <= age_min_days <= 3650:
        raise ValueError("age_min_days must be an integer between 0 and 3650.")

    date_from_raw = args.get("date_from", "").strip()
    date_to_raw = args.get("date_to", "").strip()
    try:
        date_from = date.fromisoformat(date_from_raw) if date_from_raw else None
        date_to = date.fromisoformat(date_to_raw) if date_to_raw else None
    except ValueError as exc:
        raise ValueError("date_from and date_to must be valid ISO dates.") from exc
    if (date_from_raw and date_from.isoformat() != date_from_raw) or (date_to_raw and date_to.isoformat() != date_to_raw):
        raise ValueError("date_from and date_to must use YYYY-MM-DD format.")
    if date_from and date_to and date_from > date_to:
        raise ValueError("date_from must not be later than date_to.")

    min_amount_raw = args.get("min_amount", "").strip()
    max_amount_raw = args.get("max_amount", "").strip()
    min_amount = _parse_transaction_amount(min_amount_raw) if min_amount_raw else None
    max_amount = _parse_transaction_amount(max_amount_raw) if max_amount_raw else None
    if (min_amount_raw and min_amount is None) or (max_amount_raw and max_amount is None):
        raise ValueError("Amount filters must be non-negative decimal values with at most two fractional digits.")
    if min_amount is not None and max_amount is not None and min_amount > max_amount:
        raise ValueError("min_amount must not exceed max_amount.")

    sort = args.get("sort", "match_timestamp").strip()
    order = args.get("order", "desc").strip().lower()
    if sort not in {"match_timestamp", "age", "amount", "status", "id"} or order not in {"asc", "desc"}:
        raise ValueError("sort or order is not supported.")

    normalized_transaction_type = ""
    if transaction_type:
        try:
            normalized_transaction_type = normalize_transaction_type(transaction_type)
        except ValueError as exc:
            raise ValueError("transaction_type is not a supported provider transaction type.") from exc

    return {
        "page": page,
        "per_page": per_page,
        "statuses": tuple(statuses),
        "classification": classification,
        "search": search,
        "rule": rule,
        "run_id": run_id,
        "source": source,
        "provider": provider,
        "age_min_days": age_min_days,
        "transaction_type": transaction_type,
        "normalized_transaction_type": normalized_transaction_type,
        "date_from": date_from,
        "date_to": date_to,
        "min_amount": min_amount,
        "max_amount": max_amount,
        "sort": sort,
        "order": order,
    }


def _reconciliation_match_organization_scope(session: Session, tenant_id: str) -> tuple[str | None, tuple | None]:
    principal = get_current_user()
    organization_id = str(getattr(principal, "organization_id", "") or "").strip()
    explicit_marker = getattr(principal, "organization_id_explicit", None)
    should_scope = explicit_marker is True or bool(organization_id)
    if not should_scope:
        return None, None
    if not organization_id:
        return None, (jsonify({
            "error": "organization_scope_required",
            "message": "An active organization scope is required to read reconciliation matches.",
        }), 403)
    organization = session.query(Organization.id).filter(
        Organization.id == organization_id,
        Organization.tenant_id == tenant_id,
        Organization.status == "active",
    ).first()
    if organization is None:
        return None, (jsonify({
            "error": "organization_access_denied",
            "message": "The organization is not active or is outside the authenticated tenant.",
        }), 403)
    return organization_id, None


def _unique_reconciliation_transactions(session: Session, tenant_id: str):
    return session.query(
        Transaction.trans_id.label("transaction_id"),
        func.min(Transaction.id).label("record_id"),
    ).filter(
        Transaction.tenant_id == tenant_id,
    ).group_by(
        Transaction.trans_id,
    ).having(
        func.count(Transaction.id) == 1,
    ).subquery()


def _reconciliation_match_query(session: Session, tenant_id: str, organization_id: str | None, run_id: str = ""):
    latest = session.query(
        ReconciliationMatch.id.label("match_id"),
        Transaction.id.label("record_id"),
        func.row_number().over(
            partition_by=Transaction.id,
            order_by=(ReconciliationMatch.match_timestamp.desc(), ReconciliationMatch.id.desc()),
        ).label("latest_rank"),
    ).join(
        Transaction, reconciliation_match_source(),
    ).filter(ReconciliationMatch.tenant_id == tenant_id)
    if run_id:
        latest = latest.filter(ReconciliationMatch.reconciliation_run_id == run_id)
    latest = latest.subquery()
    query = session.query(ReconciliationMatch, Transaction).join(
        latest, latest.c.match_id == ReconciliationMatch.id,
    ).join(
        Transaction, Transaction.id == latest.c.record_id,
    ).filter(latest.c.latest_rank == 1)
    if organization_id:
        query = query.filter(Transaction.organization_id == organization_id)
    return query


def _apply_reconciliation_match_filters(query, filters: dict):
    match, transaction = ReconciliationMatch, Transaction
    if filters["statuses"]:
        query = query.filter(match.status.in_(filters["statuses"]))
    if filters["classification"]:
        rule_values = func.lower(cast(match.matching_rules, String))
        exact_match = and_(
            match.status == "MATCHED",
            rule_values.like('%"reference_exact"%'),
            rule_values.like('%"amount_exact"%'),
            rule_values.like('%"timestamp_within_window"%'),
        )
        if filters["classification"] == "EXACT":
            query = query.filter(exact_match)
        elif filters["classification"] == "PARTIAL":
            query = query.filter(match.status == "PARTIAL")
        else:
            query = query.filter(~exact_match, match.status != "PARTIAL")
    if filters["date_from"]:
        query = query.filter(
            match.match_timestamp >= datetime.combine(filters["date_from"], time.min, tzinfo=timezone.utc)
        )
    if filters["date_to"]:
        query = query.filter(
            match.match_timestamp < datetime.combine(filters["date_to"] + timedelta(days=1), time.min, tzinfo=timezone.utc)
        )
    if filters["rule"]:
        query = query.filter(
            func.lower(cast(match.matching_rules, String)).like(
                f'%"{filters["rule"].lower()}"%',
            )
        )
    if filters["source"]:
        query = query.filter(transaction.business_short_code == filters["source"])
    if filters["provider"]:
        query = query.filter(func.lower(func.coalesce(transaction.provider, "")) == filters["provider"])
    if filters["age_min_days"] is not None:
        cutoff = datetime.now(timezone.utc) - timedelta(days=filters["age_min_days"])
        query = query.filter(match.match_timestamp <= cutoff)
    if filters["transaction_type"]:
        transaction_type = func.coalesce(
            transaction.raw_payload["TransactionType"].as_string(),
            transaction.raw_payload["raw_payload"]["TransactionType"].as_string(),
        )
        query = query.filter(or_(
            func.lower(transaction_type) == filters["transaction_type"].lower(),
            func.upper(transaction_type) == filters["normalized_transaction_type"],
        ))
    if filters["min_amount"] is not None:
        query = query.filter(transaction.currency == "KES", transaction.trans_amount >= filters["min_amount"])
    if filters["max_amount"] is not None:
        query = query.filter(transaction.currency == "KES", transaction.trans_amount <= filters["max_amount"])
    if filters["search"]:
        escaped = filters["search"].replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        pattern = f"%{escaped}%"
        query = query.filter(or_(
            match.id.ilike(pattern, escape="\\"),
            match.transaction_id.ilike(pattern, escape="\\"),
            match.reconciliation_run_id.ilike(pattern, escape="\\"),
            transaction.external_reference.ilike(pattern, escape="\\"),
        ))
    return query


def _money_text(value: object) -> str | None:
    if isinstance(value, Decimal) and value.is_finite():
        return format(value.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP), ".2f")
    if isinstance(value, float) and value == value and abs(value) != float("inf"):
        try:
            decimal_value = Decimal(str(value)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
            return format(decimal_value, ".2f")
        except InvalidOperation:
            return None
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    if isinstance(value, str) and re.fullmatch(r"-?\d{1,16}(?:\.\d{1,2})?", value):
        return value
    return None


def _candidate_match_side(value: object) -> dict | None:
    if not isinstance(value, dict):
        return None

    def safe_text(*keys: str, limit: int = 256) -> str | None:
        for key in keys:
            candidate = value.get(key)
            if isinstance(candidate, (str, int)) and not isinstance(candidate, bool):
                text = str(candidate).strip()
                if text:
                    return text[:limit]
        return None

    timestamp = safe_text("timestamp", "created_at", "synced_at", limit=64)
    parsed_timestamp = _parse_transaction_datetime(timestamp) if timestamp else None
    phone = safe_text("phone_number", "MSISDN", "msisdn", limit=64)
    currency = safe_text("currency", "Currency", limit=3)
    return {
        "receipt": None,
        "reference": safe_text("reference", "merchant_ref", "internal_ref", "record_id", "id"),
        "amount": _money_text(value.get("amount", value.get("TransAmount"))),
        "currency": currency.upper() if currency and len(currency) == 3 else None,
        "timestamp": _utc_isoformat(parsed_timestamp) if parsed_timestamp else None,
        "type": safe_text("transaction_type", "TransactionType", "type", limit=128),
        "status": safe_text("status", limit=64),
        "source": safe_text("source", limit=128),
        "source_account": safe_text("business_short_code", "account_id", limit=128),
        "phone_masked": _mask_customer_phone(phone),
    }


def _reconciliation_match_classification(match: ReconciliationMatch) -> str:
    rules = set(match.matching_rules or [])
    if match.status == "MATCHED" and {
        "reference_exact", "amount_exact", "timestamp_within_window",
    }.issubset(rules):
        return "EXACT"
    if match.status == "PARTIAL":
        return "PARTIAL"
    return "OTHER"


def _reconciliation_match_record_payload(
    match: ReconciliationMatch,
    transaction: Transaction,
    transaction_details: dict | None = None,
) -> dict:
    transaction_details = transaction_details or {}
    source = transaction_details.get("daraja") or {}
    return {
        "id": match.id,
        "transaction_id": match.transaction_id,
        "transaction_record_id": transaction.id,
        "investigations": [],
        "transaction_reference": transaction.external_reference,
        "transaction_date": transaction_details.get("transaction_time_iso") or _utc_isoformat(transaction.created_at),
        "transaction_type": transaction_details.get("transaction_type") or _source_text(
            transaction.raw_payload if isinstance(transaction.raw_payload, dict) else {},
            "TransactionType",
        ),
        "amount": _money_text(transaction.trans_amount),
        "currency": transaction.currency,
        "status": match.status,
        "classification": _reconciliation_match_classification(match),
        "matching_rules": list(match.matching_rules or []),
        "match_timestamp": _utc_isoformat(match.match_timestamp),
        "engine_version": match.engine_version,
        "match_score": float(match.match_score) if match.match_score is not None else None,
        "processing_latency_ms": float(match.processing_latency_ms),
        "reconciliation_run_id": match.reconciliation_run_id,
        "provider": transaction.provider,
        "provider_account_id": transaction.business_short_code,
        "transaction_status": transaction.status,
        "created_at": _utc_isoformat(match.created_at) if match.created_at else None,
    }


def _reconciliation_match_comparison(
    match: ReconciliationMatch,
    transaction_side: dict,
    candidate_side: dict | None,
) -> list[dict]:
    if candidate_side is None:
        return []
    rules = set(match.matching_rules or [])
    comparisons: list[dict] = []

    def add_comparison(
        field: str,
        rule_names: set[str],
        provider_value: str | None,
        internal_value: str | None,
        *,
        exact_case: bool = True,
    ) -> None:
        if not (rules & rule_names):
            return
        if provider_value is None or internal_value is None:
            result = "unavailable"
            difference = None
        else:
            equal = (
                provider_value == internal_value
                if exact_case
                else provider_value.casefold() == internal_value.casefold()
            )
            result = "equal" if equal else "different"
            difference = None
            if field == "Amount":
                try:
                    difference = format(abs(Decimal(provider_value) - Decimal(internal_value)), "f")
                except InvalidOperation:
                    difference = None
        comparisons.append({
            "field": field,
            "evaluated": True,
            "result": result,
            "provider_value": provider_value,
            "internal_value": internal_value,
            "difference": difference,
        })

    add_comparison(
        "Reference",
        {"reference_exact"},
        transaction_side.get("reference"),
        candidate_side.get("reference"),
        exact_case=False,
    )
    add_comparison(
        "Amount",
        {"amount_exact", "partial_amount", "amount_within_tolerance", "amount_mismatch", "amount_match"},
        transaction_side.get("amount"),
        candidate_side.get("amount"),
    )
    add_comparison(
        "Transaction date",
        {"timestamp_within_window", "timestamp_mismatch"},
        transaction_side.get("timestamp"),
        candidate_side.get("timestamp"),
    )
    return comparisons


def _risk_transaction_view(transaction: Transaction) -> dict:
    return {
        "id": transaction.id,
        "receipt_number": transaction.trans_id,
        "reference": transaction.external_reference or transaction.provider_transaction_id,
        "amount": str(transaction.trans_amount),
        "currency": transaction.currency,
        "transaction_type": transaction.provider,
        "transaction_date": transaction.trans_time,
        "source_account_reference": transaction.provider_account_id,
        "status": transaction.status,
        "created_at": _utc_isoformat(transaction.created_at),
    }


def _apply_risk_assessment_organization_scope(
    session: Session,
    tenant_id: str,
    query,
):
    organization_id, _ = _organization_transaction_scope(session, tenant_id)
    if not organization_id:
        return query
    organization_transaction_ids = session.query(Transaction.id).filter(
        Transaction.tenant_id == tenant_id,
        Transaction.organization_id == organization_id,
    )
    tenant_unique_receipts = session.query(Transaction.trans_id).filter(
        Transaction.tenant_id == tenant_id,
    ).group_by(Transaction.trans_id).having(func.count(Transaction.id) == 1)
    organization_unique_receipts = session.query(Transaction.trans_id).filter(
        Transaction.tenant_id == tenant_id,
        Transaction.organization_id == organization_id,
        Transaction.trans_id.in_(tenant_unique_receipts),
    )
    return query.filter(or_(
        FraudRiskAssessment.transaction_id.in_(organization_transaction_ids),
        FraudRiskAssessment.transaction_id.in_(organization_unique_receipts),
    ))


def _risk_score_payload(
    transaction_id: str,
    assessment: FraudRiskAssessment,
    transaction: Transaction | None = None,
) -> dict:
    from pesaguard.modules.risk.engine import MODEL_VERSION, RULE_EXPLANATIONS, RISK_SCORE_BASIS

    rule_codes = list(assessment.rules_triggered or assessment.reason_codes or [])
    current_model = assessment.model_version == MODEL_VERSION
    features = assessment.features if isinstance(assessment.features, dict) else {}
    indicator_keys = {
        "transaction_frequency",
        "amount_deviation",
        "velocity",
        "customer_history",
        "tenant_baseline",
        "time_pattern",
        "amount",
    }
    indicators = {
        key: value
        for key, value in features.items()
        if key in indicator_keys and isinstance(value, (int, float)) and not isinstance(value, bool)
    }
    payload = {
        "transaction_id": transaction_id,
        "alert_id": assessment.id,
        "assessment_id": assessment.id,
        "risk_score": float(assessment.risk_score),
        "risk_level": assessment.risk_level,
        "action": assessment.action,
        "reason_codes": assessment.reason_codes or [],
        "anomalies": assessment.reason_codes or [],
        "rules_triggered": assessment.rules_triggered or [],
        "rule_explanations": [{
            "code": code,
            "explanation": RULE_EXPLANATIONS.get(code) if current_model else None,
        } for code in rule_codes if isinstance(code, str)],
        "indicators": indicators,
        "model_version": assessment.model_version,
        "score_basis": RISK_SCORE_BASIS if current_model else None,
        "detected_at": _utc_isoformat(assessment.created_at),
        "created_at": _utc_isoformat(assessment.created_at),
        "transaction": _risk_transaction_view(transaction) if transaction is not None else None,
    }
    return payload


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
        principal = get_current_user()
        organization_id = str(getattr(principal, "organization_id", "") or "").strip()
        if not organization_id:
            return jsonify({
                "error": "organization_scope_required",
                "message": "An active organization scope is required to record transactions.",
            }), 403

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
        scope_session = session_factory()
        try:
            organization = scope_session.query(Organization.id).filter_by(
                id=organization_id,
                tenant_id=tenant_id,
                status="active",
            ).one_or_none()
            integration = scope_session.query(MpesaIntegration.id).filter(
                MpesaIntegration.tenant_id == tenant_id,
                MpesaIntegration.organization_id == organization_id,
                or_(
                    MpesaIntegration.id == provider_account,
                    MpesaIntegration.shortcode == provider_account,
                ),
            ).one_or_none()
        finally:
            scope_session.close()
        if organization is None:
            return jsonify({
                "error": "organization_access_denied",
                "message": "The organization is not active or is outside the authenticated tenant.",
            }), 403
        if integration is None:
            return jsonify({
                "error": "source_scope_denied",
                "message": "The provider account is not associated with the authenticated organization.",
            }), 403

        normalized = dict(payload)
        normalized.setdefault("TransID", provider_transaction_id)
        normalized.setdefault("BusinessShortCode", provider_account)
        result = event_store.mark_processed(
            normalized,
            tenant_id=tenant_id,
            idempotency_key_override=idempotency_key,
            organization_id=organization_id,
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
        try:
            normalized_transaction_type_filter = (
                normalize_transaction_type(transaction_type_filter)
                if transaction_type_filter
                else ""
            )
        except ValueError:
            return jsonify({
                "error": "invalid_transaction_type_filter",
                "message": "transaction_type must be a valid provider transaction type.",
            }), 400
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
                transaction_type = Transaction.raw_payload["TransactionType"].as_string()
                query = query.filter(
                    or_(
                        func.lower(transaction_type) == transaction_type_filter.lower(),
                        func.upper(transaction_type) == normalized_transaction_type_filter,
                    )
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
                        write_session_factory,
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
    @require_auth(required_permission="review:discrepancies")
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
            request_identity = _transaction_request_identity(
                tenant_id=tenant_id,
                organization_id=transaction.organization_id,
                provider_account_id=transaction.provider_account_id,
                provider=provider,
                idempotency_key=idempotency_key,
            )

            existing_request = session.query(IdempotencyRecord).filter_by(
                tenant_id=tenant_id,
                organization_id=transaction.organization_id,
                provider=provider,
                provider_account_id=transaction.provider_account_id,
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
            actor_id = str(get_current_user().user_id)
            reason = f"Transaction review action: {action}."
            if review is None:
                review = TransactionReviewState(
                    tenant_id=tenant_id,
                    transaction_id=transaction.id,
                    review_state=next_state,
                    reviewed_by_user_id=actor_id,
                    reviewed_at=now,
                    updated_by_user_id=actor_id,
                    updated_at=now,
                    created_at=now,
                )
                session.add(review)
            elif previous_state != next_state:
                review.review_state = next_state
                review.reviewed_by_user_id = actor_id
                review.reviewed_at = now
                review.updated_by_user_id = actor_id
                review.updated_at = now

            state_changed = previous_state != next_state
            reviewed_at = now if state_changed else review.reviewed_at
            if state_changed:
                session.add(TransactionEvent(
                    id=f"tre_{uuid.uuid4().hex}",
                    tenant_id=tenant_id,
                    transaction_id=transaction.id,
                    trans_id=transaction.trans_id,
                    event_key=f"review:{request_identity}",
                    event_type="TRANSACTION_REVIEW_UPDATED",
                    from_state=previous_state,
                    to_state=next_state,
                    actor=actor_id,
                    reason=reason,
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
                id=f"txn_review_{request_identity[:32]}",
                tenant_id=tenant_id,
                organization_id=transaction.organization_id,
                provider=provider,
                provider_account_id=transaction.provider_account_id,
                idempotency_key=idempotency_key,
                external_reference=transaction.trans_id,
                provider_transaction_id=hashlib.sha256(
                    f"{transaction.id}:{idempotency_key}".encode("utf-8")
                ).hexdigest(),
                request_hash=request_digest,
                response=response_payload,
            ))
            persist_audit_event(
                session,
                ActionAuditRecord(
                    tenant_id=tenant_id,
                    actor=actor_id,
                    actor_id=actor_id,
                    actor_type="user",
                    action="transaction.review.updated",
                    category="operations",
                    resource_type="transaction",
                    resource_id=transaction.id,
                    request_id=request.headers.get("X-Request-ID", "").strip()[:128] or None,
                    idempotency_key=f"transaction-review:{request_identity}",
                    details={
                        "reason": reason,
                        "action": action,
                        "from_state": previous_state,
                        "to_state": next_state,
                        "state_changed": state_changed,
                    },
                ),
                event_type="transaction.review.updated",
            )
            session.commit()
            return jsonify(response_payload), 200
        except IntegrityError:
            session.rollback()
            existing_request = session.query(IdempotencyRecord).filter_by(
                tenant_id=tenant_id,
                organization_id=transaction.organization_id,
                provider=provider,
                provider_account_id=transaction.provider_account_id,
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
            request_identity = _transaction_request_identity(
                tenant_id=tenant_id,
                organization_id=transaction.organization_id,
                provider_account_id=transaction.provider_account_id,
                provider="reconciliation-api",
                idempotency_key=idempotency_key,
            )

            current = _reconciliation_payload(session, tenant_id, transaction)
            if current["status"] not in {"pending", "processing"}:
                return jsonify(current), 200

            request_digest = _request_hash(payload)
            record = session.query(IdempotencyRecord).filter_by(
                tenant_id=tenant_id,
                organization_id=transaction.organization_id,
                provider="reconciliation-api",
                provider_account_id=transaction.provider_account_id,
                idempotency_key=idempotency_key,
            ).one_or_none()
            if record is not None and record.request_hash != request_digest:
                return jsonify({"error": "idempotency_conflict", "message": "Idempotency-Key was reused with a different request."}), 409

            if record is None:
                record = IdempotencyRecord(
                    id=f"recon_req_{request_identity[:24]}",
                    tenant_id=tenant_id,
                    organization_id=transaction.organization_id,
                    provider="reconciliation-api",
                    provider_account_id=transaction.provider_account_id,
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
                        organization_id=transaction.organization_id,
                        provider="reconciliation-api",
                        provider_account_id=transaction.provider_account_id,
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
            actor_id = str(get_current_user().user_id)
            persist_audit_event(
                session,
                ActionAuditRecord(
                    tenant_id=tenant_id,
                    actor=actor_id,
                    actor_id=actor_id,
                    actor_type="user",
                    action="reconciliation.requested",
                    category="operations",
                    resource_type="transaction",
                    resource_id=transaction.id,
                    request_id=request.headers.get("X-Request-ID", "").strip()[:128] or None,
                    idempotency_key=f"reconciliation-requested:{request_identity}",
                    details={
                        "reason": "Authorized user requested reconciliation.",
                        "status": "pending",
                        "job_id": queued["job_id"],
                    },
                ),
                event_type="reconciliation.requested",
            )
            session.commit()
            return jsonify(response_payload), 202
        except SQLAlchemyError:
            session.rollback()
            return jsonify({"error": "reconciliation_unavailable", "message": "Reconciliation could not be requested."}), 503
        finally:
            session.close()

    @blueprint.get("/reconciliation/matches")
    @require_auth(required_permission="read:transactions")
    def search_reconciliation_matches():
        tenant_id, error = _tenant_context()
        if error is not None:
            return error
        try:
            filters = _reconciliation_match_filters()
        except ValueError as exc:
            return jsonify({"error": "invalid_reconciliation_match_filter", "message": str(exc)}), 400

        session = session_factory()
        try:
            organization_id, scope_error = _reconciliation_match_organization_scope(session, tenant_id)
            if scope_error is not None:
                return scope_error
            query = _apply_reconciliation_match_filters(
                _reconciliation_match_query(session, tenant_id, organization_id, filters["run_id"]),
                filters,
            )
            total = query.count()
            sort_columns = {
                "match_timestamp": ReconciliationMatch.match_timestamp,
                "age": ReconciliationMatch.match_timestamp,
                "amount": Transaction.trans_amount,
                "status": ReconciliationMatch.status,
                "id": ReconciliationMatch.id,
            }
            sort_column = sort_columns[filters["sort"]]
            if filters["sort"] == "age":
                ordering = sort_column.desc() if filters["order"] == "asc" else sort_column.asc()
            else:
                ordering = sort_column.asc() if filters["order"] == "asc" else sort_column.desc()
            rows = query.order_by(ordering, ReconciliationMatch.id.asc()).offset(
                (filters["page"] - 1) * filters["per_page"]
            ).limit(filters["per_page"]).all()

            transaction_details: dict[str, dict] = {}
            try:
                transaction_details = _transaction_c2b_details(
                    session,
                    tenant_id,
                    [transaction for _, transaction in rows],
                )
            except (TypeError, ValueError):
                current_app.logger.warning("Reconciliation match source metadata was unavailable.")
            items = [
                _reconciliation_match_record_payload(
                    match,
                    transaction,
                    transaction_details.get(transaction.id),
                )
                for match, transaction in rows
            ]
            principal = get_current_user()
            user_id = str(
                getattr(principal, "user_id", None)
                or getattr(principal, "id", None)
                or ""
            ).strip()
            if (
                principal is not None
                and user_id
                and getattr(principal, "principal_type", "user") == "user"
                and AuthRBAC.check_permission(principal, "read:discrepancies")
            ):
                memberships = session.query(
                    OrganizationMembership.organization_id,
                ).join(
                    Organization,
                    and_(
                        Organization.id == OrganizationMembership.organization_id,
                        Organization.tenant_id == OrganizationMembership.tenant_id,
                    ),
                ).filter(
                    OrganizationMembership.tenant_id == tenant_id,
                    OrganizationMembership.user_id == user_id,
                    OrganizationMembership.active.is_(True),
                    Organization.status == "active",
                ).distinct().all()
                member_organization_ids = {organization_id for organization_id, in memberships}
                if getattr(principal, "organization_id_explicit", False):
                    principal_organization_id = str(
                        getattr(principal, "organization_id", "") or ""
                    ).strip()
                    accessible_organization_ids = (
                        {principal_organization_id}
                        if principal_organization_id in member_organization_ids
                        else set()
                    )
                else:
                    accessible_organization_ids = (
                        member_organization_ids if len(member_organization_ids) == 1 else set()
                    )

                transaction_organization_by_id = {
                    transaction.id: transaction.organization_id
                    for _, transaction in rows
                }
                transaction_ids_by_organization: dict[str, set[str]] = {}
                for transaction_id, row_organization_id in transaction_organization_by_id.items():
                    if row_organization_id in accessible_organization_ids:
                        transaction_ids_by_organization.setdefault(
                            row_organization_id,
                            set(),
                        ).add(transaction_id)

                investigations_by_transaction: dict[str, list[dict[str, str]]] = {}
                for row_organization_id, transaction_ids in transaction_ids_by_organization.items():
                    linked_investigations = session.query(
                        TenantWorkflowRecord.id,
                        TenantWorkflowRecord.title,
                        TenantWorkflowRecord.payload["transaction_id"].as_string(),
                    ).filter(
                        TenantWorkflowRecord.tenant_id == tenant_id,
                        TenantWorkflowRecord.organization_id == row_organization_id,
                        TenantWorkflowRecord.domain == "fraud_investigation",
                        TenantWorkflowRecord.payload["transaction_id"].as_string().in_(transaction_ids),
                    ).order_by(
                        TenantWorkflowRecord.title.asc(),
                        TenantWorkflowRecord.id.asc(),
                    ).all()
                    for investigation_id, title, linked_transaction_id in linked_investigations:
                        investigations_by_transaction.setdefault(
                            linked_transaction_id,
                            [],
                        ).append({"id": investigation_id, "title": title})
                for item in items:
                    item["investigations"] = investigations_by_transaction.get(
                        item["transaction_record_id"],
                        [],
                    )

            matched_amount = case(
                (
                    and_(
                        ReconciliationMatch.status == "MATCHED",
                        Transaction.currency == "KES",
                    ),
                    Transaction.trans_amount,
                ),
                else_=None,
            )
            unmatched_statuses = (
                "UNMATCHED",
                "PARTIAL",
                "MISMATCH",
                "DUPLICATE",
                "AMBIGUOUS",
                "EXCEPTION",
            )
            unmatched_amount = case(
                (
                    and_(
                        ReconciliationMatch.status.in_(unmatched_statuses),
                        Transaction.currency == "KES",
                    ),
                    Transaction.trans_amount,
                ),
                else_=None,
            )
            summary_row = query.with_entities(
                func.count(ReconciliationMatch.id),
                func.sum(case((ReconciliationMatch.status == "MATCHED", 1), else_=0)),
                func.sum(matched_amount),
                func.avg(matched_amount),
                func.sum(case((ReconciliationMatch.status == "PARTIAL", 1), else_=0)),
                func.sum(case((ReconciliationMatch.status == "PENDING", 1), else_=0)),
                func.sum(case((
                    ReconciliationMatch.status.notin_(("PENDING", "EXCEPTION")),
                    1,
                ), else_=0)),
                func.count(func.distinct(ReconciliationMatch.reconciliation_run_id)),
                func.sum(case((ReconciliationMatch.status.in_(unmatched_statuses), 1), else_=0)),
                func.coalesce(func.sum(unmatched_amount), Decimal("0.00")),
            ).one()
            total_count = int(summary_row[0] or 0)
            matched_count = int(summary_row[1] or 0)
            eligible_count = int(summary_row[6] or 0)
            metrics_query = query
            if filters["statuses"]:
                metrics_query = _apply_reconciliation_match_filters(
                    _reconciliation_match_query(session, tenant_id, organization_id, filters["run_id"]),
                    {**filters, "statuses": ()},
                )
            unmatched_metrics = metrics_query.with_entities(
                func.sum(case((ReconciliationMatch.status.in_(unmatched_statuses), 1), else_=0)),
                func.sum(case((ReconciliationMatch.status != "PENDING", 1), else_=0)),
            ).one()
            unmatched_eligible_count = int(unmatched_metrics[1] or 0)
            oldest_unmatched_at = query.filter(
                ReconciliationMatch.status.in_(unmatched_statuses)
            ).with_entities(
                func.min(ReconciliationMatch.match_timestamp),
            ).scalar()
            unmatched_count = int(summary_row[8] or 0)
            average_matched_value = summary_row[3]
            if isinstance(average_matched_value, Decimal) and average_matched_value.is_finite():
                average_matched_value = average_matched_value.quantize(
                    Decimal("0.01"),
                    rounding=ROUND_HALF_UP,
                )
            summary = {
                "matched_count": matched_count,
                "matched_value_kes": _money_text(summary_row[2]),
                "average_matched_value_kes": _money_text(average_matched_value),
                "exact_count": 0,
                "partial_count": int(summary_row[4] or 0),
                "pending_count": int(summary_row[5] or 0),
                "match_rate": round(matched_count / eligible_count * 100, 2) if eligible_count else None,
                "run_count": int(summary_row[7] or 0),
                "unmatched_count": unmatched_count,
                "unmatched_value_kes": _money_text(summary_row[9]),
                "oldest_unmatched_at": _utc_isoformat(oldest_unmatched_at) if oldest_unmatched_at else None,
                "unmatched_rate": (
                    round(int(unmatched_metrics[0] or 0) / unmatched_eligible_count * 100, 2)
                    if unmatched_eligible_count
                    else None
                ),
            }

            status_counts = {status: 0 for status in sorted(RECONCILIATION_MATCH_STATUSES)}
            for status, count in query.with_entities(
                ReconciliationMatch.status,
                func.count(ReconciliationMatch.id),
            ).group_by(ReconciliationMatch.status).all():
                if status in status_counts:
                    status_counts[status] = int(count)

            rule_usage: dict[str, dict[str, int]] = {}
            exact_rule_set = {"reference_exact", "amount_exact", "timestamp_within_window"}
            for status, rules in query.with_entities(
                ReconciliationMatch.status,
                ReconciliationMatch.matching_rules,
            ).yield_per(1000):
                recorded_rules = rules if isinstance(rules, list) else []
                if status == "MATCHED" and exact_rule_set.issubset(set(recorded_rules)):
                    summary["exact_count"] += 1
                for rule in recorded_rules:
                    if not isinstance(rule, str) or not rule:
                        continue
                    counts = rule_usage.setdefault(rule, {"outcome_count": 0, "matched_count": 0})
                    counts["outcome_count"] += 1
                    if status == "MATCHED":
                        counts["matched_count"] += 1

            trend_query = query
            if not filters["date_from"] and not filters["date_to"]:
                trend_start = datetime.combine(
                    datetime.now(timezone.utc).date() - timedelta(days=89),
                    time.min,
                    tzinfo=timezone.utc,
                )
                trend_query = trend_query.filter(ReconciliationMatch.match_timestamp >= trend_start)
            trend_rows = trend_query.with_entities(
                func.date(ReconciliationMatch.match_timestamp).label("trend_date"),
                func.sum(case((ReconciliationMatch.status == "MATCHED", 1), else_=0)),
                func.sum(case((ReconciliationMatch.status == "PARTIAL", 1), else_=0)),
                func.sum(case((
                    ReconciliationMatch.status.notin_(("PENDING", "EXCEPTION")),
                    1,
                ), else_=0)),
                func.sum(matched_amount),
            ).group_by(
                func.date(ReconciliationMatch.match_timestamp),
            ).order_by(
                func.date(ReconciliationMatch.match_timestamp).desc(),
            ).limit(366).all()
            trends = []
            for trend_date, matched, partial, eligible, value in reversed(trend_rows):
                matched = int(matched or 0)
                eligible = int(eligible or 0)
                trends.append({
                    "date": trend_date.isoformat() if hasattr(trend_date, "isoformat") else str(trend_date),
                    "matched_count": matched,
                    "partial_count": int(partial or 0),
                    "eligible_count": eligible,
                    "match_rate": round(matched / eligible * 100, 2) if eligible else None,
                    "matched_value_kes": _money_text(value),
                })

            unique_transactions = _unique_reconciliation_transactions(session, tenant_id)
            transaction_options = session.query(Transaction).join(
                unique_transactions,
                unique_transactions.c.record_id == Transaction.id,
            ).filter(Transaction.tenant_id == tenant_id)
            if organization_id:
                transaction_options = transaction_options.filter(
                    Transaction.organization_id == organization_id
                )
            type_expression = func.coalesce(
                Transaction.raw_payload["TransactionType"].as_string(),
                Transaction.raw_payload["raw_payload"]["TransactionType"].as_string(),
            )
            sources = [
                value for (value,) in transaction_options.with_entities(
                    Transaction.business_short_code,
                ).filter(
                    Transaction.business_short_code.isnot(None),
                    Transaction.business_short_code != "",
                ).distinct().order_by(Transaction.business_short_code).limit(500).all()
            ]
            transaction_types = [
                value for (value,) in transaction_options.with_entities(
                    type_expression,
                ).filter(type_expression.isnot(None)).distinct().order_by(type_expression).limit(500).all()
            ]
            providers = [
                value for (value,) in transaction_options.with_entities(
                    func.lower(Transaction.provider),
                ).filter(
                    Transaction.provider.isnot(None),
                    Transaction.provider != "",
                ).distinct().order_by(func.lower(Transaction.provider)).limit(500).all()
            ]
            organization_time_zone = None
            if organization_id:
                organization_settings = session.query(Organization.settings).filter(
                    Organization.id == organization_id,
                    Organization.tenant_id == tenant_id,
                    Organization.status == "active",
                ).scalar()
                if isinstance(organization_settings, dict):
                    configured_time_zone = organization_settings.get("time_zone")
                    if isinstance(configured_time_zone, str) and configured_time_zone.strip():
                        organization_time_zone = configured_time_zone.strip()

            run_options_query = session.query(ReconciliationMatch.reconciliation_run_id).join(
                Transaction, reconciliation_match_source(),
            ).filter(
                ReconciliationMatch.tenant_id == tenant_id,
                ReconciliationMatch.reconciliation_run_id.isnot(None),
            )
            if organization_id:
                run_options_query = run_options_query.filter(Transaction.organization_id == organization_id)
            runs = [
                value for (value,) in run_options_query.distinct().order_by(
                    ReconciliationMatch.reconciliation_run_id.desc(),
                ).limit(500).all()
            ]

            rules_query = _reconciliation_match_query(session, tenant_id, organization_id)
            rule_options: set[str] = set()
            for (recorded_rules,) in rules_query.with_entities(
                ReconciliationMatch.matching_rules,
            ).order_by(ReconciliationMatch.match_timestamp.desc()).limit(5000).yield_per(500):
                if isinstance(recorded_rules, list):
                    rule_options.update(
                        rule for rule in recorded_rules
                        if isinstance(rule, str) and rule and len(rule) <= 256
                    )

            return jsonify({
                "items": items,
                "page": filters["page"],
                "per_page": filters["per_page"],
                "total": total_count,
                "total_pages": (total_count + filters["per_page"] - 1) // filters["per_page"],
                "summary": summary,
                "analytics": {
                    "trends": trends,
                    "rule_usage": [
                        {"name": name, **counts}
                        for name, counts in sorted(
                            rule_usage.items(),
                            key=lambda item: (-item[1]["outcome_count"], item[0]),
                        )[:500]
                    ],
                    "status_counts": status_counts,
                },
                "filters": {
                    "sources": sources,
                    "runs": runs,
                    "rules": sorted(rule_options)[:500],
                    "transaction_types": transaction_types,
                    "providers": providers,
                },
                "organization_time_zone": organization_time_zone,
            }), 200
        except SQLAlchemyError:
            current_app.logger.exception("Reconciliation matches query failed.")
            return jsonify({
                "error": "reconciliation_matches_unavailable",
                "message": "Reconciliation matches are temporarily unavailable.",
            }), 503
        finally:
            session.close()

    @blueprint.get("/reconciliation/matches/export")
    @require_auth(required_permission="read:transactions")
    def export_reconciliation_matches():
        tenant_id, error = _tenant_context()
        if error is not None:
            return error
        try:
            filters = _reconciliation_match_filters()
        except ValueError as exc:
            return jsonify({"error": "invalid_reconciliation_match_filter", "message": str(exc)}), 400

        session = session_factory()
        output = tempfile.SpooledTemporaryFile(max_size=1_048_576, mode="w+", encoding="utf-8", newline="")
        response = None
        try:
            organization_id, scope_error = _reconciliation_match_organization_scope(session, tenant_id)
            if scope_error is not None:
                return scope_error
            query = _apply_reconciliation_match_filters(
                _reconciliation_match_query(session, tenant_id, organization_id, filters["run_id"]),
                filters,
            )
            row_count = query.count()
            if row_count > MAX_RECONCILIATION_MATCH_EXPORT_ROWS:
                return jsonify({
                    "error": "export_row_limit_exceeded",
                    "message": f"Narrow the filters to export at most {MAX_RECONCILIATION_MATCH_EXPORT_ROWS} matches.",
                }), 413

            header_stream = io.StringIO(newline="")
            csv.writer(header_stream, lineterminator="\r\n").writerow([
                "Match ID", "M-Pesa Receipt", "Transaction Reference", "Transaction Date",
                "Transaction Type", "Amount", "Currency", "Match Type", "Matching Rules",
                "Match Timestamp", "Reconciliation Run", "Match Status", "Engine Version",
            ])
            header = header_stream.getvalue()
            output.write(header)
            exported_bytes = len(header.encode("utf-8"))
            sort_columns = {
                "match_timestamp": ReconciliationMatch.match_timestamp,
                "age": ReconciliationMatch.match_timestamp,
                "amount": Transaction.trans_amount,
                "status": ReconciliationMatch.status,
                "id": ReconciliationMatch.id,
            }
            sort_column = sort_columns[filters["sort"]]
            if filters["sort"] == "age":
                ordering = sort_column.desc() if filters["order"] == "asc" else sort_column.asc()
            else:
                ordering = sort_column.asc() if filters["order"] == "asc" else sort_column.desc()
            for match, transaction in query.order_by(
                ordering,
                ReconciliationMatch.id.asc(),
            ).yield_per(500):
                row_stream = io.StringIO(newline="")
                csv.writer(row_stream, lineterminator="\r\n").writerow(_safe_csv_value(value) for value in [
                    match.id,
                    match.transaction_id,
                    transaction.external_reference,
                    _utc_isoformat(transaction.created_at),
                    _source_text(
                        transaction.raw_payload if isinstance(transaction.raw_payload, dict) else {},
                        "TransactionType",
                    ),
                    _money_text(transaction.trans_amount),
                    transaction.currency,
                    _reconciliation_match_classification(match),
                    ", ".join(match.matching_rules or []),
                    _utc_isoformat(match.match_timestamp),
                    match.reconciliation_run_id,
                    match.status,
                    match.engine_version,
                ])
                row = row_stream.getvalue()
                row_bytes = len(row.encode("utf-8"))
                if exported_bytes + row_bytes > 20 * 1024 * 1024:
                    return jsonify({
                        "error": "export_size_limit_exceeded",
                        "message": "The generated CSV exceeds the maximum permitted size.",
                    }), 413
                output.write(row)
                exported_bytes += row_bytes

            output.seek(0)
            response = send_file(
                output,
                mimetype="text/csv",
                as_attachment=True,
                download_name=f"pesaguard-reconciliation-matches-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}.csv",
                conditional=False,
            )
            response.headers["Cache-Control"] = "private, no-store"
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.call_on_close(output.close)
            return response
        except SQLAlchemyError:
            current_app.logger.exception("Reconciliation matches export failed.")
            return jsonify({
                "error": "reconciliation_matches_export_unavailable",
                "message": "Reconciliation matches could not be exported.",
            }), 503
        finally:
            session.close()
            if response is None:
                output.close()

    @blueprint.get("/reconciliation/matches/<match_id>")
    @require_auth(required_permission="read:transactions")
    def get_reconciliation_match_details(match_id: str):
        tenant_id, error = _tenant_context()
        if error is not None:
            return error
        if not match_id or len(match_id) > 256:
            return jsonify({"error": "invalid_match_id", "message": "match_id is invalid."}), 400

        session = session_factory()
        try:
            organization_id, scope_error = _reconciliation_match_organization_scope(session, tenant_id)
            if scope_error is not None:
                return scope_error
            query = session.query(ReconciliationMatch, Transaction).join(
                Transaction, reconciliation_match_source(),
            ).filter(
                ReconciliationMatch.tenant_id == tenant_id,
                ReconciliationMatch.id == match_id,
                Transaction.tenant_id == tenant_id,
            )
            if organization_id:
                query = query.filter(Transaction.organization_id == organization_id)
            row = query.one_or_none()
            if row is None:
                return jsonify({"error": "match_not_found", "message": "Reconciliation match was not found."}), 404

            match, transaction = row
            source_details = {}
            try:
                source_details = _transaction_c2b_details(session, tenant_id, [transaction]).get(transaction.id, {})
            except (TypeError, ValueError):
                current_app.logger.warning("Reconciliation match source metadata was unavailable.")
            record = _reconciliation_match_record_payload(match, transaction, source_details)
            transaction_side = {
                "receipt": transaction.trans_id,
                "reference": transaction.external_reference or source_details.get("account_reference"),
                "amount": _money_text(transaction.trans_amount),
                "currency": transaction.currency,
                "timestamp": source_details.get("transaction_time_iso") or _utc_isoformat(transaction.created_at),
                "type": source_details.get("transaction_type") or _source_text(
                    transaction.raw_payload if isinstance(transaction.raw_payload, dict) else {},
                    "TransactionType",
                ),
                "status": transaction.status,
                "source": (source_details.get("daraja") or {}).get("source_provider") or transaction.provider,
                "source_account": source_details.get("business_short_code") or transaction.business_short_code,
                "phone_masked": source_details.get("customer_phone_masked"),
            }
            candidate_side = _candidate_match_side(match.matched_record)
            history_query = session.query(ReconciliationMatch).join(
                Transaction, reconciliation_match_source(),
            ).filter(Transaction.id == transaction.id)
            history = history_query.order_by(
                ReconciliationMatch.match_timestamp.desc(),
                ReconciliationMatch.id.desc(),
            ).limit(100).all()
            return jsonify({
                "item": {
                    **record,
                    "transaction": transaction_side,
                    "candidate": candidate_side,
                    "comparison": _reconciliation_match_comparison(match, transaction_side, candidate_side),
                    "history": [{
                        "id": item.id,
                        "status": item.status,
                        "match_timestamp": _utc_isoformat(item.match_timestamp),
                        "matching_rules": list(item.matching_rules or []),
                        "engine_version": item.engine_version,
                        "reconciliation_run_id": item.reconciliation_run_id,
                    } for item in history],
                },
            }), 200
        except SQLAlchemyError:
            current_app.logger.exception("Reconciliation match detail query failed.")
            return jsonify({
                "error": "reconciliation_match_details_unavailable",
                "message": "Reconciliation match details are temporarily unavailable.",
            }), 503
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
            organization_id, scope_error = _reconciliation_match_organization_scope(session, tenant_id)
            if scope_error:
                return scope_error
            if organization_id:
                query = query.join(Transaction, reconciliation_match_source()).filter(
                    Transaction.organization_id == organization_id,
                )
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
            transaction_records = dict(session.query(
                ReconciliationMatch.id, Transaction.id,
            ).join(
                Transaction, reconciliation_match_source(),
            ).filter(ReconciliationMatch.id.in_([item.id for item in rows])).all())
            items = [{
                "id": item.id,
                "transaction_id": item.transaction_id,
                "transaction_record_id": transaction_records.get(item.id),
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
            organization_id, scope_error = _reconciliation_match_organization_scope(session, tenant_id)
            if scope_error:
                return scope_error
            if organization_id:
                query = query.join(Transaction, reconciliation_match_source()).filter(
                    Transaction.organization_id == organization_id,
                )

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

            request_identity = _transaction_request_identity(
                tenant_id=tenant_id,
                organization_id=transaction.organization_id,
                provider_account_id=transaction.provider_account_id,
                provider="fraud-analysis",
                idempotency_key=idempotency_key,
            )
            request_digest = _request_hash(payload)
            record = session.query(IdempotencyRecord).filter_by(
                tenant_id=tenant_id,
                organization_id=transaction.organization_id,
                provider="fraud-analysis",
                provider_account_id=transaction.provider_account_id,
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
            response_payload = _risk_score_payload(transaction.id, assessment, transaction)

            if record is None:
                record = IdempotencyRecord(
                    id=f"fraud_req_{request_identity[:24]}",
                    tenant_id=tenant_id,
                    organization_id=transaction.organization_id,
                    provider="fraud-analysis",
                    provider_account_id=transaction.provider_account_id,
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
            principal = get_current_user()
            organization_id = str(getattr(principal, "organization_id", "") or "").strip()
            if principal is not None:
                organizations = session.query(Organization.id).filter_by(
                    tenant_id=tenant_id, status="active"
                )
                if getattr(principal, "principal_type", None) == "user":
                    user_id = principal.user_id
                    membership = session.query(OrganizationMembership.id).filter(
                        OrganizationMembership.tenant_id == tenant_id,
                        OrganizationMembership.organization_id == Organization.id,
                        OrganizationMembership.user_id == user_id,
                        OrganizationMembership.active.is_(True),
                    ).exists()
                    organizations = organizations.filter(
                        or_(membership, Organization.owner_user_id == user_id)
                    )
                if organization_id:
                    organizations = organizations.filter(Organization.id == organization_id)
                active_ids = organizations.limit(2).all()
                if len(active_ids) != 1:
                    return jsonify({
                        "error": "organization_scope_required",
                        "message": "An active organization scope is required to read comparison candidates.",
                    }), 409
                organization_id = active_ids[0][0]
                transaction_query = transaction_query.filter(
                    Transaction.organization_id == organization_id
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
            completed_import_query = session.query(ImportJob.id).filter(
                ImportJob.tenant_id == tenant_id,
                ImportJob.source == "expected_ledger",
                ImportJob.status == "completed",
            )
            completed_import_query = completed_import_query.filter(
                ImportJob.organization_id == transaction.organization_id
            )
            completed_import_ids = completed_import_query
            candidates_query = session.query(ExpectedLedgerEntry).filter(
                ExpectedLedgerEntry.tenant_id == tenant_id,
                ExpectedLedgerEntry.organization_id == transaction.organization_id,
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
        level_filter = request.args.get("severity", request.args.get("status", "")).strip().upper()
        allowed_levels = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
        levels = [value.strip() for value in level_filter.split(",") if value.strip()]
        if len(level_filter) > 100 or any(value not in allowed_levels for value in levels):
            return jsonify({"error": "invalid_status_filter", "message": "status contains an unsupported risk level."}), 400
        transaction_filter = request.args.get("transaction_id", "").strip()
        if len(transaction_filter) > 200:
            return jsonify({"error": "invalid_filter", "message": "transaction_id must not exceed 200 characters."}), 400
        search = request.args.get("q", "").strip()
        if len(search) > 200:
            return jsonify({"error": "invalid_filter", "message": "q must not exceed 200 characters."}), 400
        rule_filter = request.args.get("rule", "").strip()
        if rule_filter and not re.fullmatch(r"[a-z0-9_]{1,64}", rule_filter):
            return jsonify({"error": "invalid_filter", "message": "rule must be a supported rule identifier."}), 400
        try:
            amount_min = Decimal(request.args["amount_min"]) if request.args.get("amount_min", "").strip() else None
            amount_max = Decimal(request.args["amount_max"]) if request.args.get("amount_max", "").strip() else None
        except InvalidOperation:
            return jsonify({"error": "invalid_filter", "message": "Amount filters must be valid decimal values."}), 400
        if any(value is not None and (not value.is_finite() or value < 0) for value in (amount_min, amount_max)):
            return jsonify({"error": "invalid_filter", "message": "Amount filters must be finite and non-negative."}), 400
        if any(value is not None and value > Decimal("9999999999999999.99") for value in (amount_min, amount_max)):
            return jsonify({"error": "invalid_filter", "message": "Amount filters exceed the supported transaction range."}), 400
        if amount_min is not None and amount_max is not None and amount_min > amount_max:
            return jsonify({"error": "invalid_filter", "message": "amount_min must not exceed amount_max."}), 400
        date_values = {}
        for name in ("date_from", "date_to"):
            raw_value = request.args.get(name, "").strip()
            if not raw_value:
                date_values[name] = None
                continue
            try:
                date_values[name] = date.fromisoformat(raw_value)
            except ValueError:
                return jsonify({"error": "invalid_filter", "message": f"{name} must be an ISO date."}), 400
        if date_values["date_from"] and date_values["date_to"] and date_values["date_from"] > date_values["date_to"]:
            return jsonify({"error": "invalid_filter", "message": "date_from must not be later than date_to."}), 400
        sort_by = request.args.get("sort_by", "created_at").strip().lower()
        sort_order = request.args.get("sort_order", "desc").strip().lower()
        if sort_by not in {"created_at", "risk_level", "severity", "amount"}:
            return jsonify({"error": "invalid_sort", "message": "sort_by must be created_at, risk_level or amount."}), 400
        if sort_order not in {"asc", "desc"}:
            return jsonify({"error": "invalid_sort", "message": "sort_order must be asc or desc."}), 400
        session = session_factory()
        try:
            query = session.query(FraudRiskAssessment).filter(FraudRiskAssessment.tenant_id == tenant_id)
            organization_id, _ = _organization_transaction_scope(session, tenant_id)
            query = _apply_risk_assessment_organization_scope(session, tenant_id, query)
            if levels:
                query = query.filter(FraudRiskAssessment.risk_level.in_(levels))
            if transaction_filter:
                query = query.filter(FraudRiskAssessment.transaction_id == transaction_filter)
            if rule_filter:
                rule_pattern = f'%"{rule_filter}"%'
                query = query.filter(or_(
                    cast(FraudRiskAssessment.rules_triggered, String).ilike(rule_pattern),
                    cast(FraudRiskAssessment.reason_codes, String).ilike(rule_pattern),
                ))

            def matching_transaction_query():
                transaction_query = session.query(Transaction.id).filter(
                    Transaction.tenant_id == tenant_id,
                    or_(
                        Transaction.id == FraudRiskAssessment.transaction_id,
                        Transaction.trans_id == FraudRiskAssessment.transaction_id,
                    ),
                )
                if organization_id:
                    transaction_query = transaction_query.filter(Transaction.organization_id == organization_id)
                return transaction_query

            if amount_min is not None or amount_max is not None:
                amount_query = matching_transaction_query()
                if amount_min is not None:
                    amount_query = amount_query.filter(Transaction.trans_amount >= amount_min)
                if amount_max is not None:
                    amount_query = amount_query.filter(Transaction.trans_amount <= amount_max)
                query = query.filter(amount_query.exists())
            if search:
                pattern = f"%{search}%"
                search_transaction_query = matching_transaction_query().filter(or_(
                    Transaction.id.ilike(pattern),
                    Transaction.trans_id.ilike(pattern),
                    Transaction.external_reference.ilike(pattern),
                    Transaction.provider_transaction_id.ilike(pattern),
                ))
                query = query.filter(
                    FraudRiskAssessment.id.ilike(pattern)
                    | FraudRiskAssessment.transaction_id.ilike(pattern)
                    | FraudRiskAssessment.risk_level.ilike(pattern)
                    | FraudRiskAssessment.action.ilike(pattern)
                    | cast(FraudRiskAssessment.reason_codes, String).ilike(pattern)
                    | cast(FraudRiskAssessment.rules_triggered, String).ilike(pattern)
                    | search_transaction_query.exists()
                )
            overall_total = query.count()
            if date_values["date_from"]:
                query = query.filter(FraudRiskAssessment.created_at >= datetime.combine(
                    date_values["date_from"], time.min, tzinfo=timezone.utc
                ))
            if date_values["date_to"]:
                query = query.filter(FraudRiskAssessment.created_at < datetime.combine(
                    date_values["date_to"] + timedelta(days=1), time.min, tzinfo=timezone.utc
                ))
            total = query.count()
            risk_counts = dict(query.with_entities(
                FraudRiskAssessment.risk_level,
                func.count(FraudRiskAssessment.id),
            ).group_by(FraudRiskAssessment.risk_level).all())
            if sort_by in {"risk_level", "severity"}:
                sort_expression = case(
                    (FraudRiskAssessment.risk_level == "LOW", 0),
                    (FraudRiskAssessment.risk_level == "MEDIUM", 1),
                    (FraudRiskAssessment.risk_level == "HIGH", 2),
                    (FraudRiskAssessment.risk_level == "CRITICAL", 3),
                    else_=4,
                )
            elif sort_by == "amount":
                amount_transaction = aliased(Transaction)
                join_conditions = and_(
                    amount_transaction.tenant_id == tenant_id,
                    or_(
                        amount_transaction.id == FraudRiskAssessment.transaction_id,
                        amount_transaction.trans_id == FraudRiskAssessment.transaction_id,
                    ),
                )
                if organization_id:
                    join_conditions = and_(
                        join_conditions,
                        amount_transaction.organization_id == organization_id,
                    )
                query = query.outerjoin(
                    amount_transaction,
                    join_conditions,
                )
                sort_expression = amount_transaction.trans_amount
            else:
                sort_expression = FraudRiskAssessment.created_at
            sort_expression = sort_expression.asc() if sort_order == "asc" else sort_expression.desc()
            rows = query.order_by(
                sort_expression,
                FraudRiskAssessment.id.asc(),
            ).offset((page - 1) * per_page).limit(per_page).all()

            transaction_identifiers = {item.transaction_id for item in rows}
            transactions = session.query(Transaction).filter(
                Transaction.tenant_id == tenant_id,
                or_(
                    Transaction.id.in_(transaction_identifiers),
                    Transaction.trans_id.in_(transaction_identifiers),
                ),
            )
            if organization_id:
                transactions = transactions.filter(Transaction.organization_id == organization_id)
            transaction_rows = transactions.all()
            transactions_by_id = {item.id: item for item in transaction_rows}
            transactions_by_receipt: dict[str, list[Transaction]] = {}
            for item in transaction_rows:
                transactions_by_receipt.setdefault(item.trans_id, []).append(item)

            items = []
            for item in rows:
                transaction = transactions_by_id.get(item.transaction_id)
                if transaction is None:
                    receipt_matches = transactions_by_receipt.get(item.transaction_id, [])
                    if len(receipt_matches) == 1:
                        transaction = receipt_matches[0]
                items.append({
                    "id": item.id,
                    "transaction_id": item.transaction_id,
                    "transaction": _risk_transaction_view(transaction) if transaction is not None else None,
                    "risk_score": float(item.risk_score),
                    "risk_level": item.risk_level,
                    "action": item.action,
                    "reason_codes": item.reason_codes or [],
                    "rules_triggered": item.rules_triggered or [],
                    "model_version": item.model_version,
                    "created_at": _utc_isoformat(item.created_at) if item.created_at else None,
                })
            summary = {
                "total": total,
                "overall_total": overall_total,
                "generated_in_period": total,
                "critical": int(risk_counts.get("CRITICAL", 0)),
                "high": int(risk_counts.get("HIGH", 0)),
                "medium": int(risk_counts.get("MEDIUM", 0)),
                "low": int(risk_counts.get("LOW", 0)),
                "by_level": {level: int(risk_counts.get(level, 0)) for level in sorted(allowed_levels)},
            }
            return jsonify({
                "items": items,
                "page": page,
                "per_page": per_page,
                "total": total,
                "total_pages": (total + per_page - 1) // per_page,
                "summary": summary,
            }), 200
        finally:
            session.close()

    @blueprint.get("/fraud/assessments/<assessment_id>")
    @require_auth(required_permission="read:transactions")
    def get_fraud_assessment_detail(assessment_id: str):
        tenant_id, error = _tenant_context()
        if error is not None:
            return error
        session = session_factory()
        try:
            query = session.query(FraudRiskAssessment).filter(
                FraudRiskAssessment.id == assessment_id,
                FraudRiskAssessment.tenant_id == tenant_id,
            )
            query = _apply_risk_assessment_organization_scope(session, tenant_id, query)
            assessment = query.one_or_none()
            if assessment is None:
                return jsonify({"error": "not_found", "message": "Risk assessment not found."}), 404

            organization_id, _ = _organization_transaction_scope(session, tenant_id)
            transaction = session.query(Transaction).filter(
                Transaction.id == assessment.transaction_id,
                Transaction.tenant_id == tenant_id,
            )
            if organization_id:
                transaction = transaction.filter(Transaction.organization_id == organization_id)
            transaction_record = transaction.one_or_none()
            if transaction_record is None:
                same_tenant_transaction_id = session.query(Transaction.id).filter(
                    Transaction.id == assessment.transaction_id,
                    Transaction.tenant_id == tenant_id,
                ).first()
                if same_tenant_transaction_id is not None:
                    return jsonify({"error": "not_found", "message": "Risk assessment not found."}), 404
                receipt_matches = session.query(Transaction).filter(
                    Transaction.tenant_id == tenant_id,
                    Transaction.trans_id == assessment.transaction_id,
                )
                if organization_id:
                    receipt_matches = receipt_matches.filter(Transaction.organization_id == organization_id)
                matched_transactions = receipt_matches.limit(2).all()
                all_receipt_matches = session.query(func.count(Transaction.id)).filter(
                    Transaction.tenant_id == tenant_id,
                    Transaction.trans_id == assessment.transaction_id,
                ).scalar()
                if len(matched_transactions) != 1 or all_receipt_matches != 1:
                    return jsonify({"error": "ambiguous_transaction_association", "message": "The assessment cannot be safely associated with an organization transaction."}), 409
                transaction_record = matched_transactions[0]
            payload = _risk_score_payload(transaction_record.id, assessment, transaction_record)
            related_exceptions = session.query(Discrepancy).filter(
                Discrepancy.tenant_id == tenant_id,
                Discrepancy.source_type == "transaction",
                Discrepancy.source_transaction_id == transaction_record.id,
            ).order_by(
                Discrepancy.detected_at.desc(),
                Discrepancy.id.asc(),
            ).limit(50).all()
            related_runs = session.query(ReconciliationMatch).join(
                Transaction,
                reconciliation_match_source(),
            ).filter(
                ReconciliationMatch.tenant_id == tenant_id,
                Transaction.id == transaction_record.id,
            ).order_by(
                ReconciliationMatch.created_at.desc(),
                ReconciliationMatch.id.asc(),
            ).limit(50).all()
            payload["related_exceptions"] = [{
                "id": item.id,
                "category": item.anomaly_type,
                "severity": item.severity,
                "status": item.status,
                "detected_at": _utc_isoformat(item.detected_at),
            } for item in related_exceptions]
            payload["reconciliation_runs"] = [{
                "id": item.reconciliation_run_id,
                "status": item.status,
                "created_at": _utc_isoformat(item.created_at),
            } for item in related_runs if item.reconciliation_run_id]
            return jsonify(payload), 200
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
            transaction_query = session.query(Transaction).filter(
                Transaction.tenant_id == tenant_id,
                Transaction.id == transaction_id,
            )
            transaction_query = _apply_transaction_organization_scope(session, tenant_id, transaction_query)
            transaction = transaction_query.one_or_none()
            if transaction is None:
                receipt_query = session.query(Transaction).filter(
                    Transaction.tenant_id == tenant_id,
                    Transaction.trans_id == transaction_id,
                )
                receipt_query = _apply_transaction_organization_scope(session, tenant_id, receipt_query)
                receipt_matches = receipt_query.limit(2).all()
                if len(receipt_matches) > 1:
                    return jsonify({"error": "ambiguous_transaction_identifier", "message": "Use a transaction record ID to identify this assessment."}), 409
                transaction = receipt_matches[0] if receipt_matches else None
            if transaction is None:
                return jsonify({"error": "not_found", "message": "Transaction not found."}), 404
            assessment = session.query(FraudRiskAssessment).filter(
                FraudRiskAssessment.tenant_id == tenant_id,
                FraudRiskAssessment.transaction_id == transaction.id,
            ).one_or_none()
            if assessment is None:
                legacy_query = session.query(FraudRiskAssessment).filter(
                    FraudRiskAssessment.tenant_id == tenant_id,
                    FraudRiskAssessment.transaction_id == transaction.trans_id,
                )
                legacy_matches = legacy_query.limit(2).all()
                tenant_receipt_count = session.query(func.count(Transaction.id)).filter(
                    Transaction.tenant_id == tenant_id,
                    Transaction.trans_id == transaction.trans_id,
                ).scalar()
                if len(legacy_matches) == 1 and tenant_receipt_count == 1:
                    assessment = legacy_matches[0]
            if assessment is None:
                return jsonify({"error": "not_found", "message": "Risk assessment not found."}), 404
            return jsonify(_risk_score_payload(transaction.id, assessment, transaction)), 200
        finally:
            session.close()

    return blueprint
