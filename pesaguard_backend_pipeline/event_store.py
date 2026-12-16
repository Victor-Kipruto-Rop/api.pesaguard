"""A lightweight durable event store for idempotency and replay.

Uses ProcessedTransaction table as the idempotency source of truth.
Each webhook callback from Daraja is recorded exactly once via unique constraint.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
import uuid
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from enum import Enum
from typing import Any, Dict, Optional

from data_protection import protect_payload, tokenize_identifier, unprotect_payload
from environment import required_env
from event_bus import build_event
from idempotency import derive_idempotency_key
from lifecycle import transition_data_lifecycle, transition_transaction
from lineage import record_lineage
from models import (
    AuditEvent,
    Base,
    IdempotencyRecord,
    MpesaIntegration,
    Organization,
    ProcessedTransaction,
    ReconciliationOutbox,
    Transaction,
    TransactionEvent,
    TransactionOutbox,
)
from normalization import (
    normalize_amount,
    normalize_currency,
    normalize_timestamp,
    normalize_transaction_type,
)
from sqlalchemy import and_, func, or_
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session
from transformation_store import record_transformation_stage

from pesaguard.infrastructure.database import (
    create_database_engine,
    create_session_factory,
)

try:
    from .algorithmic_intelligence import transaction_payload_fingerprint
except ImportError:  # pragma: no cover - top-level service execution
    from algorithmic_intelligence import transaction_payload_fingerprint

logger = logging.getLogger("pesaguard.event_store")

# Providers recognised by the ingestion layer. A provider that is NOT in this
# set is rejected as an "invalid provider reference" so garbled or forged
# provider values can never bypass idempotency scoping.
VALID_PROVIDERS = frozenset(
    {
        "mpesa",
        "airtel-money",
        "equitel",
        "t-kash",
        "safaricom",
        "bank",
        "pos",
        "csv",
        "external-api",
        "webhook",
    }
)


def _money(value: Any) -> Decimal:
    """Normalize provider amounts without binary floating-point conversion."""
    amount = Decimal(normalize_amount(value))
    if amount <= 0:
        raise ValueError("transaction amount must be greater than zero")
    return amount


def _currency(value: Any) -> str:
    """Validate an explicitly provided currency code.

    Missing keys are resolved to the provider default (KES) by callers; an
    explicit empty or non-ISO string is a hard validation error.
    """
    raw = str(value).strip()
    if not raw:
        raise ValueError("transaction currency is required and must be a three-letter ISO code")
    currency = raw.upper()
    if len(currency) != 3 or not currency.isalpha():
        raise ValueError("transaction currency must be a three-letter ISO code")
    return currency


def _resolve_currency(payload: Dict[str, Any]) -> str:
    """Resolve the currency from a payload, defaulting to KES when absent."""
    if "Currency" in payload:
        return _currency(payload["Currency"])
    if "currency" in payload:
        return _currency(payload["currency"])
    return "KES"


def _normalize_transaction_payload(
    payload: Dict[str, Any],
    *,
    amount: Decimal,
    currency: str,
) -> Dict[str, Any]:
    transaction_time = normalize_timestamp(
        payload.get("TransTime")
        or payload.get("transaction_time")
        or payload.get("timestamp")
    )
    transaction_type = normalize_transaction_type(
        payload.get("TransactionType") or payload.get("transaction_type") or "PAYMENT"
    )
    normalized = dict(payload)
    if not isinstance(normalized.get("raw_payload"), dict):
        normalized["raw_payload"] = dict(payload)
    normalized["TransAmount"] = f"{amount:.2f}"
    normalized["Currency"] = normalize_currency(currency)
    normalized["TransTime"] = transaction_time
    normalized["TransactionType"] = transaction_type
    return normalized


def _scoped_event_identity(
    *,
    tenant_id: str,
    organization_id: str,
    provider: str,
    account_id: str,
    idempotency_key: str,
) -> str:
    identity = "\0".join((tenant_id, organization_id, provider, account_id, idempotency_key))
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()


def _provider(value: Any) -> str:
    """Normalise and validate the provider reference on an inbound payload.

    A payload that explicitly declares a provider must use one of the known
    provider identifiers; an explicit unknown/empty/garbled provider is an
    invalid provider reference and is rejected.
    """
    raw = str(value or "").strip()
    if not raw:
        raise ValueError("provider reference is required")
    provider = raw.lower()
    if provider not in VALID_PROVIDERS:
        raise ValueError(f"provider '{raw}' is not a recognised provider reference")
    return provider


def _payload_hash(payload: Dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def provider_account_id(payload: Dict[str, Any]) -> str:
    """Resolve the stable Daraja account identity used for idempotency scope."""
    return str(
        payload.get("provider_account_id")
        or payload.get("BusinessShortCode")
        or payload.get("business_short_code")
        or ""
    ).strip()


def _organization_source_exists(
    session: Session,
    *,
    tenant_id: str,
    organization_id: str,
    provider: str,
    account_id: str,
) -> bool:
    organization = session.query(Organization.id).filter_by(
        id=organization_id,
        tenant_id=tenant_id,
        status="active",
    ).one_or_none()
    if organization is None:
        return False
    if provider != "mpesa":
        return True
    integration = session.query(MpesaIntegration.id).filter(
        MpesaIntegration.tenant_id == tenant_id,
        MpesaIntegration.organization_id == organization_id,
        or_(
            func.lower(MpesaIntegration.id) == account_id.lower(),
            MpesaIntegration.shortcode == account_id,
        ),
    ).one_or_none()
    return integration is not None


class ProcessResult(str, Enum):
    """Outcome of attempting to record a provider transaction.

    STORED is a new durable transaction; DUPLICATE is an identical replay;
    QUARANTINED is a durable data-quality rejection without transaction acceptance;
    CONFLICT is a replay with conflicting canonical facts; ERROR is a persistence failure.
    Webhook handlers acknowledge durable conflicts to avoid retry storms, while
    authenticated API callers receive a conflict response.
    """

    STORED = "stored"        # new transaction, successfully recorded
    DUPLICATE = "duplicate"  # already processed before â€” safe no-op
    CONFLICT = "conflict"    # same provider identity with conflicting facts; quarantined
    QUARANTINED = "quarantined"  # durable DQ rejection; no transaction row was accepted
    ERROR = "error"          # genuine failure â€” caller should signal retry


class EventStore:
    """Persist processed transactions so duplicate callbacks can be ignored safely.

    Uses ProcessedTransaction table as explicit idempotency ledger. This table tracks
    which webhook callbacks (identified by Daraja TransID) have been received and processed.
    The unique constraint on daraja_trans_id is the hard guarantee against race conditions â€”
    the already_processed() check is just an optimization to skip needless work, not the
    actual safety mechanism.
    """

    def __init__(self, database_url: Optional[str] = None, isolation_level: str = "serializable"):
        self.database_url = database_url or required_env("DATABASE_URL")
        self.isolation_level = isolation_level
        self.engine = None
        self.Session = None
        self._initialized = False
        self._init_lock = threading.Lock()

    def _ensure_ready(self) -> None:
        """Thread-safe lazy initialization of the database engine and session factory."""
        if self._initialized:
            return

        with self._init_lock:
            if self._initialized:
                return

            self.engine = create_database_engine(
                self.database_url,
                connect_timeout=int(os.getenv("DB_CONNECT_TIMEOUT", "5")),
                isolation_level=self.isolation_level if "postgresql" in self.database_url else None,
                sqlite_pool_mode="sqlalchemy_default",
            )
            # Production PostgreSQL schemas are owned by Alembic. SQLite is
            # retained as an explicit test/development convenience only.
            from observability import instrument_sqlalchemy_engine
            instrument_sqlalchemy_engine(self.engine)

            if self.database_url.startswith("sqlite"):
                Base.metadata.create_all(self.engine)
            self.Session = create_session_factory(self.engine)
            self._initialized = True

    def already_processed(
        self,
        trans_id: str,
        tenant_id: Optional[str] = None,
        provider_account: Optional[str] = None,
        source_ip: Optional[str] = None,
    ) -> bool:
        """Check if a webhook callback has already been processed (idempotency gate).

        This is an optimization only â€” the real guarantee is the unique constraint
        enforced in mark_processed(). Conservative: returns True on DB errors, so a
        transient read failure doesn't cause reprocessing.

        Args:
            trans_id: Daraja M-Pesa TransID
            source_ip: Optional IP address of callback source (for audit)

        Returns:
            True if this callback has been seen before, or if the check itself
            failed (conservative fallback). False only on a confirmed "not seen".
        """
        if not trans_id:
            return False
        try:
            self._ensure_ready()
            with self.Session() as session:
                existing = session.query(ProcessedTransaction).filter(
                    ProcessedTransaction.daraja_trans_id == str(trans_id),
                    ProcessedTransaction.tenant_id == (tenant_id or "default"),
                    ProcessedTransaction.provider_account_id == (provider_account or ""),
                ).first()
                return existing is not None
        except SQLAlchemyError:
            logger.exception(
                "already_processed() check failed for trans_id=%s â€” assuming processed "
                "(conservative fallback); mark_processed's unique constraint remains the "
                "real safety net.",
                trans_id,
            )
            return True

    @staticmethod
    def _classify_existing_replay(
        session: Session,
        payload: Dict[str, Any],
        *,
        tenant_id: str,
        organization_id: str,
        provider: str,
        account_id: str,
        trans_id: str,
        commit: bool = True,
    ) -> ProcessResult | None:
        """Compare canonical facts for an existing scoped provider transaction."""
        existing = session.query(Transaction).filter(
            Transaction.tenant_id == tenant_id,
            Transaction.organization_id == organization_id,
            Transaction.provider == provider,
            Transaction.provider_account_id == account_id,
            Transaction.trans_id == trans_id,
        ).with_for_update().one_or_none()
        if existing is None:
            return None

        reason_codes: list[str] = []
        incoming_fingerprint = None
        stored_fingerprint = None
        try:
            incoming_fingerprint = transaction_payload_fingerprint(payload)
            stored_payload = unprotect_payload(existing.raw_payload)
            if not isinstance(stored_payload, dict):
                raise ValueError("stored transaction payload is not an object")
            stored_fingerprint = transaction_payload_fingerprint(stored_payload)
            if incoming_fingerprint == stored_fingerprint:
                return ProcessResult.DUPLICATE
            reason_codes.append("same_external_id_different_payload")
        except Exception:
            logger.exception(
                "Unable to compare replay payload for tenant_id=%s trans_id=%s",
                tenant_id, trans_id,
            )
            reason_codes.append("replay_comparison_unavailable")

        conflict_fingerprint = incoming_fingerprint or _payload_hash(payload)
        event_key = f"conflicting-replay:{existing.id}:{conflict_fingerprint[:24]}"
        event_exists = session.query(TransactionEvent).filter(
            TransactionEvent.tenant_id == tenant_id,
            TransactionEvent.event_key == event_key,
        ).one_or_none()
        details = {
            "reason_codes": reason_codes,
            "provider": provider,
            "provider_account_id": account_id,
            "existing_payload_fingerprint": stored_fingerprint,
            "incoming_payload_fingerprint": incoming_fingerprint,
            "algorithm_version": "canonical-replay-v1",
        }
        if event_exists is None:
            session.add(TransactionEvent(
                id=f"te_{hashlib.sha256(event_key.encode('utf-8')).hexdigest()[:24]}",
                tenant_id=tenant_id,
                transaction_id=existing.id,
                trans_id=trans_id,
                event_key=event_key,
                event_type="transaction.conflicting_replay",
                from_state=existing.status,
                to_state="QUARANTINED",
                actor="event_store",
                reason="Provider transaction identity was replayed with conflicting or unverifiable facts",
                payload_hash=_payload_hash(payload),
                details=details,
                created_at=datetime.now(timezone.utc),
            ))
        audit_exists = session.query(AuditEvent).filter(
            AuditEvent.tenant_id == tenant_id,
            AuditEvent.event_key == event_key,
        ).one_or_none()
        if audit_exists is None:
            session.add(AuditEvent(
                id=f"audit_{hashlib.sha256(event_key.encode('utf-8')).hexdigest()[:24]}",
                tenant_id=tenant_id,
                event_key=event_key,
                event_type="transaction.conflicting_replay",
                aggregate_type="transaction",
                aggregate_id=existing.id,
                actor="event_store",
                payload_hash=_payload_hash(payload),
                details=details,
                created_at=datetime.now(timezone.utc),
            ))
        if commit:
            session.commit()
        logger.error(
            "Conflicting provider replay quarantined for tenant_id=%s trans_id=%s reason_codes=%s",
            tenant_id, trans_id, reason_codes,
        )
        return ProcessResult.CONFLICT

    def classify_existing_replay(
        self,
        payload: Dict[str, Any],
        *,
        tenant_id: str,
        organization_id: str,
        provider: str,
        account_id: str,
        trans_id: str,
    ) -> ProcessResult | None:
        """Classify an existing transaction identity before any side effect."""
        try:
            self._ensure_ready()
            with self.Session() as session:
                return self._classify_existing_replay(
                    session, payload, tenant_id=tenant_id, provider=provider,
                    organization_id=organization_id,
                    account_id=account_id, trans_id=trans_id,
                )
        except SQLAlchemyError:
            logger.exception("Replay classification failed closed for trans_id=%s", trans_id)
            return ProcessResult.ERROR

    def mark_processed(
        self,
        payload: Dict[str, Any],
        tenant_id: Optional[str] = None,
        source_ip: Optional[str] = None,
        signature_verified: bool = False,
        idempotency_key_override: Optional[str] = None,
        provenance_required: bool = False,
        organization_id: Optional[str] = None,
    ) -> ProcessResult:
        """Atomically record that a webhook callback has been processed.

        Creates a ProcessedTransaction record with a unique constraint on
        daraja_trans_id. Distinguishes an expected duplicate (unique constraint
        violation) from a genuine error (connection failure, etc.) â€” callers must
        NOT treat these the same way.

        Args:
            payload: Daraja webhook payload dict
            tenant_id: Optional tenant identifier
            source_ip: Optional IP address of callback source
            signature_verified: Whether HMAC signature was valid

        Returns:
            ProcessResult.STORED    â€” new transaction, recorded successfully
            ProcessResult.DUPLICATE â€” already recorded, safe no-op
            ProcessResult.ERROR     â€” genuine failure, caller should signal retry
        """
        trans_id = str(payload.get("TransID", "")).strip()
        tenant_id = str(tenant_id or "").strip()
        organization_id = str(organization_id or "").strip()
        if not tenant_id:
            logger.error("mark_processed() rejected missing tenant for trans_id=%s", trans_id)
            return ProcessResult.ERROR
        if not organization_id:
            logger.error("mark_processed() rejected missing organization for trans_id=%s", trans_id)
            return ProcessResult.ERROR
        account_id = provider_account_id(payload)
        idempotency_key = (idempotency_key_override or derive_idempotency_key(payload)).strip()
        if not idempotency_key or len(idempotency_key) > 255:
            logger.error("mark_processed() rejected invalid idempotency key for trans_id=%s", trans_id)
            return ProcessResult.ERROR
        try:
            currency = _resolve_currency(payload)
            amount = _money(payload.get("TransAmount", 0))
            raw_provider = str(payload.get("provider") or "").strip()
            provider = _provider(raw_provider) if raw_provider else "mpesa"
            payload = _normalize_transaction_payload(payload, amount=amount, currency=currency)
        except ValueError as exc:
            logger.error("mark_processed() rejected trans_id=%s: %s", trans_id, exc)
            return ProcessResult.ERROR
        if not trans_id or not provider or provider == "unknown" or not account_id:
            logger.error("mark_processed() called with missing TransID in payload")
            return ProcessResult.ERROR
        event_identity = _scoped_event_identity(
            tenant_id=tenant_id,
            organization_id=organization_id,
            provider=provider,
            account_id=account_id,
            idempotency_key=idempotency_key,
        )
        from logging_utils import get_observability_context
        from observability import extract_trace_context

        event_context = get_observability_context()
        candidate_traceparent = str(event_context.get("traceparent") or "").strip()
        event_metadata = {"organization_id": organization_id}
        if extract_trace_context({"traceparent": candidate_traceparent}):
            event_metadata["traceparent"] = candidate_traceparent
        event_correlation_id = str(
            payload.get("correlation_id")
            or event_context.get("correlation_id")
            or idempotency_key
        )
        event_payload = build_event(
            "transaction.received",
            tenant_id,
            trans_id,
            payload,
            event_id=event_identity,
            correlation_id=event_correlation_id,
            metadata=event_metadata,
        ).to_dict()
        event_payload["TransID"] = trans_id
        from logging_utils import bind_observability_context
        bind_observability_context(
            transaction_id=trans_id,
            event_id=event_payload["event_id"],
            correlation_id=event_payload["correlation_id"],
            tenant_id=tenant_id,
        )

        try:
            self._ensure_ready()
        except SQLAlchemyError:
            logger.exception("EventStore failed to initialize DB engine")
            return ProcessResult.ERROR

        try:
            with self.Session() as session:
                if not _organization_source_exists(
                    session,
                    tenant_id=tenant_id,
                    organization_id=organization_id,
                    provider=provider,
                    account_id=account_id,
                ):
                    logger.error(
                        "Transaction ingestion rejected inactive organization or unassociated source "
                        "for tenant_id=%s organization_id=%s provider=%s",
                        tenant_id,
                        organization_id,
                        provider,
                    )
                    return ProcessResult.ERROR

                replay_result = self._classify_existing_replay(
                    session, payload, tenant_id=tenant_id, provider=provider,
                    organization_id=organization_id,
                    account_id=account_id, trans_id=trans_id,
                )
                if replay_result is not None:
                    return replay_result

                existing_identity = session.query(IdempotencyRecord).filter(
                    IdempotencyRecord.tenant_id == tenant_id,
                    IdempotencyRecord.organization_id == organization_id,
                    IdempotencyRecord.provider == provider,
                    IdempotencyRecord.provider_account_id == account_id,
                    IdempotencyRecord.idempotency_key == idempotency_key,
                ).one_or_none()
                if existing_identity is not None:
                    # SQLite may let a session observe two successive SELECTs
                    # against different committed snapshots. Recheck the
                    # transaction after ending that read transaction before
                    # treating the idempotency ledger as corrupt.
                    session.rollback()
                    replay_result = self._classify_existing_replay(
                        session,
                        payload,
                        tenant_id=tenant_id,
                        organization_id=organization_id,
                        provider=provider,
                        account_id=account_id,
                        trans_id=trans_id,
                    )
                    if replay_result is not None:
                        return replay_result
                    logger.error(
                        "Idempotency record exists without matching transaction row for tenant_id=%s trans_id=%s",
                        tenant_id, trans_id,
                    )
                    return ProcessResult.ERROR

                if provenance_required:
                    try:
                        from provenance import DataProvenance, ProvenanceError

                        original_payload = payload.get("raw_payload")
                        provenance_payload = (
                            dict(original_payload) if isinstance(original_payload, dict) else dict(payload)
                        )
                        if isinstance(original_payload, dict) and "tenant_id" in original_payload:
                            provenance_payload["TenantID"] = original_payload["tenant_id"]
                        provenance_payload["tenant_id"] = tenant_id
                        provenance_payload["provider"] = provider
                        provenance_payload["schema_version"] = str(
                            payload.get("schema_version") or os.getenv("DATA_SCHEMA_VERSION", "1.0")
                        )
                        provenance_payload["event_id"] = event_identity
                        decision = DataProvenance().process(
                            provenance_payload,
                            session,
                            quarantine_on_failure=True,
                            trusted_tenant_id=tenant_id,
                            trusted_organization_id=organization_id,
                        )
                        if decision.get("decision") != "accepted":
                            session.commit()
                            logger.warning(
                                "Inbound transaction quarantined by provenance gate",
                                extra={
                                    "tenant_id": tenant_id,
                                    "trans_id": trans_id,
                                    "dq_status": (decision.get("quality") or {}).get("status"),
                                },
                            )
                            return ProcessResult.QUARANTINED
                    except ProvenanceError:
                        session.rollback()
                        logger.exception(
                            "Provenance rejected untrusted tenant evidence for trans_id=%s",
                            trans_id,
                        )
                        return ProcessResult.ERROR
                    except Exception:
                        session.rollback()
                        logger.exception(
                            "Provenance gate failed; transaction was not accepted for trans_id=%s",
                            trans_id,
                        )
                        return ProcessResult.ERROR

                pt_record = ProcessedTransaction(
                    id=f"pt_{uuid.uuid4().hex[:12]}",
                    daraja_trans_id=trans_id,
                    tenant_id=tenant_id,
                    provider_account_id=account_id,
                    status="received",
                    source_ip=source_ip,
                    signature_verified=signature_verified,
                    webhook_attempt_number=int(payload.get("retry_count", 1)),
                    received_at=datetime.now(timezone.utc),
                )
                session.add(pt_record)

                original_payload = payload.get("raw_payload")
                source_shortcode = (
                    original_payload.get("BusinessShortCode")
                    or original_payload.get("business_short_code")
                    if isinstance(original_payload, dict)
                    else None
                )
                t_record = Transaction(
                    trans_id=trans_id,
                    tenant_id=tenant_id,
                    organization_id=organization_id,
                    provider_account_id=account_id,
                    provider=provider,
                    idempotency_key=idempotency_key,
                    external_reference=str(payload.get("BillRefNumber") or payload.get("external_reference") or "").strip() or None,
                    provider_transaction_id=trans_id,
                    trans_amount=amount,
                    currency=currency,
                    msisdn=tokenize_identifier(payload.get("MSISDN", "")),
                    business_short_code=str(
                        source_shortcode
                        or payload.get("BusinessShortCode")
                        or account_id
                    ),
                    trans_time=str(payload.get("TransTime", "")),
                    raw_payload=protect_payload(payload),
                    lifecycle_stage="STORED",
                    created_at=datetime.now(timezone.utc),
                )
                session.add(t_record)
                session.flush()
                session.add(TransactionEvent(
                    id=f"te_{event_identity[:24]}",
                    tenant_id=tenant_id,
                    transaction_id=t_record.id,
                    trans_id=trans_id,
                    event_key=f"{event_identity}:received",
                    event_type="transaction.received",
                    to_state="RECEIVED",
                    actor="event_store",
                    payload_hash=_payload_hash(payload),
                    correlation_id=str(payload.get("correlation_id") or "") or None,
                    details={"provider_account_id": account_id},
                    created_at=datetime.now(timezone.utc),
                ))
                # Provider corrections/reversals are recorded as their own
                # immutable transaction plus an explicit link event. The
                # original transaction row is never edited in place.
                original_reference = str(
                    payload.get("OriginalTransID")
                    or payload.get("OriginalTransactionID")
                    or payload.get("original_transaction_id")
                    or ""
                ).strip()
                if original_reference:
                    correction_key = f"{event_identity}:correction:{original_reference}"
                    session.add(TransactionEvent(
                        id=f"te_{hashlib.sha256(correction_key.encode('utf-8')).hexdigest()[:24]}",
                        tenant_id=tenant_id,
                        transaction_id=t_record.id,
                        trans_id=trans_id,
                        event_key=correction_key,
                        event_type="transaction.correction_recorded",
                        from_state=None,
                        to_state="RECORDED",
                        actor="event_store",
                        reason="Provider supplied a correction or reversal reference",
                        payload_hash=_payload_hash(payload),
                        correlation_id=str(payload.get("correlation_id") or "") or None,
                        details={
                            "original_provider_transaction_id": original_reference,
                            "correction_provider_transaction_id": trans_id,
                            "correction_transaction_id": t_record.id,
                            "original_record_mutated": False,
                        },
                        created_at=datetime.now(timezone.utc),
                    ))
                record_transformation_stage(
                    session,
                    tenant_id=tenant_id,
                    transaction_id=t_record.id,
                    event_id=event_payload["event_id"],
                    source_event_id=str(event_payload.get("source_event_id") or ""),
                    stage="RAW",
                    payload=payload.get("raw_payload") if isinstance(payload.get("raw_payload"), dict) else payload,
                )
                record_lineage(
                    session,
                    tenant_id=tenant_id,
                    transaction_id=trans_id,
                    event_id=event_payload["event_id"],
                    stage="RAW",
                    source=str(payload.get("source") or payload.get("provider") or "unknown"),
                    source_event_id=str(payload.get("source_event_id") or trans_id),
                    pipeline_version=os.getenv("PESAGUARD_PIPELINE_VERSION", "1"),
                    transformation_version="raw-1",
                    job_id=str(payload.get("job_id") or "") or None,
                    correlation_id=str(event_payload.get("correlation_id") or "") or None,
                )

                session.add(TransactionOutbox(
                    id=f"outbox_{uuid.uuid4().hex[:12]}",
                    tenant_id=tenant_id,
                    event_key=event_identity,
                    topic=os.getenv("KAFKA_TOPIC_TRANSACTIONS", "pesaguard.transactions.raw"),
                    payload=protect_payload(event_payload),
                    status="pending",
                    available_at=datetime.now(timezone.utc),
                    created_at=datetime.now(timezone.utc),
                ))
                session.add(IdempotencyRecord(
                    id=f"idem_{uuid.uuid4().hex[:12]}",
                    tenant_id=tenant_id,
                    organization_id=organization_id,
                    provider=provider,
                    provider_account_id=account_id,
                    idempotency_key=idempotency_key,
                    external_reference=str(payload.get("BillRefNumber") or payload.get("external_reference") or "").strip() or None,
                    provider_transaction_id=trans_id,
                    request_hash=_payload_hash(payload),
                ))
                session.add(AuditEvent(
                    id=f"audit_{uuid.uuid4().hex[:12]}",
                    tenant_id=tenant_id,
                    event_key=f"{event_identity}:accepted",
                    event_type="transaction.accepted",
                    aggregate_type="transaction",
                    aggregate_id=t_record.id,
                    actor="event_store",
                    payload_hash=_payload_hash(payload),
                    details={"provider": provider, "provider_transaction_id": trans_id},
                ))

                from observability import trace_span
                with trace_span("db.transaction.persist", transaction_id=trans_id, tenant_id=tenant_id):
                    session.commit()
                from metrics import record_business_metric
                record_business_metric("transactions_received")
                return ProcessResult.STORED

        except IntegrityError:
            # A concurrent writer may have committed this provider identity
            # after the initial lookup; compare its canonical facts after rollback.
            try:
                self._ensure_ready()
                with self.Session() as replay_session:
                    replay_result = self._classify_existing_replay(
                        replay_session, payload, tenant_id=tenant_id, provider=provider,
                        organization_id=organization_id,
                        account_id=account_id, trans_id=trans_id,
                    )
                    if replay_result is not None:
                        return replay_result
            except SQLAlchemyError:
                logger.exception("Could not classify concurrent transaction replay for trans_id=%s", trans_id)
                return ProcessResult.ERROR
            if self.already_processed(trans_id, tenant_id=tenant_id, provider_account=account_id):
                logger.info(
                    "Duplicate webhook callback ignored for trans_id=%s idempotency_key=%s",
                    trans_id,
                    idempotency_key,
                )
                return ProcessResult.DUPLICATE
            logger.exception(
                "mark_processed() hit a non-duplicate integrity constraint for trans_id=%s idempotency_key=%s",
                trans_id,
                idempotency_key,
            )
            return ProcessResult.ERROR

        except SQLAlchemyError:
            logger.exception(
                "mark_processed() failed for trans_id=%s idempotency_key=%s due to a DB error, not a "
                "duplicate â€” this transaction was NOT stored and needs retry/investigation.",
                trans_id,
                idempotency_key,
            )
            return ProcessResult.ERROR

    def mark_processed_in_session(
        self,
        session: Session,
        payload: Dict[str, Any],
        tenant_id: Optional[str] = None,
        source_ip: Optional[str] = None,
        signature_verified: bool = False,
        organization_id: Optional[str] = None,
    ) -> ProcessResult:
        
        trans_id = str(payload.get("TransID", "")).strip()
        tenant_id = str(tenant_id or "").strip()
        organization_id = str(organization_id or "").strip()
        if not tenant_id:
            logger.error("mark_processed_in_session() rejected missing tenant for trans_id=%s", trans_id)
            return ProcessResult.ERROR
        if not organization_id:
            logger.error("mark_processed_in_session() rejected missing organization for trans_id=%s", trans_id)
            return ProcessResult.ERROR
        account_id = provider_account_id(payload)
        idempotency_key = derive_idempotency_key(payload)
        try:
            currency = _resolve_currency(payload)
            amount = _money(payload.get("TransAmount", 0))
            raw_provider = str(payload.get("provider") or "").strip()
            provider = _provider(raw_provider) if raw_provider else "mpesa"
            payload = _normalize_transaction_payload(payload, amount=amount, currency=currency)
        except ValueError as exc:
            logger.error("mark_processed_in_session() rejected trans_id=%s: %s", trans_id, exc)
            return ProcessResult.ERROR
        if not trans_id or not provider or provider == "unknown" or not account_id:
            logger.error("mark_processed_in_session() called with missing TransID in payload")
            return ProcessResult.ERROR
        event_identity = _scoped_event_identity(
            tenant_id=tenant_id,
            organization_id=organization_id,
            provider=provider,
            account_id=account_id,
            idempotency_key=idempotency_key,
        )
        if not _organization_source_exists(
            session,
            tenant_id=tenant_id,
            organization_id=organization_id,
            provider=provider,
            account_id=account_id,
        ):
            logger.error(
                "mark_processed_in_session() rejected inactive organization or unassociated source "
                "for tenant_id=%s organization_id=%s provider=%s",
                tenant_id,
                organization_id,
                provider,
            )
            return ProcessResult.ERROR
        from logging_utils import get_observability_context
        from observability import extract_trace_context

        event_context = get_observability_context()
        candidate_traceparent = str(event_context.get("traceparent") or "").strip()
        event_metadata = {"organization_id": organization_id}
        if extract_trace_context({"traceparent": candidate_traceparent}):
            event_metadata["traceparent"] = candidate_traceparent
        event_correlation_id = str(
            payload.get("correlation_id")
            or event_context.get("correlation_id")
            or idempotency_key
        )
        event_payload = build_event(
            "transaction.received",
            tenant_id,
            trans_id,
            payload,
            event_id=event_identity,
            correlation_id=event_correlation_id,
            metadata=event_metadata,
        ).to_dict()
        event_payload["TransID"] = trans_id

        replay_result = self._classify_existing_replay(
            session, payload, tenant_id=tenant_id, provider=provider,
            organization_id=organization_id,
            account_id=account_id, trans_id=trans_id, commit=False,
        )
        if replay_result is not None:
            return replay_result

        existing = session.query(ProcessedTransaction).filter(
            ProcessedTransaction.daraja_trans_id == trans_id,
            ProcessedTransaction.tenant_id == tenant_id,
            ProcessedTransaction.provider_account_id == account_id,
        ).first()
        if existing is not None:
            # If the scoped transaction row was not found by replay classification,
            # a processed marker without its transaction is inconsistent state.
            logger.error(
                "Processed marker exists without a matching transaction row for tenant_id=%s trans_id=%s",
                tenant_id, trans_id,
            )
            return ProcessResult.ERROR

        try:
            # Create a savepoint to catch duplicate constraints without breaking the parent transaction
            savepoint = session.begin_nested()

            pt_record = ProcessedTransaction(
                id=f"pt_{uuid.uuid4().hex[:12]}",
                daraja_trans_id=trans_id,
                tenant_id=tenant_id,
                provider_account_id=account_id,
                status="received",
                source_ip=source_ip,
                signature_verified=signature_verified,
                webhook_attempt_number=int(payload.get("retry_count", 1)),
                received_at=datetime.now(timezone.utc),
            )
            session.add(pt_record)

            t_record = Transaction(
                trans_id=trans_id,
                tenant_id=tenant_id,
                organization_id=organization_id,
                provider_account_id=account_id,
                provider=provider,
                idempotency_key=idempotency_key,
                external_reference=str(payload.get("BillRefNumber") or payload.get("external_reference") or "").strip() or None,
                provider_transaction_id=trans_id,
                trans_amount=amount,
                currency=currency,
                msisdn=tokenize_identifier(payload.get("MSISDN", "")),
                business_short_code=str(payload.get("BusinessShortCode", "")),
                trans_time=str(payload.get("TransTime", "")),
                raw_payload=protect_payload(payload),
                lifecycle_stage="STORED",
                created_at=datetime.now(timezone.utc),
            )
            session.add(t_record)
            session.flush()
            session.add(TransactionEvent(
                id=f"te_{event_identity[:24]}",
                tenant_id=tenant_id,
                transaction_id=t_record.id,
                trans_id=trans_id,
                event_key=f"{event_identity}:received",
                event_type="transaction.received",
                to_state="RECEIVED",
                actor="event_store",
                payload_hash=_payload_hash(payload),
                correlation_id=str(payload.get("correlation_id") or "") or None,
                details={"provider_account_id": account_id},
                created_at=datetime.now(timezone.utc),
            ))

            session.add(TransactionOutbox(
                id=f"outbox_{uuid.uuid4().hex[:12]}",
                tenant_id=tenant_id,
                event_key=event_identity,
                topic=os.getenv("KAFKA_TOPIC_TRANSACTIONS", "pesaguard.transactions.raw"),
                payload=protect_payload(event_payload),
                status="pending",
                available_at=datetime.now(timezone.utc),
                created_at=datetime.now(timezone.utc),
            ))
            session.add(IdempotencyRecord(
                id=f"idem_{uuid.uuid4().hex[:12]}",
                tenant_id=tenant_id,
                organization_id=organization_id,
                provider=provider,
                provider_account_id=account_id,
                idempotency_key=idempotency_key,
                external_reference=str(payload.get("BillRefNumber") or payload.get("external_reference") or "").strip() or None,
                provider_transaction_id=trans_id,
                request_hash=_payload_hash(payload),
            ))
            session.add(AuditEvent(
                id=f"audit_{uuid.uuid4().hex[:12]}",
                tenant_id=tenant_id,
                event_key=f"{event_identity}:accepted",
                event_type="transaction.accepted",
                aggregate_type="transaction",
                aggregate_id=t_record.id,
                actor="event_store",
                payload_hash=_payload_hash(payload),
                details={"provider": provider, "provider_transaction_id": trans_id},
            ))

            session.flush()
            return ProcessResult.STORED

        except IntegrityError:
            savepoint.rollback()
            existing = session.query(ProcessedTransaction).filter(
                ProcessedTransaction.daraja_trans_id == trans_id,
                ProcessedTransaction.tenant_id == tenant_id,
                ProcessedTransaction.provider_account_id == account_id,
            ).first()
            if existing is not None:
                logger.info(
                    "Duplicate trans_id=%s idempotency_key=%s caught at flush time (race window closed by unique constraint)",
                    trans_id,
                    idempotency_key,
                )
                return ProcessResult.DUPLICATE
            logger.exception(
                "mark_processed_in_session() hit a non-duplicate integrity constraint for trans_id=%s idempotency_key=%s",
                trans_id,
                idempotency_key,
            )
            return ProcessResult.ERROR
        except SQLAlchemyError:
            savepoint.rollback()
            logger.exception(
                "mark_processed_in_session() encountered database error for trans_id=%s idempotency_key=%s",
                trans_id,
                idempotency_key,
            )
            return ProcessResult.ERROR

    def update_processing_status(
        self,
        trans_id: str,
        status: str,
        tenant_id: Optional[str] = None,
        provider_account: Optional[str] = None,
        error_reason: Optional[str] = None,
        processing_time_ms: Optional[int] = None,
    ) -> None:
        """Update the processing status of a webhook callback."""
        if not trans_id:
            return

        try:
            self._ensure_ready()
            with self.Session() as session:
                pt_record = session.query(ProcessedTransaction).filter(
                    ProcessedTransaction.daraja_trans_id == str(trans_id),
                    ProcessedTransaction.tenant_id == (tenant_id or "default"),
                    ProcessedTransaction.provider_account_id == (provider_account or "legacy-default"),
                ).first()
                if pt_record:
                    pt_record.status = status
                    if error_reason:
                        pt_record.error_reason = error_reason
                    if processing_time_ms is not None:
                        pt_record.processing_time_ms = processing_time_ms
                    session.commit()
                else:
                    logger.warning("update_processing_status() found no ProcessedTransaction for trans_id=%s", trans_id)
        except SQLAlchemyError:
            logger.exception("update_processing_status() failed for trans_id=%s", trans_id)

    def transition_transaction(
        self,
        trans_id: str,
        target: str,
        tenant_id: str,
        expected_version: int,
        actor: str = "system",
        reason: Optional[str] = None,
    ) -> bool:
        """Advance a transaction only when its state and version are current."""
        self._ensure_ready()
        with self.Session() as session:
            row = session.query(Transaction).filter(
                Transaction.trans_id == str(trans_id),
                Transaction.tenant_id == tenant_id,
                Transaction.version == expected_version,
            ).one_or_none()
            if row is None:
                return False
            try:
                new_state = transition_transaction(row.status, target)
            except ValueError:
                return False
            old_state = row.status
            row.status = new_state
            row.version += 1
            session.add(TransactionEvent(
                id=f"te_{uuid.uuid4().hex[:12]}",
                tenant_id=tenant_id,
                transaction_id=row.id,
                trans_id=str(trans_id),
                event_key=f"{row.id}:state:{row.version}",
                event_type="transaction.state_changed",
                from_state=old_state,
                to_state=new_state,
                actor=actor,
                reason=reason,
                details={"version": row.version},
            ))
            try:
                session.commit()
            except SQLAlchemyError:
                session.rollback()
                return False
            return True

    def mark_transaction_archived(self, transaction_id: str, tenant_id: str, object_key: str) -> bool:
        """Mark a transaction archived only after its immutable archive is written."""
        self._ensure_ready()
        with self.Session() as session:
            row = session.query(Transaction).filter(
                Transaction.id == transaction_id,
                Transaction.tenant_id == tenant_id,
            ).one_or_none()
            if row is None:
                return False
            try:
                transition_data_lifecycle(row.lifecycle_stage, "ARCHIVED")
            except ValueError:
                session.rollback()
                return False
            row.lifecycle_stage = "ARCHIVED"
            row.archive_object_key = object_key
            row.archived_at = datetime.now(timezone.utc)
            session.commit()
            return True

    def write_dead_letter(
        self,
        payload: Optional[Dict[str, Any]],
        reason: str,
        error_detail: Optional[str] = None,
        tenant_id: Optional[str] = None,
    ) -> None:
        """Persist a malformed or rejected webhook payload for later inspection and replay."""
        try:
            from models import DeadLetter

            self._ensure_ready()
            with self.Session() as session:
                scoped_tenant = tenant_id or "default"
                account_id = provider_account_id(payload or {})
                trans_id = str((payload or {}).get("TransID") or (payload or {}).get("trans_id") or "unknown")
                event_key = hashlib.sha256(f"{scoped_tenant}:{account_id}:{trans_id}:{reason}".encode("utf-8")).hexdigest()
                dl = DeadLetter(
                    id=f"dl_{event_key[:24]}",
                    tenant_id=scoped_tenant,
                    reason=reason,
                    payload=protect_payload(payload or {}),
                    error_detail=str(error_detail) if error_detail else None,
                    attempts=0,
                    processed=False,
                    processed_at=None,
                    replay_status="idle",
                    provider_account_id=account_id,
                    event_key=event_key,
                    created_at=datetime.now(timezone.utc),
                )
                session.add(dl)
                session.commit()
                logger.info("Recorded dead-letter entry id=%s reason=%s", dl.id, reason)
        except SQLAlchemyError:
            logger.exception(
                "write_dead_letter() failed for reason=%s â€” payload could not be persisted.",
                reason,
            )

    def claim_outbox_batch(self, limit: int = 100, lease_seconds: int = 60):
        """Claim a bounded batch of pending outbox rows for one worker lease."""
        self._ensure_ready()
        now = datetime.now(timezone.utc)
        lease_until = now + timedelta(seconds=lease_seconds)
        with self.Session() as session:
            rows = (
                session.query(TransactionOutbox)
                .filter(
                    or_(
                        and_(
                            TransactionOutbox.status.in_(["pending", "failed"]),
                            TransactionOutbox.available_at <= now,
                            or_(
                                TransactionOutbox.locked_until.is_(None),
                                TransactionOutbox.locked_until < now,
                            ),
                        ),
                        and_(
                            TransactionOutbox.status == "processing",
                            or_(
                                TransactionOutbox.locked_until.is_(None),
                                TransactionOutbox.locked_until < now,
                            ),
                        ),
                    )
                )
                .order_by(TransactionOutbox.created_at.asc())
                .with_for_update(skip_locked=True)
                .limit(max(1, min(limit, 1000)))
                .all()
            )
            for row in rows:
                row.status = "processing"
                row.attempts += 1
                row.locked_until = lease_until
            session.commit()
            return [
                {
                    "id": row.id,
                    "tenant_id": row.tenant_id,
                    "topic": row.topic,
                    "payload": row.payload,
                    "attempts": row.attempts,
                }
                for row in rows
            ]

    def mark_outbox_published(self, outbox_id: str) -> None:
        """Mark a successfully published outbox row."""
        self._ensure_ready()
        with self.Session() as session:
            row = session.get(TransactionOutbox, outbox_id)
            if row is None:
                return
            row.status = "published"
            row.published_at = datetime.now(timezone.utc)
            row.locked_until = None
            session.commit()

    def mark_outbox_failed(self, outbox_id: str, error: str, retry_seconds: int = 30) -> None:
        """Release a failed outbox row with bounded retry backoff."""
        self._ensure_ready()
        with self.Session() as session:
            row = session.get(TransactionOutbox, outbox_id)
            if row is None:
                return
            row.status = "failed"
            row.last_error = str(error)[:1000]
            row.available_at = datetime.now(timezone.utc) + timedelta(seconds=min(max(retry_seconds, 1), 3600))
            row.locked_until = None
            session.commit()

    def mark_outbox_dead_lettered(self, outbox_id: str, error: str) -> None:
        """Atomically stop retrying an exhausted outbox row and record it for replay."""
        from models import DeadLetter

        self._ensure_ready()
        with self.Session() as session:
            row = session.get(TransactionOutbox, outbox_id)
            if row is None or row.status == "dead_lettered":
                return

            dead_letter_id = f"dl_outbox_{outbox_id}"
            dead_letter = session.get(DeadLetter, dead_letter_id)
            if dead_letter is None:
                dead_letter = DeadLetter(
                    id=dead_letter_id,
                    tenant_id=row.tenant_id,
                    reason="transaction_outbox_publish_exhausted",
                    payload=row.payload,
                    error_detail=str(error)[:2000],
                    attempts=row.attempts,
                    processed=False,
                    replay_status="idle",
                    event_key=row.event_key,
                    created_at=datetime.now(timezone.utc),
                )
                session.add(dead_letter)

            row.status = "dead_lettered"
            row.last_error = str(error)[:1000]
            row.locked_until = None
            session.commit()

    def claim_reconciliation_outbox_batch(self, limit: int = 100, lease_seconds: int = 60):
        """Claim due reconciliation publications with an expiring lease."""
        self._ensure_ready()
        now = datetime.now(timezone.utc)
        lease_until = now + timedelta(seconds=lease_seconds)
        with self.Session() as session:
            rows = (
                session.query(ReconciliationOutbox)
                .filter(
                    ReconciliationOutbox.status.in_(["pending", "failed"]),
                    ReconciliationOutbox.available_at <= now,
                    or_(ReconciliationOutbox.locked_until.is_(None), ReconciliationOutbox.locked_until < now),
                )
                .order_by(ReconciliationOutbox.created_at.asc())
                .with_for_update(skip_locked=True)
                .limit(max(1, min(limit, 1000)))
                .all()
            )
            for row in rows:
                row.status = "processing"
                row.attempts += 1
                row.locked_until = lease_until
            session.commit()
            return [
                {"id": row.id, "tenant_id": row.tenant_id, "event_key": row.event_key,
                 "topic": row.topic, "payload": row.payload, "attempts": row.attempts}
                for row in rows
            ]

    def mark_reconciliation_outbox_published(self, outbox_id: str) -> None:
        """Mark a successfully published reconciliation row."""
        self._ensure_ready()
        with self.Session() as session:
            row = session.get(ReconciliationOutbox, outbox_id)
            if row is None:
                return
            row.status = "published"
            row.published_at = datetime.now(timezone.utc)
            row.locked_until = None
            session.commit()

    def mark_reconciliation_outbox_failed(self, outbox_id: str, error: str, retry_seconds: int = 30) -> None:
        """Release a failed reconciliation row for a later retry."""
        self._ensure_ready()
        with self.Session() as session:
            row = session.get(ReconciliationOutbox, outbox_id)
            if row is None:
                return
            row.status = "failed"
            row.last_error = str(error)[:1000]
            row.available_at = datetime.now(timezone.utc) + timedelta(seconds=min(max(retry_seconds, 1), 3600))
            row.locked_until = None
            session.commit()


# Default singleton instance
event_store = EventStore()
