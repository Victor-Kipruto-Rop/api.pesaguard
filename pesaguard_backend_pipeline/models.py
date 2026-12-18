"""
SQLAlchemy ORM Data Models for PesaGuard's Postgres Store.

Defines schemas for Daraja transactions, idempotency tracking, discrepancy logging,
webhooks, escalation rules, on-call schedules, email audits, and dead-letter queues.
"""

from __future__ import annotations

from datetime import datetime, timezone
import uuid
from typing import Any, Dict, List, Optional

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Column,
    Date,
    DateTime,
    Float,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    JSON,
    Numeric,
    String,
    Text,
    and_,
    event,
    inspect,
    or_,
    select,
    text,
    UniqueConstraint,
)
from pesaguard.infrastructure.database.base import Base


def _transaction_id_default(context):
    trans_id = str(context.get_current_parameters().get("trans_id") or "").strip()
    return trans_id


def _transaction_key_default(context):
    trans_id = _transaction_id_default(context)
    return f"transid:{trans_id.upper()}"


class Transaction(Base):
    """Raw M-Pesa transaction events received from Daraja webhooks."""

    __tablename__ = "transactions"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "organization_id",
            "provider",
            "provider_account_id",
            "provider_transaction_id",
            name="uq_transaction_org_source_reference",
        ),
        ForeignKeyConstraint(
            ["organization_id", "tenant_id"],
            ["organizations.id", "organizations.tenant_id"],
            name="fk_transactions_organization_tenant",
        ),
        Index(
            "ix_transaction_scope_trans_id",
            "tenant_id",
            "organization_id",
            "provider_account_id",
            "trans_id",
        ),
        Index("ix_transaction_trans_id", "trans_id"),
        Index("ix_transaction_created_at", "created_at"),
        Index("ix_transaction_msisdn", "msisdn"),
        UniqueConstraint("tenant_id", "id", name="uq_transaction_tenant_id"),
        UniqueConstraint(
            "tenant_id",
            "organization_id",
            "id",
            name="uq_transaction_org_tenant_id",
        ),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_transactions_tenant_id_nonempty"),
        CheckConstraint("organization_id IS NOT NULL AND organization_id <> ''", name="ck_transactions_organization_id_nonempty"),
        CheckConstraint("provider_account_id IS NOT NULL AND provider_account_id <> ''", name="ck_transactions_provider_account_nonempty"),
        CheckConstraint("trans_amount > 0", name="ck_transactions_trans_amount_positive"),
        CheckConstraint("length(currency) = 3 AND currency = upper(currency)", name="ck_transactions_currency_iso"),
        CheckConstraint("status IN ('RECEIVED', 'VALIDATED', 'PROCESSING', 'RECONCILING', 'RECONCILED', 'FAILED', 'REJECTED')", name="ck_transactions_status"),
        CheckConstraint("lifecycle_stage IN ('CREATED', 'INGESTED', 'VALIDATED', 'PROCESSED', 'STORED', 'CONSUMED', 'ARCHIVED', 'DELETED', 'QUARANTINED')", name="ck_transactions_lifecycle_stage"),
        CheckConstraint("version >= 1", name="ck_transactions_version_positive"),
    )

    id = Column(String, primary_key=True, default=lambda: f"txn_{uuid.uuid4().hex}")
    trans_id = Column(String, nullable=False)
    tenant_id = Column(String, nullable=False)
    organization_id = Column(String(128), nullable=False)
    provider_account_id = Column(String, nullable=False)
    provider = Column(String(64), nullable=False, default="mpesa", server_default="mpesa")
    idempotency_key = Column(String(255), nullable=False, default=_transaction_key_default)
    external_reference = Column(String(255), nullable=True)
    provider_transaction_id = Column(String(255), nullable=False, default=_transaction_id_default)
    trans_amount = Column(Numeric(18, 2), nullable=False)
    currency = Column(String(3), nullable=False, default="KES", server_default="KES")
    msisdn = Column(String, nullable=False)
    business_short_code = Column(String, nullable=False)
    trans_time = Column(String, nullable=False)  # Raw string timestamp format from Daraja
    raw_payload = Column(JSON, nullable=False)
    status = Column(String(32), nullable=False, default="RECEIVED", server_default="RECEIVED")
    lifecycle_stage = Column(String(16), nullable=False, default="STORED", server_default="STORED")
    archived_at = Column(DateTime(timezone=True), nullable=True)
    archive_object_key = Column(String(1024), nullable=True)
    version = Column(Integer, nullable=False, default=1, server_default="1")
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)

    __mapper_args__ = {"version_id_col": version}


class DeveloperSettlementEvidence(Base):
    """Per-payment evidence imported by an authorized Core operator, never synthesized."""

    __tablename__ = "developer_settlement_evidence"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "organization_id", "transaction_id"],
            ["transactions.tenant_id", "transactions.organization_id", "transactions.id"],
            name="fk_dev_settlement_transaction_scope", ondelete="CASCADE",
        ),
        UniqueConstraint("tenant_id", "organization_id", "transaction_id",
                         name="uq_dev_settlement_transaction"),
        UniqueConstraint("tenant_id", "organization_id", "settlement_reference",
                         name="uq_dev_settlement_reference"),
        CheckConstraint("settlement_amount >= 0", name="ck_dev_settlement_nonnegative"),
        CheckConstraint("length(currency) = 3 AND currency = upper(currency)", name="ck_dev_settlement_iso"),
        Index("ix_dev_settlement_scope_at", "tenant_id", "organization_id", "settled_at", "id"),
    )

    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(128), nullable=False)
    organization_id = Column(String(128), nullable=False)
    transaction_id = Column(String(64), nullable=False)
    settlement_reference = Column(String(128), nullable=False)
    settlement_amount = Column(Numeric(18, 2), nullable=False)
    currency = Column(String(3), nullable=False)
    settled_at = Column(DateTime(timezone=True), nullable=False)
    source_sha256 = Column(String(64), nullable=False)
    authorized_by = Column(String(128), nullable=False)
    change_ref = Column(String(128), nullable=False)
    recorded_at = Column(DateTime(timezone=True), nullable=False)


class TransformationRecord(Base):
    """Append-only evidence for each immutable transaction data stage."""

    __tablename__ = "transformation_records"
    __table_args__ = (
        UniqueConstraint("tenant_id", "event_id", "stage", name="uq_transformation_stage_event"),
        Index("ix_transformation_tenant_transaction", "tenant_id", "transaction_id", "created_at"),
        Index("ix_transformation_tenant_stage", "tenant_id", "stage", "created_at"),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_transformation_tenant_nonempty"),
        CheckConstraint("stage IN ('RAW', 'VALIDATED', 'NORMALIZED', 'ENRICHED', 'PROCESSED')", name="ck_transformation_stage"),
    )

    id = Column(String, primary_key=True, default=lambda: f"stage_{uuid.uuid4().hex}")
    tenant_id = Column(String, nullable=False)
    transaction_id = Column(String, nullable=False)
    event_id = Column(String, nullable=False)
    source_event_id = Column(String, nullable=True)
    stage = Column(String(16), nullable=False)
    payload = Column(JSON, nullable=False)
    payload_hash = Column(String(64), nullable=False)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)


class MerchantMetric(Base):
    """Persisted derived merchant metrics for dashboard and reporting reads."""

    __tablename__ = "merchant_metrics"
    __table_args__ = (
        UniqueConstraint("tenant_id", "merchant_id", "granularity", "bucket_start", name="uq_merchant_metric_bucket"),
        Index("ix_merchant_metrics_tenant_bucket", "tenant_id", "granularity", "bucket_start"),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_merchant_metrics_tenant_nonempty"),
        CheckConstraint("granularity IN ('hour', 'day', 'week')", name="ck_merchant_metrics_granularity"),
        CheckConstraint("transaction_count >= 0", name="ck_merchant_metrics_count_nonnegative"),
        CheckConstraint("failed_transactions >= 0", name="ck_merchant_metrics_failed_nonnegative"),
        CheckConstraint("reconciled_transactions >= 0", name="ck_merchant_metrics_reconciled_nonnegative"),
        CheckConstraint("anomaly_count >= 0", name="ck_merchant_metrics_anomaly_nonnegative"),
    )

    id = Column(String, primary_key=True, default=lambda: f"metric_{uuid.uuid4().hex}")
    tenant_id = Column(String, nullable=False)
    merchant_id = Column(String, nullable=False)
    granularity = Column(String(8), nullable=False)
    bucket_start = Column(DateTime(timezone=True), nullable=False)
    transaction_count = Column(Integer, nullable=False, default=0, server_default="0")
    total_volume = Column(Numeric(20, 2), nullable=False, default=0, server_default="0")
    average_transaction = Column(Numeric(20, 2), nullable=False, default=0, server_default="0")
    failed_transactions = Column(Integer, nullable=False, default=0, server_default="0")
    reconciled_transactions = Column(Integer, nullable=False, default=0, server_default="0")
    anomaly_count = Column(Integer, nullable=False, default=0, server_default="0")
    updated_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)


class DeletionRequest(Base):
    """Durable approval and execution state for controlled data deletion."""

    __tablename__ = "deletion_requests"
    __table_args__ = (
        Index("ix_deletion_requests_tenant_status", "tenant_id", "status", "created_at"),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_deletion_request_tenant_nonempty"),
        CheckConstraint("status IN ('pending', 'approved', 'anonymized', 'deleted', 'rejected', 'failed')", name="ck_deletion_request_status"),
    )

    id = Column(String, primary_key=True, default=lambda: f"del_{uuid.uuid4().hex}")
    tenant_id = Column(String, nullable=False)
    transaction_id = Column(String, nullable=False)
    requested_by = Column(String, nullable=False)
    reason = Column(Text, nullable=False)
    status = Column(String(16), nullable=False, default="pending", server_default="pending")
    decision = Column(String(32), nullable=True)
    dependency_report = Column(JSON, nullable=False, default=dict, server_default="{}")
    authorization_reference = Column(String(255), nullable=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    completed_at = Column(DateTime(timezone=True), nullable=True)


class LineageRecord(Base):
    """Append-only record connecting a served result to its source event."""

    __tablename__ = "lineage_records"
    __table_args__ = (
        UniqueConstraint("tenant_id", "event_id", "stage", name="uq_lineage_event_stage"),
        Index("ix_lineage_tenant_transaction", "tenant_id", "transaction_id", "created_at"),
        Index("ix_lineage_tenant_source_event", "tenant_id", "source_event_id"),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_lineage_tenant_nonempty"),
    )

    id = Column(String, primary_key=True, default=lambda: f"lineage_{uuid.uuid4().hex}")
    tenant_id = Column(String, nullable=False)
    transaction_id = Column(String, nullable=False)
    event_id = Column(String, nullable=False)
    stage = Column(String(32), nullable=False)
    source = Column(String(64), nullable=False)
    source_event_id = Column(String(255), nullable=True)
    upstream_event_id = Column(String(255), nullable=True)
    ingestion_time = Column(DateTime(timezone=True), nullable=False)
    pipeline_version = Column(String(64), nullable=False)
    transformation_version = Column(String(64), nullable=False)
    job_id = Column(String(255), nullable=True)
    correlation_id = Column(String(255), nullable=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)


class IdempotencyRecord(Base):
    """Durable request identity ledger shared by API and provider ingestion."""

    __tablename__ = "idempotency_records"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "organization_id",
            "provider",
            "provider_account_id",
            "idempotency_key",
            name="uq_idempotency_request",
        ),
        UniqueConstraint(
            "tenant_id",
            "organization_id",
            "provider",
            "provider_account_id",
            "provider_transaction_id",
            name="uq_idempotency_provider_reference",
        ),
        Index(
            "uq_idempotency_unscoped_request",
            "tenant_id",
            "provider",
            "idempotency_key",
            unique=True,
            sqlite_where=text(
                "organization_id IS NULL AND provider_account_id IS NULL"
            ),
            postgresql_where=text(
                "organization_id IS NULL AND provider_account_id IS NULL"
            ),
        ),
        Index(
            "uq_idempotency_unscoped_provider_reference",
            "tenant_id",
            "provider",
            "provider_transaction_id",
            unique=True,
            sqlite_where=text(
                "organization_id IS NULL AND provider_account_id IS NULL"
            ),
            postgresql_where=text(
                "organization_id IS NULL AND provider_account_id IS NULL"
            ),
        ),
        Index(
            "uq_idempotency_org_request",
            "tenant_id",
            "organization_id",
            "provider",
            "idempotency_key",
            unique=True,
            sqlite_where=text(
                "organization_id IS NOT NULL AND provider_account_id IS NULL"
            ),
            postgresql_where=text(
                "organization_id IS NOT NULL AND provider_account_id IS NULL"
            ),
        ),
        Index(
            "uq_idempotency_org_provider_reference",
            "tenant_id",
            "organization_id",
            "provider",
            "provider_transaction_id",
            unique=True,
            sqlite_where=text(
                "organization_id IS NOT NULL AND provider_account_id IS NULL"
            ),
            postgresql_where=text(
                "organization_id IS NOT NULL AND provider_account_id IS NULL"
            ),
        ),
        Index("ix_idempotency_tenant_key", "tenant_id", "idempotency_key"),
        ForeignKeyConstraint(
            ["organization_id", "tenant_id"],
            ["organizations.id", "organizations.tenant_id"],
            name="fk_idempotency_organization_tenant",
        ),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_idempotency_tenant_id_nonempty"),
        CheckConstraint(
            "(organization_id IS NULL AND provider_account_id IS NULL) OR "
            "(organization_id IS NOT NULL AND organization_id <> '' AND "
            "(provider_account_id IS NULL OR provider_account_id <> ''))",
            name="ck_idempotency_scope_valid",
        ),
    )

    id = Column(String, primary_key=True)
    tenant_id = Column(String, nullable=False)
    organization_id = Column(String(128), nullable=True)
    provider = Column(String(64), nullable=False)
    provider_account_id = Column(String, nullable=True)
    idempotency_key = Column(String(255), nullable=False)
    external_reference = Column(String(255), nullable=True)
    provider_transaction_id = Column(String(255), nullable=False)
    request_hash = Column(String(64), nullable=False)
    response = Column(JSON, nullable=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)


class AuditEvent(Base):
    """Append-only business audit event ledger."""

    __tablename__ = "audit_events"
    __table_args__ = (
        UniqueConstraint("tenant_id", "event_key", name="uq_audit_events_tenant_key"),
        Index("ix_audit_events_tenant_created", "tenant_id", "created_at"),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_audit_events_tenant_id_nonempty"),
    )

    id = Column(String, primary_key=True)
    tenant_id = Column(String, nullable=False)
    event_key = Column(String, nullable=False)
    event_type = Column(String, nullable=False)
    aggregate_type = Column(String, nullable=False)
    aggregate_id = Column(String, nullable=False)
    actor = Column(String, nullable=False)
    payload_hash = Column(String(64), nullable=False)
    details = Column(JSON, nullable=False, default=dict, server_default="{}")
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)


class ReconciliationMatch(Base):
    """Durable, queryable evidence for one reconciliation decision."""

    __tablename__ = "reconciliation_matches"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "reconciliation_run_id"],
            ["tenant_workflow_records.tenant_id", "tenant_workflow_records.id"],
            name="fk_reconciliation_match_run_tenant",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "transaction_record_id"],
            ["transactions.tenant_id", "transactions.id"],
            name="fk_reconciliation_match_transaction_tenant",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "reconciliation_run_id", "transaction_record_id"],
            ["reconciliation_batch_run_items.tenant_id", "reconciliation_batch_run_items.run_id",
             "reconciliation_batch_run_items.transaction_id"],
            name="fk_reconciliation_match_run_item",
            ondelete="RESTRICT",
        ),
        Index(
            "uq_reconciliation_matches_run_transaction",
            "tenant_id", "reconciliation_run_id", "transaction_id", unique=True,
            postgresql_where=text("reconciliation_run_id IS NOT NULL AND transaction_record_id IS NULL"),
            sqlite_where=text("reconciliation_run_id IS NOT NULL AND transaction_record_id IS NULL"),
        ),
        Index(
            "uq_reconciliation_matches_run_record",
            "tenant_id", "reconciliation_run_id", "transaction_record_id", unique=True,
            postgresql_where=text("reconciliation_run_id IS NOT NULL AND transaction_record_id IS NOT NULL"),
            sqlite_where=text("reconciliation_run_id IS NOT NULL AND transaction_record_id IS NOT NULL"),
        ),
        Index(
            "uq_reconciliation_matches_global_transaction",
            "tenant_id", "transaction_id", unique=True,
            postgresql_where=text("reconciliation_run_id IS NULL AND transaction_record_id IS NULL"),
            sqlite_where=text("reconciliation_run_id IS NULL AND transaction_record_id IS NULL"),
        ),
        Index(
            "uq_reconciliation_matches_global_record",
            "tenant_id", "transaction_record_id", unique=True,
            postgresql_where=text("reconciliation_run_id IS NULL AND transaction_record_id IS NOT NULL"),
            sqlite_where=text("reconciliation_run_id IS NULL AND transaction_record_id IS NOT NULL"),
        ),
        Index("ix_reconciliation_matches_tenant_status", "tenant_id", "status", "created_at"),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_reconciliation_matches_tenant_nonempty"),
        CheckConstraint("status IN ('MATCHED', 'UNMATCHED', 'PARTIAL', 'MISMATCH', 'DUPLICATE', 'PENDING', 'EXCEPTION', 'AMBIGUOUS')", name="ck_reconciliation_matches_status"),
        CheckConstraint("match_score >= 0 AND match_score <= 1", name="ck_reconciliation_matches_score"),
    )

    id = Column(String, primary_key=True)
    tenant_id = Column(String, nullable=False)
    reconciliation_run_id = Column(String(64), nullable=True)
    transaction_id = Column(String, nullable=False)
    transaction_record_id = Column(String, nullable=True)
    matched_record = Column(JSON, nullable=True)
    matching_rules = Column(JSON, nullable=False, default=list, server_default="[]")
    match_score = Column(Numeric(5, 4), nullable=False)
    match_timestamp = Column(DateTime(timezone=True), nullable=False)
    engine_version = Column(String(32), nullable=False)
    status = Column(String(32), nullable=False)
    processing_latency_ms = Column(Numeric(12, 3), nullable=False)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)


def reconciliation_match_source():
    """Join reconciliations to their stored source, with a safe legacy fallback."""
    other = Transaction.__table__.alias()
    ambiguous = select(other.c.id).where(
        other.c.tenant_id == Transaction.tenant_id,
        other.c.trans_id == Transaction.trans_id,
        other.c.id != Transaction.id,
    ).correlate(Transaction).exists()
    return and_(
        ReconciliationMatch.tenant_id == Transaction.tenant_id,
        or_(
            ReconciliationMatch.transaction_record_id == Transaction.id,
            and_(
                ReconciliationMatch.transaction_record_id.is_(None),
                ReconciliationMatch.transaction_id == Transaction.trans_id,
                ~ambiguous,
            ),
        ),
    )


class ReconciliationGroundTruth(Base):
    """Validated expected outcomes used to calculate certification metrics."""

    __tablename__ = "reconciliation_ground_truth"
    __table_args__ = (
        UniqueConstraint("tenant_id", "transaction_id", name="uq_reconciliation_ground_truth_transaction"),
        Index("ix_reconciliation_ground_truth_validation", "tenant_id", "validated_at"),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_reconciliation_ground_truth_tenant_nonempty"),
        CheckConstraint("expected_status IN ('MATCHED', 'UNMATCHED', 'PARTIAL', 'MISMATCH', 'DUPLICATE', 'PENDING', 'EXCEPTION', 'AMBIGUOUS')", name="ck_ground_truth_expected_status"),
        CheckConstraint("actual_status IS NULL OR actual_status IN ('MATCHED', 'UNMATCHED', 'PARTIAL', 'MISMATCH', 'DUPLICATE', 'PENDING', 'EXCEPTION', 'AMBIGUOUS')", name="ck_ground_truth_actual_status"),
    )

    id = Column(String, primary_key=True)
    tenant_id = Column(String, nullable=False)
    transaction_id = Column(String, nullable=False)
    expected_status = Column(String(32), nullable=False)
    actual_status = Column(String(32), nullable=True)
    source = Column(String(64), nullable=False, default="certification", server_default="certification")
    approved_by = Column(String(128), nullable=False)
    approval_reference = Column(String(255), nullable=False)
    approved_at = Column(DateTime(timezone=True), nullable=False)
    validated_by = Column(String(128), nullable=True)
    validated_at = Column(DateTime(timezone=True), nullable=True)
    notes = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)


class TransactionEvent(Base):
    """Append-only source and lifecycle history for a financial transaction."""

    __tablename__ = "transaction_events"
    __table_args__ = (
        UniqueConstraint("tenant_id", "event_key", name="uq_transaction_events_tenant_key"),
        Index("ix_transaction_events_transaction", "tenant_id", "transaction_id", "created_at"),
        Index("ix_transaction_events_correlation", "tenant_id", "correlation_id"),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_transaction_events_tenant_id_nonempty"),
        ForeignKeyConstraint(
            ["tenant_id", "transaction_id"],
            ["transactions.tenant_id", "transactions.id"],
            name="fk_transaction_events_transaction_id",
        ),
    )

    id = Column(String, primary_key=True)
    tenant_id = Column(String, nullable=False)
    transaction_id = Column(String, nullable=True)
    trans_id = Column(String, nullable=False)
    event_key = Column(String, nullable=False)
    event_type = Column(String, nullable=False)
    from_state = Column(String, nullable=True)
    to_state = Column(String, nullable=False)
    actor = Column(String, nullable=False)
    reason = Column(Text, nullable=True)
    payload_hash = Column(String(64), nullable=True)
    correlation_id = Column(String, nullable=True)
    details = Column(JSON, nullable=False, default=dict, server_default="{}")
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)


class TransactionReviewState(Base):
    """Tenant-owned operator review state kept separate from provider lifecycle status."""

    __tablename__ = "transaction_review_states"
    __table_args__ = (
        UniqueConstraint("tenant_id", "transaction_id", name="uq_transaction_review_scope_transaction"),
        Index("ix_transaction_review_scope_state", "tenant_id", "review_state"),
        CheckConstraint(
            "review_state IN ('open', 'reviewed', 'disputed', 'matched', 'unmatched')",
            name="ck_transaction_review_state",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "transaction_id"],
            ["transactions.tenant_id", "transactions.id"],
            name="fk_transaction_review_scope_transaction",
        ),
    )

    id = Column(String, primary_key=True, default=lambda: f"trv_{uuid.uuid4().hex}")
    tenant_id = Column(String, nullable=False)
    transaction_id = Column(String, nullable=False)
    review_state = Column(String(16), nullable=False, default="open", server_default="open")
    reviewed_by_user_id = Column(String(128), nullable=True)
    reviewed_at = Column(DateTime(timezone=True), nullable=True)
    updated_by_user_id = Column(String(128), nullable=False)
    updated_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    version = Column(Integer, nullable=False, default=1, server_default="1")

    __mapper_args__ = {"version_id_col": version}


class ProcessedTransaction(Base):
    """
    Explicit Idempotency Ledger: Tracks which webhook callbacks have been received.
    
    Prevents race conditions and duplicate transaction handling using a unique constraint
    on daraja_trans_id.
    """

    __tablename__ = "processed_transactions"
    __table_args__ = (
        UniqueConstraint("tenant_id", "provider_account_id", "daraja_trans_id", name="uq_processed_scope_trans_id"),
        Index("ix_processed_daraja_id", "daraja_trans_id"),
        Index("ix_processed_scope", "tenant_id", "provider_account_id"),
        Index("ix_processed_received_at", "received_at"),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_processed_tenant_id_nonempty"),
        CheckConstraint("status IN ('received', 'validated', 'stored', 'failed')", name="ck_processed_status"),
        CheckConstraint("reconciliation_status IN ('pending', 'processing', 'completed', 'failed')", name="ck_processed_reconciliation_status"),
    )

    id = Column(String, primary_key=True)
    daraja_trans_id = Column(String, nullable=False)
    tenant_id = Column(String, nullable=False)
    provider_account_id = Column(String, nullable=False, default="legacy-default", server_default="legacy-default")
    status = Column(String, nullable=False, default="received")  # received, validated, stored, failed
    processing_time_ms = Column(Integer, nullable=True)
    received_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    webhook_attempt_number = Column(Integer, default=1)
    source_ip = Column(String, nullable=True)
    signature_verified = Column(Boolean, default=False)
    error_reason = Column(String, nullable=True)
    reconciliation_status = Column(String, nullable=False, default="pending", server_default="pending")
    reconciliation_attempts = Column(Integer, nullable=False, default=0, server_default="0")
    reconciliation_started_at = Column(DateTime(timezone=True), nullable=True)
    reconciliation_completed_at = Column(DateTime(timezone=True), nullable=True)
    reconciliation_error = Column(Text, nullable=True)


class TransactionOutbox(Base):
    """Durable downstream publication intent for an accepted transaction."""

    __tablename__ = "transaction_outbox"
    __table_args__ = (
        UniqueConstraint("tenant_id", "event_key", name="uq_transaction_outbox_tenant_event"),
        Index("ix_transaction_outbox_pending", "status", "available_at", "created_at"),
        Index("ix_transaction_outbox_tenant_created", "tenant_id", "created_at"),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_transaction_outbox_tenant_id_nonempty"),
    )

    id = Column(String, primary_key=True)
    tenant_id = Column(String, nullable=False, default="default", server_default="default")
    event_key = Column(String, nullable=False)
    topic = Column(String, nullable=False)
    payload = Column(JSON, nullable=False)
    status = Column(String, nullable=False, default="pending", server_default="pending")
    attempts = Column(Integer, nullable=False, default=0, server_default="0")
    available_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))
    locked_until = Column(DateTime(timezone=True), nullable=True)
    last_error = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    published_at = Column(DateTime(timezone=True), nullable=True)


class MpesaCallbackInboxEvent(Base):
    """Encrypted, tenant-scoped C2B callback accepted for asynchronous processing."""

    __tablename__ = "mpesa_callback_inbox_events"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "provider_account_scope",
            "provider_transaction_id",
            "payload_hash",
            name="uq_mpesa_callback_inbox_event_identity",
        ),
        CheckConstraint(
            "tenant_id IS NOT NULL AND tenant_id <> ''",
            name="ck_mpesa_callback_inbox_tenant_id_nonempty",
        ),
        CheckConstraint(
            "environment IN ('sandbox', 'production', 'legacy')",
            name="ck_mpesa_callback_inbox_environment",
        ),
        CheckConstraint(
            "status IN ('pending', 'processing', 'retrying', 'processed', 'quarantined', 'dead_letter')",
            name="ck_mpesa_callback_inbox_status",
        ),
        CheckConstraint(
            "attempt_count >= 0 AND max_attempts > 0",
            name="ck_mpesa_callback_inbox_attempt_counts",
        ),
        Index(
            "ix_mpesa_callback_inbox_due",
            "status",
            "available_at",
            "received_at",
        ),
        Index(
            "ix_mpesa_callback_inbox_lease",
            "status",
            "lease_expires_at",
        ),
        Index(
            "ix_mpesa_callback_inbox_tenant_status",
            "tenant_id",
            "status",
            "received_at",
        ),
    )

    id = Column(String(64), primary_key=True, default=lambda: f"mpesa-callback-{uuid.uuid4().hex}")
    tenant_id = Column(String(128), nullable=False)
    organization_id = Column(String(128), nullable=True)
    integration_id = Column(String(128), nullable=True)
    environment = Column(String(16), nullable=False)
    provider_account_scope = Column(String(255), nullable=False)
    provider_transaction_id = Column(String(255), nullable=False)
    payload_hash = Column(String(64), nullable=False)
    payload_ciphertext = Column(Text, nullable=False)
    status = Column(String(24), nullable=False, default="pending", server_default="pending")
    attempt_count = Column(Integer, nullable=False, default=0, server_default="0")
    max_attempts = Column(Integer, nullable=False, default=5, server_default="5")
    available_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        server_default=text("CURRENT_TIMESTAMP"),
    )
    lease_owner = Column(String(128), nullable=True)
    lease_expires_at = Column(DateTime(timezone=True), nullable=True)
    last_error_code = Column(String(64), nullable=True)
    received_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        server_default=text("CURRENT_TIMESTAMP"),
    )
    processed_at = Column(DateTime(timezone=True), nullable=True)
    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        server_default=text("CURRENT_TIMESTAMP"),
    )


class ImportJob(Base):
    """Durable lifecycle and counters for one tenant-scoped file import."""

    __tablename__ = "import_jobs"
    __table_args__ = (
        UniqueConstraint("id", "tenant_id", name="uq_import_jobs_id_tenant"),
        ForeignKeyConstraint(
            ["organization_id", "tenant_id"],
            ["organizations.id", "organizations.tenant_id"],
            name="fk_import_jobs_organization_tenant",
        ),
        UniqueConstraint(
            "tenant_id",
            "source",
            "idempotency_key",
            name="uq_import_jobs_tenant_source_idempotency",
        ),
        UniqueConstraint(
            "tenant_id",
            "source",
            "dedupe_key",
            name="uq_import_jobs_tenant_source_dedupe",
        ),
        Index("ix_import_jobs_tenant_status", "tenant_id", "status", "created_at"),
        Index("ix_import_jobs_org_source_created", "organization_id", "tenant_id", "source", "created_at"),
        Index("ix_import_jobs_status_created", "status", "created_at"),
        Index("ix_import_jobs_status_heartbeat", "status", "last_heartbeat_at"),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_import_jobs_tenant_id_nonempty"),
        CheckConstraint("status IN ('queued', 'running', 'completed', 'failed')", name="ck_import_jobs_status"),
        CheckConstraint("records_received >= 0", name="ck_import_jobs_received_nonnegative"),
        CheckConstraint("records_valid >= 0", name="ck_import_jobs_valid_nonnegative"),
        CheckConstraint("records_failed >= 0", name="ck_import_jobs_failed_nonnegative"),
        CheckConstraint("records_duplicates >= 0", name="ck_import_jobs_duplicates_nonnegative"),
        CheckConstraint("records_review_required >= 0", name="ck_import_jobs_review_nonnegative"),
        CheckConstraint("retry_count >= 0", name="ck_import_jobs_retry_nonnegative"),
    )

    id = Column(String, primary_key=True)
    tenant_id = Column(String, nullable=False)
    organization_id = Column(String(128), nullable=True)
    source = Column(String(64), nullable=False)
    filename = Column(String(255), nullable=False)
    file_format = Column(String(16), nullable=False)
    object_key = Column(String(512), nullable=False, unique=True)
    idempotency_key = Column(String(64), nullable=True)
    content_sha256 = Column(String(64), nullable=True)
    dedupe_key = Column(String(64), nullable=True)
    uploader_user_id = Column(String, nullable=True)
    records_received = Column(Integer, nullable=False, default=0, server_default="0")
    records_valid = Column(Integer, nullable=False, default=0, server_default="0")
    records_failed = Column(Integer, nullable=False, default=0, server_default="0")
    records_duplicates = Column(Integer, nullable=False, default=0, server_default="0")
    records_review_required = Column(Integer, nullable=False, default=0, server_default="0")
    started_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    current_stage = Column(String(32), nullable=True)
    pipeline_stage_history = Column(JSON, nullable=False, default=list, server_default="[]")
    submission_correlation_id = Column(String(128), nullable=True)
    column_mapping_id = Column(String(200), nullable=True)
    column_mapping_version = Column(Integer, nullable=True)
    column_mapping_snapshot = Column(JSON, nullable=True)
    expected_at_timezone = Column(String(64), nullable=True)
    validation_rule_snapshots = Column(JSON, nullable=True)
    retryable = Column(Boolean, nullable=False, default=False, server_default=text("false"))
    retry_of_import_id = Column(
        String,
        ForeignKey("import_jobs.id", name="fk_import_jobs_retry_parent", ondelete="RESTRICT"),
        nullable=True,
    )
    retry_count = Column(Integer, nullable=False, default=0, server_default="0")
    status = Column(String(16), nullable=False, default="queued", server_default="queued")
    error_summary = Column(JSON, nullable=False, default=list, server_default="[]")
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    last_heartbeat_at = Column(DateTime(timezone=True), nullable=True)
    worker_id = Column(String(128), nullable=True)


class ExpectedLedgerEntry(Base):
    """Organization-owned expected payment record, separate from provider transactions."""

    __tablename__ = "expected_ledger_entries"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "id",
            name="uq_expected_ledger_tenant_id",
        ),
        UniqueConstraint(
            "tenant_id",
            "organization_id",
            "id",
            name="uq_expected_payment_org_tenant_id",
        ),
        ForeignKeyConstraint(
            ["organization_id", "tenant_id"],
            ["organizations.id", "organizations.tenant_id"],
            name="fk_expected_payment_organization_tenant",
        ),
        ForeignKeyConstraint(
            ["import_id", "tenant_id"],
            ["import_jobs.id", "import_jobs.tenant_id"],
            ondelete="CASCADE",
            name="fk_expected_ledger_entries_import_tenant",
        ),
        UniqueConstraint(
            "tenant_id",
            "import_id",
            "row_number",
            name="uq_expected_ledger_import_row",
        ),
        UniqueConstraint(
            "tenant_id",
            "import_id",
            "expected_reference",
            name="uq_expected_ledger_import_reference",
        ),
        UniqueConstraint(
            "organization_id",
            "expected_reference_normalized",
            name="uq_expected_payment_org_reference",
        ),
        Index("ix_expected_ledger_tenant_timestamp", "tenant_id", "expected_at"),
        Index("ix_expected_ledger_tenant_reference", "tenant_id", "expected_reference"),
        Index(
            "ix_expected_payment_org_due",
            "tenant_id",
            "organization_id",
            "due_at",
        ),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_expected_ledger_tenant_nonempty"),
        CheckConstraint("row_number > 0", name="ck_expected_ledger_row_number_positive"),
        CheckConstraint("expected_amount > 0", name="ck_expected_ledger_amount_positive"),
        CheckConstraint(
            "source_type IN ('manual', 'import')",
            name="ck_expected_payment_source_type",
        ),
        CheckConstraint("version >= 1", name="ck_expected_payment_version_positive"),
        CheckConstraint(
            "length(currency) = 3 AND currency = upper(currency)",
            name="ck_expected_ledger_currency_iso",
        ),
    )

    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(128), nullable=False)
    organization_id = Column(String(128), nullable=False)
    import_id = Column(String, nullable=True)
    row_number = Column(Integer, nullable=False)
    expected_reference = Column(String(128), nullable=False)
    expected_reference_normalized = Column(String(128), nullable=False)
    expected_amount = Column(Numeric(18, 2), nullable=False)
    currency = Column(String(3), nullable=False)
    payment_method = Column(String(32), nullable=True)
    payer_phone = Column(String(16), nullable=True)
    expected_at = Column(DateTime(timezone=True), nullable=False)
    due_at = Column(Date, nullable=False)
    customer_name = Column(String(200), nullable=True)
    customer_account_id = Column(String(128), nullable=True)
    description = Column(String(500), nullable=True)
    internal_notes = Column(Text, nullable=True)
    expected_account_reference = Column(String(128), nullable=True)
    expected_bill_reference = Column(String(128), nullable=True)
    expected_transaction_reference = Column(String(128), nullable=True)
    source_type = Column(String(16), nullable=False, default="import", server_default="import")
    source_reference = Column(String(255), nullable=True)
    cancelled_at = Column(DateTime(timezone=True), nullable=True)
    cancel_reason = Column(String(500), nullable=True)
    version = Column(Integer, nullable=False, default=1, server_default="1")
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        server_default=text("CURRENT_TIMESTAMP"),
    )

    __mapper_args__ = {"version_id_col": version}


class ExpectedPaymentAllocation(Base):
    """Immutable evidence-backed allocation from one transaction to one expected payment."""

    __tablename__ = "expected_payment_allocations"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "organization_id", "expected_payment_id"],
            [
                "expected_ledger_entries.tenant_id",
                "expected_ledger_entries.organization_id",
                "expected_ledger_entries.id",
            ],
            ondelete="RESTRICT",
            name="fk_expected_payment_allocation_payment_scope",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "organization_id", "transaction_id"],
            ["transactions.tenant_id", "transactions.organization_id", "transactions.id"],
            ondelete="RESTRICT",
            name="fk_expected_payment_allocation_transaction_scope",
        ),
        UniqueConstraint(
            "tenant_id",
            "transaction_id",
            name="uq_expected_payment_allocation_transaction",
        ),
        Index(
            "ix_expected_payment_allocation_payment",
            "tenant_id",
            "organization_id",
            "expected_payment_id",
            "created_at",
        ),
        CheckConstraint("allocated_amount > 0", name="ck_expected_payment_allocation_amount_positive"),
        CheckConstraint(
            "length(currency) = 3 AND currency = upper(currency)",
            name="ck_expected_payment_allocation_currency",
        ),
    )

    id = Column(String(64), primary_key=True, default=lambda: f"epa_{uuid.uuid4().hex}")
    tenant_id = Column(String(128), nullable=False)
    organization_id = Column(String(128), nullable=False)
    expected_payment_id = Column(String(64), nullable=False)
    transaction_id = Column(String, nullable=False)
    transaction_reference = Column(String(255), nullable=False)
    allocated_amount = Column(Numeric(18, 2), nullable=False)
    currency = Column(String(3), nullable=False)
    created_by = Column(String(128), nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))


@event.listens_for(ExpectedPaymentAllocation, "before_update")
def _reject_expected_payment_allocation_update(_mapper, _connection, _target) -> None:
    raise ValueError("Expected payment allocations are immutable")


@event.listens_for(ExpectedPaymentAllocation, "before_delete")
def _reject_expected_payment_allocation_delete(_mapper, _connection, _target) -> None:
    raise ValueError("Expected payment allocations are immutable")


class ExpectedPaymentChange(Base):
    """Append-only changes to an expected payment and its allocation history."""

    __tablename__ = "expected_payment_changes"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "organization_id", "expected_payment_id"],
            [
                "expected_ledger_entries.tenant_id",
                "expected_ledger_entries.organization_id",
                "expected_ledger_entries.id",
            ],
            ondelete="RESTRICT",
            name="fk_expected_payment_change_payment_scope",
        ),
        Index(
            "ix_expected_payment_change_history",
            "tenant_id",
            "organization_id",
            "expected_payment_id",
            "created_at",
        ),
        CheckConstraint(
            "action IN ('created', 'updated', 'cancelled', 'reopened', 'allocation_recorded')",
            name="ck_expected_payment_change_action",
        ),
    )

    id = Column(String(64), primary_key=True, default=lambda: f"epc_{uuid.uuid4().hex}")
    tenant_id = Column(String(128), nullable=False)
    organization_id = Column(String(128), nullable=False)
    expected_payment_id = Column(String(64), nullable=False)
    actor_id = Column(String(128), nullable=False)
    action = Column(String(32), nullable=False)
    reason = Column(String(500), nullable=True)
    previous_values = Column(JSON, nullable=True)
    new_values = Column(JSON, nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))


@event.listens_for(ExpectedPaymentChange, "before_update")
def _reject_expected_payment_change_update(_mapper, _connection, _target) -> None:
    raise ValueError("Expected payment history is append-only")


@event.listens_for(ExpectedPaymentChange, "before_delete")
def _reject_expected_payment_change_delete(_mapper, _connection, _target) -> None:
    raise ValueError("Expected payment history is append-only")


class ReconciliationOutbox(Base):
    """Durable publication intent for matched/discrepancy outcomes."""

    __tablename__ = "reconciliation_outbox"
    __table_args__ = (
        UniqueConstraint("tenant_id", "event_key", name="uq_reconciliation_outbox_tenant_event"),
        Index("ix_reconciliation_outbox_pending", "status", "available_at", "created_at"),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_reconciliation_outbox_tenant_id_nonempty"),
    )

    id = Column(String, primary_key=True)
    tenant_id = Column(String, nullable=False, default="default", server_default="default")
    event_key = Column(String, nullable=False)
    topic = Column(String, nullable=False)
    payload = Column(JSON, nullable=False)
    status = Column(String, nullable=False, default="pending", server_default="pending")
    attempts = Column(Integer, nullable=False, default=0, server_default="0")
    available_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))
    locked_until = Column(DateTime(timezone=True), nullable=True)
    last_error = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    published_at = Column(DateTime(timezone=True), nullable=True)


class Discrepancy(Base):
    """Reconciliation anomaly records flagged during transaction checks."""

    __tablename__ = "discrepancies"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_discrepancy_tenant_id"),
        Index("ix_discrepancy_trans_id", "trans_id"),
        Index("ix_discrepancy_tenant_id", "tenant_id"),
        Index("ix_discrepancy_detected_at", "detected_at"),
        Index("ix_discrepancy_status_resolved", "status", "resolved"),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_discrepancy_tenant_id_nonempty"),
        CheckConstraint("status IN ('needs_review', 'reviewed', 'resolved', 'escalated')", name="ck_discrepancy_status"),
        CheckConstraint("severity IN ('info', 'warning', 'critical')", name="ck_discrepancy_severity"),
        CheckConstraint(
            "source_type = 'transaction' AND source_transaction_id IS NOT NULL "
            "AND source_reconciliation_run_id IS NULL OR "
            "source_type = 'reconciliation' AND source_transaction_id IS NULL "
            "AND source_reconciliation_run_id IS NOT NULL OR "
            "source_type = 'operational' AND source_transaction_id IS NULL "
            "AND source_reconciliation_run_id IS NULL",
            name="ck_discrepancy_source_association",
        ),
    )

    id = Column(String, primary_key=True)  # Format: f"{trans_id}-{anomaly_type}"
    trans_id = Column(String, nullable=False)
    tenant_id = Column(String, nullable=False, default="default", server_default="default")
    source_type = Column(String(16), nullable=False, default="transaction")
    source_transaction_id = Column(String(64), nullable=True)
    source_reconciliation_run_id = Column(String(64), nullable=True)
    anomaly_type = Column(String, nullable=False)
    status = Column(String, nullable=False, default="needs_review")
    severity = Column(String, nullable=False, default="warning")
    details = Column(Text, nullable=True)
    resolved = Column(Boolean, default=False)
    detected_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    resolved_at = Column(DateTime(timezone=True), nullable=True)
    resolution_note = Column(Text, nullable=True)
    latency_seconds = Column(Integer, nullable=True)
    assignee = Column(String, nullable=True)
    notes = Column(Text, nullable=True)
    timeline = Column(JSON, nullable=True, default=list)


class DiscrepancyEvent(Base):
    """Append-only discrepancy lifecycle event history."""

    __tablename__ = "discrepancy_events"
    __table_args__ = (
        UniqueConstraint("tenant_id", "event_key", name="uq_discrepancy_events_tenant_key"),
        Index("ix_discrepancy_events_scope", "tenant_id", "discrepancy_id", "created_at"),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_discrepancy_events_tenant_id_nonempty"),
    )

    id = Column(String, primary_key=True)
    tenant_id = Column(String, nullable=False)
    discrepancy_id = Column(String, nullable=False)
    event_key = Column(String, nullable=False)
    from_state = Column(String, nullable=True)
    to_state = Column(String, nullable=False)
    actor = Column(String, nullable=False)
    reason = Column(Text, nullable=True)
    correlation_id = Column(String, nullable=True)
    details = Column(JSON, nullable=False, default=dict, server_default="{}")
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)


@event.listens_for(DiscrepancyEvent, "before_update")
def _reject_discrepancy_event_update(_mapper, _connection, _target) -> None:
    raise ValueError("Discrepancy event history is append-only")


@event.listens_for(DiscrepancyEvent, "before_delete")
def _reject_discrepancy_event_delete(_mapper, _connection, _target) -> None:
    raise ValueError("Discrepancy event history is append-only")


class DiscrepancyFilterPreset(Base):
    """A tenant's saved discrepancy/incident search filter.

    Mirrors CommunicationSavedFilter (communications/models.py) -- same shape,
    separate table, because discrepancy filters and communications filters are
    different resources with different tenants' data in their JSON payload.
    """

    __tablename__ = "discrepancy_filter_presets"
    __table_args__ = (
        UniqueConstraint("tenant_id", "name", name="uq_discrepancy_filter_preset_name"),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_discrepancy_filter_preset_tenant_id_nonempty"),
    )

    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(128), nullable=False)
    owner_user_id = Column(String(128), nullable=True)
    name = Column(String(128), nullable=False)
    filters = Column(JSON, nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc), server_default="now()")


class InternalRecord(Base):
    """Customer internal ledger or order system record baseline for comparison."""

    __tablename__ = "internal_records"
    __table_args__ = (
        Index("ix_internal_records_tenant_phone", "tenant_id", "phone_number"),
        Index("ix_internal_records_phone", "phone_number"),
        Index("ix_internal_records_synced", "synced_at"),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_internal_records_tenant_id_nonempty"),
    )

    internal_ref = Column(String, primary_key=True)
    tenant_id = Column(String, nullable=False, default="default", server_default="default")
    amount = Column(Numeric(18, 2), nullable=False)
    phone_number = Column(String, nullable=False)
    status = Column(String, nullable=False)
    synced_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)


class WebhookConfig(Base):
    """Registered customer outbound webhook endpoint configurations."""

    __tablename__ = "webhook_configs"
    __table_args__ = (
        Index("ix_webhook_configs_tenant", "tenant_id"),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_webhook_configs_tenant_id_nonempty"),
    )

    id = Column(String, primary_key=True)
    tenant_id = Column(String, nullable=False)
    url = Column(String, nullable=False)
    event_types = Column(JSON, nullable=False)  # e.g., ["escalation", "resolution"]
    active = Column(Boolean, default=True)
    retry_attempts = Column(Integer, default=3)
    timeout_seconds = Column(Integer, default=10)
    signing_secret = Column(String, nullable=True)  # Dynamic HMAC signing key
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    updated_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )


class WebhookDelivery(Base):
    """Outbound webhook delivery execution and response audit logs."""

    __tablename__ = "webhook_deliveries"
    __table_args__ = (
        Index("ix_webhook_deliveries_webhook_id", "webhook_id"),
        Index("ix_webhook_deliveries_tenant_webhook", "tenant_id", "webhook_id"),
        Index("ix_webhook_deliveries_created_at", "created_at"),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_webhook_deliveries_tenant_id_nonempty"),
    )

    id = Column(String, primary_key=True)
    tenant_id = Column(String, nullable=False, default="default", server_default="default")
    webhook_id = Column(String, nullable=False)
    event_type = Column(String, nullable=False)
    payload = Column(JSON, nullable=False)
    status = Column(String, nullable=False)  # success, failed, pending
    response_status = Column(Integer, nullable=True)
    response_body = Column(Text, nullable=True)
    attempt_count = Column(Integer, default=0)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    delivered_at = Column(DateTime(timezone=True), nullable=True)


class EscalationRule(Base):
    """Per-tenant automated escalation criteria and notification triggers."""

    __tablename__ = "escalation_rules"
    __table_args__ = (
        Index("ix_escalation_rules_tenant", "tenant_id", "priority"),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_escalation_rules_tenant_id_nonempty"),
    )

    id = Column(String, primary_key=True)
    tenant_id = Column(String, nullable=False)
    name = Column(String, nullable=False)
    description = Column(Text, nullable=True)
    condition_field = Column(String, nullable=False)  # e.g., "severity", "anomaly_type"
    condition_operator = Column(String, nullable=False)  # e.g., "equals", "greater_than"
    condition_value = Column(String, nullable=False)
    action = Column(String, nullable=False)  # "escalate", "notify", "webhook"
    target = Column(String, nullable=True)
    webhook_url = Column(String, nullable=True)
    active = Column(Boolean, default=True)
    priority = Column(Integer, default=0)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)


class OnCallRotation(Base):
    """On-call operational shift rotation schedules."""

    __tablename__ = "on_call_rotations"
    __table_args__ = (
        Index("ix_on_call_tenant_shift", "tenant_id", "shift_start", "shift_end"),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_on_call_rotations_tenant_id_nonempty"),
    )

    id = Column(String, primary_key=True)
    tenant_id = Column(String, nullable=False)
    operator_id = Column(String, nullable=False)
    operator_name = Column(String, nullable=True)
    operator_email = Column(String, nullable=True)
    operator_phone = Column(String, nullable=True)
    shift_start = Column(DateTime(timezone=True), nullable=False)
    shift_end = Column(DateTime(timezone=True), nullable=False)
    is_active = Column(Boolean, default=False)
    escalation_level = Column(Integer, default=1)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)


class EmailNotification(Base):
    """Audit log for outgoing email alerts and reconciliation reports."""

    __tablename__ = "email_notifications"
    __table_args__ = (
        Index("ix_email_tenant_created", "tenant_id", "created_at"),
        Index("ix_email_notifications_delivery_status", "tenant_id", "delivery_status", "created_at"),
        Index(
            "uq_email_notifications_provider_message_id",
            "provider",
            "provider_message_id",
            unique=True,
        ),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_email_notifications_tenant_id_nonempty"),
    )

    id = Column(String, primary_key=True)
    tenant_id = Column(String, nullable=False)
    recipient_email = Column(String, nullable=False)
    report_type = Column(String, nullable=False)  # "reconciliation", "daily_summary", "escalation"
    subject = Column(String, nullable=False)
    status = Column(String, nullable=False)  # "pending", "sent", "failed"
    content_hash = Column(String, nullable=True)
    error_message = Column(Text, nullable=True)
    provider = Column(String(64), nullable=True)
    provider_message_id = Column(String(255), nullable=True)
    delivery_status = Column(String(32), nullable=False, default="unknown", server_default="unknown")
    correlation_id = Column(String(128), nullable=True)
    provider_accepted_at = Column(DateTime(timezone=True), nullable=True)
    sent_at = Column(DateTime(timezone=True), nullable=True)
    delivered_at = Column(DateTime(timezone=True), nullable=True)
    failed_at = Column(DateTime(timezone=True), nullable=True)
    delivery_updated_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)


class PublicStatusSubscription(Base):
    """Double-opt-in email subscriptions for public service-status changes."""

    __tablename__ = "public_status_subscriptions"
    __table_args__ = (
        UniqueConstraint("email_hash", name="uq_public_status_subscription_email_hash"),
        Index("ix_public_status_subscription_confirmed", "confirmed"),
    )

    id = Column(String(32), primary_key=True)
    email = Column(String(254), nullable=False)
    email_hash = Column(String(64), nullable=False)
    confirmation_token_hash = Column(String(64), nullable=True)
    confirmation_expires_at = Column(DateTime(timezone=True), nullable=True)
    confirmed = Column(Boolean, nullable=False, default=False, server_default="false")
    last_status_fingerprint = Column(String(64), nullable=True)
    last_status_snapshot = Column(JSON, nullable=True)
    last_provider_message_id = Column(String(255), nullable=True)
    notification_preferences = Column(JSON, nullable=False, default=lambda: {"service_status": True, "incidents": True, "maintenance": True}, server_default='{"service_status": true, "incidents": true, "maintenance": true}')
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    confirmed_at = Column(DateTime(timezone=True), nullable=True)


class PublicStatusEmailWebhookEvent(Base):
    """Deduplicated Resend delivery lifecycle events; stores no email body content."""

    __tablename__ = "public_status_email_webhook_events"
    __table_args__ = (
        Index("ix_public_status_email_webhook_email", "provider_email_id"),
        Index("ix_public_status_email_webhook_received", "received_at"),
    )

    provider_event_id = Column(String(128), primary_key=True)
    event_type = Column(String(64), nullable=False)
    provider_email_id = Column(String(128), nullable=True)
    recipient_hash = Column(String(64), nullable=True)
    occurred_at = Column(DateTime(timezone=True), nullable=True)
    received_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)


class PublicStatusSnapshot(Base):
    """Append-only health samples used for public uptime and incident evidence."""

    __tablename__ = "public_status_snapshots"
    __table_args__ = (
        Index("ix_public_status_snapshots_checked_at", "checked_at"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    checked_at = Column(DateTime(timezone=True), nullable=False)
    overall_status = Column(String(24), nullable=False)
    services = Column(JSON, nullable=False)
    fingerprint = Column(String(64), nullable=False)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)



class PublicStatusIncident(Base):
    """Public incident record with an append-only operator update timeline."""

    __tablename__ = "public_status_incidents"
    __table_args__ = (
        Index("ix_public_status_incidents_public_status", "is_public", "status", "created_at"),
        Index("ix_public_status_incidents_source_status", "source", "status"),
    )

    id = Column(String(32), primary_key=True)
    title = Column(String(180), nullable=False)
    description = Column(Text, nullable=False)
    severity = Column(String(16), nullable=False, default="major", server_default="major")
    status = Column(String(24), nullable=False, default="investigating", server_default="investigating")
    services = Column(JSON, nullable=False, default=list)
    timeline = Column(JSON, nullable=False, default=list)
    audit_log = Column(JSON, nullable=False, default=list)
    source = Column(String(32), nullable=False, default="operator", server_default="operator")
    fingerprint = Column(String(64), nullable=True)
    is_public = Column(Boolean, nullable=False, default=True, server_default="true")
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))
    updated_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))
    resolved_at = Column(DateTime(timezone=True), nullable=True)


class PublicStatusMaintenance(Base):
    """Publicly visible planned maintenance windows and their update timeline."""

    __tablename__ = "public_status_maintenance"
    __table_args__ = (
        Index("ix_public_status_maintenance_public_status_start", "is_public", "status", "scheduled_start"),
    )

    id = Column(String(32), primary_key=True)
    title = Column(String(180), nullable=False)
    description = Column(Text, nullable=False)
    status = Column(String(24), nullable=False, default="scheduled", server_default="scheduled")
    services = Column(JSON, nullable=False, default=list)
    timeline = Column(JSON, nullable=False, default=list)
    audit_log = Column(JSON, nullable=False, default=list)
    scheduled_start = Column(DateTime(timezone=True), nullable=False)
    scheduled_end = Column(DateTime(timezone=True), nullable=False)
    expected_duration = Column(String(64), nullable=True)
    is_public = Column(Boolean, nullable=False, default=True, server_default="true")
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))
    updated_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))


class PublicStatusHeartbeat(Base):
    """Latest authenticated heartbeat for a monitored worker/service instance."""

    __tablename__ = "public_status_heartbeats"
    __table_args__ = (
        UniqueConstraint("service_id", "instance_id", name="uq_public_status_heartbeat_service_instance"),
        Index("ix_public_status_heartbeat_seen", "last_seen_at"),
    )

    id = Column(String(32), primary_key=True)
    service_id = Column(String(96), nullable=False)
    service_name = Column(String(160), nullable=False)
    instance_id = Column(String(96), nullable=False, default="default", server_default="default")
    status = Column(String(24), nullable=False)
    latency_ms = Column(Integer, nullable=True)
    environment = Column(String(32), nullable=True)
    last_seen_at = Column(DateTime(timezone=True), nullable=False)
    updated_at = Column(DateTime(timezone=True), nullable=False)


class DeadLetter(Base):
    """Failed, malformed, or unprocessable webhook payload repository."""

    __tablename__ = "dead_letters"
    __table_args__ = (
        Index("ix_dead_letters_tenant", "tenant_id"),
        Index("ix_dead_letters_created", "created_at"),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_dead_letters_tenant_id_nonempty"),
    )

    id = Column(String, primary_key=True)
    tenant_id = Column(String, nullable=False, default="default", server_default="default")
    reason = Column(String, nullable=False)
    payload = Column(JSON, nullable=True)
    error_detail = Column(Text, nullable=True)
    attempts = Column(Integer, default=0)
    processed = Column(Boolean, default=False)
    processed_at = Column(DateTime(timezone=True), nullable=True)
    replay_status = Column(String, nullable=False, default="idle", server_default="idle")
    replayed_by = Column(String, nullable=True)
    replayed_at = Column(DateTime(timezone=True), nullable=True)
    replay_reason = Column(Text, nullable=True)
    provider_account_id = Column(String, nullable=True)
    event_key = Column(String, nullable=True, index=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    received_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)


class Report(Base):
    """Persisted daily, weekly, or ad-hoc reconciliation reports."""

    __tablename__ = "reports"
    __table_args__ = (
        Index("ix_reports_tenant_type", "tenant_id", "report_type"),
        Index("ix_reports_created", "created_at"),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_reports_tenant_id_nonempty"),
    )

    id = Column(String, primary_key=True)
    tenant_id = Column(String, nullable=False)
    report_type = Column(String, nullable=False)  # "daily", "weekly", "monthly"
    period_start = Column(DateTime(timezone=True), nullable=False)
    period_end = Column(DateTime(timezone=True), nullable=False)
    content = Column(JSON, nullable=True)
    status = Column(String, nullable=False, default="generated")
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    delivered_at = Column(DateTime(timezone=True), nullable=True)


class UserAccount(Base):
    """Local account record provisioned from an external IdP or internal directory."""

    __tablename__ = "user_accounts"
    __table_args__ = (
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_user_accounts_tenant_id_nonempty"),
        CheckConstraint(
            "status IN ('pending_verification', 'active', 'locked', 'suspended', "
            "'disabled', 'deactivated', 'deletion_pending', 'deleted')",
            name="ck_user_accounts_status",
        ),
        Index("uq_user_accounts_google_sub", "google_sub", unique=True),
        Index("uq_user_accounts_google_issuer_sub", "google_issuer", "google_sub", unique=True),
        Index(
            "uq_user_accounts_tenant_canonical_email",
            "tenant_id",
            "canonical_email",
            unique=True,
        ),
    )

    id = Column(String, primary_key=True)
    tenant_id = Column(String, nullable=False, default="default")
    username = Column(String, nullable=False)
    email = Column(String, nullable=True)
    canonical_email = Column(String(320), nullable=True)
    google_issuer = Column(String(255), nullable=True)
    google_sub = Column(String(255), nullable=True)
    password_hash = Column(String, nullable=True)
    password_salt = Column(String, nullable=True)
    roles = Column(JSON, nullable=False, default=list)
    permissions = Column(JSON, nullable=False, default=list)
    attributes = Column(JSON, nullable=True, default=dict)
    mfa_enabled = Column(Boolean, nullable=False, default=False)
    status = Column(String, nullable=False, default="active")
    authorization_version = Column(Integer, nullable=False, default=1)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    updated_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc), nullable=False)


@event.listens_for(UserAccount, "before_insert")
@event.listens_for(UserAccount, "before_update")
def _normalize_user_account_email(_mapper, _connection, target: UserAccount) -> None:
    """Keep account email and persisted role/permission snapshots canonical."""
    if target.email is None:
        target.canonical_email = None
    else:
        normalized = target.email.strip().lower()
        target.email = normalized
        target.canonical_email = normalized or None

    from pesaguard.modules.identity.auth_rbac import AuthRBAC

    raw_roles = target.roles if isinstance(target.roles, list) and target.roles else ["auditor"]
    normalized_roles = AuthRBAC._normalize_roles_for_token(raw_roles)
    state = inspect(target)
    if state.persistent and state.attrs.roles.history.has_changes():
        target.authorization_version = int(target.authorization_version or 0) + 1
    target.roles = normalized_roles
    target.permissions = AuthRBAC._get_permissions_for_roles(normalized_roles)


class FirstPlatformOperatorSetup(Base):
    """Singleton enrollment state, serialized by a row lock in PostgreSQL."""

    __tablename__ = "first_platform_operator_setup"
    __table_args__ = (
        CheckConstraint("id = 1", name="ck_first_platform_operator_singleton"),
        CheckConstraint("failures >= 0", name="ck_first_platform_operator_failures"),
    )

    id = Column(Integer, primary_key=True)
    attempt_id = Column(String(32))
    recipient = Column(String(254))
    environment = Column(String(16))
    authorizer = Column(String(254))
    change_ref = Column(String(128))
    link_hash = Column(String(64))
    mail_code_hash = Column(String(64))
    browser_hash = Column(String(64))
    totp_encrypted = Column(Text)
    expires_at = Column(DateTime(timezone=True))
    completed_at = Column(DateTime(timezone=True))
    failures = Column(Integer, nullable=False, default=0, server_default="0")


class GoogleOAuthState(Base):
    """One-use server-side state for Google OAuth browser handshakes."""

    __tablename__ = "google_oauth_states"
    __table_args__ = (
        Index("ix_google_oauth_states_expires_at", "expires_at"),
    )

    id = Column(String(64), primary_key=True)
    nonce_hash = Column(String(64), nullable=False)
    pkce_verifier = Column(Text, nullable=False, default="")
    intent = Column(String(16), nullable=False, default="login")
    link_user_id = Column(String, nullable=True)
    link_tenant_id = Column(String, nullable=True)
    invitation_token_digest = Column(String(64), nullable=True)
    next_path = Column(String(2048), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    consumed_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)


class OIDCLoginState(Base):
    """One-use state for tenant-scoped external OIDC sign-in."""

    __tablename__ = "oidc_login_states"
    __table_args__ = (
        Index("ix_oidc_login_states_provider_expiry", "provider_id", "expires_at"),
        Index("ix_oidc_login_states_expires_at", "expires_at"),
        CheckConstraint(
            "tenant_id IS NOT NULL AND tenant_id <> ''",
            name="ck_oidc_login_states_tenant_id_nonempty",
        ),
    )

    id = Column(String(64), primary_key=True)
    tenant_id = Column(String, nullable=False)
    provider_id = Column(String, ForeignKey("oidc_providers.id", ondelete="CASCADE"), nullable=False)
    nonce_hash = Column(String(64), nullable=False)
    pkce_verifier_encrypted = Column(Text, nullable=False)
    next_path = Column(String(2048), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    consumed_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)


class UserIdentity(Base):
    """Canonical human identity record, separate from credentials and sessions."""

    __tablename__ = "iam_user_identities"
    __table_args__ = (
        UniqueConstraint("tenant_id", "external_id", name="uq_iam_user_identity_external_id"),
        UniqueConstraint("tenant_id", "email", name="uq_iam_user_identity_email"),
        Index("ix_iam_user_identity_tenant_status", "tenant_id", "status"),
        CheckConstraint(
            "status IN ('INVITED', 'PENDING_VERIFICATION', 'ACTIVE', 'SUSPENDED', "
            "'LOCKED', 'DISABLED', 'DEACTIVATED', 'DELETION_PENDING', 'DELETED')",
            name="ck_iam_user_identity_status",
        ),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_iam_user_identity_tenant_nonempty"),
    )

    user_id = Column(String, primary_key=True)
    tenant_id = Column(String, nullable=False)
    external_id = Column(String(255), nullable=False)
    email = Column(String, nullable=True)
    email_verified = Column(Boolean, nullable=False, default=False, server_default="false")
    email_verified_at = Column(DateTime(timezone=True), nullable=True)
    phone = Column(String(64), nullable=True)
    phone_verified = Column(Boolean, nullable=False, default=False, server_default="false")
    phone_verified_at = Column(DateTime(timezone=True), nullable=True)
    first_name = Column(String(128), nullable=True)
    last_name = Column(String(128), nullable=True)
    display_name = Column(String(255), nullable=True)
    status = Column(String(32), nullable=False, default="PENDING_VERIFICATION", server_default="PENDING_VERIFICATION")
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    updated_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc), nullable=False)
    last_login_at = Column(DateTime(timezone=True), nullable=True)
    last_activity_at = Column(DateTime(timezone=True), nullable=True)
    deactivated_at = Column(DateTime(timezone=True), nullable=True)
    deleted_at = Column(DateTime(timezone=True), nullable=True)


class AccountLifecycleRequest(Base):
    """A user's audited request to deactivate or delete their account."""

    __tablename__ = "account_lifecycle_requests"
    __table_args__ = (
        CheckConstraint(
            "request_type IN ('deactivation', 'deletion')",
            name="ck_account_lifecycle_request_type",
        ),
        CheckConstraint(
            "status IN ('pending_review', 'approved', 'rejected', 'cancelled', 'completed')",
            name="ck_account_lifecycle_request_status",
        ),
        CheckConstraint(
            "tenant_id IS NOT NULL AND tenant_id <> ''",
            name="ck_account_lifecycle_request_tenant_nonempty",
        ),
        Index(
            "uq_account_lifecycle_pending_request",
            "tenant_id",
            "user_id",
            unique=True,
            postgresql_where=text("status = 'pending_review'"),
            sqlite_where=text("status = 'pending_review'"),
        ),
        Index(
            "ix_account_lifecycle_user_created",
            "tenant_id",
            "user_id",
            "created_at",
        ),
    )

    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(128), nullable=False)
    user_id = Column(String(255), nullable=False)
    request_type = Column(String(24), nullable=False)
    status = Column(String(24), nullable=False, default="pending_review", server_default="pending_review")
    reason = Column(Text, nullable=False)
    reviewed_by = Column(String(255), nullable=True)
    review_reason = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    updated_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc), nullable=False)
    resolved_at = Column(DateTime(timezone=True), nullable=True)


class OnboardingEvidenceDocument(Base):
    """Encrypted, versioned organization evidence and its verification state."""

    __tablename__ = "onboarding_evidence_documents"
    __table_args__ = (
        ForeignKeyConstraint(
            ["assisted_case_id"],
            ["assisted_onboarding_cases.id"],
            name="fk_onboarding_evidence_assisted_case",
        ),
        Index("ix_onboarding_evidence_user_uploaded", "tenant_id", "user_id", "uploaded_at"),
        Index(
            "uq_onboarding_evidence_user_document_version",
            "tenant_id",
            "user_id",
            "document_type",
            "version",
            unique=True,
            postgresql_where=text("assisted_case_id IS NULL"),
            sqlite_where=text("assisted_case_id IS NULL"),
        ),
        Index(
            "uq_onboarding_evidence_case_document_version",
            "tenant_id",
            "assisted_case_id",
            "document_type",
            "version",
            unique=True,
            postgresql_where=text("assisted_case_id IS NOT NULL"),
            sqlite_where=text("assisted_case_id IS NOT NULL"),
        ),
        Index(
            "uq_onboarding_evidence_current",
            "tenant_id",
            "user_id",
            "document_type",
            unique=True,
            postgresql_where=text("assisted_case_id IS NULL AND is_current = true"),
            sqlite_where=text("assisted_case_id IS NULL AND is_current = 1"),
        ),
        Index(
            "uq_onboarding_evidence_case_current",
            "tenant_id",
            "assisted_case_id",
            "document_type",
            unique=True,
            postgresql_where=text("assisted_case_id IS NOT NULL AND is_current = true"),
            sqlite_where=text("assisted_case_id IS NOT NULL AND is_current = 1"),
        ),
        Index("ix_onboarding_evidence_case_uploaded", "tenant_id", "assisted_case_id", "uploaded_at"),
        CheckConstraint(
            "document_type IN ('certificate_of_incorporation', 'memorandum_articles', "
            "'beneficial_ownership_disclosure', 'kra_pin_certificate', "
            "'authorized_signatory_id', 'authorization_letter', 'mpesa_account_proof', "
            "'bank_settlement_proof', 'regulatory_license')",
            name="ck_onboarding_evidence_document_type",
        ),
        CheckConstraint("size_bytes > 0 AND size_bytes <= 10485760", name="ck_onboarding_evidence_size"),
        CheckConstraint("storage_status IN ('stored', 'failed')", name="ck_onboarding_evidence_storage_status"),
        CheckConstraint(
            "verification_status IN ('UPLOADED', 'UNDER_REVIEW', 'VERIFIED', "
            "'REJECTED', 'REUPLOAD_REQUIRED', 'EXPIRED')",
            name="ck_onboarding_evidence_verification_status",
        ),
        CheckConstraint("version > 0", name="ck_onboarding_evidence_version"),
    )

    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(128), nullable=False)
    organization_id = Column(String(128), nullable=True)
    assisted_case_id = Column(String(64), nullable=True)
    user_id = Column(String(128), nullable=False)
    document_type = Column(String(64), nullable=False)
    version = Column(Integer, nullable=False, default=1, server_default="1")
    is_current = Column(Boolean, nullable=False, default=True, server_default=text("true"))
    verification_status = Column(String(24), nullable=False, default="UPLOADED", server_default="UPLOADED")
    reviewed_by_user_id = Column(String(128), nullable=True)
    reviewed_at = Column(DateTime(timezone=True), nullable=True)
    review_idempotency_key = Column(String(64), nullable=True)
    rejection_reason = Column(String(1000), nullable=True)
    expires_at = Column(DateTime(timezone=True), nullable=True)
    file_name = Column(String(255), nullable=False)
    content_type = Column(String(80), nullable=False)
    size_bytes = Column(Integer, nullable=False)
    content_sha256 = Column(String(64), nullable=False)
    encrypted_content = Column(Text, nullable=False)
    object_key = Column(String(1024), nullable=True)
    storage_status = Column(String(16), nullable=False, default="stored", server_default="stored")
    uploaded_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))


class OnboardingSubmission(Base):
    """One idempotent application and activation-workflow link per organization."""

    __tablename__ = "onboarding_submissions"
    __table_args__ = (
        UniqueConstraint("application_reference", name="uq_onboarding_submission_reference"),
        UniqueConstraint(
            "id", "tenant_id", "organization_id",
            name="uq_onboarding_submission_scope",
        ),
        ForeignKeyConstraint(
            ["organization_id", "tenant_id"],
            ["organizations.id", "organizations.tenant_id"],
            name="fk_onboarding_submission_organization_scope",
        ),
        Index(
            "ix_onboarding_submission_tenant_status",
            "tenant_id",
            "status",
            "created_at",
        ),
        CheckConstraint(
            "status IN ('queued', 'submitted', 'queue_failed', 'needs_information', 'approved', 'rejected')",
            name="ck_onboarding_submission_status",
        ),
        CheckConstraint(
            "length(trim(application_reference)) > 0",
            name="ck_onboarding_submission_reference_nonempty",
        ),
        CheckConstraint(
            "onboarding_method IN ('SELF_SERVICE', 'ASSISTED')",
            name="ck_onboarding_submission_method",
        ),
        CheckConstraint(
            "provisioning_status IN ('NOT_STARTED', 'PROVISIONING', 'PROVISIONING_FAILED', 'ACTIVE')",
            name="ck_onboarding_submission_provisioning_status",
        ),
        CheckConstraint(
            "application_status IN ('DRAFT', 'INVITED', 'IN_PROGRESS', 'SUBMITTED', "
            "'UNDER_REVIEW', 'ACTION_REQUIRED', 'APPROVED', 'PROVISIONING', 'ACTIVE', "
            "'REJECTED', 'PROVISIONING_FAILED', 'EXPIRED', 'WITHDRAWN')",
            name="ck_onboarding_submission_application_status",
        ),
        CheckConstraint(
            "organization_verification_status IN ('NOT_STARTED', 'IN_PROGRESS', 'SUBMITTED', "
            "'UNDER_REVIEW', 'ACTION_REQUIRED', 'VERIFIED', 'REJECTED', 'NOT_REQUIRED')",
            name="ck_onboarding_submission_verification_status",
        ),
        CheckConstraint(
            "integration_status IN ('NOT_CONFIGURED', 'CONFIGURED', 'SKIPPED', 'FAILED')",
            name="ck_onboarding_submission_integration_status",
        ),
    )

    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(128), nullable=False)
    organization_id = Column(String(128), nullable=False)
    requested_by_user_id = Column(String(128), nullable=False)
    application_reference = Column(String(40), nullable=False)
    onboarding_method = Column(
        String(32),
        nullable=False,
        default="SELF_SERVICE",
        server_default="SELF_SERVICE",
    )
    application_status = Column(
        String(32),
        nullable=False,
        default="DRAFT",
        server_default="DRAFT",
    )
    current_step = Column(String(32), nullable=False, default="welcome", server_default="welcome")
    organization_verification_status = Column(
        String(32),
        nullable=False,
        default="NOT_STARTED",
        server_default="NOT_STARTED",
    )
    provisioning_status = Column(
        String(32),
        nullable=False,
        default="NOT_STARTED",
        server_default="NOT_STARTED",
    )
    integration_status = Column(
        String(32),
        nullable=False,
        default="NOT_CONFIGURED",
        server_default="NOT_CONFIGURED",
    )
    assigned_reviewer_id = Column(String(128), nullable=True)
    review_status = Column(String(32), nullable=False, default="pending", server_default="pending")
    customer_status_explanation = Column(Text, nullable=True)
    referral_id = Column(String(128), nullable=True)
    invitation_id = Column(String(128), nullable=True)
    assisted_case_id = Column(String(128), nullable=True)
    metadata_json = Column("metadata", JSON, nullable=False, default=dict, server_default="{}")
    activation_workflow_id = Column(String(64), nullable=False)
    idempotency_key = Column(String(128), nullable=False)
    queue_job_id = Column(String(80), nullable=True)
    status = Column(String(24), nullable=False, default="queued", server_default="queued")
    submitted_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))
    updated_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc))


class OnboardingSubmissionRevision(Base):
    """Encrypted, immutable snapshot of each application submission attempt."""

    __tablename__ = "onboarding_submission_revisions"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id", "submission_id", "revision_number",
            name="uq_onboarding_submission_revision_number",
        ),
        UniqueConstraint(
            "tenant_id", "submission_id", "idempotency_key",
            name="uq_onboarding_submission_revision_idempotency",
        ),
        ForeignKeyConstraint(
            ["submission_id", "tenant_id", "organization_id"],
            [
                "onboarding_submissions.id",
                "onboarding_submissions.tenant_id",
                "onboarding_submissions.organization_id",
            ],
            name="fk_onboarding_revision_submission_scope",
            ondelete="CASCADE",
        ),
        Index(
            "ix_onboarding_submission_revisions_org_created",
            "tenant_id",
            "organization_id",
            "created_at",
        ),
        CheckConstraint(
            "status IN ('QUEUING', 'SUBMITTED', 'QUEUE_FAILED')",
            name="ck_onboarding_submission_revision_status",
        ),
        CheckConstraint(
            "revision_number > 0 AND length(trim(idempotency_key)) > 0",
            name="ck_onboarding_submission_revision_identity",
        ),
    )

    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(128), nullable=False)
    organization_id = Column(String(128), nullable=False)
    submission_id = Column(String(64), nullable=False)
    revision_number = Column(Integer, nullable=False)
    submitted_by_user_id = Column(String(128), nullable=False)
    idempotency_key = Column(String(64), nullable=False)
    status = Column(String(24), nullable=False, default="QUEUING", server_default="QUEUING")
    encrypted_snapshot = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))
    queued_at = Column(DateTime(timezone=True), nullable=True)


class OnboardingAgreementAcceptance(Base):
    """Versioned, immutable acceptance evidence for a submitted application."""

    __tablename__ = "onboarding_agreement_acceptances"
    __table_args__ = (
        UniqueConstraint(
            "submission_id", "agreement_id", "version",
            name="uq_onboarding_agreement_acceptance",
        ),
        ForeignKeyConstraint(
            ["submission_id", "tenant_id", "organization_id"],
            [
                "onboarding_submissions.id",
                "onboarding_submissions.tenant_id",
                "onboarding_submissions.organization_id",
            ],
            name="fk_onboarding_agreement_submission_scope",
            ondelete="CASCADE",
        ),
        Index(
            "ix_onboarding_agreement_org_accepted",
            "tenant_id",
            "organization_id",
            "accepted_at",
        ),
        CheckConstraint(
            "length(trim(agreement_id)) > 0 AND length(trim(version)) > 0",
            name="ck_onboarding_agreement_identity_nonempty",
        ),
    )

    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(128), nullable=False)
    organization_id = Column(String(128), nullable=False)
    submission_id = Column(String(64), nullable=False)
    agreement_id = Column(String(64), nullable=False)
    title = Column(String(160), nullable=False)
    version = Column(String(80), nullable=False)
    document_url = Column(String(2048), nullable=False)
    accepted_by_user_id = Column(String(128), nullable=False)
    accepted_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))


class OrganizationInvitation(Base):
    """Tenant-scoped invitation with a one-time hashed acceptance token."""

    __tablename__ = "organization_invitations"
    __table_args__ = (
        Index("ix_org_invitations_tenant_org_status", "tenant_id", "organization_id", "status"),
        Index("ix_org_invitations_tenant_email", "tenant_id", "email"),
        Index(
            "uq_org_invitations_pending_email",
            "tenant_id",
            "organization_id",
            "email",
            unique=True,
            postgresql_where=text("status = 'pending'"),
            sqlite_where=text("status = 'pending'"),
        ),
        Index("ix_org_invitations_access_request", "source_access_request_id"),
        UniqueConstraint("token_digest", name="uq_org_invitations_token_digest"),
        CheckConstraint("length(trim(tenant_id)) > 0", name="ck_org_invitations_tenant_nonempty"),
        CheckConstraint("length(trim(organization_id)) > 0", name="ck_org_invitations_org_nonempty"),
        CheckConstraint("length(trim(email)) > 0", name="ck_org_invitations_email_nonempty"),
        CheckConstraint("role IN ('owner', 'analyst', 'auditor')", name="ck_org_invitations_role"),
        CheckConstraint("status IN ('pending', 'accepted', 'revoked', 'expired')", name="ck_org_invitations_status"),
        CheckConstraint("provider_status IN ('unknown', 'accepted', 'failed')", name="ck_org_invitations_provider_status"),
        CheckConstraint(
            "invitation_type IN ('team', 'onboarding_admin')",
            name="ck_org_invitations_type",
        ),
        CheckConstraint(
            "purpose IN ('ASSISTED_ONBOARDING_ADMIN', "
            "'ASSISTED_ONBOARDING_ADMIN', 'TEAM_MEMBER')",
            name="ck_org_invitations_purpose",
        ),
        CheckConstraint("resend_count >= 0", name="ck_org_invitations_resend_count"),
    )

    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(128), nullable=False)
    organization_id = Column(String(128), nullable=False)
    email = Column(String(254), nullable=False)
    role = Column(String(32), nullable=False)
    invitee_name = Column(String(160), nullable=True)
    invitation_type = Column(String(32), nullable=False, default="team", server_default="team")
    assisted_case_id = Column(String(64), nullable=True)
    source_access_request_id = Column(String(64), nullable=True)
    purpose = Column(String(64), nullable=False, default="ASSISTED_ONBOARDING_ADMIN", server_default="ASSISTED_ONBOARDING_ADMIN")
    intended_administrator_name = Column(String(160), nullable=True)
    last_sent_at = Column(DateTime(timezone=True), nullable=True)
    resend_count = Column(Integer, nullable=False, default=0, server_default="0")
    token_digest = Column(String(64), nullable=False)
    status = Column(String(16), nullable=False, default="pending", server_default="pending")
    provider_status = Column(String(16), nullable=False, default="unknown", server_default="unknown")
    invited_by_user_id = Column(String(128), nullable=False)
    accepted_by_user_id = Column(String(128), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))
    expires_at = Column(DateTime(timezone=True), nullable=False)
    accepted_at = Column(DateTime(timezone=True), nullable=True)
    revoked_at = Column(DateTime(timezone=True), nullable=True)


class PasswordCredential(Base):
    """Versioned password credential; authentication state is not identity data."""

    __tablename__ = "iam_password_credentials"
    __table_args__ = (
        Index("ix_iam_password_credential_user_status", "tenant_id", "user_id", "status"),
        CheckConstraint("status IN ('ACTIVE', 'REVOKED', 'EXPIRED', 'COMPROMISED')", name="ck_iam_password_credential_status"),
        CheckConstraint("algorithm = 'argon2id'", name="ck_iam_password_credential_algorithm"),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_iam_password_credential_tenant_nonempty"),
    )

    credential_id = Column(String, primary_key=True)
    user_id = Column(String, nullable=False)
    tenant_id = Column(String, nullable=False)
    password_hash = Column(Text, nullable=False)
    algorithm = Column(String(32), nullable=False, default="argon2id", server_default="argon2id")
    parameters = Column(JSON, nullable=False, default=dict, server_default="{}")
    version = Column(Integer, nullable=False, default=1, server_default="1")
    status = Column(String(32), nullable=False, default="ACTIVE", server_default="ACTIVE")
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    changed_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=True)
    last_used_at = Column(DateTime(timezone=True), nullable=True)
    revoked_at = Column(DateTime(timezone=True), nullable=True)
    revoked_reason = Column(String(255), nullable=True)


class PasswordHistory(Base):
    """Immutable password hash history used to prevent credential reuse."""

    __tablename__ = "iam_password_history"
    __table_args__ = (
        Index("ix_iam_password_history_user_created", "tenant_id", "user_id", "created_at"),
        CheckConstraint("algorithm = 'argon2id'", name="ck_iam_password_history_algorithm"),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_iam_password_history_tenant_nonempty"),
    )

    history_id = Column(String, primary_key=True)
    user_id = Column(String, nullable=False)
    tenant_id = Column(String, nullable=False)
    password_hash = Column(Text, nullable=False)
    algorithm = Column(String(32), nullable=False, default="argon2id", server_default="argon2id")
    parameters = Column(JSON, nullable=False, default=dict, server_default="{}")
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)


class PasswordResetState(Base):
    """Hashed, single-use password reset state with explicit lifecycle."""

    __tablename__ = "iam_password_reset_states"
    __table_args__ = (
        Index("ix_iam_password_reset_user_status", "tenant_id", "user_id", "status"),
        CheckConstraint("status IN ('PENDING', 'USED', 'EXPIRED', 'REVOKED')", name="ck_iam_password_reset_status"),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_iam_password_reset_tenant_nonempty"),
    )

    reset_id = Column(String, primary_key=True)
    user_id = Column(String, nullable=False)
    tenant_id = Column(String, nullable=False)
    token_hash = Column(String(128), nullable=False, unique=True)
    status = Column(String(32), nullable=False, default="PENDING", server_default="PENDING")
    requested_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    consumed_at = Column(DateTime(timezone=True), nullable=True)
    attempts = Column(Integer, nullable=False, default=0, server_default="0")


class PasswordResetRequestLimit(Base):
    """Per-normalized-email reset request limits without storing the address."""

    __tablename__ = "iam_password_reset_request_limits"
    __table_args__ = (
        CheckConstraint("request_count >= 0", name="ck_password_reset_request_count_nonnegative"),
    )

    email_hash = Column(String(64), primary_key=True)
    window_started_at = Column(DateTime(timezone=True), nullable=False)
    request_count = Column(Integer, nullable=False, default=0, server_default="0")
    last_requested_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    updated_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)


class PasswordPolicy(Base):
    """Configurable password-age policy at platform, organization, or tenant scope."""

    __tablename__ = "iam_password_policies"
    __table_args__ = (
        UniqueConstraint("scope_type", "scope_id", name="uq_iam_password_policy_scope"),
        CheckConstraint("scope_type IN ('platform', 'organization', 'tenant')", name="ck_iam_password_policy_scope_type"),
        CheckConstraint("max_age_days IS NULL OR max_age_days >= 0", name="ck_iam_password_policy_max_age"),
        CheckConstraint("privileged_max_age_days IS NULL OR privileged_max_age_days >= 0", name="ck_iam_password_policy_privileged_age"),
        CheckConstraint("notify_before_days >= 0", name="ck_iam_password_policy_notify_before"),
    )

    policy_id = Column(String, primary_key=True)
    scope_type = Column(String(32), nullable=False)
    scope_id = Column(String(255), nullable=False)
    tenant_id = Column(String, nullable=True)
    enabled = Column(Boolean, nullable=False, default=True, server_default="true")
    max_age_days = Column(Integer, nullable=True)
    privileged_max_age_days = Column(Integer, nullable=True)
    notify_before_days = Column(Integer, nullable=False, default=14, server_default="14")
    force_change = Column(Boolean, nullable=False, default=True, server_default="true")
    emergency_rotation_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    updated_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc), nullable=False)


class PlatformIdentity(Base):
    """Platform-level identity and lifecycle boundary above tenant accounts."""

    __tablename__ = "iam_platforms"
    __table_args__ = (
        UniqueConstraint("slug", name="uq_iam_platform_slug"),
        CheckConstraint("status IN ('active', 'suspended', 'decommissioned')", name="ck_iam_platform_status"),
    )

    id = Column(String, primary_key=True)
    name = Column(String, nullable=False)
    slug = Column(String(128), nullable=False)
    status = Column(String(32), nullable=False, default="active", server_default="active")
    attributes = Column(JSON, nullable=False, default=dict, server_default="{}")
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    updated_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc), nullable=False)


class TenantRecord(Base):
    """Durable tenant identity, ownership, residency, and lifecycle state."""

    __tablename__ = "iam_tenants"
    __table_args__ = (
        UniqueConstraint("platform_id", "slug", name="uq_iam_tenant_platform_slug"),
        Index("ix_iam_tenants_platform_status", "platform_id", "status"),
        CheckConstraint("status IN ('provisioning', 'active', 'suspended', 'deleting', 'deleted')", name="ck_iam_tenant_status"),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_iam_tenant_identity_nonempty"),
    )

    tenant_id = Column(String, primary_key=True)
    platform_id = Column(String, nullable=False)
    name = Column(String, nullable=False)
    slug = Column(String(128), nullable=False)
    owner_user_id = Column(String, nullable=True)
    residency_region = Column(String(64), nullable=False, default="ke-central", server_default="ke-central")
    status = Column(String(32), nullable=False, default="provisioning", server_default="provisioning")
    attributes = Column(JSON, nullable=False, default=dict, server_default="{}")
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    updated_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc), nullable=False)


class ServiceIdentity(Base):
    """Tenant-owned non-human identity for services and workload credentials."""

    __tablename__ = "iam_service_identities"
    __table_args__ = (
        UniqueConstraint("tenant_id", "name", name="uq_iam_service_identity_tenant_name"),
        Index("ix_iam_service_identity_scope_status", "tenant_id", "status"),
        CheckConstraint("status IN ('active', 'suspended', 'revoked', 'decommissioned')", name="ck_iam_service_identity_status"),
        CheckConstraint("identity_type IN ('service', 'workload', 'machine')", name="ck_iam_service_identity_type"),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_iam_service_identity_tenant_nonempty"),
    )

    id = Column(String, primary_key=True)
    tenant_id = Column(String, nullable=False)
    name = Column(String(128), nullable=False)
    identity_type = Column(String(32), nullable=False, default="service", server_default="service")
    owner_user_id = Column(String, nullable=True)
    status = Column(String(32), nullable=False, default="active", server_default="active")
    scopes = Column(JSON, nullable=False, default=list, server_default="[]")
    attributes = Column(JSON, nullable=False, default=dict, server_default="{}")
    authorization_version = Column(Integer, nullable=False, default=1, server_default="1")
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    updated_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc), nullable=False)


class ApiClientIdentity(Base):
    """Tenant-owned application identity that may represent a human or service client."""

    __tablename__ = "iam_api_clients"
    __table_args__ = (
        UniqueConstraint("tenant_id", "client_identifier", name="uq_iam_api_client_identifier"),
        Index("ix_iam_api_client_tenant_status", "tenant_id", "status"),
        CheckConstraint("status IN ('active', 'suspended', 'revoked', 'expired')", name="ck_iam_api_client_status"),
        CheckConstraint("client_type IN ('confidential', 'public', 'service')", name="ck_iam_api_client_type"),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_iam_api_client_tenant_nonempty"),
    )

    id = Column(String, primary_key=True)
    tenant_id = Column(String, nullable=False)
    client_identifier = Column(String(128), nullable=False)
    name = Column(String(128), nullable=False)
    client_type = Column(String(32), nullable=False, default="confidential", server_default="confidential")
    service_identity_id = Column(String, nullable=True)
    owner_user_id = Column(String, nullable=True)
    status = Column(String(32), nullable=False, default="active", server_default="active")
    scopes = Column(JSON, nullable=False, default=list, server_default="[]")
    redirect_uris = Column(JSON, nullable=False, default=list, server_default="[]")
    attributes = Column(JSON, nullable=False, default=dict, server_default="{}")
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    updated_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc), nullable=False)


class ExternalIdentity(Base):
    """Stable tenant-scoped link between an external IdP subject and a local user."""

    __tablename__ = "iam_external_identities"
    __table_args__ = (
        UniqueConstraint("tenant_id", "issuer", "subject", name="uq_iam_external_identity_subject"),
        Index("ix_iam_external_identity_user", "tenant_id", "user_id"),
        CheckConstraint("status IN ('active', 'disabled', 'unlinked')", name="ck_iam_external_identity_status"),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_iam_external_identity_tenant_nonempty"),
    )

    id = Column(String, primary_key=True)
    tenant_id = Column(String, nullable=False)
    user_id = Column(String, nullable=False)
    provider_id = Column(String, nullable=True)
    issuer = Column(String(512), nullable=False)
    subject = Column(String(512), nullable=False)
    email = Column(String, nullable=True)
    status = Column(String(32), nullable=False, default="active", server_default="active")
    claims = Column(JSON, nullable=False, default=dict, server_default="{}")
    linked_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    last_seen_at = Column(DateTime(timezone=True), nullable=True)


class IAMRole(Base):
    """Database-backed role authority for tenant and organization authorization."""

    __tablename__ = "iam_roles"
    __table_args__ = (
        UniqueConstraint("tenant_id", "name", name="uq_iam_role_tenant_name"),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_iam_role_tenant_nonempty"),
    )

    id = Column(String, primary_key=True)
    tenant_id = Column(String, nullable=False)
    name = Column(String(128), nullable=False)
    description = Column(Text, nullable=True)
    status = Column(String(32), nullable=False, default="active", server_default="active")
    managed = Column(Boolean, nullable=False, default=False, server_default="false")
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)


class IAMPermission(Base):
    """Canonical action/resource permission catalog."""

    __tablename__ = "iam_permissions"
    __table_args__ = (UniqueConstraint("name", name="uq_iam_permission_name"),)

    id = Column(String, primary_key=True)
    name = Column(String(128), nullable=False)
    resource = Column(String(128), nullable=False)
    action = Column(String(64), nullable=False)
    description = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)


class IAMRolePermission(Base):
    """Many-to-many role permission binding."""

    __tablename__ = "iam_role_permissions"
    __table_args__ = (UniqueConstraint("role_id", "permission_id", name="uq_iam_role_permission"),)

    id = Column(String, primary_key=True)
    role_id = Column(String, nullable=False)
    permission_id = Column(String, nullable=False)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)


class IAMRoleBinding(Base):
    """Scoped assignment of a role to a user, service, or API client."""

    __tablename__ = "iam_role_bindings"
    __table_args__ = (
        UniqueConstraint("tenant_id", "subject_type", "subject_id", "role_id", "scope_type", "scope_id", name="uq_iam_role_binding"),
        Index("ix_iam_role_binding_subject", "tenant_id", "subject_type", "subject_id"),
        CheckConstraint("subject_type IN ('user', 'service', 'api_client')", name="ck_iam_role_binding_subject_type"),
        CheckConstraint("scope_type IN ('tenant', 'organization', 'team', 'resource')", name="ck_iam_role_binding_scope_type"),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_iam_role_binding_tenant_nonempty"),
    )

    id = Column(String, primary_key=True)
    tenant_id = Column(String, nullable=False)
    subject_type = Column(String(32), nullable=False)
    subject_id = Column(String, nullable=False)
    role_id = Column(String, nullable=False)
    scope_type = Column(String(32), nullable=False, default="tenant", server_default="tenant")
    scope_id = Column(String, nullable=False)
    status = Column(String(32), nullable=False, default="active", server_default="active")
    granted_by = Column(String, nullable=False)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)


class Organization(Base):
    """Top-level SaaS organization or customer tenant container."""

    __tablename__ = "organizations"
    __table_args__ = (
        UniqueConstraint("id", "tenant_id", name="uq_organizations_id_tenant"),
        Index("ix_organizations_tenant_slug", "tenant_id", "slug", unique=True),
        Index("ix_organizations_tenant_id", "tenant_id"),
        Index(
            "uq_organizations_tenant_registration_digest",
            "tenant_id",
            "registration_number_digest",
            unique=True,
            postgresql_where=text("registration_number_digest IS NOT NULL"),
            sqlite_where=text("registration_number_digest IS NOT NULL"),
        ),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_organizations_tenant_id_nonempty"),
        CheckConstraint(
            "onboarding_method IN ('SELF_SERVICE', 'ASSISTED')",
            name="ck_organizations_onboarding_method",
        ),
    )

    id = Column(String, primary_key=True)
    tenant_id = Column(String, nullable=False, default="default")
    name = Column(String, nullable=False)
    slug = Column(String, nullable=False)
    owner_user_id = Column(String, nullable=True)
    onboarding_method = Column(String(32), nullable=False, default="SELF_SERVICE", server_default="SELF_SERVICE")
    registration_number_digest = Column(String(64), nullable=True)
    status = Column(String, nullable=False, default="active")
    settings = Column(JSON, nullable=False, default=dict)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    updated_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc), nullable=False)


@event.listens_for(Organization, "before_delete")
def _reject_organization_delete(_mapper, _connection, _target) -> None:
    raise ValueError("Organization records are non-destructible; use lifecycle transitions")


class Team(Base):
    """Functional team within an organization."""

    __tablename__ = "teams"
    __table_args__ = (
        Index("ix_teams_organization_tenant", "organization_id", "tenant_id"),
        Index("ix_teams_slug", "tenant_id", "slug", unique=False),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_teams_tenant_id_nonempty"),
    )

    id = Column(String, primary_key=True)
    tenant_id = Column(String, nullable=False, default="default")
    organization_id = Column(String, nullable=False)
    name = Column(String, nullable=False)
    slug = Column(String, nullable=False)
    description = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)


class Department(Base):
    """Department or sub-unit under a team or organization."""

    __tablename__ = "departments"
    __table_args__ = (
        Index("ix_departments_organization_tenant", "organization_id", "tenant_id"),
        Index("ix_departments_team", "team_id"),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_departments_tenant_id_nonempty"),
    )

    id = Column(String, primary_key=True)
    tenant_id = Column(String, nullable=False, default="default")
    organization_id = Column(String, nullable=False)
    team_id = Column(String, nullable=True)
    name = Column(String, nullable=False)
    slug = Column(String, nullable=False)
    description = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)


class OrganizationMembership(Base):
    """Associates users with organizations, teams, and departments."""

    __tablename__ = "organization_memberships"
    __table_args__ = (
        Index("ix_org_membership_user_tenant", "tenant_id", "user_id"),
        Index("ix_org_membership_org", "organization_id"),
        UniqueConstraint(
            "tenant_id",
            "organization_id",
            "user_id",
            name="uq_organization_membership_user_org",
        ),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_organization_memberships_tenant_id_nonempty"),
        CheckConstraint("role IN ('owner', 'analyst', 'auditor')", name="ck_organization_memberships_role"),
    )

    id = Column(String, primary_key=True)
    tenant_id = Column(String, nullable=False, default="default")
    user_id = Column(String, nullable=False)
    organization_id = Column(String, nullable=False)
    team_id = Column(String, nullable=True)
    department_id = Column(String, nullable=True)
    role = Column(String, nullable=False, default="auditor", server_default="auditor")
    active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)


class OrganizationApproval(Base):
    """Approval workflow records for SaaS org onboarding and lifecycle changes."""

    __tablename__ = "organization_approvals"
    __table_args__ = (
        Index("ix_org_approval_tenant", "tenant_id", "status"),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_organization_approvals_tenant_id_nonempty"),
    )

    id = Column(String, primary_key=True)
    tenant_id = Column(String, nullable=False, default="default")
    organization_id = Column(String, nullable=True)
    request_type = Column(String, nullable=False, default="create")
    requested_by = Column(String, nullable=False)
    approver_id = Column(String, nullable=True)
    status = Column(String, nullable=False, default="pending")
    reason = Column(Text, nullable=True)
    approval_metadata = Column(JSON, nullable=True, default=dict)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    reviewed_at = Column(DateTime(timezone=True), nullable=True)


class OnboardingTimelineEvent(Base):
    """Append-only, tenant-scoped event history for onboarding applications."""

    __tablename__ = "onboarding_timeline_events"
    __table_args__ = (
        UniqueConstraint("tenant_id", "idempotency_key", name="uq_onboarding_timeline_idempotency"),
        Index(
            "ix_onboarding_timeline_org_created",
            "tenant_id",
            "organization_id",
            "created_at",
        ),
        CheckConstraint(
            "visibility IN ('customer', 'internal', 'partner')",
            name="ck_onboarding_timeline_visibility",
        ),
        CheckConstraint(
            "length(trim(event_type)) > 0 AND length(trim(idempotency_key)) > 0",
            name="ck_onboarding_timeline_identity",
        ),
    )

    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(128), nullable=False)
    organization_id = Column(String(128), nullable=False)
    submission_id = Column(String(64), nullable=True)
    event_type = Column(String(80), nullable=False)
    from_status = Column(String(32), nullable=True)
    to_status = Column(String(32), nullable=True)
    actor_user_id = Column(String(128), nullable=True)
    visibility = Column(String(16), nullable=False, default="customer", server_default="customer")
    details = Column(JSON, nullable=False, default=dict, server_default="{}")
    idempotency_key = Column(String(128), nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))


class AssistedOnboardingRequest(Base):
    """Public assisted-onboarding request with encrypted customer-provided details."""

    __tablename__ = "assisted_onboarding_requests"
    __table_args__ = (
        UniqueConstraint("reference_number", name="uq_assisted_request_reference"),
        UniqueConstraint("idempotency_key", name="uq_assisted_request_idempotency"),
        Index("ix_assisted_request_status_created", "status", "created_at"),
        Index("ix_assisted_request_status_updated", "status", "updated_at"),
        Index("ix_assisted_request_type_created", "request_type", "created_at"),
        Index("ix_assisted_request_duplicate_created", "possible_duplicate", "created_at"),
        Index("ix_assisted_request_work_email", "work_email"),
        Index(
            "uq_assisted_membership_request_pending",
            "requested_organization_id",
            "work_email",
            unique=True,
            postgresql_where=text(
                "request_type = 'membership_access' AND status IN "
                "('RECEIVED', 'CONTACT_PENDING', 'CONTACTED', 'IN_PROGRESS', 'ON_HOLD', 'APPROVED')"
            ),
            sqlite_where=text(
                "request_type = 'membership_access' AND status IN "
                "('RECEIVED', 'CONTACT_PENDING', 'CONTACTED', 'IN_PROGRESS', 'ON_HOLD', 'APPROVED')"
            ),
        ),
        Index("ix_assisted_request_membership_org", "requested_organization_id", "request_type", "status"),
        Index("ix_assisted_request_organization_fingerprint", "organization_name_fingerprint"),
        Index("ix_assisted_request_registration_fingerprint", "registration_number_fingerprint"),
        CheckConstraint(
            "status IN ('RECEIVED', 'CONTACT_PENDING', 'CONTACTED', 'IN_PROGRESS', "
            "'ON_HOLD', 'APPROVED', 'REJECTED', 'CONVERTED_TO_CASE', 'FULFILLED', "
            "'CLOSED', 'CANCELLED', 'EXPIRED', 'DUPLICATE', 'SPAM')",
            name="ck_assisted_request_status",
        ),
        CheckConstraint("length(trim(full_name)) > 0", name="ck_assisted_request_name"),
        CheckConstraint("length(trim(work_email)) > 0", name="ck_assisted_request_email"),
        CheckConstraint("requested_role IN ('owner', 'analyst', 'auditor')", name="ck_assisted_request_requested_role"),
        CheckConstraint("consent_at IS NOT NULL", name="ck_assisted_request_consent"),
    )

    id = Column(String(64), primary_key=True)
    reference_number = Column(String(40), nullable=False)
    idempotency_key = Column(String(36), nullable=False)
    payload_fingerprint = Column(String(64), nullable=False)
    idempotency_client_fingerprint = Column(String(64), nullable=False)
    full_name = Column(String(150), nullable=False)
    work_email = Column(String(254), nullable=False)
    organization_name = Column(String(200), nullable=False)
    request_type = Column(String(32), nullable=True)
    requested_role = Column(String(24), nullable=False, default="owner", server_default="owner")
    requested_organization_id = Column(String(128), nullable=True)
    requester_user_id = Column(String(128), nullable=True)
    resubmission_allowed = Column(Boolean, nullable=False, default=False, server_default=text("false"))
    possible_duplicate = Column(Boolean, nullable=False, default=False, server_default=text("false"))
    duplicate_reference = Column(String(40), nullable=True)
    duplicate_match_reasons = Column(JSON, nullable=False, default=list, server_default="[]")
    organization_name_fingerprint = Column(String(64), nullable=True)
    registration_number_fingerprint = Column(String(64), nullable=True)
    status = Column(String(32), nullable=False, default="RECEIVED", server_default="RECEIVED")
    customer_visible_update = Column(String(1000), nullable=True)
    encrypted_details = Column(Text, nullable=False)
    tracking_token_hash = Column(String(64), nullable=False)
    tracking_expires_at = Column(DateTime(timezone=True), nullable=False)
    expired_at = Column(DateTime(timezone=True), nullable=True)
    consent_at = Column(DateTime(timezone=True), nullable=False)
    converted_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))
    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )


class AssistedOnboardingRequestEvent(Base):
    """Append-only audit events for public assisted-onboarding requests."""

    __tablename__ = "assisted_onboarding_request_events"
    __table_args__ = (
        ForeignKeyConstraint(
            ["request_id"],
            ["assisted_onboarding_requests.id"],
            ondelete="CASCADE",
            name="fk_assisted_request_event_request",
        ),
        UniqueConstraint("request_id", "idempotency_key", name="uq_assisted_request_event_idempotency"),
        Index("ix_assisted_request_event_created", "request_id", "created_at"),
        CheckConstraint(
            "length(trim(event_type)) > 0 AND length(trim(idempotency_key)) > 0",
            name="ck_assisted_request_event_identity",
        ),
    )

    id = Column(String(64), primary_key=True)
    request_id = Column(String(64), nullable=False)
    event_type = Column(String(80), nullable=False)
    from_status = Column(String(32), nullable=True)
    to_status = Column(String(32), nullable=True)
    actor_user_id = Column(String(128), nullable=True)
    details = Column(JSON, nullable=False, default=dict, server_default="{}")
    idempotency_key = Column(String(128), nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))


class AssistedOnboardingCase(Base):
    """Internal case record whose customer information is encrypted at rest."""

    __tablename__ = "assisted_onboarding_cases"
    __table_args__ = (
        ForeignKeyConstraint(
            ["source_request_id"],
            ["assisted_onboarding_requests.id"],
            name="fk_assisted_case_source_request",
        ),
        UniqueConstraint("source_request_id", name="uq_assisted_case_source_request"),
        Index("ix_assisted_onboarding_tenant_status_created", "tenant_id", "status", "created_at"),
        CheckConstraint(
            "status IN ('open', 'information_collection', 'document_collection', "
            "'administrator_pending', 'awaiting_administrator', 'invitation_sent', "
            "'awaiting_admin_review', 'admin_review_in_progress', 'ready_for_submission', "
            "'in_progress', 'submitted', 'under_review', 'action_required', 'approved', "
            "'provisioning', 'active', 'rejected', 'withdrawn', 'closed', 'cancelled')",
            name="ck_assisted_onboarding_status",
        ),
    )

    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(128), nullable=False)
    source_request_id = Column(String(64), nullable=True)
    organization_id = Column(String(128), nullable=True)
    assigned_to_user_id = Column(String(128), nullable=True)
    created_by_user_id = Column(String(128), nullable=False)
    invitation_id = Column(String(64), nullable=True)
    status = Column(String(32), nullable=False, default="open", server_default="open")
    encrypted_details = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))
    updated_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))


class AssistedOnboardingContactActivity(Base):
    """Encrypted, append-only business-contact record for an assisted case."""

    __tablename__ = "assisted_onboarding_contact_activities"
    __table_args__ = (
        ForeignKeyConstraint(
            ["case_id"],
            ["assisted_onboarding_cases.id"],
            ondelete="CASCADE",
            name="fk_assisted_contact_activity_case",
        ),
        Index(
            "ix_assisted_contact_activity_case_time",
            "tenant_id",
            "case_id",
            "occurred_at",
        ),
        CheckConstraint(
            "activity_type IN ('initial_contact', 'follow_up_call', 'email', 'meeting', "
            "'video_consultation', 'business_response', 'missed_contact', 'other')",
            name="ck_assisted_contact_activity_type",
        ),
        CheckConstraint(
            "contact_method IN ('email', 'phone', 'meeting', 'video', 'other')",
            name="ck_assisted_contact_method",
        ),
        CheckConstraint(
            "outcome IN ('contact_successful', 'no_response', 'callback_requested', "
            "'interested', 'not_interested', 'needs_information', 'postponed', 'other')",
            name="ck_assisted_contact_outcome",
        ),
    )

    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(128), nullable=False)
    case_id = Column(String(64), nullable=False)
    actor_user_id = Column(String(128), nullable=False)
    activity_type = Column(String(32), nullable=False)
    contact_method = Column(String(16), nullable=False)
    outcome = Column(String(32), nullable=False)
    encrypted_details = Column(Text, nullable=False)
    occurred_at = Column(DateTime(timezone=True), nullable=False)
    follow_up_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))


class AssistedOnboardingFollowUpTask(Base):
    """Encrypted follow-up task with an explicit operational status."""

    __tablename__ = "assisted_onboarding_follow_up_tasks"
    __table_args__ = (
        ForeignKeyConstraint(
            ["case_id"],
            ["assisted_onboarding_cases.id"],
            ondelete="CASCADE",
            name="fk_assisted_follow_up_case",
        ),
        ForeignKeyConstraint(
            ["source_activity_id"],
            ["assisted_onboarding_contact_activities.id"],
            name="fk_assisted_follow_up_activity",
        ),
        Index(
            "ix_assisted_follow_up_due",
            "tenant_id",
            "status",
            "due_at",
        ),
        Index(
            "ix_assisted_follow_up_case",
            "tenant_id",
            "case_id",
            "status",
        ),
        CheckConstraint(
            "status IN ('open', 'completed', 'cancelled')",
            name="ck_assisted_follow_up_status",
        ),
    )

    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(128), nullable=False)
    case_id = Column(String(64), nullable=False)
    source_activity_id = Column(String(64), nullable=True)
    created_by_user_id = Column(String(128), nullable=False)
    encrypted_details = Column(Text, nullable=False)
    due_at = Column(DateTime(timezone=True), nullable=False)
    status = Column(String(16), nullable=False, default="open", server_default="open")
    completed_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))
    updated_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))


class AssistedOnboardingSession(Base):
    """Persisted scheduling record for an assisted onboarding session."""

    __tablename__ = "assisted_onboarding_sessions"
    __table_args__ = (
        ForeignKeyConstraint(
            ["case_id"],
            ["assisted_onboarding_cases.id"],
            ondelete="CASCADE",
            name="fk_assisted_session_case",
        ),
        Index(
            "ix_assisted_session_representative_start",
            "tenant_id",
            "representative_user_id",
            "status",
            "starts_at",
        ),
        Index(
            "ix_assisted_session_case_start",
            "tenant_id",
            "case_id",
            "starts_at",
        ),
        CheckConstraint(
            "session_type IN ('in_person', 'video_meeting', 'telephone', 'other')",
            name="ck_assisted_session_type",
        ),
        CheckConstraint(
            "status IN ('scheduled', 'confirmed', 'rescheduled', 'completed', 'cancelled', 'missed')",
            name="ck_assisted_session_status",
        ),
        CheckConstraint("starts_at < ends_at", name="ck_assisted_session_time_range"),
    )

    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(128), nullable=False)
    case_id = Column(String(64), nullable=False)
    representative_user_id = Column(String(128), nullable=False)
    created_by_user_id = Column(String(128), nullable=False)
    starts_at = Column(DateTime(timezone=True), nullable=False)
    ends_at = Column(DateTime(timezone=True), nullable=False)
    time_zone = Column(String(64), nullable=False)
    session_type = Column(String(24), nullable=False)
    status = Column(String(16), nullable=False, default="scheduled", server_default="scheduled")
    encrypted_details = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))
    updated_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))


class OnboardingPartner(Base):
    """Partner identity and permission state for referral attribution."""

    __tablename__ = "onboarding_partners"
    __table_args__ = (
        UniqueConstraint("tenant_id", "user_id", name="uq_onboarding_partner_user"),
        Index("ix_onboarding_partner_tenant_status", "tenant_id", "status"),
        CheckConstraint(
            "status IN ('pending', 'active', 'suspended', 'revoked')",
            name="ck_onboarding_partner_status",
        ),
    )

    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(128), nullable=False)
    user_id = Column(String(128), nullable=False)
    display_name = Column(String(160), nullable=False)
    status = Column(String(16), nullable=False, default="pending", server_default="pending")
    visibility_permissions = Column(JSON, nullable=False, default=list, server_default="[]")
    created_by_user_id = Column(String(128), nullable=False)
    approved_by_user_id = Column(String(128), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))
    updated_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))


class PartnerReferral(Base):
    """Opaque referral link; only a digest of its public code is persisted."""

    __tablename__ = "partner_referrals"
    __table_args__ = (
        UniqueConstraint("code_digest", name="uq_partner_referral_code_digest"),
        Index("ix_partner_referrals_tenant_partner_status", "tenant_id", "partner_id", "status"),
        CheckConstraint(
            "status IN ('active', 'revoked', 'expired')",
            name="ck_partner_referral_status",
        ),
    )

    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(128), nullable=False)
    partner_id = Column(String(64), nullable=False)
    code_digest = Column(String(64), nullable=False)
    status = Column(String(16), nullable=False, default="active", server_default="active")
    created_by_user_id = Column(String(128), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))
    revoked_at = Column(DateTime(timezone=True), nullable=True)


class PartnerReferralAttribution(Base):
    """Immutable attribution of one organization to one referral link."""

    __tablename__ = "partner_referral_attributions"
    __table_args__ = (
        UniqueConstraint("tenant_id", "organization_id", name="uq_partner_attribution_org"),
        Index("ix_partner_attribution_partner_created", "tenant_id", "partner_id", "created_at"),
    )

    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(128), nullable=False)
    partner_id = Column(String(64), nullable=False)
    referral_id = Column(String(64), nullable=False)
    organization_id = Column(String(128), nullable=False)
    referred_user_id = Column(String(128), nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))


class OnboardingProvisioningJob(Base):
    """Retryable provisioning state, separate from application approval state."""

    __tablename__ = "onboarding_provisioning_jobs"
    __table_args__ = (
        UniqueConstraint("tenant_id", "organization_id", name="uq_onboarding_provisioning_org"),
        Index("ix_onboarding_provisioning_tenant_status", "tenant_id", "status", "created_at"),
        CheckConstraint(
            "status IN ('queued', 'processing', 'completed', 'failed', 'cancelled')",
            name="ck_onboarding_provisioning_status",
        ),
        CheckConstraint("attempt_count >= 0", name="ck_onboarding_provisioning_attempts"),
        CheckConstraint("cycle_number > 0", name="ck_onboarding_provisioning_cycle"),
    )

    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(128), nullable=False)
    organization_id = Column(String(128), nullable=False)
    submission_id = Column(String(64), nullable=False)
    status = Column(String(16), nullable=False, default="queued", server_default="queued")
    attempt_count = Column(Integer, nullable=False, default=0, server_default="0")
    cycle_number = Column(Integer, nullable=False, default=1, server_default="1")
    last_error_code = Column(String(64), nullable=True)
    idempotency_key = Column(String(128), nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))
    updated_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))
    started_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)


class OnboardingProvisioningStep(Base):
    """Append-only provisioning milestone recorded for one retry attempt."""

    __tablename__ = "onboarding_provisioning_steps"
    __table_args__ = (
        ForeignKeyConstraint(
            ["job_id"],
            ["onboarding_provisioning_jobs.id"],
            name="fk_onboarding_provisioning_step_job",
            ondelete="CASCADE",
        ),
        UniqueConstraint(
            "tenant_id",
            "job_id",
            "attempt_number",
            "step_key",
            name="uq_onboarding_provisioning_step_attempt",
        ),
        Index(
            "ix_onboarding_provisioning_step_org_created",
            "tenant_id",
            "organization_id",
            "created_at",
        ),
        CheckConstraint(
            "status IN ('completed', 'failed')",
            name="ck_onboarding_provisioning_step_status",
        ),
        CheckConstraint("attempt_number > 0", name="ck_onboarding_provisioning_step_attempt"),
        CheckConstraint("step_order > 0", name="ck_onboarding_provisioning_step_order"),
    )

    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(128), nullable=False)
    organization_id = Column(String(128), nullable=False)
    submission_id = Column(String(64), nullable=False)
    job_id = Column(String(64), nullable=False)
    attempt_number = Column(Integer, nullable=False)
    step_order = Column(Integer, nullable=False)
    step_key = Column(String(64), nullable=False)
    status = Column(String(16), nullable=False)
    error_code = Column(String(64), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))
    completed_at = Column(DateTime(timezone=True), nullable=False)


class OnboardingApplicationDecision(Base):
    """Immutable application decision with separate customer and internal reasons."""

    __tablename__ = "onboarding_application_decisions"
    __table_args__ = (
        Index(
            "ix_onboarding_application_decision_submission",
            "tenant_id",
            "submission_id",
            "decided_at",
        ),
        CheckConstraint(
            "decision IN ('approve', 'reject', 'request_information', "
            "'request_verification', 'start_review')",
            name="ck_onboarding_application_decision_type",
        ),
        CheckConstraint(
            "category IN ('not_specified', 'invalid_organization', "
            "'incomplete_documentation', 'failed_verification', "
            "'unauthorized_representative', 'duplicate_application', "
            "'security_compliance', 'eligibility', 'other')",
            name="ck_onboarding_application_decision_category",
        ),
    )

    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(128), nullable=False)
    organization_id = Column(String(128), nullable=False)
    submission_id = Column(String(64), nullable=False)
    decision = Column(String(32), nullable=False)
    category = Column(String(32), nullable=False, default="not_specified")
    customer_reason = Column(Text, nullable=False)
    internal_reason = Column(Text, nullable=True)
    reviewer_id = Column(String(128), nullable=False)
    reapplication_allowed = Column(Boolean, nullable=False, default=False)
    appeal_allowed = Column(Boolean, nullable=False, default=False)
    appeal_deadline = Column(DateTime(timezone=True), nullable=True)
    decided_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))


class OnboardingInformationRequest(Base):
    """Applicant-visible, section-scoped information request and response."""

    __tablename__ = "onboarding_information_requests"
    __table_args__ = (
        ForeignKeyConstraint(
            ["submission_id", "tenant_id", "organization_id"],
            [
                "onboarding_submissions.id",
                "onboarding_submissions.tenant_id",
                "onboarding_submissions.organization_id",
            ],
            name="fk_onboarding_information_request_submission_scope",
            ondelete="CASCADE",
        ),
        Index(
            "ix_onboarding_information_request_submission_status",
            "tenant_id",
            "submission_id",
            "status",
            "requested_at",
        ),
        CheckConstraint(
            "section IN ('business_information', 'organization_details', 'ownership_contacts', "
            "'documents', 'mpesa', 'security_access', 'review')",
            name="ck_onboarding_information_request_section",
        ),
        CheckConstraint(
            "responsible_party IN ('applicant', 'representative', 'business')",
            name="ck_onboarding_information_request_responsible_party",
        ),
        CheckConstraint(
            "status IN ('open', 'responded', 'resolved', 'cancelled')",
            name="ck_onboarding_information_request_status",
        ),
    )

    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(128), nullable=False)
    organization_id = Column(String(128), nullable=False)
    submission_id = Column(String(64), nullable=False)
    decision_id = Column(String(64), nullable=False)
    requested_by_user_id = Column(String(128), nullable=False)
    section = Column(String(32), nullable=False)
    responsible_party = Column(String(16), nullable=False, default="applicant")
    encrypted_request = Column(Text, nullable=False)
    status = Column(String(16), nullable=False, default="open", server_default="open")
    due_at = Column(DateTime(timezone=True), nullable=True)
    requested_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))
    encrypted_response = Column(Text, nullable=True)
    responded_at = Column(DateTime(timezone=True), nullable=True)
    resolved_by_user_id = Column(String(128), nullable=True)
    resolved_at = Column(DateTime(timezone=True), nullable=True)


class OnboardingReapplication(Base):
    """Links a new independent application to a previous application."""

    __tablename__ = "onboarding_reapplications"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "previous_submission_id",
            "new_submission_id",
            name="uq_onboarding_reapplication_pair",
        ),
        UniqueConstraint(
            "tenant_id",
            "previous_submission_id",
            name="uq_onboarding_reapplication_origin",
        ),
        CheckConstraint("length(trim(policy_snapshot)) > 0", name="ck_onboarding_reapplication_policy"),
    )

    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(128), nullable=False)
    organization_id = Column(String(128), nullable=False)
    previous_submission_id = Column(String(64), nullable=False)
    new_submission_id = Column(String(64), nullable=False)
    requested_by_user_id = Column(String(128), nullable=False)
    policy_snapshot = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))


class OnboardingAppeal(Base):
    """Independent appeal record linked to an original application rejection."""

    __tablename__ = "onboarding_appeals"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "original_submission_id",
            name="uq_onboarding_original_appeal",
        ),
        Index("ix_onboarding_appeal_tenant_status", "tenant_id", "status", "submitted_at"),
        CheckConstraint(
            "status IN ('AVAILABLE', 'SUBMITTED', 'UNDER_REVIEW', 'UPHELD', 'OVERTURNED', 'CLOSED')",
            name="ck_onboarding_appeal_status",
        ),
    )

    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(128), nullable=False)
    organization_id = Column(String(128), nullable=False)
    original_submission_id = Column(String(64), nullable=False)
    status = Column(String(24), nullable=False, default="SUBMITTED")
    explanation = Column(Text, nullable=False)
    evidence = Column(JSON, nullable=False, default=list)
    submitted_by_user_id = Column(String(128), nullable=False)
    submitted_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))
    assigned_reviewer_id = Column(String(128), nullable=True)
    decision_reason = Column(Text, nullable=True)
    decided_by_user_id = Column(String(128), nullable=True)
    decided_at = Column(DateTime(timezone=True), nullable=True)


class OnboardingVerificationRequest(Base):
    """Structured further-verification request linked to one application review."""

    __tablename__ = "onboarding_verification_requests"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "submission_id",
            "decision_id",
            name="uq_onboarding_verification_request",
        ),
        Index(
            "ix_onboarding_verification_request_tenant_status",
            "tenant_id",
            "status",
            "requested_at",
        ),
        CheckConstraint(
            "status IN ('REQUESTED', 'SUBMITTED', 'UNDER_REVIEW', 'SATISFIED', 'REJECTED', 'CANCELLED')",
            name="ck_onboarding_verification_request_status",
        ),
    )

    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(128), nullable=False)
    organization_id = Column(String(128), nullable=False)
    submission_id = Column(String(64), nullable=False)
    decision_id = Column(String(64), nullable=False)
    requester_user_id = Column(String(128), nullable=False)
    status = Column(String(24), nullable=False, default="REQUESTED")
    requirements = Column(JSON, nullable=False, default=list)
    customer_message = Column(Text, nullable=False)
    requested_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))
    submitted_at = Column(DateTime(timezone=True), nullable=True)
    reviewed_at = Column(DateTime(timezone=True), nullable=True)
    reviewer_user_id = Column(String(128), nullable=True)


class TenantLifecycleEvent(Base):
    """Append-only tenant suspension, deactivation, rejection, and reactivation event."""

    __tablename__ = "tenant_lifecycle_events"
    __table_args__ = (
        Index("ix_tenant_lifecycle_event_tenant_created", "tenant_id", "created_at"),
        CheckConstraint(
            "event_type IN ('approved', 'approval_required', 'activated', 'rejected', "
            "'suspended', 'deactivated', 'terminated', 'reactivated')",
            name="ck_tenant_lifecycle_event_type",
        ),
    )

    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(128), nullable=False)
    organization_id = Column(String(128), nullable=True)
    submission_id = Column(String(64), nullable=True)
    event_type = Column(String(24), nullable=False)
    reason = Column(Text, nullable=True)
    actor_user_id = Column(String(128), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))


@event.listens_for(TenantLifecycleEvent, "before_update")
def _reject_tenant_lifecycle_event_update(_mapper, _connection, _target) -> None:
    raise ValueError("Tenant lifecycle history is append-only")


@event.listens_for(TenantLifecycleEvent, "before_delete")
def _reject_tenant_lifecycle_event_delete(_mapper, _connection, _target) -> None:
    raise ValueError("Tenant lifecycle history is append-only")


class OnboardingInAppNotification(Base):
    """User-scoped in-app onboarding notification with read tracking."""

    __tablename__ = "onboarding_in_app_notifications"
    __table_args__ = (
        UniqueConstraint("tenant_id", "idempotency_key", name="uq_onboarding_notification_idempotency"),
        Index(
            "ix_onboarding_notification_user_created",
            "tenant_id",
            "user_id",
            "created_at",
        ),
        CheckConstraint("length(trim(title)) > 0", name="ck_onboarding_notification_title"),
    )

    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(128), nullable=False)
    user_id = Column(String(128), nullable=False)
    organization_id = Column(String(128), nullable=True)
    notification_type = Column(String(64), nullable=False)
    title = Column(String(160), nullable=False)
    message = Column(String(1000), nullable=False)
    href = Column(String(512), nullable=True)
    idempotency_key = Column(String(128), nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))
    read_at = Column(DateTime(timezone=True), nullable=True)


class TenantConfiguration(Base):
    """Tenant-wide configuration and feature flags."""

    __tablename__ = "tenant_configurations"
    __table_args__ = (
        Index("ix_tenant_config_unique", "tenant_id", unique=True),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_tenant_configurations_tenant_id_nonempty"),
    )

    id = Column(String, primary_key=True)
    tenant_id = Column(String, nullable=False, default="default")
    organization_id = Column(String, nullable=True)
    config = Column(JSON, nullable=False, default=dict)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    updated_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc), nullable=False)


class TenantLimit(Base):
    """Enforced limit for a tenant or organization metric."""

    __tablename__ = "tenant_limits"
    __table_args__ = (
        Index("ix_tenant_limits_tenant_metric", "tenant_id", "organization_id", "metric_name", "period", unique=True),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_tenant_limits_tenant_id_nonempty"),
    )

    id = Column(String, primary_key=True)
    tenant_id = Column(String, nullable=False, default="default")
    organization_id = Column(String, nullable=False)
    metric_name = Column(String, nullable=False)
    limit_value = Column(Float, nullable=False, default=0.0)
    period = Column(String, nullable=False, default="monthly")
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)


class TransactionProvenance(Base):
    """Provenance + data-quality snapshot for one transaction lifecycle.

    This is the Phase 9 exit-gate anchor: it answers where data originated,
    what changed it, which service processed it, which version processed it,
    and what the final decision was. The table is append-only once finalized.
    """

    __tablename__ = "transaction_provenances"
    __table_args__ = (
        Index("ix_prov_tenant_final", "tenant_id", "final_decision"),
        Index("ix_prov_tenant_created", "tenant_id", "created_at"),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_prov_tenant_id_nonempty"),
    )

    id = Column(String, primary_key=True, default=lambda: f"prov_{uuid.uuid4().hex}")
    tenant_id = Column(String, nullable=False)
    transaction_id = Column(String, nullable=False)
    provider_id = Column(String, nullable=False)
    lineage_id = Column(String, nullable=False)
    event_id = Column(String, nullable=False)
    schema_version = Column(String(64), nullable=False, default="1.0")
    pipeline_version = Column(String(64), nullable=False, default="1.0")
    quality_rule_version = Column(String(64), nullable=False, default="transaction-v2", server_default="transaction-v2")
    raw_payload_sha256 = Column(String(64), nullable=False)
    provider_payload_sha256 = Column(String(64), nullable=True)
    provider_source_ip = Column(String, nullable=True)
    provider_signature_verified = Column(Boolean, nullable=False, default=False)
    normalized_payload_sha256 = Column(String(64), nullable=True)
    normalized_at = Column(DateTime(timezone=True), nullable=True)
    fraud_decision = Column(String, nullable=True)
    fraud_checked_at = Column(DateTime(timezone=True), nullable=True)
    reconciliation_decision = Column(String, nullable=True)
    reconciliation_checked_at = Column(DateTime(timezone=True), nullable=True)
    final_decision = Column(String, nullable=True)
    dq_status = Column(String(16), nullable=False, default="pass")
    dq_completeness = Column(Numeric(5, 4), nullable=True, default=None)
    dq_validity = Column(Numeric(5, 4), nullable=True, default=None)
    dq_accuracy = Column(Numeric(5, 4), nullable=True, default=None)
    dq_timeliness = Column(Numeric(5, 4), nullable=True, default=None)
    dq_consistency = Column(Numeric(5, 4), nullable=True, default=None)
    dq_uniqueness = Column(Numeric(5, 4), nullable=True, default=None)
    dq_failures = Column(JSON, nullable=False, default=list)
    dq_dimension_status = Column(JSON, nullable=False, default=dict, server_default="{}")
    dq_warnings = Column(JSON, nullable=False, default=list)
    dq_checked_at = Column(DateTime(timezone=True), nullable=False)
    lineage_snapshot = Column(JSON, nullable=False, default=list)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    finalized_at = Column(DateTime(timezone=True), nullable=True)


class QuarantineRecord(Base):
    """Quarantined payload that failed one or more data-quality checks.

    Quarantine is the safe destination for bad records. Nothing from quarantine
    automatically contaminates production transaction datasets.
    """

    __tablename__ = "quarantine_records"
    __table_args__ = (
        Index("ix_quarantine_tenant_reason", "tenant_id", "reason"),
        Index("ix_quarantine_tenant_org_status", "tenant_id", "organization_id", "status", "created_at"),
        Index("ix_quarantine_import_record", "tenant_id", "source_import_id", "source_record_number"),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_quarantine_tenant_id_nonempty"),
        CheckConstraint("status IN ('quarantined', 'rejected', 'corrected', 'reprocessing', 'reprocessed', 'reprocess_failed')", name="ck_quarantine_status"),
    )

    id = Column(String, primary_key=True, default=lambda: f"q_{uuid.uuid4().hex}")
    tenant_id = Column(String, nullable=False)
    organization_id = Column(String(128), nullable=True)
    source_type = Column(String(64), nullable=True)
    source_import_id = Column(String, nullable=True)
    source_record_number = Column(Integer, nullable=True)
    quality_rule_version = Column(String(64), nullable=False, default="transaction-v2", server_default="transaction-v2")
    normalized_payload = Column(JSON, nullable=True)
    transaction_id = Column(String, nullable=True)
    provider_id = Column(String, nullable=False)
    lineage_id = Column(String, nullable=True)
    reason = Column(String, nullable=False)
    failure_rule = Column(String, nullable=True)
    payload = Column(JSON, nullable=False)
    payload_sha256 = Column(String(64), nullable=False)
    rejection_context = Column(JSON, nullable=True)
    status = Column(String(24), nullable=False, default="quarantined", server_default="quarantined")
    reviewed_by = Column(String, nullable=True)
    reviewed_at = Column(DateTime(timezone=True), nullable=True)
    review_reason = Column(String(512), nullable=True)
    review_action = Column(String(32), nullable=True)
    correction_payload = Column(JSON, nullable=True)
    reprocessed_at = Column(DateTime(timezone=True), nullable=True)
    reprocessed_transaction_id = Column(String(128), nullable=True)
    source_ip = Column(String, nullable=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)


class TenantUsage(Base):
    """Usage tracking for tenant and organization resource consumption."""

    __tablename__ = "tenant_usage"
    __table_args__ = (
        Index("ix_tenant_usage_tenant_metric", "tenant_id", "organization_id", "metric_name", "period", unique=True),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_tenant_usage_tenant_id_nonempty"),
    )

    id = Column(String, primary_key=True)
    tenant_id = Column(String, nullable=False, default="default")
    organization_id = Column(String, nullable=False)
    metric_name = Column(String, nullable=False)
    current_usage = Column(Float, nullable=False, default=0.0)
    period = Column(String, nullable=False, default="monthly")
    updated_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc), nullable=False)


class UserSession(Base):
    """Authenticated session record for device and session risk evaluation."""

    __tablename__ = "user_sessions"
    __table_args__ = (
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_user_sessions_tenant_id_nonempty"),
        Index("ix_user_sessions_owner_activity", "tenant_id", "user_id", "last_activity_at"),
    )

    id = Column(String, primary_key=True)
    tenant_id = Column(String, nullable=False, default="default")
    user_id = Column(String, nullable=True)
    organization_id = Column(String, nullable=True)
    device_id = Column(String, nullable=True)
    user_agent = Column(String, nullable=True)
    ip_address = Column(String, nullable=True)
    location_info = Column(JSON, nullable=True, default=dict)
    state = Column(String(16), nullable=False, default="ACTIVE", server_default="ACTIVE")
    active = Column(Boolean, nullable=False, default=True)
    issued_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    last_activity_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=True)
    absolute_expires_at = Column(DateTime(timezone=True), nullable=True)
    revoked_at = Column(DateTime(timezone=True), nullable=True)
    authentication_method = Column(String(64), nullable=True)
    mfa_verified = Column(Boolean, nullable=False, default=False, server_default="false")
    session_metadata = Column(JSON, nullable=True, default=dict)


class DeviceIdentity(Base):
    """Tenant- and user-scoped identity and revocation state for a client device."""

    __tablename__ = "user_devices"
    __table_args__ = (
        UniqueConstraint("tenant_id", "user_id", "device_id", name="uq_user_devices_owner_device"),
        Index("ix_user_devices_owner_last_seen", "tenant_id", "user_id", "last_seen_at"),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_user_devices_tenant_id_nonempty"),
        CheckConstraint("session_count >= 0", name="ck_user_devices_session_count_nonnegative"),
    )

    id = Column(String, primary_key=True, default=lambda: f"dev_{uuid.uuid4().hex}")
    tenant_id = Column(String, nullable=False)
    user_id = Column(String, nullable=False)
    device_id = Column(String(255), nullable=False)
    device_name = Column(String(128), nullable=False, default="Unknown device")
    browser = Column(String(128), nullable=True)
    operating_system = Column(String(128), nullable=True)
    user_agent = Column(Text, nullable=True)
    first_seen_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    last_seen_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    last_ip_address = Column(String(64), nullable=True)
    session_count = Column(Integer, nullable=False, default=0, server_default="0")
    trusted = Column(Boolean, nullable=False, default=False, server_default="false")
    trusted_expires_at = Column(DateTime(timezone=True), nullable=True)
    revoked_at = Column(DateTime(timezone=True), nullable=True)
    risk_metadata = Column(JSON, nullable=False, default=dict, server_default="{}")
    fcm_token_encrypted = Column(Text, nullable=True)
    fcm_token_updated_at = Column(DateTime(timezone=True), nullable=True)


class OIDCProvider(Base):
    """Tenant-managed external OIDC identity provider configuration."""

    __tablename__ = "oidc_providers"
    __table_args__ = (
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_oidc_providers_tenant_id_nonempty"),
    )

    id = Column(String, primary_key=True)
    tenant_id = Column(String, nullable=False, default="default")
    provider_name = Column(String, nullable=False)
    issuer = Column(String, nullable=False)
    client_id = Column(String, nullable=True)
    client_secret = Column(String, nullable=True)
    authorization_endpoint = Column(String, nullable=True)
    token_endpoint = Column(String, nullable=True)
    userinfo_endpoint = Column(String, nullable=True)
    jwks_uri = Column(String, nullable=True)
    scopes = Column(JSON, nullable=False, default=list)
    allowed_roles = Column(JSON, nullable=False, default=list)
    auto_provision = Column(Boolean, nullable=False, default=False)
    claim_mapping = Column(JSON, nullable=True, default=dict)
    provider_metadata = Column("provider_metadata", JSON, nullable=True, default=dict)
    enabled = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    updated_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc), nullable=False)


class PaymentProvider(Base):
    """Tenant-scoped payment provider registration and operational configuration."""

    __tablename__ = "payment_providers"
    __table_args__ = (
        UniqueConstraint("id", "organization_id", "tenant_id", name="uq_payment_providers_id_org_tenant"),
        ForeignKeyConstraint(
            ["organization_id", "tenant_id"], ["organizations.id", "organizations.tenant_id"],
            name="fk_payment_providers_organization_tenant",
        ),
        Index(
            "ix_payment_providers_org_type_tenant",
            "organization_id", "provider_type", "tenant_id",
        ),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_payment_providers_tenant_id_nonempty"),
        CheckConstraint(
            "provider_type <> 'mpesa' OR organization_id IS NOT NULL",
            name="ck_mpesa_provider_organization_required",
        ),
    )

    id = Column(String, primary_key=True)
    tenant_id = Column(String, nullable=False, default="default", index=True)
    organization_id = Column(String(128), nullable=True)
    name = Column(String, nullable=False)
    provider_type = Column(String, nullable=False, default="payment")
    status = Column(String, nullable=False, default="active")
    credentials = Column(JSON, nullable=False, default=dict)
    api_configuration = Column(JSON, nullable=False, default=dict)
    account_configuration = Column(JSON, nullable=False, default=dict)
    provider_metadata = Column("metadata", JSON, nullable=False, default=dict)
    supported_currencies = Column(JSON, nullable=False, default=list)
    capabilities = Column(JSON, nullable=False, default=list)
    webhook_configuration = Column(JSON, nullable=False, default=dict)
    connection_status = Column(String, nullable=False, default="unknown")
    connection_checked_at = Column(DateTime(timezone=True), nullable=True)
    health_status = Column(String, nullable=False, default="unknown")
    health_details = Column(JSON, nullable=False, default=dict)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    updated_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc), nullable=False)


class MpesaIntegration(Base):
    """Environment-specific M-Pesa account linked to encrypted provider credentials."""

    __tablename__ = "mpesa_integrations"
    __table_args__ = (
        UniqueConstraint("tenant_id", "provider_id", name="uq_mpesa_integration_provider"),
        UniqueConstraint(
            "tenant_id", "account_type", "environment", "shortcode",
            name="uq_mpesa_integration_account_environment",
        ),
        UniqueConstraint(
            "organization_id", "environment", "account_type",
            name="uq_mpesa_integration_org_environment_channel",
        ),
        UniqueConstraint(
            "id", "organization_id", "tenant_id",
            name="uq_mpesa_integration_id_org_tenant",
        ),
        ForeignKeyConstraint(
            ["provider_id"], ["payment_providers.id"],
            name="fk_mpesa_integration_provider", ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["provider_id", "organization_id", "tenant_id"],
            ["payment_providers.id", "payment_providers.organization_id", "payment_providers.tenant_id"],
            name="fk_mpesa_integration_provider_scope",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["organization_id", "tenant_id"], ["organizations.id", "organizations.tenant_id"],
            name="fk_mpesa_integration_organization_tenant",
        ),
        Index("ix_mpesa_integrations_tenant_environment", "tenant_id", "environment"),
        Index("ix_mpesa_integrations_org_environment", "organization_id", "environment"),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_mpesa_integrations_tenant_nonempty"),
        CheckConstraint("environment IN ('sandbox', 'production')", name="ck_mpesa_integrations_environment"),
        CheckConstraint("account_type IN ('PAYBILL', 'BUY_GOODS')", name="ck_mpesa_integrations_account_type"),
    )

    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(128), nullable=False)
    organization_id = Column(String(128), nullable=False)
    provider_id = Column(String(128), nullable=False)
    account_type = Column(String(24), nullable=False)
    environment = Column(String(16), nullable=False)
    shortcode = Column(String(7), nullable=False)
    business_name = Column(String(128), nullable=False, default="")
    business_profile = Column(JSON, nullable=False, default=dict)
    status = Column(String(32), nullable=False, default="not_configured")
    credential_version = Column(Integer, nullable=False, default=1)
    created_by = Column(String(128), nullable=True)
    updated_by = Column(String(128), nullable=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    updated_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc), nullable=False)


class MpesaServiceConfiguration(Base):
    """Independent requirement, configuration, authorization, and operational state."""

    __tablename__ = "mpesa_service_configurations"
    __table_args__ = (
        UniqueConstraint("organization_id", "integration_id", "service_code", name="uq_mpesa_service_org_integration_code"),
        ForeignKeyConstraint(
            ["integration_id"], ["mpesa_integrations.id"],
            name="fk_mpesa_service_integration", ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["integration_id", "organization_id", "tenant_id"],
            ["mpesa_integrations.id", "mpesa_integrations.organization_id", "mpesa_integrations.tenant_id"],
            name="fk_mpesa_service_integration_scope", ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["organization_id", "tenant_id"], ["organizations.id", "organizations.tenant_id"],
            name="fk_mpesa_service_organization_tenant",
        ),
        Index("ix_mpesa_services_tenant_status", "tenant_id", "requirement_status", "operational_status"),
        Index(
            "ix_mpesa_services_org_status",
            "organization_id", "requirement_status", "operational_status",
        ),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_mpesa_services_tenant_nonempty"),
        CheckConstraint(
            "service_code IN ('C2B', 'STK_PUSH', 'B2C', 'B2B', 'REVERSAL')",
            name="ck_mpesa_services_code",
        ),
    )

    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(128), nullable=False)
    organization_id = Column(String(128), nullable=False)
    integration_id = Column(String(64), nullable=False)
    service_code = Column(String(24), nullable=False)
    requirement_status = Column(String(32), nullable=False, default="NOT_DETECTED")
    configuration_status = Column(String(32), nullable=False, default="NOT_DETECTED")
    authorization_status = Column(String(32), nullable=False, default="NOT_DETECTED")
    verification_status = Column(String(32), nullable=False, default="NOT_DETECTED")
    operational_status = Column(String(32), nullable=False, default="NOT_DETECTED")
    enabled = Column(Boolean, nullable=False, default=False)
    detection_reason = Column(Text, nullable=False, default="")
    service_configuration = Column(JSON, nullable=False, default=dict)
    callback_status = Column(String(32), nullable=False, default="not_configured")
    last_verified_at = Column(DateTime(timezone=True), nullable=True)
    last_callback_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    updated_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc), nullable=False)


class MpesaCallbackEndpoint(Base):
    """Tenant-scoped service callback URL and registration/health state."""

    __tablename__ = "mpesa_callback_endpoints"
    __table_args__ = (
        UniqueConstraint(
            "organization_id", "integration_id", "service_code", "callback_type",
            name="uq_mpesa_callback_org_integration_endpoint",
        ),
        ForeignKeyConstraint(
            ["integration_id"], ["mpesa_integrations.id"],
            name="fk_mpesa_callback_integration", ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["integration_id", "organization_id", "tenant_id"],
            ["mpesa_integrations.id", "mpesa_integrations.organization_id", "mpesa_integrations.tenant_id"],
            name="fk_mpesa_callback_integration_scope", ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["organization_id", "tenant_id"], ["organizations.id", "organizations.tenant_id"],
            name="fk_mpesa_callback_organization_tenant",
        ),
        Index("ix_mpesa_callbacks_tenant_status", "tenant_id", "status"),
        Index("ix_mpesa_callbacks_org_status", "organization_id", "status"),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_mpesa_callbacks_tenant_nonempty"),
    )

    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(128), nullable=False)
    organization_id = Column(String(128), nullable=False)
    integration_id = Column(String(64), nullable=False)
    service_code = Column(String(24), nullable=False)
    callback_type = Column(String(32), nullable=False)
    callback_url = Column(String(2048), nullable=False)
    status = Column(String(32), nullable=False, default="not_registered")
    last_received_at = Column(DateTime(timezone=True), nullable=True)
    last_error_code = Column(String(64), nullable=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    updated_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc), nullable=False)


class MpesaVerificationLog(Base):
    """Append-only safe verification evidence without credentials or raw provider errors."""

    __tablename__ = "mpesa_verification_logs"
    __table_args__ = (
        ForeignKeyConstraint(
            ["integration_id"], ["mpesa_integrations.id"],
            name="fk_mpesa_verification_integration", ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["integration_id", "organization_id", "tenant_id"],
            ["mpesa_integrations.id", "mpesa_integrations.organization_id", "mpesa_integrations.tenant_id"],
            name="fk_mpesa_verification_integration_scope", ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["organization_id", "tenant_id"], ["organizations.id", "organizations.tenant_id"],
            name="fk_mpesa_verification_organization_tenant",
        ),
        Index("ix_mpesa_verifications_tenant_created", "tenant_id", "created_at"),
        Index("ix_mpesa_verifications_org_created", "organization_id", "created_at"),
        Index("ix_mpesa_verifications_integration_service", "tenant_id", "integration_id", "service_code"),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_mpesa_verifications_tenant_nonempty"),
    )

    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(128), nullable=False)
    organization_id = Column(String(128), nullable=False)
    integration_id = Column(String(64), nullable=False)
    service_code = Column(String(24), nullable=False)
    verification_type = Column(String(48), nullable=False)
    status = Column(String(32), nullable=False)
    safe_error_code = Column(String(64), nullable=True)
    evidence = Column(JSON, nullable=False, default=dict)
    requested_by = Column(String(128), nullable=True)
    queue_job_id = Column(String(128), nullable=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    completed_at = Column(DateTime(timezone=True), nullable=True)


class MpesaStkCorrelation(Base):
    """Durable tenant- and environment-scoped STK Push request/callback correlation."""

    __tablename__ = "mpesa_stk_correlations"
    __table_args__ = (
        UniqueConstraint(
            "organization_id", "integration_id", "idempotency_key",
            name="uq_mpesa_stk_org_integration_idempotency",
        ),
        UniqueConstraint(
            "organization_id", "environment", "merchant_request_id",
            name="uq_mpesa_stk_org_environment_merchant",
        ),
        UniqueConstraint(
            "organization_id", "environment", "checkout_request_id",
            name="uq_mpesa_stk_org_environment_checkout",
        ),
        ForeignKeyConstraint(
            ["integration_id", "organization_id", "tenant_id"],
            ["mpesa_integrations.id", "mpesa_integrations.organization_id", "mpesa_integrations.tenant_id"],
            name="fk_mpesa_stk_integration_scope", ondelete="CASCADE",
        ),
        CheckConstraint(
            "environment IN ('sandbox', 'production')",
            name="ck_mpesa_stk_environment",
        ),
        CheckConstraint(
            "state IN ('DISPATCHING', 'PENDING', 'SUCCEEDED', 'FAILED', 'DISPATCH_FAILED')",
            name="ck_mpesa_stk_state",
        ),
        CheckConstraint("amount > 0", name="ck_mpesa_stk_amount_positive"),
        CheckConstraint(
            "result_code IS NULL OR result_code >= 0",
            name="ck_mpesa_stk_result_code_nonnegative",
        ),
        CheckConstraint(
            "length(trim(idempotency_key)) > 0",
            name="ck_mpesa_stk_idempotency_nonempty",
        ),
        Index(
            "ix_mpesa_stk_callback_lookup",
            "environment", "merchant_request_id", "checkout_request_id",
        ),
    )

    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(128), nullable=False)
    organization_id = Column(String(128), nullable=False)
    integration_id = Column(String(64), nullable=False)
    environment = Column(String(16), nullable=False)
    idempotency_key = Column(String(128), nullable=False)
    merchant_request_id = Column(String(128), nullable=True)
    checkout_request_id = Column(String(128), nullable=True)
    callback_token_digest = Column(String(64), nullable=False)
    callback_payload_digest = Column(String(64), nullable=True)
    amount = Column(Numeric(18, 2), nullable=False)
    phone_digest = Column(String(64), nullable=False)
    state = Column(String(24), nullable=False, default="DISPATCHING")
    result_code = Column(Integer, nullable=True)
    receipt_number = Column(String(64), nullable=True)
    transaction_at = Column(DateTime(timezone=True), nullable=True)
    ingestion_idempotency_key = Column(String(128), nullable=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    updated_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc), nullable=False)
    callback_received_at = Column(DateTime(timezone=True), nullable=True)


class MpesaOperationCorrelation(Base):
    """Durable correlation and replay record for Daraja disbursement/reversal callbacks."""

    __tablename__ = "mpesa_operation_correlations"
    __table_args__ = (
        UniqueConstraint(
            "organization_id", "integration_id", "service_code", "idempotency_key",
            name="uq_mpesa_operation_org_integration_idempotency",
        ),
        UniqueConstraint(
            "organization_id", "environment", "service_code", "originator_conversation_id",
            name="uq_mpesa_operation_org_env_originator",
        ),
        UniqueConstraint(
            "organization_id", "environment", "service_code", "conversation_id",
            name="uq_mpesa_operation_org_env_conversation",
        ),
        ForeignKeyConstraint(
            ["integration_id", "organization_id", "tenant_id"],
            ["mpesa_integrations.id", "mpesa_integrations.organization_id", "mpesa_integrations.tenant_id"],
            name="fk_mpesa_operation_integration_scope",
            ondelete="CASCADE",
        ),
        CheckConstraint(
            "service_code IN ('B2C', 'B2B', 'REVERSAL')",
            name="ck_mpesa_operation_service",
        ),
        CheckConstraint(
            "environment IN ('sandbox', 'production')",
            name="ck_mpesa_operation_environment",
        ),
        CheckConstraint(
            "state IN ('DISPATCHING', 'PENDING', 'SUCCEEDED', 'FAILED', 'TIMED_OUT', 'REVIEW_REQUIRED', 'DISPATCH_FAILED')",
            name="ck_mpesa_operation_state",
        ),
        CheckConstraint("amount > 0", name="ck_mpesa_operation_amount_positive"),
        CheckConstraint(
            "result_code IS NULL OR result_code >= 0",
            name="ck_mpesa_operation_result_code_nonnegative",
        ),
        CheckConstraint(
            "length(trim(idempotency_key)) > 0",
            name="ck_mpesa_operation_idempotency_nonempty",
        ),
        Index(
            "ix_mpesa_operation_callback_lookup",
            "environment", "service_code", "originator_conversation_id", "conversation_id",
        ),
        Index(
            "ix_mpesa_operation_reversal_scope",
            "organization_id", "integration_id", "service_code", "original_transaction_id", "state",
        ),
    )

    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(128), nullable=False)
    organization_id = Column(String(128), nullable=False)
    integration_id = Column(String(64), nullable=False)
    service_code = Column(String(24), nullable=False)
    environment = Column(String(16), nullable=False)
    idempotency_key = Column(String(128), nullable=False)
    callback_token_digest = Column(String(64), nullable=False)
    callback_payload_digest = Column(String(64), nullable=True)
    amount = Column(Numeric(18, 2), nullable=False)
    party_digest = Column(String(64), nullable=True)
    party_masked = Column(String(32), nullable=True)
    original_transaction_id = Column(String(128), nullable=True)
    originator_conversation_id = Column(String(128), nullable=True)
    conversation_id = Column(String(128), nullable=True)
    result_code = Column(Integer, nullable=True)
    provider_transaction_id = Column(String(64), nullable=True)
    transaction_at = Column(DateTime(timezone=True), nullable=True)
    ingestion_idempotency_key = Column(String(128), nullable=True)
    state = Column(String(24), nullable=False, default="DISPATCHING")
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    updated_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc), nullable=False)
    callback_received_at = Column(DateTime(timezone=True), nullable=True)


class ApiKeyRecord(Base):
    """Tenant-scoped API keys issued for machine access."""

    __tablename__ = "api_key_records"
    __table_args__ = (
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_api_key_records_tenant_id_nonempty"),
        CheckConstraint("role IN ('owner', 'analyst', 'auditor')", name="ck_api_key_records_role"),
    )

    id = Column(String, primary_key=True)
    tenant_id = Column(String, nullable=False, default="default")
    key_hash = Column(String(128), nullable=False, unique=True, index=True)
    key_prefix = Column(String(32), nullable=False)
    role = Column(String, nullable=False, default="auditor")
    scopes = Column(JSON, nullable=False, default=list, server_default="[]")
    expires_at = Column(DateTime(timezone=True), nullable=True)
    revoked_at = Column(DateTime(timezone=True), nullable=True)
    last_used_at = Column(DateTime(timezone=True), nullable=True)
    rotated_from_id = Column(String, nullable=True)
    api_metadata = Column("api_metadata", JSON, nullable=True, default=dict)
    active = Column(Boolean, nullable=False, default=True)
    source_version = Column(Integer, nullable=False, default=0, server_default="0")
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)


class ApiKeyLifecycleIdempotencyRecord(Base):
    """Short-lived durable replay records for internal API-key operations."""

    __tablename__ = "api_key_lifecycle_idempotency_records"
    __table_args__ = (
        UniqueConstraint(
            "service_subject",
            "operation",
            "key_id",
            "idempotency_key",
            name="uq_api_key_lifecycle_idempotency",
        ),
        Index(
            "ix_api_key_lifecycle_idempotency_expiry",
            "expires_at",
        ),
        CheckConstraint(
            "operation IN ('sync', 'revoke', 'suspend')",
            name="ck_api_key_lifecycle_idempotency_operation",
        ),
    )

    id = Column(String(36), primary_key=True)
    service_subject = Column(String(128), nullable=False)
    operation = Column(String(16), nullable=False)
    key_id = Column(String(255), nullable=False)
    idempotency_key = Column(String(255), nullable=False)
    request_hash = Column(String(64), nullable=False)
    response = Column(JSON, nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)


class ServiceCredentialRecord(Base):
    """M2M or workload credential record subject to revocation and rotation."""

    __tablename__ = "service_credential_records"
    __table_args__ = (
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_service_credential_records_tenant_id_nonempty"),
        CheckConstraint("status IN ('active', 'revoked', 'expired')", name="ck_service_credential_records_status"),
    )

    id = Column(String, primary_key=True)
    tenant_id = Column(String, nullable=False, default="default")
    service_name = Column(String, nullable=False)
    credential_type = Column(String(32), nullable=False, default="workload")
    credential_hash = Column(String(128), nullable=False, unique=True, index=True)
    status = Column(String(16), nullable=False, default="active", server_default="active")
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    revoked_at = Column(DateTime(timezone=True), nullable=True)
    revoked_by = Column(String, nullable=True)
    reason = Column(String, nullable=True)
    credential_metadata = Column(JSON, nullable=True, default=dict)


class MFAChallenge(Base):
    """MFA challenge state for end-user verification flows."""

    __tablename__ = "mfa_challenges"
    __table_args__ = (
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_mfa_challenges_tenant_id_nonempty"),
        Index("ix_mfa_challenges_owner_status", "tenant_id", "user_id", "status"),
    )

    id = Column(String, primary_key=True)
    user_id = Column(String, nullable=False)
    tenant_id = Column(String, nullable=False)
    code_hash = Column(String(128), nullable=False)
    challenge_type = Column(String(64), nullable=False, default="email_verification", server_default="email_verification")
    factor_id = Column(String, nullable=True)
    challenge_data = Column(JSON, nullable=False, default=dict, server_default="{}")
    status = Column(String, nullable=False, default="pending")
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    attempts = Column(Integer, nullable=False, default=0)


class MFAFactor(Base):
    """A separately managed, tenant-scoped authentication factor."""

    __tablename__ = "mfa_factors"
    __table_args__ = (
        Index("ix_mfa_factors_owner_state", "tenant_id", "user_id", "status"),
        UniqueConstraint("credential_id", name="uq_mfa_factors_credential_id"),
        CheckConstraint(
            "factor_type IN ('totp', 'webauthn')",
            name="ck_mfa_factors_type",
        ),
        CheckConstraint(
            "status IN ('pending', 'active', 'revoked', 'locked')",
            name="ck_mfa_factors_status",
        ),
        CheckConstraint("failed_attempts >= 0", name="ck_mfa_factors_failed_attempts"),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_mfa_factors_tenant_id_nonempty"),
    )

    id = Column(String, primary_key=True, default=lambda: f"mfa_factor_{uuid.uuid4().hex}")
    tenant_id = Column(String, nullable=False)
    user_id = Column(String, nullable=False)
    factor_type = Column(String(32), nullable=False)
    factor_kind = Column(String(32), nullable=False, default="totp")
    display_name = Column(String(128), nullable=False, default="Authenticator")
    secret_encrypted = Column(Text, nullable=True)
    credential_id = Column(String(1024), nullable=True)
    credential_public_key = Column(Text, nullable=True)
    sign_count = Column(Integer, nullable=False, default=0, server_default="0")
    last_used_counter = Column(Integer, nullable=True)
    status = Column(String(16), nullable=False, default="pending", server_default="pending")
    failed_attempts = Column(Integer, nullable=False, default=0, server_default="0")
    locked_until = Column(DateTime(timezone=True), nullable=True)
    metadata_json = Column(JSON, nullable=False, default=dict, server_default="{}")
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    confirmed_at = Column(DateTime(timezone=True), nullable=True)
    last_used_at = Column(DateTime(timezone=True), nullable=True)
    revoked_at = Column(DateTime(timezone=True), nullable=True)
    expires_at = Column(DateTime(timezone=True), nullable=True)


class MFARecovery(Base):
    """One-time hashed recovery code; plaintext is never persisted."""

    __tablename__ = "mfa_recovery_codes"
    __table_args__ = (
        Index("ix_mfa_recovery_owner_unused", "tenant_id", "user_id", "used_at"),
        UniqueConstraint("code_hash", name="uq_mfa_recovery_code_hash"),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_mfa_recovery_tenant_id_nonempty"),
    )

    id = Column(String, primary_key=True, default=lambda: f"mfa_recovery_{uuid.uuid4().hex}")
    tenant_id = Column(String, nullable=False)
    user_id = Column(String, nullable=False)
    code_hash = Column(String(64), nullable=False)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    used_at = Column(DateTime(timezone=True), nullable=True)


class MFAPolicy(Base):
    """Versioned tenant policy for factors, enforcement, and challenge controls."""

    __tablename__ = "mfa_policies"
    __table_args__ = (
        UniqueConstraint("tenant_id", name="uq_mfa_policies_tenant"),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_mfa_policies_tenant_id_nonempty"),
    )

    id = Column(String, primary_key=True, default=lambda: f"mfa_policy_{uuid.uuid4().hex}")
    tenant_id = Column(String, nullable=False)
    policy = Column(JSON, nullable=False, default=dict)
    version = Column(Integer, nullable=False, default=1, server_default="1")
    updated_by = Column(String, nullable=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    updated_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc), nullable=False)


class MFAEvent(Base):
    """Append-only security audit record for MFA factor and challenge activity."""

    __tablename__ = "mfa_events"
    __table_args__ = (
        Index("ix_mfa_events_owner_time", "tenant_id", "user_id", "created_at"),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_mfa_events_tenant_id_nonempty"),
    )

    id = Column(String, primary_key=True, default=lambda: f"mfa_event_{uuid.uuid4().hex}")
    tenant_id = Column(String, nullable=False)
    user_id = Column(String, nullable=False)
    factor_id = Column(String, nullable=True)
    challenge_id = Column(String, nullable=True)
    event_type = Column(String(96), nullable=False)
    outcome = Column(String(32), nullable=False)
    details = Column(JSON, nullable=False, default=dict, server_default="{}")
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)


class PasswordlessChallenge(Base):
    """Passwordless challenge state for email or magic-link verification."""

    __tablename__ = "passwordless_challenges"
    __table_args__ = (
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_passwordless_challenges_tenant_id_nonempty"),
    )

    id = Column(String, primary_key=True)
    user_id = Column(String, nullable=False)
    tenant_id = Column(String, nullable=False)
    token_hash = Column(String(128), nullable=False)
    status = Column(String, nullable=False, default="pending")
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    attempts = Column(Integer, nullable=False, default=0)

from pesaguard.modules.support.models import (
    PublicContactEnquiry,
    PublicContactMessage,
    PublicRequestTrackingSession,
    PublicRequestNotificationRead,
    PublicContactStatusHistory,
    RequestCategory,
    RequestType,
    RequestAssignment,
    RequestDocumentRequirement,
    RequestAttachment,
    RequestApproval,
    RequestEscalation,
    RequestSlaPolicy,
    RequestSlaEvent,
    RequestResolutionRecord,
    PublicContactInternalNote,
    PublicContactActivity,
    PublicContactEmailEvent,
)

from pesaguard.modules.risk.models import FraudRiskAssessment
