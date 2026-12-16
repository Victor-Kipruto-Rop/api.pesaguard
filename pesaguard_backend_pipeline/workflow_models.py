"""Durable tenant-scoped workflow records for dashboard workflow APIs.

The records model stores workflow metadata only. It never initiates payments,
posts ledger entries, executes refunds, or performs destructive privacy actions.
Domain-specific payloads are validated by workflow_api.py.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    CheckConstraint,
    Column,
    DateTime,
    ForeignKeyConstraint,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from pesaguard.infrastructure.database.base import Base


class TenantWorkflowRecord(Base):
    __tablename__ = "tenant_workflow_records"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_workflow_tenant_id"),
        ForeignKeyConstraint(
            ["organization_id", "tenant_id"],
            ["organizations.id", "organizations.tenant_id"],
            name="fk_workflow_records_organization_tenant",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "organization_id", "owner_user_id"],
            [
                "organization_memberships.tenant_id",
                "organization_memberships.organization_id",
                "organization_memberships.user_id",
            ],
            name="fk_workflow_investigation_owner_membership",
        ),
        Index("ix_workflow_tenant_domain_status_created", "tenant_id", "domain", "status", "created_at"),
        Index("ix_workflow_tenant_domain_updated", "tenant_id", "domain", "updated_at"),
        Index("ix_workflow_org_domain_created", "organization_id", "tenant_id", "domain", "created_at"),
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_workflow_tenant_nonempty"),
        CheckConstraint("domain IN ('reconciliation_run','matching_rule','risk_rule','data_quality_finding','scheduled_reconciliation','settlement_review','refund_reversal_request','report_definition','report_run','fraud_investigation','privacy_request','support_case','manual_match_proposal','column_mapping','validation_rule')", name="ck_workflow_domain"),
        CheckConstraint(
            "domain <> 'reconciliation_run' OR (organization_id IS NOT NULL AND organization_id <> '')",
            name="ck_reconciliation_run_organization_required",
        ),
        CheckConstraint(
            "domain <> 'fraud_investigation' OR "
            "(organization_id IS NOT NULL AND organization_id <> '' "
            "AND owner_user_id IS NOT NULL AND owner_user_id <> '')",
            name="ck_investigation_organization_owner_required",
        ),
        CheckConstraint("status IN ('draft','requested','queued','running','completed','failed','open','triage','in_progress','pending_review','approved','rejected','resolved','closed','disabled','archived','scheduled','cancelled','needs_information','expired')", name="ck_workflow_status"),
        CheckConstraint("version >= 1", name="ck_workflow_version_positive"),
    )

    id = Column(String(64), primary_key=True, default=lambda: "wf_" + uuid.uuid4().hex)
    tenant_id = Column(String(128), nullable=False)
    organization_id = Column(String(128), nullable=True)
    owner_user_id = Column(String(128), nullable=True)
    domain = Column(String(40), nullable=False)
    status = Column(String(32), nullable=False, default="open", server_default="open")
    title = Column(String(200), nullable=False)
    description = Column(Text, nullable=True)
    payload = Column(JSON, nullable=False, default=dict, server_default="{}")
    created_by = Column(String(128), nullable=False)
    updated_by = Column(String(128), nullable=False)
    version = Column(Integer, nullable=False, default=1, server_default="1")
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))
    updated_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc))


class ManualMatchAssociation(Base):
    __tablename__ = "manual_match_associations"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "proposal_id"],
            ["tenant_workflow_records.tenant_id", "tenant_workflow_records.id"],
            ondelete="RESTRICT",
            name="fk_manual_match_association_proposal_tenant",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "transaction_id"],
            ["transactions.tenant_id", "transactions.id"],
            ondelete="RESTRICT",
            name="fk_manual_match_association_transaction_tenant",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "expected_ledger_entry_id"],
            ["expected_ledger_entries.tenant_id", "expected_ledger_entries.id"],
            ondelete="RESTRICT",
            name="fk_manual_match_association_ledger_tenant",
        ),
        UniqueConstraint(
            "tenant_id",
            "transaction_id",
            name="uq_manual_match_association_tenant_transaction",
        ),
        UniqueConstraint(
            "tenant_id",
            "expected_ledger_entry_id",
            name="uq_manual_match_association_tenant_ledger",
        ),
        UniqueConstraint(
            "tenant_id",
            "proposal_id",
            name="uq_manual_match_association_tenant_proposal",
        ),
        Index(
            "ix_manual_match_association_tenant_created",
            "tenant_id",
            "created_at",
        ),
        CheckConstraint(
            "tenant_id IS NOT NULL AND tenant_id <> ''",
            name="ck_manual_match_association_tenant_nonempty",
        ),
        CheckConstraint(
            "length(currency) = 3 AND currency = upper(currency)",
            name="ck_manual_match_association_currency",
        ),
        CheckConstraint(
            "created_by <> reviewed_by",
            name="ck_manual_match_association_separation_of_duties",
        ),
    )

    id = Column(String(64), primary_key=True, default=lambda: "mma_" + uuid.uuid4().hex)
    tenant_id = Column(String(128), nullable=False)
    proposal_id = Column(String(64), nullable=False)
    transaction_id = Column(String(64), nullable=False)
    expected_ledger_entry_id = Column(String(64), nullable=False)
    transaction_reference = Column(String(255), nullable=False)
    expected_reference = Column(String(255), nullable=False)
    amount = Column(String(64), nullable=False)
    currency = Column(String(3), nullable=False)
    created_by = Column(String(128), nullable=False)
    reviewed_by = Column(String(128), nullable=False)
    review_reason = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))


class ReconciliationBatchRunItem(Base):
    """Immutable tenant-scoped membership linking a batch run to source transactions."""

    __tablename__ = "reconciliation_batch_run_items"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "run_id"],
            ["tenant_workflow_records.tenant_id", "tenant_workflow_records.id"],
            ondelete="RESTRICT",
            name="fk_reconciliation_run_item_workflow_tenant",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "transaction_id"],
            ["transactions.tenant_id", "transactions.id"],
            ondelete="RESTRICT",
            name="fk_reconciliation_run_item_transaction_tenant",
        ),
        UniqueConstraint(
            "tenant_id", "run_id", "transaction_id",
            name="uq_reconciliation_run_item_membership",
        ),
        Index(
            "ix_reconciliation_run_item_tenant_run_status",
            "tenant_id", "run_id", "status",
        ),
        CheckConstraint(
            "status IN ('queued','running','completed','failed','skipped')",
            name="ck_reconciliation_run_item_status",
        ),
        CheckConstraint(
            "tenant_id IS NOT NULL AND tenant_id <> ''",
            name="ck_reconciliation_run_item_tenant_nonempty",
        ),
    )

    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(128), nullable=False)
    run_id = Column(String(64), nullable=False)
    transaction_id = Column(String(64), nullable=False)
    status = Column(String(16), nullable=False, default="queued", server_default="queued")
    error_code = Column(String(64), nullable=True)
    started_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))
