"""Create append-only transaction provenance and data-quality records."""

from alembic import op
import sqlalchemy as sa


revision = "20261018_create_transaction_provenances"
down_revision = "20261018_tenant_workflows"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "transaction_provenances",
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("tenant_id", sa.String(), nullable=False),
        sa.Column("transaction_id", sa.String(), nullable=False),
        sa.Column("provider_id", sa.String(), nullable=False),
        sa.Column("lineage_id", sa.String(), nullable=False),
        sa.Column("event_id", sa.String(), nullable=False),
        sa.Column("schema_version", sa.String(length=64), nullable=False, server_default="1.0"),
        sa.Column("pipeline_version", sa.String(length=64), nullable=False, server_default="1.0"),
        sa.Column("raw_payload_sha256", sa.String(length=64), nullable=False),
        sa.Column("provider_payload_sha256", sa.String(length=64), nullable=True),
        sa.Column("provider_source_ip", sa.String(), nullable=True),
        sa.Column("provider_signature_verified", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("normalized_payload_sha256", sa.String(length=64), nullable=True),
        sa.Column("normalized_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("fraud_decision", sa.String(), nullable=True),
        sa.Column("fraud_checked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("reconciliation_decision", sa.String(), nullable=True),
        sa.Column("reconciliation_checked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("final_decision", sa.String(), nullable=True),
        sa.Column("dq_status", sa.String(length=16), nullable=False, server_default="pass"),
        sa.Column("dq_completeness", sa.Numeric(5, 4), nullable=True),
        sa.Column("dq_validity", sa.Numeric(5, 4), nullable=True),
        sa.Column("dq_accuracy", sa.Numeric(5, 4), nullable=True),
        sa.Column("dq_timeliness", sa.Numeric(5, 4), nullable=True),
        sa.Column("dq_consistency", sa.Numeric(5, 4), nullable=True),
        sa.Column("dq_uniqueness", sa.Numeric(5, 4), nullable=True),
        sa.Column("dq_failures", sa.JSON(), nullable=False, server_default=sa.text("'[]'")),
        sa.Column("dq_warnings", sa.JSON(), nullable=False, server_default=sa.text("'[]'")),
        sa.Column("dq_checked_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("lineage_snapshot", sa.JSON(), nullable=False, server_default=sa.text("'[]'")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("finalized_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_prov_tenant_id_nonempty"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_prov_tenant_final", "transaction_provenances", ["tenant_id", "final_decision"])
    op.create_index("ix_prov_tenant_created", "transaction_provenances", ["tenant_id", "created_at"])


def downgrade() -> None:
    op.drop_index("ix_prov_tenant_created", table_name="transaction_provenances")
    op.drop_index("ix_prov_tenant_final", table_name="transaction_provenances")
    op.drop_table("transaction_provenances")
