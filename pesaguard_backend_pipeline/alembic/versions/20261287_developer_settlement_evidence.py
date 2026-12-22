"""Store independently supplied per-payment settlement evidence."""

import sqlalchemy as sa
from alembic import op

revision = "20261287_developer_settlement_evidence"
down_revision = "20261286_first_platform_operator"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "developer_settlement_evidence",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("tenant_id", sa.String(128), nullable=False),
        sa.Column("organization_id", sa.String(128), nullable=False),
        sa.Column("transaction_id", sa.String(64), nullable=False),
        sa.Column("settlement_reference", sa.String(128), nullable=False),
        sa.Column("settlement_amount", sa.Numeric(18, 2), nullable=False),
        sa.Column("currency", sa.String(3), nullable=False),
        sa.Column("settled_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("source_sha256", sa.String(64), nullable=False),
        sa.Column("authorized_by", sa.String(128), nullable=False),
        sa.Column("change_ref", sa.String(128), nullable=False),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["tenant_id", "organization_id", "transaction_id"],
            ["transactions.tenant_id", "transactions.organization_id", "transactions.id"],
            name="fk_dev_settlement_transaction_scope", ondelete="CASCADE",
        ),
        sa.UniqueConstraint("tenant_id", "organization_id", "transaction_id",
                            name="uq_dev_settlement_transaction"),
        sa.UniqueConstraint("tenant_id", "organization_id", "settlement_reference",
                            name="uq_dev_settlement_reference"),
        sa.CheckConstraint("settlement_amount >= 0", name="ck_dev_settlement_nonnegative"),
        sa.CheckConstraint("length(currency) = 3 AND currency = upper(currency)", name="ck_dev_settlement_iso"),
    )
    op.create_index("ix_dev_settlement_scope_at", "developer_settlement_evidence",
                    ["tenant_id", "organization_id", "settled_at", "id"])


def downgrade() -> None:
    if op.get_bind().execute(sa.text("SELECT 1 FROM developer_settlement_evidence LIMIT 1")).first():
        raise RuntimeError("Cannot discard recorded settlement evidence")
    op.drop_table("developer_settlement_evidence")
