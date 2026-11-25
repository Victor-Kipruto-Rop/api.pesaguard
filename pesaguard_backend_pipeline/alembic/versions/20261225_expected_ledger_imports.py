"""Add tenant-scoped expected-ledger imports and idempotency."""

import sqlalchemy as sa
from alembic import op

revision = "20261225_expected_ledger_imports"
down_revision = "20261224_onboarding_information_requests"
branch_labels = None
depends_on = None


def upgrade() -> None:
    if op.get_bind().dialect.name == "sqlite":
        with op.batch_alter_table("import_jobs") as batch_op:
            batch_op.add_column(
                sa.Column("idempotency_key", sa.String(length=64), nullable=True)
            )
            batch_op.add_column(
                sa.Column("content_sha256", sa.String(length=64), nullable=True)
            )
            batch_op.create_unique_constraint(
                "uq_import_jobs_id_tenant",
                ["id", "tenant_id"],
            )
            batch_op.create_unique_constraint(
                "uq_import_jobs_tenant_source_idempotency",
                ["tenant_id", "source", "idempotency_key"],
            )
    else:
        op.add_column(
            "import_jobs",
            sa.Column("idempotency_key", sa.String(length=64), nullable=True),
        )
        op.add_column(
            "import_jobs",
            sa.Column("content_sha256", sa.String(length=64), nullable=True),
        )
        op.create_unique_constraint(
            "uq_import_jobs_id_tenant",
            "import_jobs",
            ["id", "tenant_id"],
        )
        op.create_unique_constraint(
            "uq_import_jobs_tenant_source_idempotency",
            "import_jobs",
            ["tenant_id", "source", "idempotency_key"],
        )
    op.create_table(
        "expected_ledger_entries",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("import_id", sa.String(), nullable=False),
        sa.Column("row_number", sa.Integer(), nullable=False),
        sa.Column("expected_reference", sa.String(length=128), nullable=False),
        sa.Column("expected_amount", sa.Numeric(precision=18, scale=2), nullable=False),
        sa.Column("currency", sa.String(length=3), nullable=False),
        sa.Column("payer_phone", sa.String(length=16), nullable=False),
        sa.Column("expected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "tenant_id IS NOT NULL AND tenant_id <> ''",
            name="ck_expected_ledger_tenant_nonempty",
        ),
        sa.CheckConstraint(
            "row_number > 0", name="ck_expected_ledger_row_number_positive"
        ),
        sa.CheckConstraint(
            "expected_amount > 0", name="ck_expected_ledger_amount_positive"
        ),
        sa.CheckConstraint(
            "length(currency) = 3 AND currency = upper(currency)",
            name="ck_expected_ledger_currency_iso",
        ),
        sa.ForeignKeyConstraint(
            ["import_id", "tenant_id"],
            ["import_jobs.id", "import_jobs.tenant_id"],
            ondelete="CASCADE",
            name="fk_expected_ledger_entries_import_tenant",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "tenant_id",
            "import_id",
            "row_number",
            name="uq_expected_ledger_import_row",
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "import_id",
            "expected_reference",
            name="uq_expected_ledger_import_reference",
        ),
    )
    op.create_index(
        "ix_expected_ledger_tenant_timestamp",
        "expected_ledger_entries",
        ["tenant_id", "expected_at"],
    )
    op.create_index(
        "ix_expected_ledger_tenant_reference",
        "expected_ledger_entries",
        ["tenant_id", "expected_reference"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_expected_ledger_tenant_reference", table_name="expected_ledger_entries"
    )
    op.drop_index(
        "ix_expected_ledger_tenant_timestamp", table_name="expected_ledger_entries"
    )
    op.drop_table("expected_ledger_entries")
    if op.get_bind().dialect.name == "sqlite":
        with op.batch_alter_table("import_jobs") as batch_op:
            batch_op.drop_constraint(
                "uq_import_jobs_tenant_source_idempotency", type_="unique"
            )
            batch_op.drop_constraint("uq_import_jobs_id_tenant", type_="unique")
            batch_op.drop_column("content_sha256")
            batch_op.drop_column("idempotency_key")
    else:
        op.drop_constraint(
            "uq_import_jobs_tenant_source_idempotency", "import_jobs", type_="unique"
        )
        op.drop_constraint("uq_import_jobs_id_tenant", "import_jobs", type_="unique")
        op.drop_column("import_jobs", "content_sha256")
        op.drop_column("import_jobs", "idempotency_key")
