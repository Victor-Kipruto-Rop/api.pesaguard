"""Represent data-quality dimensions that were not measured as SQL NULL."""

from alembic import op
import sqlalchemy as sa

revision = "20261102_dq_measurement_semantics"
down_revision = ("20261018_create_transaction_provenances", "20261007_api_key_sync_idem")
branch_labels = None
depends_on = None

_SCORE_COLUMNS = (
    "dq_completeness",
    "dq_validity",
    "dq_accuracy",
    "dq_timeliness",
    "dq_consistency",
    "dq_uniqueness",
)


def upgrade():
    for column in _SCORE_COLUMNS:
        op.alter_column(
            "transaction_provenances",
            column,
            existing_type=sa.Numeric(5, 4),
            nullable=True,
        )
    op.add_column(
        "transaction_provenances",
        sa.Column(
            "dq_dimension_status",
            sa.JSON(),
            nullable=False,
            server_default=sa.text("'{}'"),
        ),
    )
    # Historical scores used a blanket 1.0 default. They cannot be interpreted
    # as measured evidence. Mark legacy dimensions as unknown in the status map.
    op.execute(
        """
        UPDATE transaction_provenances
        SET dq_dimension_status = '{"completeness":"legacy_unverified",
          "validity":"legacy_unverified","accuracy":"legacy_unverified",
          "timeliness":"legacy_unverified","consistency":"legacy_unverified",
          "uniqueness":"legacy_unverified"}'::json
        WHERE dq_dimension_status::jsonb = '{}'::jsonb
        """
    )


def downgrade():
    # A downgrade cannot reconstruct whether a legacy dimension was measured.
    # Use NULL -> 1.0 only to satisfy the old NOT NULL schema; this is lossy.
    op.execute(
        """
        UPDATE transaction_provenances
        SET dq_completeness = COALESCE(dq_completeness, 1.0),
            dq_validity = COALESCE(dq_validity, 1.0),
            dq_accuracy = COALESCE(dq_accuracy, 1.0),
            dq_timeliness = COALESCE(dq_timeliness, 1.0),
            dq_consistency = COALESCE(dq_consistency, 1.0),
            dq_uniqueness = COALESCE(dq_uniqueness, 1.0)
        """
    )
    op.drop_column("transaction_provenances", "dq_dimension_status")
    for column in _SCORE_COLUMNS:
        op.alter_column(
            "transaction_provenances",
            column,
            existing_type=sa.Numeric(5, 4),
            nullable=False,
        )
