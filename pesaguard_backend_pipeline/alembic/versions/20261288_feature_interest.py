"""Store feedback on public feature concepts."""

import sqlalchemy as sa
from alembic import op

revision = "20261288_feature_interest"
down_revision = "20261287_developer_waitlist"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "feature_interest_entries",
        sa.Column("request_id", sa.String(36), primary_key=True),
        sa.Column("feature", sa.String(32), nullable=False),
        sa.Column("answers", sa.JSON(), nullable=False),
        sa.Column("follow_up_email", sa.String(254)),
        sa.Column("consent_version", sa.String(32)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_feature_interest_feature_created", "feature_interest_entries", ["feature", "created_at"])


def downgrade() -> None:
    entries = sa.table("feature_interest_entries", sa.column("request_id"))
    if op.get_bind().execute(sa.select(entries.c.request_id).limit(1)).first():
        raise RuntimeError("Cannot drop feature-interest responses; preserve them first")
    op.drop_index("ix_feature_interest_feature_created", table_name="feature_interest_entries")
    op.drop_table("feature_interest_entries")
