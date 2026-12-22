"""Store opt-ins for Developer Platform early access."""

import sqlalchemy as sa
from alembic import op

revision = "20261287_developer_waitlist"
down_revision = "20261286_first_platform_operator"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "developer_waitlist_entries",
        sa.Column("email", sa.String(254), primary_key=True),
        sa.Column("consent_version", sa.String(32), nullable=False),
        sa.Column("joined_at", sa.DateTime(timezone=True), nullable=False),
    )


def downgrade() -> None:
    entries = sa.table("developer_waitlist_entries", sa.column("email"))
    if op.get_bind().execute(sa.select(entries.c.email).limit(1)).first():
        raise RuntimeError("Cannot downgrade with waitlist entries; preserve them first")
    op.drop_table("developer_waitlist_entries")
