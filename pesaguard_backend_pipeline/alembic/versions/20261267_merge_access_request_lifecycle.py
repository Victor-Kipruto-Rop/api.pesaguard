"""Merge access-request lifecycle and account lifecycle migration branches."""

revision = "20261267_merge_access_request_lifecycle"
down_revision = (
    "20261265_access_request_lifecycle",
    "20261266_account_lifecycle_and_membership_unique",
)
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Both branches contain independent schema changes; this is an Alembic merge.
    pass


def downgrade() -> None:
    # Unmerging would make the current schema ambiguous.
    pass
