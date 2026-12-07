"""Merge access-request and organization lifecycle migration heads."""

revision = "20261268_merge_lifecycle_heads"
down_revision = (
    "20261267_merge_access_request_lifecycle",
    "20261267_organization_lifecycle_integrity",
)
branch_labels = None
depends_on = None


def upgrade() -> None:
    pass


def downgrade() -> None:
    pass
