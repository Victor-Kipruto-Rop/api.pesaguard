"""Merge document storage and password-reset migration heads."""


revision = "20261201_merge_document_password_heads"
down_revision = (
    "20261129_add_document_object_keys",
    "20261130_password_reset_limits",
)
branch_labels = None
depends_on = None


def upgrade() -> None:
    pass


def downgrade() -> None:
    pass
