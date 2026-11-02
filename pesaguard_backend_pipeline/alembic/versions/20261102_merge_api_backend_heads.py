"""Merge the API and backend migration histories."""

from __future__ import annotations

revision = "20261102_merge_api_backend_heads"
down_revision = (
    "20260925_create_user_sessions",
    "20261018_tenant_workflows",
    "20261032_fix_audit_outbox_id_length",
)
branch_labels = None
depends_on = None


def upgrade() -> None:
    pass


def downgrade() -> None:
    pass
