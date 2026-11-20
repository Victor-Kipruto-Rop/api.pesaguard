"""Persist Google identity links and one-use OAuth state."""

from alembic import op
import sqlalchemy as sa


revision = "20261128_google_oidc_sign_in"
down_revision = "20261127_merge_migration_heads"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("user_accounts", sa.Column("google_sub", sa.String(length=255), nullable=True))
    op.create_index("uq_user_accounts_google_sub", "user_accounts", ["google_sub"], unique=True)
    op.create_table(
        "google_oauth_states",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("nonce_hash", sa.String(length=64), nullable=False),
        sa.Column("next_path", sa.String(length=2048), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_google_oauth_states_expires_at",
        "google_oauth_states",
        ["expires_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_google_oauth_states_expires_at", table_name="google_oauth_states")
    op.drop_table("google_oauth_states")
    op.drop_index("uq_user_accounts_google_sub", table_name="user_accounts")
    op.drop_column("user_accounts", "google_sub")
