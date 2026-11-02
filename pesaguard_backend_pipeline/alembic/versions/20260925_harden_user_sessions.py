"""Harden user sessions with lifecycle, activity, and expiry state."""

from alembic import op
import sqlalchemy as sa


revision = "20260925_harden_user_sessions"
down_revision = "20260925_add_password_policies"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if not inspector.has_table("user_sessions"):
        op.create_table(
            "user_sessions",
            sa.Column("id", sa.String(), nullable=False),
            sa.Column("tenant_id", sa.String(), nullable=False),
            sa.Column("user_id", sa.String(), nullable=True),
            sa.Column("device_id", sa.String(), nullable=True),
            sa.Column("user_agent", sa.String(), nullable=True),
            sa.Column("ip_address", sa.String(), nullable=True),
            sa.Column("active", sa.Boolean(), nullable=False, server_default=sa.true()),
            sa.Column(
                "issued_at",
                sa.DateTime(timezone=True),
                nullable=False,
                server_default=sa.func.now(),
            ),
            sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("session_metadata", sa.JSON(), nullable=True, server_default="{}"),
            sa.CheckConstraint(
                "tenant_id IS NOT NULL AND tenant_id <> ''",
                name="ck_user_sessions_tenant_id_nonempty",
            ),
            sa.PrimaryKeyConstraint("id"),
        )
        inspector = sa.inspect(bind)

    existing_columns = {column["name"] for column in inspector.get_columns("user_sessions")}
    columns = (
        sa.Column("organization_id", sa.String(), nullable=True),
        sa.Column("location_info", sa.JSON(), nullable=True),
        sa.Column("state", sa.String(length=16), nullable=False, server_default="ACTIVE"),
        sa.Column("last_activity_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("absolute_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("authentication_method", sa.String(length=64), nullable=True),
        sa.Column("mfa_verified", sa.Boolean(), nullable=False, server_default=sa.text("false")),
    )
    missing_columns = [column for column in columns if column.name not in existing_columns]
    existing_checks = {
        constraint["name"] for constraint in inspector.get_check_constraints("user_sessions")
    }
    if missing_columns or "ck_user_sessions_state" not in existing_checks:
        with op.batch_alter_table("user_sessions") as batch:
            for column in missing_columns:
                batch.add_column(column)
            if "ck_user_sessions_state" not in existing_checks:
                batch.create_check_constraint(
                    "ck_user_sessions_state",
                    "state IN ('ACTIVE', 'EXPIRED', 'REVOKED', 'SUSPENDED')",
                )
    op.execute(sa.text("UPDATE user_sessions SET last_activity_at = issued_at WHERE last_activity_at IS NULL"))


def downgrade() -> None:
    with op.batch_alter_table("user_sessions") as batch:
        batch.drop_constraint("ck_user_sessions_state", type_="check")
        batch.drop_column("mfa_verified")
        batch.drop_column("authentication_method")
        batch.drop_column("absolute_expires_at")
        batch.drop_column("expires_at")
        batch.drop_column("last_activity_at")
        batch.drop_column("state")
        batch.drop_column("location_info")
        batch.drop_column("organization_id")
