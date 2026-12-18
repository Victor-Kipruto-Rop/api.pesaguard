"""Store a singleton, one-time first platform operator enrollment."""

import sqlalchemy as sa
from alembic import op

revision = "20261286_first_platform_operator"
down_revision = "20261285_unique_onboarding_restart_origin"
branch_labels = None
depends_on = None


def upgrade() -> None:
    setup = op.create_table(
        "first_platform_operator_setup",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("attempt_id", sa.String(32)),
        sa.Column("recipient", sa.String(254)),
        sa.Column("environment", sa.String(16)),
        sa.Column("authorizer", sa.String(254)),
        sa.Column("change_ref", sa.String(128)),
        sa.Column("link_hash", sa.String(64)),
        sa.Column("mail_code_hash", sa.String(64)),
        sa.Column("browser_hash", sa.String(64)),
        sa.Column("totp_encrypted", sa.Text),
        sa.Column("expires_at", sa.DateTime(timezone=True)),
        sa.Column("completed_at", sa.DateTime(timezone=True)),
        sa.Column("failures", sa.Integer, nullable=False, server_default="0"),
        sa.CheckConstraint("id = 1", name="ck_first_platform_operator_singleton"),
        sa.CheckConstraint("failures >= 0", name="ck_first_platform_operator_failures"),
    )
    op.bulk_insert(setup, [{"id": 1}])


def downgrade() -> None:
    setup = sa.table("first_platform_operator_setup", sa.column("completed_at"))
    if op.get_bind().execute(sa.select(sa.literal(1)).select_from(setup).where(
        setup.c.completed_at.is_not(None)
    )).first():
        raise RuntimeError("Cannot discard the completed first-operator enrollment latch")
    op.drop_table("first_platform_operator_setup")
