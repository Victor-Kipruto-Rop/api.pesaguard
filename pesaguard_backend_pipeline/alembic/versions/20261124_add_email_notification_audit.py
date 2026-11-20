"""Add legacy email notification audit records used by authentication delivery."""

import sqlalchemy as sa
from alembic import op


revision = "20261124_add_email_notification_audit"
down_revision = "20261123_expand_public_contact_subject"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if "email_notifications" not in inspector.get_table_names():
        op.create_table(
            "email_notifications",
            sa.Column("id", sa.String(), nullable=False),
            sa.Column("tenant_id", sa.String(), nullable=False),
            sa.Column("recipient_email", sa.String(), nullable=True),
            sa.Column("report_type", sa.String(), nullable=False),
            sa.Column("subject", sa.String(), nullable=False),
            sa.Column("status", sa.String(), nullable=False),
            sa.Column("content_hash", sa.String(), nullable=True),
            sa.Column("error_message", sa.Text(), nullable=True),
            sa.Column("sent_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.PrimaryKeyConstraint("id"),
        )
        inspector = sa.inspect(bind)

    columns = {column["name"]: column for column in inspector.get_columns("email_notifications")}
    if "recipient_email" not in columns:
        raise RuntimeError("email_notifications is missing required recipient_email column.")

    email_notifications = sa.table(
        "email_notifications",
        sa.column("recipient_email", sa.String()),
    )
    recipient = sa.func.trim(email_notifications.c.recipient_email)
    invalid_recipient_count = bind.execute(
        sa.select(sa.func.count())
        .select_from(email_notifications)
        .where(
            sa.or_(
                email_notifications.c.recipient_email.is_(None),
                recipient == "",
                sa.func.lower(recipient) == "unknown",
            )
        )
    ).scalar_one()
    if invalid_recipient_count:
        raise RuntimeError(
            "email_notifications contains recipient_email rows without a real recipient; "
            "repair those audit rows before upgrading."
        )

    constraints = {constraint["name"] for constraint in inspector.get_check_constraints("email_notifications")}
    if bind.dialect.name == "sqlite":
        with op.batch_alter_table("email_notifications", recreate="always") as batch:
            batch.alter_column(
                "recipient_email",
                existing_type=sa.String(),
                nullable=False,
            )
            if "ck_email_notifications_tenant_id_nonempty" not in constraints:
                batch.create_check_constraint(
                    "ck_email_notifications_tenant_id_nonempty",
                    "tenant_id IS NOT NULL AND tenant_id <> ''",
                )
    else:
        op.alter_column(
            "email_notifications",
            "recipient_email",
            existing_type=sa.String(),
            nullable=False,
        )
        if "ck_email_notifications_tenant_id_nonempty" not in constraints:
            op.create_check_constraint(
                "ck_email_notifications_tenant_id_nonempty",
                "email_notifications",
                "tenant_id IS NOT NULL AND tenant_id <> ''",
            )

    indexes = {index["name"] for index in inspector.get_indexes("email_notifications")}
    if "ix_email_tenant_created" not in indexes:
        op.create_index(
            "ix_email_tenant_created",
            "email_notifications",
            ["tenant_id", "created_at"],
        )


def downgrade() -> None:
    bind = op.get_bind()
    if "email_notifications" in sa.inspect(bind).get_table_names():
        inspector = sa.inspect(bind)
        indexes = {index["name"] for index in inspector.get_indexes("email_notifications")}
        if "ix_email_tenant_created" in indexes:
            op.drop_index("ix_email_tenant_created", table_name="email_notifications")
        constraints = {constraint["name"] for constraint in inspector.get_check_constraints("email_notifications")}
        if "ck_email_notifications_tenant_id_nonempty" in constraints:
            op.drop_constraint(
                "ck_email_notifications_tenant_id_nonempty",
                "email_notifications",
                type_="check",
            )
        op.alter_column(
            "email_notifications",
            "recipient_email",
            existing_type=sa.String(),
            nullable=True,
        )
