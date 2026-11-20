"""Add durable Sales activities and Support SLA tracking."""

import sqlalchemy as sa
from alembic import op

revision = "20261122_sales_support_workflows"
down_revision = "20261118_add_sales_support_metadata"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    timestamp_default = (
        sa.text("CURRENT_TIMESTAMP")
        if bind.dialect.name == "sqlite"
        else sa.func.now()
    )
    op.add_column(
        "public_contact_enquiries",
        sa.Column("sla_due_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "public_contact_enquiries",
        sa.Column(
            "escalation_level",
            sa.Integer(),
            server_default="0",
            nullable=False,
        ),
    )
    op.add_column(
        "public_contact_enquiries",
        sa.Column("next_follow_up_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "public_contact_enquiries",
        sa.Column("demo_scheduled_at", sa.DateTime(timezone=True), nullable=True),
    )
    if bind.dialect.name == "sqlite":
        with op.batch_alter_table("public_contact_enquiries", recreate="always") as batch:
            batch.create_check_constraint(
                "ck_public_contact_escalation_level",
                "escalation_level >= 0",
            )
    else:
        op.create_check_constraint(
            "ck_public_contact_escalation_level",
            "public_contact_enquiries",
            "escalation_level >= 0",
        )
    op.create_index(
        "ix_public_contact_support_sla",
        "public_contact_enquiries",
        ["status", "sla_due_at"],
    )
    op.create_table(
        "public_contact_activities",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("enquiry_id", sa.String(length=36), nullable=False),
        sa.Column("administrator_id", sa.String(length=128), nullable=False),
        sa.Column("activity_type", sa.String(length=32), nullable=False),
        sa.Column("summary", sa.String(length=2000), nullable=False),
        sa.Column("scheduled_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=timestamp_default,
            nullable=False,
        ),
        sa.CheckConstraint(
            "activity_type IN ('call', 'email', 'meeting', 'note', 'follow_up', "
            "'demo_scheduled', 'support_escalated', 'support_resolved')",
            name="ck_public_contact_activity_type",
        ),
        sa.ForeignKeyConstraint(
            ["enquiry_id"],
            ["public_contact_enquiries.id"],
            name="fk_public_contact_activity_enquiry",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_public_contact_activities_enquiry_created",
        "public_contact_activities",
        ["enquiry_id", "created_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_public_contact_activities_enquiry_created",
        table_name="public_contact_activities",
    )
    op.drop_table("public_contact_activities")
    op.drop_index("ix_public_contact_support_sla", table_name="public_contact_enquiries")
    op.drop_constraint(
        "ck_public_contact_escalation_level",
        "public_contact_enquiries",
        type_="check",
    )
    op.drop_column("public_contact_enquiries", "demo_scheduled_at")
    op.drop_column("public_contact_enquiries", "next_follow_up_at")
    op.drop_column("public_contact_enquiries", "escalation_level")
    op.drop_column("public_contact_enquiries", "sla_due_at")
