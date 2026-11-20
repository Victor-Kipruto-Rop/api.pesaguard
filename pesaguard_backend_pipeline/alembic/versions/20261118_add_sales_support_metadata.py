"""Extend public contact storage for typed Sales and Support enquiries."""

import sqlalchemy as sa
from alembic import op

revision = "20261118_add_sales_support_metadata"
down_revision = "20261121_contact_idempotency_identity"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    op.add_column(
        "public_contact_enquiries",
        sa.Column("enquiry_type", sa.String(length=16), server_default="contact", nullable=False),
    )
    op.add_column(
        "public_contact_enquiries",
        sa.Column("source", sa.String(length=32), server_default="website", nullable=False),
    )
    op.add_column(
        "public_contact_enquiries",
        sa.Column("sales_stage", sa.String(length=32), nullable=True),
    )
    op.add_column(
        "public_contact_enquiries",
        sa.Column(
            "details_json",
            sa.JSON(),
            server_default=sa.text("'{}'"),
            nullable=False,
        ),
    )

    if bind.dialect.name == "sqlite":
        with op.batch_alter_table("public_contact_enquiries", recreate="always") as batch:
            batch.drop_constraint("ck_public_contact_status", type_="check")
            batch.drop_constraint("ck_public_contact_priority", type_="check")
            batch.create_check_constraint("ck_public_contact_enquiry_type", "enquiry_type IN ('contact', 'sales', 'support')")
            batch.create_check_constraint(
                "ck_public_contact_status",
                "status IN ('new', 'open', 'assigned', 'in_progress', 'waiting_for_customer', 'resolved', 'closed')",
            )
            batch.create_check_constraint(
                "ck_public_contact_priority",
                "priority IN ('low', 'normal', 'high', 'urgent', 'critical')",
            )
            batch.create_check_constraint(
                "ck_public_contact_sales_stage",
                "sales_stage IS NULL OR sales_stage IN ('new_lead', 'qualified', 'demo_scheduled', 'proposal_sent', 'negotiation', 'won', 'lost')",
            )
    else:
        op.drop_constraint("ck_public_contact_status", "public_contact_enquiries", type_="check")
        op.drop_constraint("ck_public_contact_priority", "public_contact_enquiries", type_="check")
        op.create_check_constraint("ck_public_contact_enquiry_type", "public_contact_enquiries", "enquiry_type IN ('contact', 'sales', 'support')")
        op.create_check_constraint(
            "ck_public_contact_status",
            "public_contact_enquiries",
            "status IN ('new', 'open', 'assigned', 'in_progress', 'waiting_for_customer', 'resolved', 'closed')",
        )
        op.create_check_constraint(
            "ck_public_contact_priority",
            "public_contact_enquiries",
            "priority IN ('low', 'normal', 'high', 'urgent', 'critical')",
        )
        op.create_check_constraint(
            "ck_public_contact_sales_stage",
            "public_contact_enquiries",
            "sales_stage IS NULL OR sales_stage IN ('new_lead', 'qualified', 'demo_scheduled', 'proposal_sent', 'negotiation', 'won', 'lost')",
        )
    op.create_index(
        "ix_public_contact_type_created",
        "public_contact_enquiries",
        ["enquiry_type", "created_at"],
    )
    op.create_index(
        "ix_public_contact_sales_stage_created",
        "public_contact_enquiries",
        ["sales_stage", "created_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_public_contact_sales_stage_created",
        table_name="public_contact_enquiries",
    )
    op.drop_index("ix_public_contact_type_created", table_name="public_contact_enquiries")
    op.drop_constraint("ck_public_contact_sales_stage", "public_contact_enquiries", type_="check")
    op.drop_constraint("ck_public_contact_enquiry_type", "public_contact_enquiries", type_="check")
    op.drop_constraint("ck_public_contact_status", "public_contact_enquiries", type_="check")
    op.drop_constraint("ck_public_contact_priority", "public_contact_enquiries", type_="check")
    op.create_check_constraint(
        "ck_public_contact_status",
        "public_contact_enquiries",
        "status IN ('new', 'in_progress', 'waiting_for_customer', 'resolved', 'closed')",
    )
    op.create_check_constraint(
        "ck_public_contact_priority",
        "public_contact_enquiries",
        "priority IN ('low', 'normal', 'high', 'urgent')",
    )
    op.drop_column("public_contact_enquiries", "details_json")
    op.drop_column("public_contact_enquiries", "sales_stage")
    op.drop_column("public_contact_enquiries", "source")
    op.drop_column("public_contact_enquiries", "enquiry_type")
