"""Add first-class public security reports and consent evidence."""

import sqlalchemy as sa
from alembic import op


revision = "20261244_public_contact_security_consent"
down_revision = "20261243_import_submission_correlation"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    op.add_column(
        "public_contact_enquiries",
        sa.Column("privacy_consent", sa.Boolean(), nullable=True),
    )
    op.add_column(
        "public_contact_enquiries",
        sa.Column("privacy_consent_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "public_contact_enquiries",
        sa.Column("privacy_consent_version", sa.String(length=64), nullable=True),
    )

    if bind.dialect.name == "sqlite":
        with op.batch_alter_table("public_contact_enquiries", recreate="always") as batch:
            batch.drop_constraint("ck_public_contact_enquiry_type", type_="check")
            batch.create_check_constraint(
                "ck_public_contact_enquiry_type",
                "enquiry_type IN ('contact', 'sales', 'support', 'security')",
            )
            batch.create_check_constraint(
                "ck_public_contact_privacy_consent",
                "privacy_consent IS NULL OR privacy_consent = TRUE",
            )
        with op.batch_alter_table("public_contact_activities", recreate="always") as batch:
            batch.drop_constraint("ck_public_contact_activity_type", type_="check")
            batch.create_check_constraint(
                "ck_public_contact_activity_type",
                "activity_type IN ('call', 'email', 'meeting', 'note', 'follow_up', "
                "'demo_scheduled', 'support_escalated', 'support_resolved', "
                "'security_escalated', 'security_resolved')",
            )
    else:
        op.drop_constraint(
            "ck_public_contact_enquiry_type",
            "public_contact_enquiries",
            type_="check",
        )
        op.create_check_constraint(
            "ck_public_contact_enquiry_type",
            "public_contact_enquiries",
            "enquiry_type IN ('contact', 'sales', 'support', 'security')",
        )
        op.create_check_constraint(
            "ck_public_contact_privacy_consent",
            "public_contact_enquiries",
            "privacy_consent IS NULL OR privacy_consent = TRUE",
        )
        op.drop_constraint(
            "ck_public_contact_activity_type",
            "public_contact_activities",
            type_="check",
        )
        op.create_check_constraint(
            "ck_public_contact_activity_type",
            "public_contact_activities",
            "activity_type IN ('call', 'email', 'meeting', 'note', 'follow_up', "
            "'demo_scheduled', 'support_escalated', 'support_resolved', "
            "'security_escalated', 'security_resolved')",
        )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.execute(
        sa.text(
            "SELECT 1 FROM public_contact_enquiries "
            "WHERE enquiry_type = 'security' LIMIT 1"
        )
    ).first():
        raise RuntimeError(
            "Cannot remove security intake while security enquiries remain stored."
        )
    if bind.dialect.name == "sqlite":
        with op.batch_alter_table("public_contact_activities", recreate="always") as batch:
            batch.drop_constraint("ck_public_contact_activity_type", type_="check")
            batch.create_check_constraint(
                "ck_public_contact_activity_type",
                "activity_type IN ('call', 'email', 'meeting', 'note', 'follow_up', "
                "'demo_scheduled', 'support_escalated', 'support_resolved')",
            )
        with op.batch_alter_table("public_contact_enquiries", recreate="always") as batch:
            batch.drop_constraint("ck_public_contact_privacy_consent", type_="check")
            batch.drop_constraint("ck_public_contact_enquiry_type", type_="check")
            batch.create_check_constraint(
                "ck_public_contact_enquiry_type",
                "enquiry_type IN ('contact', 'sales', 'support')",
            )
            batch.drop_column("privacy_consent_version")
            batch.drop_column("privacy_consent_at")
            batch.drop_column("privacy_consent")
    else:
        op.drop_constraint(
            "ck_public_contact_activity_type",
            "public_contact_activities",
            type_="check",
        )
        op.create_check_constraint(
            "ck_public_contact_activity_type",
            "public_contact_activities",
            "activity_type IN ('call', 'email', 'meeting', 'note', 'follow_up', "
            "'demo_scheduled', 'support_escalated', 'support_resolved')",
        )
        op.drop_constraint(
            "ck_public_contact_privacy_consent",
            "public_contact_enquiries",
            type_="check",
        )
        op.drop_constraint(
            "ck_public_contact_enquiry_type",
            "public_contact_enquiries",
            type_="check",
        )
        op.create_check_constraint(
            "ck_public_contact_enquiry_type",
            "public_contact_enquiries",
            "enquiry_type IN ('contact', 'sales', 'support')",
        )
        op.drop_column("public_contact_enquiries", "privacy_consent_version")
        op.drop_column("public_contact_enquiries", "privacy_consent_at")
        op.drop_column("public_contact_enquiries", "privacy_consent")
