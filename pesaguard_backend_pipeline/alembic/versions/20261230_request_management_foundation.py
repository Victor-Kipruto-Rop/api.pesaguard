"""Add the PesaGuard unified request-management foundation."""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa


revision = "20261230_request_management"
down_revision = "20261229_public_contact_status_history"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "sqlite":
        with op.batch_alter_table("public_contact_enquiries", recreate="always") as batch:
            batch.drop_constraint("ck_public_contact_status", type_="check")
            batch.create_check_constraint(
                "ck_public_contact_status",
                "status IN ('draft','new','open','under_review','assigned','in_progress',"
                "'waiting_for_customer','approved','rejected','on_hold','escalated','resolved',"
                "'awaiting_confirmation','reopened','closed','cancelled')",
            )
    else:
        op.drop_constraint("ck_public_contact_status", "public_contact_enquiries", type_="check")
        op.create_check_constraint(
            "ck_public_contact_status",
            "public_contact_enquiries",
            "status IN ('draft','new','open','under_review','assigned','in_progress',"
            "'waiting_for_customer','approved','rejected','on_hold','escalated','resolved',"
            "'awaiting_confirmation','reopened','closed','cancelled')",
        )
    with op.batch_alter_table("public_contact_enquiries") as batch:
        batch.add_column(sa.Column("tenant_id", sa.String(length=128), nullable=True))
        batch.add_column(sa.Column("requester_id", sa.String(length=128), nullable=True))
        batch.add_column(sa.Column("category_id", sa.String(length=64), nullable=True))
        batch.add_column(sa.Column("request_type_id", sa.String(length=64), nullable=True))
    op.create_index(
        "ix_public_request_tenant_status",
        "public_contact_enquiries",
        ["tenant_id", "status", "created_at"],
    )
    op.create_table(
        "request_categories",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("slug", sa.String(length=120), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("default_priority", sa.String(length=16), server_default="normal", nullable=False),
        sa.Column("approval_required", sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column("active", sa.Boolean(), server_default=sa.true(), nullable=False),
        sa.Column("sla_policy_id", sa.String(length=64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint("slug", name="uq_request_category_slug"),
        sa.CheckConstraint("default_priority IN ('low','normal','high','urgent','critical')", name="ck_request_category_priority"),
    )
    op.create_table(
        "request_types",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("category_id", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("slug", sa.String(length=120), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("required_attachments", sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column("approval_required", sa.Boolean(), nullable=True),
        sa.Column("active", sa.Boolean(), server_default=sa.true(), nullable=False),
        sa.Column("form_fields", sa.JSON(), server_default="{}", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(["category_id"], ["request_categories.id"], ondelete="CASCADE"),
        sa.UniqueConstraint("category_id", "slug", name="uq_request_type_category_slug"),
    )
    op.create_index("ix_request_type_category", "request_types", ["category_id", "active"])

    op.create_table(
        "request_sla_policies",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("priority", sa.String(length=16), nullable=False),
        sa.Column("response_target_minutes", sa.Integer(), nullable=False),
        sa.Column("resolution_target_minutes", sa.Integer(), nullable=False),
        sa.Column("warning_50_enabled", sa.Boolean(), server_default=sa.true(), nullable=False),
        sa.Column("warning_75_enabled", sa.Boolean(), server_default=sa.true(), nullable=False),
        sa.Column("warning_90_enabled", sa.Boolean(), server_default=sa.true(), nullable=False),
        sa.Column("pause_statuses", sa.JSON(), server_default="[]", nullable=False),
        sa.Column("business_days", sa.JSON(), server_default='["mon","tue","wed","thu","fri"]', nullable=False),
        sa.Column("holidays", sa.JSON(), server_default="[]", nullable=False),
        sa.Column("timezone", sa.String(length=64), server_default="Africa/Nairobi", nullable=False),
        sa.Column("active", sa.Boolean(), server_default=sa.true(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("priority IN ('low','normal','high','urgent','critical')", name="ck_request_sla_priority"),
        sa.CheckConstraint("response_target_minutes > 0", name="ck_request_sla_response"),
        sa.CheckConstraint("resolution_target_minutes > 0", name="ck_request_sla_resolution"),
    )

    op.create_table(
        "request_assignments",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("request_id", sa.String(length=36), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=True),
        sa.Column("assigned_to", sa.String(length=128), nullable=False),
        sa.Column("assigned_by", sa.String(length=128), nullable=False),
        sa.Column("reason", sa.Text(), nullable=True),
        sa.Column("accepted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("released_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(["request_id"], ["public_contact_enquiries.id"], ondelete="CASCADE"),
    )
    op.create_index("ix_request_assignment_request", "request_assignments", ["request_id", "created_at"])
    op.create_index("ix_request_assignment_staff", "request_assignments", ["assigned_to", "released_at"])

    op.create_table(
        "request_attachments",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("request_id", sa.String(length=36), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=True),
        sa.Column("uploaded_by", sa.String(length=128), nullable=False),
        sa.Column("file_name", sa.String(length=255), nullable=False),
        sa.Column("content_type", sa.String(length=100), nullable=False),
        sa.Column("size_bytes", sa.Integer(), nullable=False),
        sa.Column("content_sha256", sa.String(length=64), nullable=False),
        sa.Column("object_key", sa.String(length=1024), nullable=True),
        sa.Column("visibility", sa.String(length=16), server_default="customer", nullable=False),
        sa.Column("storage_status", sa.String(length=16), server_default="stored", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("size_bytes > 0 AND size_bytes <= 10485760", name="ck_request_attachment_size"),
        sa.CheckConstraint("visibility IN ('customer', 'internal')", name="ck_request_attachment_visibility"),
        sa.CheckConstraint("storage_status IN ('stored', 'failed', 'deleted')", name="ck_request_attachment_storage"),
        sa.ForeignKeyConstraint(["request_id"], ["public_contact_enquiries.id"], ondelete="CASCADE"),
    )
    op.create_index("ix_request_attachment_request", "request_attachments", ["request_id", "created_at"])

    op.create_table(
        "request_approvals",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("request_id", sa.String(length=36), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=True),
        sa.Column("approval_level", sa.Integer(), server_default="1", nullable=False),
        sa.Column("approver_id", sa.String(length=128), nullable=True),
        sa.Column("status", sa.String(length=24), server_default="pending", nullable=False),
        sa.Column("decision_note", sa.Text(), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("due_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("approval_level > 0", name="ck_request_approval_level"),
        sa.CheckConstraint("status IN ('pending', 'approved', 'rejected', 'changes_requested', 'cancelled')", name="ck_request_approval_status"),
        sa.ForeignKeyConstraint(["request_id"], ["public_contact_enquiries.id"], ondelete="CASCADE"),
    )
    op.create_index("ix_request_approval_pending", "request_approvals", ["request_id", "status", "due_at"])

    op.create_table(
        "request_escalations",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("request_id", sa.String(length=36), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=True),
        sa.Column("level", sa.Integer(), server_default="1", nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("responsible_id", sa.String(length=128), nullable=True),
        sa.Column("status", sa.String(length=16), server_default="open", nullable=False),
        sa.Column("deadline_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("level > 0", name="ck_request_escalation_level"),
        sa.CheckConstraint("status IN ('open', 'resolved', 'cancelled')", name="ck_request_escalation_status"),
        sa.ForeignKeyConstraint(["request_id"], ["public_contact_enquiries.id"], ondelete="CASCADE"),
    )
    op.create_index("ix_request_escalation_open", "request_escalations", ["request_id", "status", "deadline_at"])

    op.create_table(
        "request_sla_events",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("request_id", sa.String(length=36), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=True),
        sa.Column("event_type", sa.String(length=24), nullable=False),
        sa.Column("paused", sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column("details", sa.JSON(), server_default="{}", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint(
            "event_type IN ('started', 'warning_50', 'warning_75', 'warning_90', "
            "'breached', 'paused', 'resumed', 'closed')",
            name="ck_request_sla_event_type",
        ),
        sa.ForeignKeyConstraint(["request_id"], ["public_contact_enquiries.id"], ondelete="CASCADE"),
    )
    op.create_index("ix_request_sla_event_request", "request_sla_events", ["request_id", "created_at"])

    op.create_table(
        "request_resolution_records",
        sa.Column("request_id", sa.String(length=36), primary_key=True),
        sa.Column("tenant_id", sa.String(length=128), nullable=True),
        sa.Column("resolved_by", sa.String(length=128), nullable=True),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("customer_confirmation", sa.String(length=24), nullable=True),
        sa.Column("confirmed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint(
            "customer_confirmation IS NULL OR customer_confirmation IN ('confirmed', 'rejected', 'requested_review')",
            name="ck_request_resolution_confirmation",
        ),
        sa.ForeignKeyConstraint(["request_id"], ["public_contact_enquiries.id"], ondelete="CASCADE"),
    )

    category_rows = [
        ("Account and Access Requests", "account-access", "Access, account and permission questions."),
        ("Organization Onboarding Requests", "organization-onboarding", "Organization setup and onboarding assistance."),
        ("M-Pesa Integration Requests", "mpesa-integration", "Safaricom Daraja integration setup and callback issues."),
        ("API Credential Requests", "api-credentials", "Authorized API access and credential review."),
        ("Technical Support Requests", "technical-support", "Technical support for PesaGuard services."),
        ("Transaction Investigation Requests", "transaction-investigation", "Investigation of a specific transaction record."),
        ("Reconciliation Issue Requests", "reconciliation-issues", "Reconciliation discrepancies and evidence review."),
        ("Fraud and Anomaly Investigation Requests", "fraud-anomaly", "Supported anomaly and suspicious activity investigation."),
        ("Settlement Information Requests", "settlement-information", "Reconciliation information; PesaGuard does not execute settlement."),
        ("Reporting Requests", "reporting", "Operational reports and reporting data."),
        ("Data and Integration Issues", "data-integration", "Data source and integration problems."),
        ("Security Incident Reports", "security-incidents", "Security incidents and access concerns."),
        ("Configuration Change Requests", "configuration-change", "Authorized configuration changes."),
        ("Product and Feature Requests", "product-feature", "Product and feature suggestions."),
        ("General Support Requests", "general-support", "General PesaGuard assistance."),
    ]
    op.bulk_insert(
        sa.table(
            "request_categories",
            sa.column("id", sa.String),
            sa.column("name", sa.String),
            sa.column("slug", sa.String),
            sa.column("description", sa.Text),
            sa.column("default_priority", sa.String),
            sa.column("approval_required", sa.Boolean),
            sa.column("active", sa.Boolean),
        ),
        [
            {
                "id": f"cat_{slug}",
                "name": name,
                "slug": slug,
                "description": description,
                "default_priority": "normal",
                "approval_required": False,
                "active": True,
            }
            for name, slug, description in category_rows
        ],
    )


def downgrade() -> None:
    op.drop_table("request_resolution_records")
    op.drop_index("ix_request_sla_event_request", table_name="request_sla_events")
    op.drop_table("request_sla_events")
    op.drop_index("ix_request_escalation_open", table_name="request_escalations")
    op.drop_table("request_escalations")
    op.drop_index("ix_request_approval_pending", table_name="request_approvals")
    op.drop_table("request_approvals")
    op.drop_index("ix_request_attachment_request", table_name="request_attachments")
    op.drop_table("request_attachments")
    op.drop_index("ix_public_request_tenant_status", table_name="public_contact_enquiries")
    op.drop_index("ix_request_assignment_staff", table_name="request_assignments")
    op.drop_index("ix_request_assignment_request", table_name="request_assignments")
    op.drop_table("request_assignments")
    op.drop_index("ix_request_type_category", table_name="request_types")
    op.drop_table("request_types")
    op.drop_table("request_categories")
    with op.batch_alter_table("public_contact_enquiries") as batch:
        batch.drop_column("request_type_id")
        batch.drop_column("category_id")
        batch.drop_column("requester_id")
        batch.drop_column("tenant_id")
