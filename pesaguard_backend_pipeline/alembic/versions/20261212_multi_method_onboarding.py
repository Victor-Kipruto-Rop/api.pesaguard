"""Persist onboarding methods, cases, referrals, events, and provisioning state."""

from alembic import op
import sqlalchemy as sa


revision = "20261212_multi_method_onboarding"
down_revision = "20261211_centralize_onboarding_application_lifecycle"
branch_labels = None
depends_on = None

ONBOARDING_METHODS = "'SELF_SERVICE', 'ASSISTED'"


def upgrade() -> None:
    op.add_column(
        "organizations",
        sa.Column("onboarding_method", sa.String(length=32), server_default="SELF_SERVICE", nullable=False),
    )
    op.add_column(
        "organizations",
        sa.Column("registration_number_digest", sa.String(length=64), nullable=True),
    )
    with op.batch_alter_table("organizations") as batch:
        batch.create_check_constraint(
            "ck_organizations_onboarding_method",
            f"onboarding_method IN ({ONBOARDING_METHODS})",
        )
    op.create_index(
        "uq_organizations_tenant_registration_digest",
        "organizations",
        ["tenant_id", "registration_number_digest"],
        unique=True,
        postgresql_where=sa.text("registration_number_digest IS NOT NULL"),
        sqlite_where=sa.text("registration_number_digest IS NOT NULL"),
    )

    with op.batch_alter_table("onboarding_submissions") as batch:
        batch.create_check_constraint(
            "ck_onboarding_submission_method",
            f"onboarding_method IN ({ONBOARDING_METHODS})",
        )
        batch.create_check_constraint(
            "ck_onboarding_submission_provisioning_status",
            "provisioning_status IN ('NOT_STARTED', 'PROVISIONING', 'PROVISIONING_FAILED', 'ACTIVE')",
        )
        batch.create_check_constraint(
            "ck_onboarding_submission_application_status",
            "application_status IN ('DRAFT', 'INVITED', 'IN_PROGRESS', 'SUBMITTED', "
            "'UNDER_REVIEW', 'ACTION_REQUIRED', 'APPROVED', 'PROVISIONING', 'ACTIVE', "
            "'REJECTED', 'PROVISIONING_FAILED', 'EXPIRED', 'WITHDRAWN')",
        )
        batch.create_check_constraint(
            "ck_onboarding_submission_verification_status",
            "organization_verification_status IN ('NOT_STARTED', 'IN_PROGRESS', 'SUBMITTED', "
            "'UNDER_REVIEW', 'ACTION_REQUIRED', 'VERIFIED', 'REJECTED', 'NOT_REQUIRED')",
        )
        batch.create_check_constraint(
            "ck_onboarding_submission_integration_status",
            "integration_status IN ('NOT_CONFIGURED', 'CONFIGURED', 'SKIPPED', 'FAILED')",
        )

    op.add_column(
        "organization_invitations",
        sa.Column("invitation_type", sa.String(length=32), server_default="team", nullable=False),
    )
    op.add_column(
        "organization_invitations",
        sa.Column("assisted_case_id", sa.String(length=64), nullable=True),
    )
    with op.batch_alter_table("organization_invitations") as batch:
        batch.create_check_constraint(
            "ck_org_invitations_type",
            "invitation_type IN ('team', 'onboarding_admin')",
        )

    op.create_table(
        "onboarding_timeline_events",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("organization_id", sa.String(length=128), nullable=False),
        sa.Column("submission_id", sa.String(length=64), nullable=True),
        sa.Column("event_type", sa.String(length=80), nullable=False),
        sa.Column("from_status", sa.String(length=32), nullable=True),
        sa.Column("to_status", sa.String(length=32), nullable=True),
        sa.Column("actor_user_id", sa.String(length=128), nullable=True),
        sa.Column("visibility", sa.String(length=16), server_default="customer", nullable=False),
        sa.Column("details", sa.JSON(), server_default="{}", nullable=False),
        sa.Column("idempotency_key", sa.String(length=128), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "idempotency_key", name="uq_onboarding_timeline_idempotency"),
        sa.CheckConstraint(
            "visibility IN ('customer', 'internal', 'partner')",
            name="ck_onboarding_timeline_visibility",
        ),
        sa.CheckConstraint(
            "length(trim(event_type)) > 0 AND length(trim(idempotency_key)) > 0",
            name="ck_onboarding_timeline_identity",
        ),
    )
    op.create_index(
        "ix_onboarding_timeline_org_created",
        "onboarding_timeline_events",
        ["tenant_id", "organization_id", "created_at"],
    )

    op.create_table(
        "assisted_onboarding_cases",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("organization_id", sa.String(length=128), nullable=True),
        sa.Column("assigned_to_user_id", sa.String(length=128), nullable=True),
        sa.Column("created_by_user_id", sa.String(length=128), nullable=False),
        sa.Column("invitation_id", sa.String(length=64), nullable=True),
        sa.Column("status", sa.String(length=32), server_default="open", nullable=False),
        sa.Column("encrypted_details", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.CheckConstraint(
            "status IN ('open', 'awaiting_administrator', 'in_progress', 'submitted', 'closed', 'cancelled')",
            name="ck_assisted_onboarding_status",
        ),
    )
    op.create_index(
        "ix_assisted_onboarding_tenant_status_created",
        "assisted_onboarding_cases",
        ["tenant_id", "status", "created_at"],
    )

    op.create_table(
        "onboarding_partners",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("user_id", sa.String(length=128), nullable=False),
        sa.Column("display_name", sa.String(length=160), nullable=False),
        sa.Column("status", sa.String(length=16), server_default="pending", nullable=False),
        sa.Column("visibility_permissions", sa.JSON(), server_default="[]", nullable=False),
        sa.Column("created_by_user_id", sa.String(length=128), nullable=False),
        sa.Column("approved_by_user_id", sa.String(length=128), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "user_id", name="uq_onboarding_partner_user"),
        sa.CheckConstraint(
            "status IN ('pending', 'active', 'suspended', 'revoked')",
            name="ck_onboarding_partner_status",
        ),
    )
    op.create_index(
        "ix_onboarding_partner_tenant_status",
        "onboarding_partners",
        ["tenant_id", "status"],
    )

    op.create_table(
        "partner_referrals",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("partner_id", sa.String(length=64), nullable=False),
        sa.Column("code_digest", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=16), server_default="active", nullable=False),
        sa.Column("created_by_user_id", sa.String(length=128), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("code_digest", name="uq_partner_referral_code_digest"),
        sa.CheckConstraint(
            "status IN ('active', 'revoked', 'expired')",
            name="ck_partner_referral_status",
        ),
    )
    op.create_index(
        "ix_partner_referrals_tenant_partner_status",
        "partner_referrals",
        ["tenant_id", "partner_id", "status"],
    )

    op.create_table(
        "partner_referral_attributions",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("partner_id", sa.String(length=64), nullable=False),
        sa.Column("referral_id", sa.String(length=64), nullable=False),
        sa.Column("organization_id", sa.String(length=128), nullable=False),
        sa.Column("referred_user_id", sa.String(length=128), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "organization_id", name="uq_partner_attribution_org"),
    )
    op.create_index(
        "ix_partner_attribution_partner_created",
        "partner_referral_attributions",
        ["tenant_id", "partner_id", "created_at"],
    )

    op.create_table(
        "onboarding_provisioning_jobs",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("organization_id", sa.String(length=128), nullable=False),
        sa.Column("submission_id", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=16), server_default="queued", nullable=False),
        sa.Column("attempt_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column("last_error_code", sa.String(length=64), nullable=True),
        sa.Column("idempotency_key", sa.String(length=128), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "organization_id", name="uq_onboarding_provisioning_org"),
        sa.CheckConstraint(
            "status IN ('queued', 'processing', 'completed', 'failed')",
            name="ck_onboarding_provisioning_status",
        ),
        sa.CheckConstraint("attempt_count >= 0", name="ck_onboarding_provisioning_attempts"),
    )
    op.create_index(
        "ix_onboarding_provisioning_tenant_status",
        "onboarding_provisioning_jobs",
        ["tenant_id", "status", "created_at"],
    )

    op.create_table(
        "onboarding_in_app_notifications",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("user_id", sa.String(length=128), nullable=False),
        sa.Column("organization_id", sa.String(length=128), nullable=True),
        sa.Column("notification_type", sa.String(length=64), nullable=False),
        sa.Column("title", sa.String(length=160), nullable=False),
        sa.Column("message", sa.String(length=1000), nullable=False),
        sa.Column("href", sa.String(length=512), nullable=True),
        sa.Column("idempotency_key", sa.String(length=128), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("read_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "idempotency_key", name="uq_onboarding_notification_idempotency"),
        sa.CheckConstraint("length(trim(title)) > 0", name="ck_onboarding_notification_title"),
    )
    op.create_index(
        "ix_onboarding_notification_user_created",
        "onboarding_in_app_notifications",
        ["tenant_id", "user_id", "created_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_onboarding_notification_user_created", table_name="onboarding_in_app_notifications")
    op.drop_table("onboarding_in_app_notifications")
    op.drop_index("ix_onboarding_provisioning_tenant_status", table_name="onboarding_provisioning_jobs")
    op.drop_table("onboarding_provisioning_jobs")
    op.drop_index("ix_partner_attribution_partner_created", table_name="partner_referral_attributions")
    op.drop_table("partner_referral_attributions")
    op.drop_index("ix_partner_referrals_tenant_partner_status", table_name="partner_referrals")
    op.drop_table("partner_referrals")
    op.drop_index("ix_onboarding_partner_tenant_status", table_name="onboarding_partners")
    op.drop_table("onboarding_partners")
    op.drop_index("ix_assisted_onboarding_tenant_status_created", table_name="assisted_onboarding_cases")
    op.drop_table("assisted_onboarding_cases")
    op.drop_index("ix_onboarding_timeline_org_created", table_name="onboarding_timeline_events")
    op.drop_table("onboarding_timeline_events")

    with op.batch_alter_table("organization_invitations") as batch:
        batch.drop_constraint("ck_org_invitations_type", type_="check")
        batch.drop_column("assisted_case_id")
        batch.drop_column("invitation_type")

    with op.batch_alter_table("onboarding_submissions") as batch:
        batch.drop_constraint("ck_onboarding_submission_integration_status", type_="check")
        batch.drop_constraint("ck_onboarding_submission_verification_status", type_="check")
        batch.drop_constraint("ck_onboarding_submission_application_status", type_="check")
        batch.drop_constraint("ck_onboarding_submission_provisioning_status", type_="check")
        batch.drop_constraint("ck_onboarding_submission_method", type_="check")

    op.drop_index("uq_organizations_tenant_registration_digest", table_name="organizations")
    with op.batch_alter_table("organizations") as batch:
        batch.drop_constraint("ck_organizations_onboarding_method", type_="check")
        batch.drop_column("registration_number_digest")
        batch.drop_column("onboarding_method")
