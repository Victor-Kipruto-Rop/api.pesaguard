"""Persist assisted onboarding contact activity, follow-ups, and sessions."""

from alembic import op
import sqlalchemy as sa


revision = "20261223_assisted_engagement"
down_revision = "20261222_restore_invitation_onboarding_method"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "assisted_onboarding_contact_activities",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("case_id", sa.String(length=64), nullable=False),
        sa.Column("actor_user_id", sa.String(length=128), nullable=False),
        sa.Column("activity_type", sa.String(length=32), nullable=False),
        sa.Column("contact_method", sa.String(length=16), nullable=False),
        sa.Column("outcome", sa.String(length=32), nullable=False),
        sa.Column("encrypted_details", sa.Text(), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("follow_up_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "activity_type IN ('initial_contact', 'follow_up_call', 'email', 'meeting', "
            "'video_consultation', 'business_response', 'missed_contact', 'other')",
            name="ck_assisted_contact_activity_type",
        ),
        sa.CheckConstraint(
            "contact_method IN ('email', 'phone', 'meeting', 'video', 'other')",
            name="ck_assisted_contact_method",
        ),
        sa.CheckConstraint(
            "outcome IN ('contact_successful', 'no_response', 'callback_requested', "
            "'interested', 'not_interested', 'needs_information', 'postponed', 'other')",
            name="ck_assisted_contact_outcome",
        ),
        sa.ForeignKeyConstraint(
            ["case_id"],
            ["assisted_onboarding_cases.id"],
            ondelete="CASCADE",
            name="fk_assisted_contact_activity_case",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_assisted_contact_activity_case_time",
        "assisted_onboarding_contact_activities",
        ["tenant_id", "case_id", "occurred_at"],
    )

    op.create_table(
        "assisted_onboarding_follow_up_tasks",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("case_id", sa.String(length=64), nullable=False),
        sa.Column("source_activity_id", sa.String(length=64), nullable=True),
        sa.Column("created_by_user_id", sa.String(length=128), nullable=False),
        sa.Column("encrypted_details", sa.Text(), nullable=False),
        sa.Column("due_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("status", sa.String(length=16), server_default="open", nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "status IN ('open', 'completed', 'cancelled')",
            name="ck_assisted_follow_up_status",
        ),
        sa.ForeignKeyConstraint(
            ["case_id"],
            ["assisted_onboarding_cases.id"],
            ondelete="CASCADE",
            name="fk_assisted_follow_up_case",
        ),
        sa.ForeignKeyConstraint(
            ["source_activity_id"],
            ["assisted_onboarding_contact_activities.id"],
            name="fk_assisted_follow_up_activity",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_assisted_follow_up_due",
        "assisted_onboarding_follow_up_tasks",
        ["tenant_id", "status", "due_at"],
    )
    op.create_index(
        "ix_assisted_follow_up_case",
        "assisted_onboarding_follow_up_tasks",
        ["tenant_id", "case_id", "status"],
    )

    op.create_table(
        "assisted_onboarding_sessions",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("case_id", sa.String(length=64), nullable=False),
        sa.Column("representative_user_id", sa.String(length=128), nullable=False),
        sa.Column("created_by_user_id", sa.String(length=128), nullable=False),
        sa.Column("starts_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ends_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("time_zone", sa.String(length=64), nullable=False),
        sa.Column("session_type", sa.String(length=24), nullable=False),
        sa.Column("status", sa.String(length=16), server_default="scheduled", nullable=False),
        sa.Column("encrypted_details", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "session_type IN ('in_person', 'video_meeting', 'telephone', 'other')",
            name="ck_assisted_session_type",
        ),
        sa.CheckConstraint(
            "status IN ('scheduled', 'confirmed', 'rescheduled', 'completed', 'cancelled', 'missed')",
            name="ck_assisted_session_status",
        ),
        sa.CheckConstraint("starts_at < ends_at", name="ck_assisted_session_time_range"),
        sa.ForeignKeyConstraint(
            ["case_id"],
            ["assisted_onboarding_cases.id"],
            ondelete="CASCADE",
            name="fk_assisted_session_case",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_assisted_session_representative_start",
        "assisted_onboarding_sessions",
        ["tenant_id", "representative_user_id", "status", "starts_at"],
    )
    op.create_index(
        "ix_assisted_session_case_start",
        "assisted_onboarding_sessions",
        ["tenant_id", "case_id", "starts_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_assisted_session_case_start", table_name="assisted_onboarding_sessions")
    op.drop_index("ix_assisted_session_representative_start", table_name="assisted_onboarding_sessions")
    op.drop_table("assisted_onboarding_sessions")
    op.drop_index("ix_assisted_follow_up_case", table_name="assisted_onboarding_follow_up_tasks")
    op.drop_index("ix_assisted_follow_up_due", table_name="assisted_onboarding_follow_up_tasks")
    op.drop_table("assisted_onboarding_follow_up_tasks")
    op.drop_index(
        "ix_assisted_contact_activity_case_time",
        table_name="assisted_onboarding_contact_activities",
    )
    op.drop_table("assisted_onboarding_contact_activities")
