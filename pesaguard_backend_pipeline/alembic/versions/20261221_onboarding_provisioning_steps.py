"""Record onboarding provisioning milestones per retry attempt."""

import sqlalchemy as sa
from alembic import op


revision = "20261221_onboarding_provisioning_steps"
down_revision = "20261220_assisted_case_evidence"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "onboarding_provisioning_steps",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("organization_id", sa.String(length=128), nullable=False),
        sa.Column("submission_id", sa.String(length=64), nullable=False),
        sa.Column("job_id", sa.String(length=64), nullable=False),
        sa.Column("attempt_number", sa.Integer(), nullable=False),
        sa.Column("step_order", sa.Integer(), nullable=False),
        sa.Column("step_key", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("error_code", sa.String(length=64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "status IN ('completed', 'failed')",
            name="ck_onboarding_provisioning_step_status",
        ),
        sa.CheckConstraint(
            "attempt_number > 0",
            name="ck_onboarding_provisioning_step_attempt",
        ),
        sa.CheckConstraint(
            "step_order > 0",
            name="ck_onboarding_provisioning_step_order",
        ),
        sa.ForeignKeyConstraint(
            ["job_id"],
            ["onboarding_provisioning_jobs.id"],
            name="fk_onboarding_provisioning_step_job",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "tenant_id",
            "job_id",
            "attempt_number",
            "step_key",
            name="uq_onboarding_provisioning_step_attempt",
        ),
    )
    op.create_index(
        "ix_onboarding_provisioning_step_org_created",
        "onboarding_provisioning_steps",
        ["tenant_id", "organization_id", "created_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_onboarding_provisioning_step_org_created",
        table_name="onboarding_provisioning_steps",
    )
    op.drop_table("onboarding_provisioning_steps")
