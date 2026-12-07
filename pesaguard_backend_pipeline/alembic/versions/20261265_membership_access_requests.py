"""Support organization-scoped membership access requests."""

from alembic import op
import sqlalchemy as sa


revision = "20261265_membership_access_requests"
down_revision = "20261264_access_request_fulfillment"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("assisted_onboarding_requests") as batch:
        batch.add_column(sa.Column("requested_organization_id", sa.String(length=128), nullable=True))
        batch.add_column(sa.Column("requester_user_id", sa.String(length=128), nullable=True))
        batch.add_column(
            sa.Column(
                "resubmission_allowed",
                sa.Boolean(),
                server_default=sa.text("false"),
                nullable=False,
            )
        )
        batch.create_index(
            "ix_assisted_request_membership_org",
            ["requested_organization_id", "request_type", "status"],
        )
    op.create_index(
        "uq_assisted_membership_request_pending",
        "assisted_onboarding_requests",
        ["requested_organization_id", "work_email"],
        unique=True,
        postgresql_where=sa.text(
            "request_type = 'membership_access' AND status IN "
            "('RECEIVED', 'CONTACT_PENDING', 'CONTACTED', 'IN_PROGRESS', 'ON_HOLD', 'APPROVED')"
        ),
        sqlite_where=sa.text(
            "request_type = 'membership_access' AND status IN "
            "('RECEIVED', 'CONTACT_PENDING', 'CONTACTED', 'IN_PROGRESS', 'ON_HOLD', 'APPROVED')"
        ),
    )
    with op.batch_alter_table("organization_invitations") as batch:
        batch.add_column(sa.Column("source_access_request_id", sa.String(length=64), nullable=True))
        batch.create_index("ix_org_invitations_access_request", ["source_access_request_id"])


def downgrade() -> None:
    with op.batch_alter_table("organization_invitations") as batch:
        batch.drop_index("ix_org_invitations_access_request")
        batch.drop_column("source_access_request_id")
    op.drop_index(
        "uq_assisted_membership_request_pending",
        table_name="assisted_onboarding_requests",
    )
    with op.batch_alter_table("assisted_onboarding_requests") as batch:
        batch.drop_index("ix_assisted_request_membership_org")
        batch.drop_column("resubmission_allowed")
        batch.drop_column("requester_user_id")
        batch.drop_column("requested_organization_id")
