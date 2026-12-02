"""Classify access requests and persist duplicate-review metadata."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "20261235_access_request_duplicate_review"
down_revision = "20261234_auth_email_delivery_tracking"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "assisted_onboarding_requests",
        sa.Column("request_type", sa.String(length=32), nullable=True),
    )
    op.add_column(
        "assisted_onboarding_requests",
        sa.Column(
            "possible_duplicate",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
    )
    op.add_column(
        "assisted_onboarding_requests",
        sa.Column("duplicate_reference", sa.String(length=40), nullable=True),
    )
    op.add_column(
        "assisted_onboarding_requests",
        sa.Column(
            "duplicate_match_reasons",
            sa.JSON(),
            nullable=False,
            server_default="[]",
        ),
    )
    op.add_column(
        "assisted_onboarding_requests",
        sa.Column("organization_name_fingerprint", sa.String(length=64), nullable=True),
    )
    op.add_column(
        "assisted_onboarding_requests",
        sa.Column("registration_number_fingerprint", sa.String(length=64), nullable=True),
    )
    op.create_index(
        "ix_assisted_request_type_created",
        "assisted_onboarding_requests",
        ["request_type", "created_at"],
    )
    op.create_index(
        "ix_assisted_request_duplicate_created",
        "assisted_onboarding_requests",
        ["possible_duplicate", "created_at"],
    )
    op.create_index(
        "ix_assisted_request_work_email",
        "assisted_onboarding_requests",
        ["work_email"],
    )
    op.create_index(
        "ix_assisted_request_organization_fingerprint",
        "assisted_onboarding_requests",
        ["organization_name_fingerprint"],
    )
    op.create_index(
        "ix_assisted_request_registration_fingerprint",
        "assisted_onboarding_requests",
        ["registration_number_fingerprint"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_assisted_request_registration_fingerprint",
        table_name="assisted_onboarding_requests",
    )
    op.drop_index(
        "ix_assisted_request_organization_fingerprint",
        table_name="assisted_onboarding_requests",
    )
    op.drop_index(
        "ix_assisted_request_work_email",
        table_name="assisted_onboarding_requests",
    )
    op.drop_index(
        "ix_assisted_request_duplicate_created",
        table_name="assisted_onboarding_requests",
    )
    op.drop_index(
        "ix_assisted_request_type_created",
        table_name="assisted_onboarding_requests",
    )
    op.drop_column("assisted_onboarding_requests", "registration_number_fingerprint")
    op.drop_column("assisted_onboarding_requests", "organization_name_fingerprint")
    op.drop_column("assisted_onboarding_requests", "duplicate_match_reasons")
    op.drop_column("assisted_onboarding_requests", "duplicate_reference")
    op.drop_column("assisted_onboarding_requests", "possible_duplicate")
    op.drop_column("assisted_onboarding_requests", "request_type")
