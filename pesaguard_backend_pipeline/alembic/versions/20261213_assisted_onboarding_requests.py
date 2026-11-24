"""Add secure public assisted-onboarding requests and link cases to requests."""

from alembic import op
import sqlalchemy as sa


revision = "20261213_assisted_onboarding_requests"
down_revision = "20261212_multi_method_onboarding"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "assisted_onboarding_requests",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("reference_number", sa.String(length=40), nullable=False),
        sa.Column("idempotency_key", sa.String(length=36), nullable=False),
        sa.Column("payload_fingerprint", sa.String(length=64), nullable=False),
        sa.Column("idempotency_client_fingerprint", sa.String(length=64), nullable=False),
        sa.Column("full_name", sa.String(length=150), nullable=False),
        sa.Column("work_email", sa.String(length=254), nullable=False),
        sa.Column("organization_name", sa.String(length=200), nullable=False),
        sa.Column("status", sa.String(length=32), server_default="RECEIVED", nullable=False),
        sa.Column("customer_visible_update", sa.String(length=1000), nullable=True),
        sa.Column("encrypted_details", sa.Text(), nullable=False),
        sa.Column("tracking_token_hash", sa.String(length=64), nullable=False),
        sa.Column("tracking_expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consent_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("converted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("reference_number", name="uq_assisted_request_reference"),
        sa.UniqueConstraint("idempotency_key", name="uq_assisted_request_idempotency"),
        sa.CheckConstraint(
            "status IN ('RECEIVED', 'CONTACT_PENDING', 'CONTACTED', 'IN_PROGRESS', "
            "'CONVERTED_TO_CASE', 'CLOSED', 'DUPLICATE', 'SPAM')",
            name="ck_assisted_request_status",
        ),
        sa.CheckConstraint("length(trim(full_name)) > 0", name="ck_assisted_request_name"),
        sa.CheckConstraint("length(trim(work_email)) > 0", name="ck_assisted_request_email"),
        sa.CheckConstraint("consent_at IS NOT NULL", name="ck_assisted_request_consent"),
    )
    op.create_index(
        "ix_assisted_request_status_created",
        "assisted_onboarding_requests",
        ["status", "created_at"],
    )
    op.create_table(
        "assisted_onboarding_request_events",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("request_id", sa.String(length=64), nullable=False),
        sa.Column("event_type", sa.String(length=80), nullable=False),
        sa.Column("from_status", sa.String(length=32), nullable=True),
        sa.Column("to_status", sa.String(length=32), nullable=True),
        sa.Column("actor_user_id", sa.String(length=128), nullable=True),
        sa.Column("details", sa.JSON(), server_default="{}", nullable=False),
        sa.Column("idempotency_key", sa.String(length=128), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["request_id"],
            ["assisted_onboarding_requests.id"],
            ondelete="CASCADE",
            name="fk_assisted_request_event_request",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "request_id",
            "idempotency_key",
            name="uq_assisted_request_event_idempotency",
        ),
        sa.CheckConstraint(
            "length(trim(event_type)) > 0 AND length(trim(idempotency_key)) > 0",
            name="ck_assisted_request_event_identity",
        ),
    )
    op.create_index(
        "ix_assisted_request_event_created",
        "assisted_onboarding_request_events",
        ["request_id", "created_at"],
    )
    with op.batch_alter_table("assisted_onboarding_cases") as batch:
        batch.add_column(sa.Column("source_request_id", sa.String(length=64), nullable=True))
        batch.create_foreign_key(
            "fk_assisted_case_source_request",
            "assisted_onboarding_requests",
            ["source_request_id"],
            ["id"],
        )
        batch.create_unique_constraint(
            "uq_assisted_case_source_request",
            ["source_request_id"],
        )


def downgrade() -> None:
    with op.batch_alter_table("assisted_onboarding_cases") as batch:
        batch.drop_constraint("uq_assisted_case_source_request", type_="unique")
        batch.drop_constraint("fk_assisted_case_source_request", type_="foreignkey")
        batch.drop_column("source_request_id")
    op.drop_index(
        "ix_assisted_request_event_created",
        table_name="assisted_onboarding_request_events",
    )
    op.drop_table("assisted_onboarding_request_events")
    op.drop_index(
        "ix_assisted_request_status_created",
        table_name="assisted_onboarding_requests",
    )
    op.drop_table("assisted_onboarding_requests")
