"""Add auditable decisions to assisted access requests."""

from alembic import op


revision = "20261231_assisted_request_decisions"
down_revision = "20261230_request_management"
branch_labels = None
depends_on = None

_STATUS_CHECK = (
    "status IN ('RECEIVED', 'CONTACT_PENDING', 'CONTACTED', 'IN_PROGRESS', "
    "'ON_HOLD', 'APPROVED', 'REJECTED', 'CONVERTED_TO_CASE', "
    "'CLOSED', 'DUPLICATE', 'SPAM')"
)
_PREVIOUS_STATUS_CHECK = (
    "status IN ('RECEIVED', 'CONTACT_PENDING', 'CONTACTED', 'IN_PROGRESS', "
    "'CONVERTED_TO_CASE', 'CLOSED', 'DUPLICATE', 'SPAM')"
)


def _replace_status_check(expression: str) -> None:
    bind = op.get_bind()
    if bind.dialect.name == "sqlite":
        with op.batch_alter_table("assisted_onboarding_requests", recreate="always") as batch:
            batch.drop_constraint("ck_assisted_request_status", type_="check")
            batch.create_check_constraint("ck_assisted_request_status", expression)
        return
    op.drop_constraint(
        "ck_assisted_request_status",
        "assisted_onboarding_requests",
        type_="check",
    )
    op.create_check_constraint(
        "ck_assisted_request_status",
        "assisted_onboarding_requests",
        expression,
    )


def upgrade() -> None:
    _replace_status_check(_STATUS_CHECK)


def downgrade() -> None:
    _replace_status_check(_PREVIOUS_STATUS_CHECK)
