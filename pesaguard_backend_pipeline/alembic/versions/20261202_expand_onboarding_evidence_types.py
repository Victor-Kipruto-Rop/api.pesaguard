"""Support KRA certificate and authorized signatory ID evidence."""

from alembic import op
import sqlalchemy as sa


revision = "20261202_expand_onboarding_evidence_types"
down_revision = "20261201_merge_document_password_heads"
branch_labels = None
depends_on = None


_CONSTRAINT = "ck_onboarding_evidence_document_type"
_OLD_TYPES = (
    "'certificate_of_incorporation', 'memorandum_articles', "
    "'beneficial_ownership_disclosure', 'regulatory_license'"
)
_NEW_TYPES = (
    "'certificate_of_incorporation', 'memorandum_articles', "
    "'beneficial_ownership_disclosure', 'kra_pin_certificate', "
    "'authorized_signatory_id', 'regulatory_license'"
)


def upgrade() -> None:
    if op.get_bind().dialect.name == "sqlite":
        with op.batch_alter_table(
            "onboarding_evidence_documents",
            recreate="always",
        ) as batch_op:
            batch_op.drop_constraint(_CONSTRAINT, type_="check")
            batch_op.create_check_constraint(
                _CONSTRAINT,
                f"document_type IN ({_NEW_TYPES})",
            )
    else:
        op.drop_constraint(_CONSTRAINT, "onboarding_evidence_documents", type_="check")
        op.create_check_constraint(
            _CONSTRAINT,
            "onboarding_evidence_documents",
            f"document_type IN ({_NEW_TYPES})",
        )


def downgrade() -> None:
    bind = op.get_bind()
    new_documents = bind.execute(
        sa.text(
            "SELECT COUNT(*) FROM onboarding_evidence_documents "
            "WHERE document_type IN ('kra_pin_certificate', 'authorized_signatory_id')"
        )
    ).scalar_one()
    if new_documents:
        raise RuntimeError(
            "Cannot downgrade while KRA PIN certificates or authorized signatory IDs exist."
        )
    if bind.dialect.name == "sqlite":
        with op.batch_alter_table(
            "onboarding_evidence_documents",
            recreate="always",
        ) as batch_op:
            batch_op.drop_constraint(_CONSTRAINT, type_="check")
            batch_op.create_check_constraint(
                _CONSTRAINT,
                f"document_type IN ({_OLD_TYPES})",
            )
    else:
        op.drop_constraint(_CONSTRAINT, "onboarding_evidence_documents", type_="check")
        op.create_check_constraint(
            _CONSTRAINT,
            "onboarding_evidence_documents",
            f"document_type IN ({_OLD_TYPES})",
        )
