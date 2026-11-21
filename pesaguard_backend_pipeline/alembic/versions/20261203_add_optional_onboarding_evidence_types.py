"""Support optional authorization, M-Pesa, and settlement evidence."""

from alembic import op
import sqlalchemy as sa


revision = "20261203_add_optional_onboarding_evidence_types"
down_revision = "20261202_expand_onboarding_evidence_types"
branch_labels = None
depends_on = None


_CONSTRAINT = "ck_onboarding_evidence_document_type"
_OLD_TYPES = (
    "'certificate_of_incorporation', 'memorandum_articles', "
    "'beneficial_ownership_disclosure', 'kra_pin_certificate', "
    "'authorized_signatory_id', 'regulatory_license'"
)
_NEW_TYPES = (
    "'certificate_of_incorporation', 'memorandum_articles', "
    "'beneficial_ownership_disclosure', 'kra_pin_certificate', "
    "'authorized_signatory_id', 'authorization_letter', "
    "'mpesa_account_proof', 'bank_settlement_proof', 'regulatory_license'"
)
_ADDITIONAL_TYPES = (
    "'authorization_letter', 'mpesa_account_proof', 'bank_settlement_proof'"
)


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "sqlite":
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
            f"WHERE document_type IN ({_ADDITIONAL_TYPES})"
        )
    ).scalar_one()
    if new_documents:
        raise RuntimeError(
            "Cannot downgrade while optional authorization, M-Pesa, or settlement evidence exists."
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
