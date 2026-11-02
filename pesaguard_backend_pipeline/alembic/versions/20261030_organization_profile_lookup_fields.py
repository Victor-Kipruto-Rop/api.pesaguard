"""Add organization registration and tax lookup fields."""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa


revision = "20261030_organization_profile_lookup_fields"
down_revision = "20261029_sso_identity_runtime_lookup"
branch_labels = None
depends_on = None


_COLUMNS = {
    "registration_number": sa.String(length=128),
    "tax_pin": sa.String(length=64),
}
_INDEXES = {
    "ix_organizations_registration_number": ["registration_number"],
    "ix_organizations_tax_pin": ["tax_pin"],
    "ix_organizations_tenant_registration": ["tenant_id", "registration_number"],
    "ix_organizations_tenant_tax_pin": ["tenant_id", "tax_pin"],
}


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if not inspector.has_table("organizations"):
        raise RuntimeError("The organizations table must exist before its profile fields can be migrated")

    existing_columns = {column["name"] for column in inspector.get_columns("organizations")}
    for column_name, column_type in _COLUMNS.items():
        if column_name not in existing_columns:
            op.add_column(
                "organizations",
                sa.Column(column_name, column_type, nullable=True),
            )

    existing_indexes = {index["name"] for index in sa.inspect(bind).get_indexes("organizations")}
    for index_name, column_names in _INDEXES.items():
        if index_name not in existing_indexes:
            op.create_index(index_name, "organizations", column_names, unique=False)


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if not inspector.has_table("organizations"):
        return

    existing_indexes = {index["name"] for index in inspector.get_indexes("organizations")}
    for index_name in _INDEXES:
        if index_name in existing_indexes:
            op.drop_index(index_name, table_name="organizations")

    existing_columns = {column["name"] for column in sa.inspect(bind).get_columns("organizations")}
    for column_name in reversed(tuple(_COLUMNS)):
        if column_name in existing_columns:
            op.drop_column("organizations", column_name)
