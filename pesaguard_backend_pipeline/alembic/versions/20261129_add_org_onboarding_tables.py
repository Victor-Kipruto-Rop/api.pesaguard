"""Create organization and tenant configuration tables used by onboarding."""

from alembic import op
import sqlalchemy as sa


revision = "20261129_add_org_onboarding"
down_revision = "20261128_google_oidc_sign_in"
branch_labels = None
depends_on = None


def _create_table_if_missing(name: str, *columns_and_constraints: object) -> None:
    if not sa.inspect(op.get_bind()).has_table(name):
        op.create_table(name, *columns_and_constraints)


def _create_index_if_missing(
    name: str,
    table_name: str,
    columns: list[str],
    *,
    unique: bool = False,
) -> None:
    indexes = {index["name"] for index in sa.inspect(op.get_bind()).get_indexes(table_name)}
    if name not in indexes:
        op.create_index(name, table_name, columns, unique=unique)


def upgrade() -> None:
    _create_table_if_missing(
        "organizations",
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("tenant_id", sa.String(), nullable=False),
        sa.Column("name", sa.String(), nullable=False),
        sa.Column("slug", sa.String(), nullable=False),
        sa.Column("owner_user_id", sa.String(), nullable=True),
        sa.Column("status", sa.String(), nullable=False),
        sa.Column("settings", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "tenant_id IS NOT NULL AND tenant_id <> ''",
            name="ck_organizations_tenant_id_nonempty",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    _create_index_if_missing(
        "ix_organizations_tenant_slug",
        "organizations",
        ["tenant_id", "slug"],
        unique=True,
    )
    _create_index_if_missing(
        "ix_organizations_tenant_id",
        "organizations",
        ["tenant_id"],
    )

    _create_table_if_missing(
        "teams",
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("tenant_id", sa.String(), nullable=False),
        sa.Column("organization_id", sa.String(), nullable=False),
        sa.Column("name", sa.String(), nullable=False),
        sa.Column("slug", sa.String(), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "tenant_id IS NOT NULL AND tenant_id <> ''",
            name="ck_teams_tenant_id_nonempty",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    _create_index_if_missing(
        "ix_teams_organization_tenant",
        "teams",
        ["organization_id", "tenant_id"],
    )
    _create_index_if_missing("ix_teams_slug", "teams", ["tenant_id", "slug"])

    _create_table_if_missing(
        "departments",
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("tenant_id", sa.String(), nullable=False),
        sa.Column("organization_id", sa.String(), nullable=False),
        sa.Column("team_id", sa.String(), nullable=True),
        sa.Column("name", sa.String(), nullable=False),
        sa.Column("slug", sa.String(), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "tenant_id IS NOT NULL AND tenant_id <> ''",
            name="ck_departments_tenant_id_nonempty",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    _create_index_if_missing(
        "ix_departments_organization_tenant",
        "departments",
        ["organization_id", "tenant_id"],
    )
    _create_index_if_missing("ix_departments_team", "departments", ["team_id"])

    _create_table_if_missing(
        "organization_memberships",
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("tenant_id", sa.String(), nullable=False),
        sa.Column("user_id", sa.String(), nullable=False),
        sa.Column("organization_id", sa.String(), nullable=False),
        sa.Column("team_id", sa.String(), nullable=True),
        sa.Column("department_id", sa.String(), nullable=True),
        sa.Column("role", sa.String(), nullable=False),
        sa.Column("active", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "tenant_id IS NOT NULL AND tenant_id <> ''",
            name="ck_organization_memberships_tenant_id_nonempty",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    _create_index_if_missing(
        "ix_org_membership_user_tenant",
        "organization_memberships",
        ["tenant_id", "user_id"],
    )
    _create_index_if_missing(
        "ix_org_membership_org",
        "organization_memberships",
        ["organization_id"],
    )

    _create_table_if_missing(
        "organization_approvals",
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("tenant_id", sa.String(), nullable=False),
        sa.Column("organization_id", sa.String(), nullable=True),
        sa.Column("request_type", sa.String(), nullable=False),
        sa.Column("requested_by", sa.String(), nullable=False),
        sa.Column("approver_id", sa.String(), nullable=True),
        sa.Column("status", sa.String(), nullable=False),
        sa.Column("reason", sa.Text(), nullable=True),
        sa.Column("approval_metadata", sa.JSON(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "tenant_id IS NOT NULL AND tenant_id <> ''",
            name="ck_organization_approvals_tenant_id_nonempty",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    _create_index_if_missing(
        "ix_org_approval_tenant",
        "organization_approvals",
        ["tenant_id", "status"],
    )

    _create_table_if_missing(
        "tenant_configurations",
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("tenant_id", sa.String(), nullable=False),
        sa.Column("organization_id", sa.String(), nullable=True),
        sa.Column("config", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "tenant_id IS NOT NULL AND tenant_id <> ''",
            name="ck_tenant_configurations_tenant_id_nonempty",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    _create_index_if_missing(
        "ix_tenant_config_unique",
        "tenant_configurations",
        ["tenant_id"],
        unique=True,
    )


def downgrade() -> None:
    raise RuntimeError(
        "This compatibility migration is intentionally irreversible; "
        "dropping these tables could delete pre-existing tenant data."
    )
