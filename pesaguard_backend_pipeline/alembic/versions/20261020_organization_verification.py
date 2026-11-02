"""Add tenant-scoped organization verification cases and reviews."""

from __future__ import annotations

import os

from alembic import op
import sqlalchemy as sa


revision = "20261020_organization_verification"
down_revision = "20261018_transformation_resources"
branch_labels = None
depends_on = None


def _apply_tenant_rls(table_name: str) -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return
    role_name = os.getenv("PESAGUARD_APPLICATION_DB_ROLE", "").strip()
    if not role_name:
        raise RuntimeError(
            "PESAGUARD_APPLICATION_DB_ROLE is required to grant access to "
            "organization verification tables"
        )
    preparer = bind.dialect.identifier_preparer
    table = preparer.quote(table_name)
    role = preparer.quote(role_name)
    tenant_predicate = "tenant_id = NULLIF(current_setting('app.tenant_id', true), '')"
    op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
    policies = {
        row[0]
        for row in bind.execute(
            sa.text(
                "SELECT policyname FROM pg_policies "
                "WHERE schemaname = 'public' AND tablename = :table_name"
            ),
            {"table_name": table_name},
        )
    }
    if "pesaguard_tenant_isolation" not in policies:
        op.execute(
            f"CREATE POLICY pesaguard_tenant_isolation ON {table} "
            f"USING ({tenant_predicate}) WITH CHECK ({tenant_predicate})"
        )
    if "pesaguard_tenant_guard" not in policies:
        op.execute(
            f"CREATE POLICY pesaguard_tenant_guard ON {table} AS RESTRICTIVE "
            f"USING ({tenant_predicate}) WITH CHECK ({tenant_predicate})"
        )
    privileges = "SELECT, INSERT, UPDATE" if table_name != "organization_verification_reviews" else "SELECT, INSERT"
    op.execute(f"GRANT {privileges} ON TABLE {table} TO {role}")


def _revoke_tenant_rls_grants(table_name: str) -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return
    role_name = os.getenv("PESAGUARD_APPLICATION_DB_ROLE", "").strip()
    if not role_name:
        return
    preparer = bind.dialect.identifier_preparer
    privileges = "SELECT, INSERT, UPDATE" if table_name != "organization_verification_reviews" else "SELECT, INSERT"
    op.execute(
        f"REVOKE {privileges} ON TABLE {preparer.quote(table_name)} "
        f"FROM {preparer.quote(role_name)}"
    )


def _ensure_workspace_tables() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    schema = "public" if bind.dialect.name == "postgresql" else None

    if not inspector.has_table("organizations", schema=schema):
        op.create_table(
            "organizations",
            sa.Column("id", sa.String(), nullable=False),
            sa.Column("tenant_id", sa.String(), nullable=False, server_default="default"),
            sa.Column("name", sa.String(), nullable=False),
            sa.Column("slug", sa.String(), nullable=False),
            sa.Column("owner_user_id", sa.String(), nullable=True),
            sa.Column("status", sa.String(), nullable=False, server_default="active"),
            sa.Column("settings", sa.JSON(), nullable=False, server_default=sa.text("'{}'")),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.PrimaryKeyConstraint("id"),
            sa.CheckConstraint(
                "tenant_id IS NOT NULL AND tenant_id <> ''",
                name="ck_organizations_tenant_id_nonempty",
            ),
        )
        op.create_index(
            "ix_organizations_tenant_slug",
            "organizations",
            ["tenant_id", "slug"],
            unique=True,
        )
        op.create_index(
            "ix_organizations_tenant_id",
            "organizations",
            ["tenant_id"],
        )

    if not inspector.has_table("organization_memberships", schema=schema):
        op.create_table(
            "organization_memberships",
            sa.Column("id", sa.String(), nullable=False),
            sa.Column("tenant_id", sa.String(), nullable=False, server_default="default"),
            sa.Column("user_id", sa.String(), nullable=False),
            sa.Column("organization_id", sa.String(), nullable=False),
            sa.Column("team_id", sa.String(), nullable=True),
            sa.Column("department_id", sa.String(), nullable=True),
            sa.Column("role", sa.String(), nullable=False, server_default="member"),
            sa.Column("active", sa.Boolean(), nullable=False, server_default=sa.true()),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.PrimaryKeyConstraint("id"),
            sa.CheckConstraint(
                "tenant_id IS NOT NULL AND tenant_id <> ''",
                name="ck_organization_memberships_tenant_id_nonempty",
            ),
        )
        op.create_index(
            "ix_org_membership_user_tenant",
            "organization_memberships",
            ["tenant_id", "user_id"],
        )
        op.create_index(
            "ix_org_membership_org",
            "organization_memberships",
            ["organization_id"],
        )

    inspector = sa.inspect(bind)
    organization_uniques = {
        constraint["name"]
        for constraint in inspector.get_unique_constraints("organizations", schema=schema)
    }
    if "uq_organizations_id_tenant" not in organization_uniques:
        with op.batch_alter_table("organizations") as batch_op:
            batch_op.create_unique_constraint(
                "uq_organizations_id_tenant",
                ["id", "tenant_id"],
            )


def upgrade() -> None:
    _ensure_workspace_tables()
    _apply_tenant_rls("organizations")
    _apply_tenant_rls("organization_memberships")

    op.create_table(
        "organization_verification_cases",
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("tenant_id", sa.String(), nullable=False),
        sa.Column("organization_id", sa.String(), nullable=False),
        sa.Column("status", sa.String(length=32), server_default="pending", nullable=False),
        sa.Column("policy_version", sa.String(length=32), nullable=False),
        sa.Column("submitted_by", sa.String(), nullable=False),
        sa.Column("idempotency_key", sa.String(length=255), nullable=True),
        sa.Column("request_hash", sa.String(length=64), nullable=True),
        sa.Column("version", sa.Integer(), server_default="1", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["organization_id", "tenant_id"],
            ["organizations.id", "organizations.tenant_id"],
            name="fk_org_verification_case_organization_tenant",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("id", "tenant_id", name="uq_org_verification_case_id_tenant"),
        sa.UniqueConstraint("tenant_id", "organization_id", name="uq_org_verification_case_org"),
        sa.UniqueConstraint("tenant_id", "idempotency_key", name="uq_org_verification_case_idempotency"),
        sa.CheckConstraint(
            "status IN ('not_started', 'pending', 'in_progress', 'verified', 'rejected', "
            "'review_required', 'verification_unavailable', 'expired')",
            name="ck_org_verification_case_status",
        ),
        sa.CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_org_verification_case_tenant"),
        sa.CheckConstraint("version >= 1", name="ck_org_verification_case_version"),
    )
    op.create_index(
        "ix_org_verification_cases_tenant_status",
        "organization_verification_cases",
        ["tenant_id", "status"],
    )

    op.create_table(
        "organization_verification_checks",
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("tenant_id", sa.String(), nullable=False),
        sa.Column("case_id", sa.String(), nullable=False),
        sa.Column("check_type", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=24), server_default="pending", nullable=False),
        sa.Column("required", sa.Boolean(), server_default=sa.true(), nullable=False),
        sa.Column("provider", sa.String(length=128), nullable=True),
        sa.Column("reason_code", sa.String(length=64), nullable=True),
        sa.Column("evidence_reference", sa.String(length=512), nullable=True),
        sa.Column("evidence_hash", sa.String(length=64), nullable=True),
        sa.Column("authoritative", sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column("failure_confirmed", sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("valid_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["case_id", "tenant_id"],
            ["organization_verification_cases.id", "organization_verification_cases.tenant_id"],
            name="fk_org_verification_check_case_tenant",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "case_id", "check_type", name="uq_org_verification_check_type"),
        sa.CheckConstraint(
            "status IN ('not_started', 'pending', 'in_progress', 'passed', 'failed', "
            "'review_required', 'unavailable', 'expired', 'not_applicable')",
            name="ck_org_verification_check_status",
        ),
        sa.CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_org_verification_check_tenant"),
    )
    op.create_index(
        "ix_org_verification_checks_case_status",
        "organization_verification_checks",
        ["tenant_id", "case_id", "status"],
    )

    op.create_table(
        "organization_verification_reviews",
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("tenant_id", sa.String(), nullable=False),
        sa.Column("case_id", sa.String(), nullable=False),
        sa.Column("reviewer_user_id", sa.String(), nullable=False),
        sa.Column("decision", sa.String(length=32), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("evidence_source", sa.String(length=128), nullable=True),
        sa.Column("evidence_reference", sa.String(length=512), nullable=True),
        sa.Column("idempotency_key", sa.String(length=255), nullable=True),
        sa.Column("request_hash", sa.String(length=64), nullable=True),
        sa.Column("prior_status", sa.String(length=32), nullable=False),
        sa.Column("resulting_status", sa.String(length=32), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["case_id", "tenant_id"],
            ["organization_verification_cases.id", "organization_verification_cases.tenant_id"],
            name="fk_org_verification_review_case_tenant",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "tenant_id",
            "case_id",
            "idempotency_key",
            name="uq_org_verification_review_idempotency",
        ),
        sa.CheckConstraint(
            "decision IN ('approve', 'reject', 'request_changes')",
            name="ck_org_verification_review_decision",
        ),
        sa.CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_org_verification_review_tenant"),
    )
    op.create_index(
        "ix_org_verification_reviews_case_created",
        "organization_verification_reviews",
        ["tenant_id", "case_id", "created_at"],
    )

    for table_name in (
        "organization_verification_cases",
        "organization_verification_checks",
        "organization_verification_reviews",
    ):
        _apply_tenant_rls(table_name)


def downgrade() -> None:
    for table_name in (
        "organization_verification_reviews",
        "organization_verification_checks",
        "organization_verification_cases",
    ):
        _revoke_tenant_rls_grants(table_name)
    op.drop_index(
        "ix_org_verification_reviews_case_created",
        table_name="organization_verification_reviews",
    )
    op.drop_table("organization_verification_reviews")
    op.drop_index(
        "ix_org_verification_checks_case_status",
        table_name="organization_verification_checks",
    )
    op.drop_table("organization_verification_checks")
    op.drop_index(
        "ix_org_verification_cases_tenant_status",
        table_name="organization_verification_cases",
    )
    op.drop_table("organization_verification_cases")
