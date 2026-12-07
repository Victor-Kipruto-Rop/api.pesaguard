"""Scope workflow records and imports to organizations."""

from alembic import op
import sqlalchemy as sa

revision = "20261261_scope_workflows_and_imports"
down_revision = "20261260_canonical_four_roles"
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table("import_jobs") as batch:
        batch.add_column(sa.Column("organization_id", sa.String(length=128), nullable=True))
        batch.create_foreign_key(
            "fk_import_jobs_organization_tenant",
            "organizations",
            ["organization_id", "tenant_id"],
            ["id", "tenant_id"],
        )
        batch.create_index(
            "ix_import_jobs_org_source_created",
            ["organization_id", "tenant_id", "source", "created_at"],
        )
    with op.batch_alter_table("tenant_workflow_records") as batch:
        batch.add_column(sa.Column("organization_id", sa.String(length=128), nullable=True))
        batch.create_foreign_key(
            "fk_workflow_records_organization_tenant",
            "organizations",
            ["organization_id", "tenant_id"],
            ["id", "tenant_id"],
        )
        batch.create_index(
            "ix_workflow_org_domain_created",
            ["organization_id", "tenant_id", "domain", "created_at"],
        )

    op.execute(sa.text(
        "UPDATE import_jobs "
        "SET organization_id = ("
        "SELECT MIN(m.organization_id) FROM organization_memberships AS m "
        "WHERE m.tenant_id = import_jobs.tenant_id "
        "AND m.user_id = import_jobs.uploader_user_id AND m.active IS TRUE "
        "GROUP BY m.tenant_id, m.user_id "
        "HAVING COUNT(DISTINCT m.organization_id) = 1"
        ") WHERE import_jobs.organization_id IS NULL "
        "AND import_jobs.uploader_user_id IS NOT NULL"
    ))
    op.execute(sa.text(
        "UPDATE tenant_workflow_records "
        "SET organization_id = ("
        "SELECT MIN(m.organization_id) FROM organization_memberships AS m "
        "WHERE m.tenant_id = tenant_workflow_records.tenant_id "
        "AND m.user_id = tenant_workflow_records.created_by AND m.active IS TRUE "
        "GROUP BY m.tenant_id, m.user_id "
        "HAVING COUNT(DISTINCT m.organization_id) = 1"
        ") WHERE tenant_workflow_records.organization_id IS NULL"
    ))


def downgrade():
    with op.batch_alter_table("tenant_workflow_records") as batch:
        batch.drop_index("ix_workflow_org_domain_created")
        batch.drop_constraint("fk_workflow_records_organization_tenant", type_="foreignkey")
        batch.drop_column("organization_id")
    with op.batch_alter_table("import_jobs") as batch:
        batch.drop_index("ix_import_jobs_org_source_created")
        batch.drop_constraint("fk_import_jobs_organization_tenant", type_="foreignkey")
        batch.drop_column("organization_id")
