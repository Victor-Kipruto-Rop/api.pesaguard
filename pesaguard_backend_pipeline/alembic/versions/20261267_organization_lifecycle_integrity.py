"""Require lifecycle transition audit and protect organization evidence."""

from alembic import op
import sqlalchemy as sa


revision = "20261267_organization_lifecycle_integrity"
down_revision = (
    "20261265_access_request_lifecycle",
    "20261266_account_lifecycle_and_membership_unique",
)
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("tenant_lifecycle_events") as batch:
        batch.drop_constraint("ck_tenant_lifecycle_event_type", type_="check")
        batch.create_check_constraint(
            "ck_tenant_lifecycle_event_type",
            "event_type IN ('approved', 'approval_required', 'activated', 'rejected', "
            "'suspended', 'deactivated', 'terminated', 'reactivated')",
        )

    dialect = op.get_bind().dialect.name
    if dialect == "sqlite":
        op.execute(sa.text(
            "CREATE TRIGGER trg_organizations_prevent_delete "
            "BEFORE DELETE ON organizations "
            "BEGIN SELECT RAISE(ABORT, 'organization records are non-destructible'); END"
        ))
        op.execute(sa.text(
            "CREATE TRIGGER trg_tenant_lifecycle_events_prevent_update "
            "BEFORE UPDATE ON tenant_lifecycle_events "
            "BEGIN SELECT RAISE(ABORT, 'tenant lifecycle history is append-only'); END"
        ))
        op.execute(sa.text(
            "CREATE TRIGGER trg_tenant_lifecycle_events_prevent_delete "
            "BEFORE DELETE ON tenant_lifecycle_events "
            "BEGIN SELECT RAISE(ABORT, 'tenant lifecycle history is append-only'); END"
        ))
    elif dialect == "postgresql":
        op.execute(sa.text("""
            CREATE OR REPLACE FUNCTION pesaguard_reject_organization_delete()
            RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                RAISE EXCEPTION 'organization records are non-destructible';
            END;
            $$
        """))
        op.execute(sa.text("""
            CREATE OR REPLACE FUNCTION pesaguard_reject_tenant_lifecycle_mutation()
            RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                RAISE EXCEPTION 'tenant lifecycle history is append-only';
            END;
            $$
        """))
        op.execute(sa.text(
            "CREATE TRIGGER trg_organizations_prevent_delete "
            "BEFORE DELETE ON organizations FOR EACH ROW "
            "EXECUTE FUNCTION pesaguard_reject_organization_delete()"
        ))
        op.execute(sa.text(
            "CREATE TRIGGER trg_tenant_lifecycle_events_prevent_update "
            "BEFORE UPDATE ON tenant_lifecycle_events FOR EACH ROW "
            "EXECUTE FUNCTION pesaguard_reject_tenant_lifecycle_mutation()"
        ))
        op.execute(sa.text(
            "CREATE TRIGGER trg_tenant_lifecycle_events_prevent_delete "
            "BEFORE DELETE ON tenant_lifecycle_events FOR EACH ROW "
            "EXECUTE FUNCTION pesaguard_reject_tenant_lifecycle_mutation()"
        ))
    else:
        raise RuntimeError(f"Unsupported migration database dialect: {dialect}")


def downgrade() -> None:
    dialect = op.get_bind().dialect.name
    if dialect == "sqlite":
        op.execute(sa.text("DROP TRIGGER trg_organizations_prevent_delete"))
        op.execute(sa.text("DROP TRIGGER trg_tenant_lifecycle_events_prevent_update"))
        op.execute(sa.text("DROP TRIGGER trg_tenant_lifecycle_events_prevent_delete"))
    elif dialect == "postgresql":
        op.execute(sa.text(
            "DROP TRIGGER trg_organizations_prevent_delete ON organizations"
        ))
        op.execute(sa.text(
            "DROP TRIGGER trg_tenant_lifecycle_events_prevent_update ON tenant_lifecycle_events"
        ))
        op.execute(sa.text(
            "DROP TRIGGER trg_tenant_lifecycle_events_prevent_delete ON tenant_lifecycle_events"
        ))
        op.execute(sa.text("DROP FUNCTION pesaguard_reject_organization_delete()"))
        op.execute(sa.text("DROP FUNCTION pesaguard_reject_tenant_lifecycle_mutation()"))
    else:
        raise RuntimeError(f"Unsupported migration database dialect: {dialect}")

    with op.batch_alter_table("tenant_lifecycle_events") as batch:
        batch.drop_constraint("ck_tenant_lifecycle_event_type", type_="check")
        batch.create_check_constraint(
            "ck_tenant_lifecycle_event_type",
            "event_type IN ('approved', 'activated', 'rejected', 'suspended', "
            "'deactivated', 'terminated', 'reactivated')",
        )
