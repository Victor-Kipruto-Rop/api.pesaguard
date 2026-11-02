"""Grant tenant-scoped database access required by local signup and sign-in."""

from __future__ import annotations

import os

from alembic import op
import sqlalchemy as sa


revision = "20261021_auth_runtime_grants"
down_revision = (
    "20261020_kra_verification_records",
    "20261002_create_oidc_providers",
)
branch_labels = None
depends_on = None


_AUTH_RUNTIME_PRIVILEGES = {
    "iam_tenants": ("SELECT", "INSERT"),
    "user_accounts": ("SELECT", "INSERT", "UPDATE"),
    "iam_user_identities": ("SELECT", "INSERT", "UPDATE"),
    "iam_password_credentials": ("SELECT", "INSERT", "UPDATE"),
    "iam_password_history": ("SELECT", "INSERT"),
    "passwordless_challenges": ("SELECT", "INSERT", "UPDATE"),
    "action_audit_entries": ("INSERT",),
    "email_notifications": ("INSERT",),
    "mfa_policies": ("SELECT",),
    "oidc_providers": ("SELECT",),
}


def _ensure_email_notification_table(bind: sa.engine.Connection) -> None:
    inspector = sa.inspect(bind)
    if inspector.has_table("email_notifications", schema="public"):
        return

    op.create_table(
        "email_notifications",
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("tenant_id", sa.String(), nullable=False),
        sa.Column("recipient_email", sa.String(), nullable=False),
        sa.Column("report_type", sa.String(), nullable=False),
        sa.Column("subject", sa.String(), nullable=False),
        sa.Column("status", sa.String(), nullable=False),
        sa.Column("content_hash", sa.String(), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("sent_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.CheckConstraint(
            "tenant_id IS NOT NULL AND tenant_id <> ''",
            name="ck_email_notifications_tenant_id_nonempty",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_email_tenant_created",
        "email_notifications",
        ["tenant_id", "created_at"],
    )

    table = bind.dialect.identifier_preparer.quote("email_notifications")
    tenant_predicate = "tenant_id = NULLIF(current_setting('app.tenant_id', true), '')"
    op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY pesaguard_tenant_isolation ON {table} "
        f"USING ({tenant_predicate}) WITH CHECK ({tenant_predicate})"
    )
    op.execute(
        f"CREATE POLICY pesaguard_tenant_guard ON {table} AS RESTRICTIVE "
        f"USING ({tenant_predicate}) WITH CHECK ({tenant_predicate})"
    )


def _application_role(bind: sa.engine.Connection) -> str:
    role_name = os.getenv("PESAGUARD_APPLICATION_DB_ROLE", "").strip()
    if not role_name:
        raise RuntimeError(
            "PESAGUARD_APPLICATION_DB_ROLE must name the authentication runtime role"
        )

    role = bind.execute(
        sa.text(
            "SELECT rolsuper, rolbypassrls "
            "FROM pg_roles WHERE rolname = :role_name"
        ),
        {"role_name": role_name},
    ).one_or_none()
    if role is None or role[0] or role[1]:
        raise RuntimeError(
            "PESAGUARD_APPLICATION_DB_ROLE must exist and be a "
            "non-superuser, non-BYPASSRLS role"
        )

    inherits_elevated_role = bind.execute(
        sa.text(
            "SELECT EXISTS ("
            "SELECT 1 FROM pg_roles AS elevated "
            "WHERE (elevated.rolsuper OR elevated.rolbypassrls) "
            "AND pg_has_role(:role_name, elevated.oid, 'MEMBER')"
            ")"
        ),
        {"role_name": role_name},
    ).scalar_one()
    if inherits_elevated_role:
        raise RuntimeError(
            "PESAGUARD_APPLICATION_DB_ROLE must not inherit superuser "
            "or BYPASSRLS privileges"
        )

    return bind.dialect.identifier_preparer.quote(role_name)


def _validate_auth_tables(bind: sa.engine.Connection) -> None:
    table_names = set(_AUTH_RUNTIME_PRIVILEGES)
    inspector = sa.inspect(bind)
    existing_tables = set(inspector.get_table_names(schema="public"))
    missing_tables = table_names - existing_tables
    if missing_tables:
        raise RuntimeError(
            "Authentication runtime grants require tables that are missing: "
            + ", ".join(sorted(missing_tables))
        )

    table_security = bind.execute(
        sa.text(
            "SELECT c.relname, c.relowner = r.oid, c.relrowsecurity, "
            "c.relforcerowsecurity "
            "FROM pg_class AS c "
            "JOIN pg_namespace AS n ON n.oid = c.relnamespace "
            "JOIN pg_roles AS r ON r.rolname = :role_name "
            "WHERE n.nspname = 'public' AND c.relname = ANY(:table_names)"
        ),
        {
            "role_name": os.getenv("PESAGUARD_APPLICATION_DB_ROLE", "").strip(),
            "table_names": sorted(table_names),
        },
    ).all()
    insecure_tables = {
        name
        for name, is_owner, rls_enabled, rls_forced in table_security
        if is_owner or not rls_enabled or not rls_forced
    }
    if len(table_security) != len(table_names) or insecure_tables:
        affected = sorted(insecure_tables | (table_names - {row[0] for row in table_security}))
        raise RuntimeError(
            "Authentication runtime grants require forced tenant RLS and "
            "application-role table separation: " + ", ".join(affected)
        )

    policies = bind.execute(
        sa.text(
            "SELECT tablename, policyname FROM pg_policies "
            "WHERE schemaname = 'public' AND tablename = ANY(:table_names)"
        ),
        {"table_names": sorted(table_names)},
    ).all()
    policies_by_table: dict[str, set[str]] = {}
    for table_name, policy_name in policies:
        policies_by_table.setdefault(table_name, set()).add(policy_name)

    missing_isolation = sorted(
        table_name
        for table_name in table_names
        if not {
            "pesaguard_tenant_isolation",
            "pesaguard_tenant_guard",
        }.issubset(policies_by_table.get(table_name, set()))
    )
    if missing_isolation:
        raise RuntimeError(
            "Authentication runtime grants require both tenant isolation "
            "policies: " + ", ".join(missing_isolation)
        )


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return

    role = _application_role(bind)
    _ensure_email_notification_table(bind)
    _validate_auth_tables(bind)

    preparer = bind.dialect.identifier_preparer
    op.execute(f"GRANT USAGE ON SCHEMA public TO {role}")
    for table_name, privileges in _AUTH_RUNTIME_PRIVILEGES.items():
        table = preparer.quote(table_name)
        op.execute(
            f"GRANT {', '.join(privileges)} ON TABLE {table} TO {role}"
        )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return

    role_name = os.getenv("PESAGUARD_APPLICATION_DB_ROLE", "").strip()
    if not role_name:
        raise RuntimeError(
            "PESAGUARD_APPLICATION_DB_ROLE must name the authentication runtime role"
        )

    preparer = bind.dialect.identifier_preparer
    role = preparer.quote(role_name)
    for table_name, privileges in _AUTH_RUNTIME_PRIVILEGES.items():
        table = preparer.quote(table_name)
        op.execute(
            f"REVOKE {', '.join(privileges)} ON TABLE {table} FROM {role}"
        )
