"""Allow tenant-scoped role resolution with column-limited reads."""

from __future__ import annotations

import os

from alembic import op
import sqlalchemy as sa


revision = "20261021_iam_role_runtime_reads"
down_revision = "20261021_auth_state_runtime_grants"
branch_labels = None
depends_on = None

_IAM_ROLE_READ_COLUMNS = {
    "iam_permissions": ("id", "name"),
    "iam_role_permissions": ("role_id", "permission_id"),
    "iam_roles": ("id", "tenant_id", "status"),
    "iam_role_bindings": (
        "tenant_id",
        "subject_type",
        "subject_id",
        "role_id",
        "status",
        "scope_type",
        "scope_id",
    ),
}
_TENANT_TABLES = {"iam_roles", "iam_role_bindings", "iam_role_permissions"}
_TENANT_COLUMN_TABLES = {"iam_roles", "iam_role_bindings"}
_ROLE_PERMISSION_TENANT_POLICY = (
    "EXISTS (SELECT 1 FROM public.iam_roles AS role "
    "WHERE role.id = iam_role_permissions.role_id "
    "AND role.tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))"
)
_EXPECTED_TENANT_POLICY = (
    "((tenant_id)::text = NULLIF(current_setting('app.tenant_id'::text, true), ''::text))"
)
_TABLE_WRITE_PRIVILEGES = ("INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER")
_COLUMN_PRIVILEGES = ("SELECT", "INSERT", "UPDATE", "REFERENCES")


def _application_role(bind: sa.engine.Connection) -> tuple[str, str]:
    role_name = os.getenv("PESAGUARD_APPLICATION_DB_ROLE", "").strip()
    if not role_name:
        raise RuntimeError("PESAGUARD_APPLICATION_DB_ROLE must name the application runtime role")

    role = bind.execute(
        sa.text("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = :role_name"),
        {"role_name": role_name},
    ).one_or_none()
    if role is None or role[0] or role[1]:
        raise RuntimeError(
            "PESAGUARD_APPLICATION_DB_ROLE must exist and be a non-superuser, non-BYPASSRLS role"
        )

    inherits_elevated_role = bind.execute(
        sa.text(
            "SELECT EXISTS (SELECT 1 FROM pg_roles AS elevated "
            "WHERE (elevated.rolsuper OR elevated.rolbypassrls) "
            "AND pg_has_role(:role_name, elevated.oid, 'MEMBER'))"
        ),
        {"role_name": role_name},
    ).scalar_one()
    if inherits_elevated_role:
        raise RuntimeError(
            "PESAGUARD_APPLICATION_DB_ROLE must not inherit superuser or BYPASSRLS privileges"
        )

    return role_name, bind.dialect.identifier_preparer.quote(role_name)


def _configured_application_role_for_downgrade(bind: sa.engine.Connection) -> str | None:
    role_name = os.getenv("PESAGUARD_APPLICATION_DB_ROLE", "").strip()
    if not role_name:
        raise RuntimeError("PESAGUARD_APPLICATION_DB_ROLE must identify the grant recipient")
    exists = bind.execute(
        sa.text("SELECT 1 FROM pg_roles WHERE rolname = :role_name"),
        {"role_name": role_name},
    ).scalar_one_or_none()
    if exists is None:
        return None
    return bind.dialect.identifier_preparer.quote(role_name)


def _normalized_policy_expression(expression: str | None) -> str:
    return "".join((expression or "").lower().split())


def _validate_read_scope(
    bind: sa.engine.Connection,
    role_name: str,
    table_name: str,
    expected_columns: tuple[str, ...],
) -> None:
    inspector = sa.inspect(bind)
    if not inspector.has_table(table_name, schema="public"):
        raise RuntimeError(f"Authorization runtime grant table is missing: {table_name}")

    columns = {column["name"] for column in inspector.get_columns(table_name, schema="public")}
    if not set(expected_columns).issubset(columns):
        raise RuntimeError(f"Authorization runtime grant columns are missing: {table_name}")
    if table_name in _TENANT_COLUMN_TABLES:
        if "tenant_id" not in columns:
            raise RuntimeError(f"Tenant authorization table is missing tenant_id: {table_name}")
    elif "tenant_id" in columns:
        raise RuntimeError(f"Authorization relation unexpectedly has tenant_id: {table_name}")

    table_security = bind.execute(
        sa.text(
            "SELECT c.relowner = r.oid, c.relrowsecurity, c.relforcerowsecurity, "
            "pg_has_role(r.oid, c.relowner, 'MEMBER') "
            "FROM pg_class AS c "
            "JOIN pg_namespace AS n ON n.oid = c.relnamespace "
            "JOIN pg_roles AS r ON r.rolname = :role_name "
            "WHERE n.nspname = 'public' AND c.relname = :table_name"
        ),
        {"role_name": role_name, "table_name": table_name},
    ).one_or_none()
    if table_security is None or table_security[0] or table_security[3]:
        raise RuntimeError(f"Application runtime role must not own authorization table: {table_name}")

    if table_name in _TENANT_COLUMN_TABLES:
        if not table_security[1] or not table_security[2]:
            raise RuntimeError(f"Authorization runtime grant requires forced tenant RLS: {table_name}")
        policies = {
            row[0]: row[1:]
            for row in bind.execute(
                sa.text(
                    "SELECT policyname, permissive, roles, cmd, qual, with_check "
                    "FROM pg_policies WHERE schemaname = 'public' AND tablename = :table_name"
                ),
                {"table_name": table_name},
            )
        }
        expected_expression = _normalized_policy_expression(_EXPECTED_TENANT_POLICY)
        for policy_name, expected_permissive in (
            ("pesaguard_tenant_isolation", "PERMISSIVE"),
            ("pesaguard_tenant_guard", "RESTRICTIVE"),
        ):
            policy = policies.get(policy_name)
            if policy is None:
                raise RuntimeError(f"Authorization runtime grant requires tenant policy: {table_name}")
            permissive, roles, command, using_expression, check_expression = policy
            if (
                permissive != expected_permissive
                or command != "ALL"
                or "public" not in {str(role).lower() for role in roles}
                or _normalized_policy_expression(using_expression) != expected_expression
                or _normalized_policy_expression(check_expression) != expected_expression
            ):
                raise RuntimeError(f"Authorization tenant policy is not valid for: {table_name}")

    table = f"public.{bind.dialect.identifier_preparer.quote(table_name)}"
    unexpected_table_privileges = bind.execute(
        sa.text(
            "SELECT privilege FROM unnest(CAST(:privileges AS text[])) AS privileges(privilege) "
            "WHERE has_table_privilege(:role_name, :table_name, privilege)"
        ),
        {
            "privileges": [*_TABLE_WRITE_PRIVILEGES, "SELECT"],
            "role_name": role_name,
            "table_name": table,
        },
    ).scalars().all()
    if unexpected_table_privileges:
        raise RuntimeError(
            f"Application runtime role has broad privileges on {table_name}: "
            + ", ".join(unexpected_table_privileges)
        )

    unexpected_column_privileges = []
    for column_name in columns:
        for privilege in _COLUMN_PRIVILEGES:
            if bind.execute(
                sa.text(
                    "SELECT has_column_privilege(:role_name, :table_name, :column_name, :privilege)"
                ),
                {
                    "role_name": role_name,
                    "table_name": table,
                    "column_name": column_name,
                    "privilege": privilege,
                },
            ).scalar_one():
                unexpected_column_privileges.append(f"{column_name}:{privilege}")
    if unexpected_column_privileges:
        raise RuntimeError(
            f"Application runtime role has unexpected column privileges on {table_name}: "
            + ", ".join(sorted(unexpected_column_privileges))
        )


def _validate_role_permission_rls_state(bind: sa.engine.Connection) -> None:
    table_security = bind.execute(
        sa.text(
            "SELECT relrowsecurity, relforcerowsecurity FROM pg_class "
            "WHERE oid = to_regclass('public.iam_role_permissions')"
        )
    ).one_or_none()
    if table_security is None or table_security[0] or table_security[1]:
        raise RuntimeError("Role-permission mapping table has unexpected RLS configuration")

    policies = bind.execute(
        sa.text(
            "SELECT policyname FROM pg_policies "
            "WHERE schemaname = 'public' AND tablename = 'iam_role_permissions'"
        )
    ).scalars().all()
    if policies:
        raise RuntimeError("Role-permission mapping table has unexpected row policies")


def _validate_downgrade_grants(bind: sa.engine.Connection, role_name: str) -> None:
    preparer = bind.dialect.identifier_preparer
    missing = []
    for table_name, columns in _IAM_ROLE_READ_COLUMNS.items():
        table = f"public.{preparer.quote(table_name)}"
        for column_name in columns:
            has_privilege = bind.execute(
                sa.text(
                    "SELECT has_column_privilege(:role_name, :table_name, :column_name, 'SELECT')"
                ),
                {
                    "role_name": role_name,
                    "table_name": table,
                    "column_name": column_name,
                },
            ).scalar_one()
            if not has_privilege:
                missing.append(f"{table_name}.{column_name}")
    if missing:
        raise RuntimeError(
            "Configured runtime role does not match the IAM grants from this migration: "
            + ", ".join(missing)
        )


def _enable_role_permission_rls(bind: sa.engine.Connection) -> None:
    preparer = bind.dialect.identifier_preparer
    table = f"public.{preparer.quote('iam_role_permissions')}"
    for policy_name, policy_mode in (
        ("pesaguard_tenant_isolation", "PERMISSIVE"),
        ("pesaguard_tenant_guard", "RESTRICTIVE"),
    ):
        policy = preparer.quote(policy_name)
        op.execute(
            f"CREATE POLICY {policy} ON {table} AS {policy_mode} FOR ALL TO PUBLIC "
            f"USING ({_ROLE_PERMISSION_TENANT_POLICY}) "
            f"WITH CHECK ({_ROLE_PERMISSION_TENANT_POLICY})"
        )
    op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return

    role_name, role = _application_role(bind)
    for table_name, columns in _IAM_ROLE_READ_COLUMNS.items():
        _validate_read_scope(bind, role_name, table_name, columns)
    _validate_role_permission_rls_state(bind)
    _enable_role_permission_rls(bind)

    for table_name, columns in _IAM_ROLE_READ_COLUMNS.items():
        quoted_columns = ", ".join(bind.dialect.identifier_preparer.quote(column) for column in columns)
        table = f"public.{bind.dialect.identifier_preparer.quote(table_name)}"
        op.execute(f"GRANT SELECT ({quoted_columns}) ON TABLE {table} TO {role}")


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return

    role = _configured_application_role_for_downgrade(bind)
    preparer = bind.dialect.identifier_preparer
    if role is not None:
        role_name = os.getenv("PESAGUARD_APPLICATION_DB_ROLE", "").strip()
        _validate_downgrade_grants(bind, role_name)
    for table_name, columns in _IAM_ROLE_READ_COLUMNS.items():
        if role is None:
            break
        quoted_columns = ", ".join(preparer.quote(column) for column in columns)
        table = f"public.{preparer.quote(table_name)}"
        op.execute(f"REVOKE SELECT ({quoted_columns}) ON TABLE {table} FROM {role}")

    role_permissions = f"public.{preparer.quote('iam_role_permissions')}"
    for policy_name in ("pesaguard_tenant_isolation", "pesaguard_tenant_guard"):
        op.execute(f"DROP POLICY IF EXISTS {preparer.quote(policy_name)} ON {role_permissions}")
    op.execute(f"ALTER TABLE {role_permissions} NO FORCE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {role_permissions} DISABLE ROW LEVEL SECURITY")
