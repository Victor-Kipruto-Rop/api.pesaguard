"""Grant the authentication runtime minimal password-policy reads."""

from __future__ import annotations

import os

from alembic import op
import sqlalchemy as sa


revision = "20261021_password_policy_runtime_reads"
down_revision = "20261021_iam_role_runtime_reads"
branch_labels = None
depends_on = None

_PASSWORD_POLICY_READ_COLUMNS = (
    "scope_type",
    "scope_id",
    "enabled",
    "max_age_days",
    "privileged_max_age_days",
    "notify_before_days",
    "force_change",
)
_EXPECTED_TENANT_POLICY = (
    "((tenant_id)::text = NULLIF(current_setting('app.tenant_id'::text, true), ''::text))"
)
_TABLE_PRIVILEGES = (
    "SELECT",
    "INSERT",
    "UPDATE",
    "DELETE",
    "TRUNCATE",
    "REFERENCES",
    "TRIGGER",
)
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


def _validate_tenant_policy(bind: sa.engine.Connection, table_name: str) -> None:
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
    expected_expression = "".join(_EXPECTED_TENANT_POLICY.lower().split())
    for policy_name, expected_permissive in (
        ("pesaguard_tenant_isolation", "PERMISSIVE"),
        ("pesaguard_tenant_guard", "RESTRICTIVE"),
    ):
        policy = policies.get(policy_name)
        if policy is None:
            raise RuntimeError(f"Password-policy read grant requires tenant policy: {table_name}")
        permissive, roles, command, using_expression, check_expression = policy
        if (
            permissive != expected_permissive
            or command != "ALL"
            or "public" not in {str(role).lower() for role in roles}
            or "".join((using_expression or "").lower().split()) != expected_expression
            or "".join((check_expression or "").lower().split()) != expected_expression
        ):
            raise RuntimeError(f"Password-policy tenant policy is not valid for: {table_name}")


def _validate_no_existing_runtime_access(
    bind: sa.engine.Connection,
    role_name: str,
    table: str,
    columns: set[str],
) -> None:
    table_privileges = bind.execute(
        sa.text(
            "SELECT privilege FROM unnest(CAST(:privileges AS text[])) AS privileges(privilege) "
            "WHERE has_table_privilege(:role_name, :table, privilege)"
        ),
        {
            "privileges": list(_TABLE_PRIVILEGES),
            "role_name": role_name,
            "table": table,
        },
    ).scalars().all()
    if table_privileges:
        raise RuntimeError(
            "Application runtime role already has table privileges on iam_password_policies: "
            + ", ".join(table_privileges)
        )

    unexpected = []
    for column_name in columns:
        for privilege in _COLUMN_PRIVILEGES:
            if bind.execute(
                sa.text(
                    "SELECT has_column_privilege(:role_name, :table, :column_name, :privilege)"
                ),
                {
                    "role_name": role_name,
                    "table": table,
                    "column_name": column_name,
                    "privilege": privilege,
                },
            ).scalar_one():
                unexpected.append(f"{column_name}:{privilege}")
    if unexpected:
        raise RuntimeError(
            "Application runtime role already has column privileges on iam_password_policies: "
            + ", ".join(sorted(unexpected))
        )


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return

    role_name, role = _application_role(bind)
    inspector = sa.inspect(bind)
    table_name = "iam_password_policies"
    if not inspector.has_table(table_name, schema="public"):
        raise RuntimeError("Password-policy runtime grant table is missing")
    columns = {column["name"] for column in inspector.get_columns(table_name, schema="public")}
    if not set(_PASSWORD_POLICY_READ_COLUMNS).issubset(columns) or "tenant_id" not in columns:
        raise RuntimeError("Password-policy runtime grant columns do not match the expected schema")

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
    if (
        table_security is None
        or table_security[0]
        or table_security[3]
        or not table_security[1]
        or not table_security[2]
    ):
        raise RuntimeError("Password-policy runtime grant requires forced tenant RLS and role separation")

    _validate_tenant_policy(bind, table_name)
    table = f"public.{bind.dialect.identifier_preparer.quote(table_name)}"
    _validate_no_existing_runtime_access(bind, role_name, table, columns)

    preparer = bind.dialect.identifier_preparer
    quoted_columns = ", ".join(preparer.quote(column) for column in _PASSWORD_POLICY_READ_COLUMNS)
    op.execute(f"GRANT SELECT ({quoted_columns}) ON TABLE {table} TO {role}")


def _configured_role_for_downgrade(bind: sa.engine.Connection) -> str | None:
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


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return

    role = _configured_role_for_downgrade(bind)
    if role is None:
        return

    preparer = bind.dialect.identifier_preparer
    columns = ", ".join(preparer.quote(column) for column in _PASSWORD_POLICY_READ_COLUMNS)
    table = f"public.{preparer.quote('iam_password_policies')}"
    op.execute(f"REVOKE SELECT ({columns}) ON TABLE {table} FROM {role}")
