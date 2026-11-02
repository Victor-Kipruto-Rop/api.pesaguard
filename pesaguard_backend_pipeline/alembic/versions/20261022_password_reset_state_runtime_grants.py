"""Grant the authentication runtime least-privilege access to password reset state."""

from __future__ import annotations

import os

from alembic import op
import sqlalchemy as sa


revision = "20261022_password_reset_state_runtime_grants"
down_revision = "20261021_password_policy_runtime_reads"
branch_labels = None
depends_on = None

_PASSWORD_RESET_TABLE = "iam_password_reset_states"
_PASSWORD_RESET_PRIVILEGES = ("SELECT", "INSERT", "UPDATE")
_UNEXPECTED_PRIVILEGES = ("DELETE", "TRUNCATE", "REFERENCES", "TRIGGER")
_EXPECTED_TENANT_POLICY = (
    "((tenant_id)::text = NULLIF(current_setting('app.tenant_id'::text, true), ''::text))"
)


def _application_role(bind: sa.engine.Connection) -> tuple[str, str]:
    role_name = os.getenv("PESAGUARD_APPLICATION_DB_ROLE", "").strip()
    if not role_name:
        raise RuntimeError("PESAGUARD_APPLICATION_DB_ROLE must name the authentication runtime role")

    role = bind.execute(
        sa.text("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = :role_name"),
        {"role_name": role_name},
    ).one_or_none()
    if role is None or role[0] or role[1]:
        raise RuntimeError(
            "PESAGUARD_APPLICATION_DB_ROLE must be a non-superuser, non-BYPASSRLS role"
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


def _validate_password_reset_table(bind: sa.engine.Connection, role_name: str) -> None:
    inspector = sa.inspect(bind)
    if not inspector.has_table(_PASSWORD_RESET_TABLE, schema="public"):
        raise RuntimeError("Password reset runtime grant table is missing")
    columns = {
        column["name"]
        for column in inspector.get_columns(_PASSWORD_RESET_TABLE, schema="public")
    }
    if "tenant_id" not in columns:
        raise RuntimeError("Password reset runtime grant table must be tenant-scoped")

    table_security = bind.execute(
        sa.text(
            "SELECT c.relowner = r.oid, c.relrowsecurity, c.relforcerowsecurity "
            "FROM pg_class AS c "
            "JOIN pg_namespace AS n ON n.oid = c.relnamespace "
            "JOIN pg_roles AS r ON r.rolname = :role_name "
            "WHERE n.nspname = 'public' AND c.relname = :table_name"
        ),
        {"role_name": role_name, "table_name": _PASSWORD_RESET_TABLE},
    ).one_or_none()
    if (
        table_security is None
        or table_security[0]
        or not table_security[1]
        or not table_security[2]
    ):
        raise RuntimeError(
            "Password reset runtime grant requires forced tenant RLS and role separation"
        )

    policies = {
        row[0]: row[1:]
        for row in bind.execute(
            sa.text(
                "SELECT policyname, permissive, roles, cmd, qual, with_check "
                "FROM pg_policies WHERE schemaname = 'public' AND tablename = :table_name"
            ),
            {"table_name": _PASSWORD_RESET_TABLE},
        )
    }
    expected_expression = "".join(_EXPECTED_TENANT_POLICY.lower().split())
    for policy_name, permissive in (
        ("pesaguard_tenant_isolation", "PERMISSIVE"),
        ("pesaguard_tenant_guard", "RESTRICTIVE"),
    ):
        policy = policies.get(policy_name)
        if policy is None:
            raise RuntimeError(f"Password reset runtime grant requires tenant policy: {policy_name}")
        actual_permissive, roles, command, using_expression, check_expression = policy
        if (
            actual_permissive != permissive
            or command != "ALL"
            or "public" not in {str(role).lower() for role in roles}
            or "".join((using_expression or "").lower().split()) != expected_expression
            or "".join((check_expression or "").lower().split()) != expected_expression
        ):
            raise RuntimeError(
                f"Password reset tenant policy is not valid: {policy_name}"
            )

    unexpected = bind.execute(
        sa.text(
            "SELECT privilege FROM unnest(CAST(:privileges AS text[])) AS privileges(privilege) "
            "WHERE has_table_privilege(:role_name, :table_name, privilege)"
        ),
        {
            "privileges": list(_UNEXPECTED_PRIVILEGES),
            "role_name": role_name,
            "table_name": f"public.{_PASSWORD_RESET_TABLE}",
        },
    ).scalars().all()
    if unexpected:
        raise RuntimeError(
            "Authentication runtime role has unexpected password reset privileges: "
            + ", ".join(unexpected)
        )


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return

    role_name, role = _application_role(bind)
    _validate_password_reset_table(bind, role_name)

    preparer = bind.dialect.identifier_preparer
    table = f"public.{preparer.quote(_PASSWORD_RESET_TABLE)}"
    op.execute(f"GRANT USAGE ON SCHEMA public TO {role}")
    op.execute(
        f"GRANT {', '.join(_PASSWORD_RESET_PRIVILEGES)} ON TABLE {table} TO {role}"
    )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return

    _, role = _application_role(bind)
    preparer = bind.dialect.identifier_preparer
    table = f"public.{preparer.quote(_PASSWORD_RESET_TABLE)}"
    op.execute(
        f"REVOKE {', '.join(_PASSWORD_RESET_PRIVILEGES)} ON TABLE {table} FROM {role}"
    )
