"""Grant least-privilege access to persisted authentication state."""

from __future__ import annotations

import os

from alembic import op
import sqlalchemy as sa


revision = "20261021_auth_state_runtime_grants"
down_revision = "20261021_auth_runtime_grants"
branch_labels = None
depends_on = None

_TENANT_AUTH_TABLES = ("refresh_token_records", "user_sessions")
_REVOCATION_COLUMNS = {
    "jti": {"SELECT", "INSERT"},
    "reason": {"INSERT"},
    "revoked_at": {"INSERT"},
}
_TABLE_PRIVILEGES = ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER")
_COLUMN_PRIVILEGES = ("SELECT", "INSERT", "UPDATE", "REFERENCES")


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


def _validate_tenant_table(bind: sa.engine.Connection, role_name: str, table_name: str) -> None:
    inspector = sa.inspect(bind)
    if not inspector.has_table(table_name, schema="public"):
        raise RuntimeError(f"Authentication runtime grant table is missing: {table_name}")

    table_security = bind.execute(
        sa.text(
            "SELECT c.relowner = r.oid, c.relrowsecurity, c.relforcerowsecurity "
            "FROM pg_class AS c "
            "JOIN pg_namespace AS n ON n.oid = c.relnamespace "
            "JOIN pg_roles AS r ON r.rolname = :role_name "
            "WHERE n.nspname = 'public' AND c.relname = :table_name"
        ),
        {"role_name": role_name, "table_name": table_name},
    ).one_or_none()
    if table_security is None or table_security[0] or not table_security[1] or not table_security[2]:
        raise RuntimeError(
            f"Authentication runtime grant requires forced tenant RLS and role separation: {table_name}"
        )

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
    tenant_expression = "current_setting('app.tenant_id'"
    for policy_name, permissive in (
        ("pesaguard_tenant_isolation", "PERMISSIVE"),
        ("pesaguard_tenant_guard", "RESTRICTIVE"),
    ):
        policy = policies.get(policy_name)
        if policy is None:
            raise RuntimeError(f"Authentication runtime grant requires tenant RLS policy: {table_name}")
        policy_permissive, roles, command, using_expression, check_expression = policy
        if (
            policy_permissive != permissive
            or command != "ALL"
            or "public" not in {str(role).lower() for role in roles}
            or not all(
                expression and "tenant_id" in expression and tenant_expression in expression
                for expression in (using_expression, check_expression)
            )
        ):
            raise RuntimeError(
                f"Authentication runtime grant requires an unchanged tenant predicate: {table_name}"
            )

    unexpected = bind.execute(
        sa.text(
            "SELECT privilege FROM unnest(CAST(:privileges AS text[])) AS privileges(privilege) "
            "WHERE has_table_privilege(:role_name, :table_name, privilege)"
        ),
        {
            "privileges": ["DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"],
            "role_name": role_name,
            "table_name": f"public.{table_name}",
        },
    ).scalars().all()
    if unexpected:
        raise RuntimeError(
            f"Authentication runtime role has unexpected privileges on {table_name}: "
            + ", ".join(unexpected)
        )


def _validate_global_revocations(bind: sa.engine.Connection, role_name: str) -> None:
    inspector = sa.inspect(bind)
    if not inspector.has_table("revoked_tokens", schema="public"):
        raise RuntimeError("Authentication revocation table is missing")
    columns = {
        column["name"]
        for column in inspector.get_columns("revoked_tokens", schema="public")
    }
    if not set(_REVOCATION_COLUMNS).issubset(columns) or "tenant_id" in columns:
        raise RuntimeError("Global token revocation table does not match its expected schema")

    table = "public.revoked_tokens"
    broad_table_privileges = bind.execute(
        sa.text(
            "SELECT privilege FROM unnest(CAST(:privileges AS text[])) AS privileges(privilege) "
            "WHERE has_table_privilege(:role_name, :table_name, privilege)"
        ),
        {
            "privileges": list(_TABLE_PRIVILEGES),
            "role_name": role_name,
            "table_name": table,
        },
    ).scalars().all()
    if broad_table_privileges:
        raise RuntimeError(
            "Authentication runtime role has table-wide access to global token revocations"
        )

    unexpected_columns = []
    for column_name in columns:
        for privilege in _COLUMN_PRIVILEGES:
            if privilege not in _REVOCATION_COLUMNS.get(column_name, set()) and bind.execute(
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
                unexpected_columns.append(f"{column_name}:{privilege}")
    if unexpected_columns:
        raise RuntimeError(
            "Authentication runtime role has unexpected global revocation column privileges: "
            + ", ".join(sorted(unexpected_columns))
        )


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return

    role_name, role = _application_role(bind)
    for table_name in _TENANT_AUTH_TABLES:
        _validate_tenant_table(bind, role_name, table_name)
    _validate_global_revocations(bind, role_name)

    preparer = bind.dialect.identifier_preparer
    for table_name in _TENANT_AUTH_TABLES:
        table = f"public.{preparer.quote(table_name)}"
        op.execute(f"GRANT SELECT, INSERT, UPDATE ON TABLE {table} TO {role}")

    revoked_table = f"public.{preparer.quote('revoked_tokens')}"
    op.execute(
        f"GRANT SELECT (jti), INSERT (jti, reason, revoked_at) "
        f"ON TABLE {revoked_table} TO {role}"
    )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return

    _, role = _application_role(bind)
    preparer = bind.dialect.identifier_preparer
    for table_name in _TENANT_AUTH_TABLES:
        table = f"public.{preparer.quote(table_name)}"
        op.execute(f"REVOKE SELECT, INSERT, UPDATE ON TABLE {table} FROM {role}")

    revoked_table = f"public.{preparer.quote('revoked_tokens')}"
    op.execute(
        f"REVOKE SELECT (jti), INSERT (jti, reason, revoked_at) "
        f"ON TABLE {revoked_table} FROM {role}"
    )
