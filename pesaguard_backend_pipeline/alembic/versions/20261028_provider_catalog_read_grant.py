"""Grant tenant-scoped read access to configured payment providers."""

from __future__ import annotations

import os

from alembic import op
import sqlalchemy as sa


revision = "20261028_provider_catalog_read_grant"
down_revision = "20261027_ledger_transaction_hash_chain"
branch_labels = None
depends_on = None

_PROVIDER_TABLE = "payment_providers"
_PROVIDER_RUNTIME_PRIVILEGES = ("SELECT",)
_UNEXPECTED_PRIVILEGES = ("DELETE", "INSERT", "REFERENCES", "TRIGGER", "TRUNCATE", "UPDATE")
_UNEXPECTED_COLUMN_PRIVILEGES = ("INSERT", "REFERENCES", "UPDATE")
_EXPECTED_TENANT_POLICY = (
    "((tenant_id)::text = NULLIF(current_setting('app.tenant_id'::text, true), ''::text))"
)


def _application_role(bind: sa.engine.Connection) -> tuple[str, str]:
    role_name = os.getenv("PESAGUARD_APPLICATION_DB_ROLE", "").strip()
    if not role_name:
        raise RuntimeError(
            "PESAGUARD_APPLICATION_DB_ROLE must name the provider catalog runtime role"
        )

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


def _normalized_policy_expression(expression: str | None) -> str:
    return "".join((expression or "").lower().split())


def _validate_provider_table(bind: sa.engine.Connection, role_name: str) -> None:
    inspector = sa.inspect(bind)
    if not inspector.has_table(_PROVIDER_TABLE, schema="public"):
        raise RuntimeError("Provider catalog runtime grant table is missing")
    columns = {
        column["name"]
        for column in inspector.get_columns(_PROVIDER_TABLE, schema="public")
    }
    if "tenant_id" not in columns:
        raise RuntimeError("Provider catalog runtime grant table must be tenant-scoped")

    table_security = bind.execute(
        sa.text(
            "SELECT c.relowner = r.oid, c.relrowsecurity, c.relforcerowsecurity "
            "FROM pg_class AS c "
            "JOIN pg_namespace AS n ON n.oid = c.relnamespace "
            "JOIN pg_roles AS r ON r.rolname = :role_name "
            "WHERE n.nspname = 'public' AND c.relname = :table_name"
        ),
        {"role_name": role_name, "table_name": _PROVIDER_TABLE},
    ).one_or_none()
    if (
        table_security is None
        or table_security[0]
        or not table_security[1]
        or not table_security[2]
    ):
        raise RuntimeError(
            "Provider catalog runtime grant requires forced tenant RLS and role separation"
        )

    policies = {
        row[0]: row[1:]
        for row in bind.execute(
            sa.text(
                "SELECT policyname, permissive, roles, cmd, qual, with_check "
                "FROM pg_policies WHERE schemaname = 'public' AND tablename = :table_name"
            ),
            {"table_name": _PROVIDER_TABLE},
        )
    }
    expected_expression = _normalized_policy_expression(_EXPECTED_TENANT_POLICY)
    for policy_name, permissive in (
        ("pesaguard_tenant_isolation", "PERMISSIVE"),
        ("pesaguard_tenant_guard", "RESTRICTIVE"),
    ):
        policy = policies.get(policy_name)
        if policy is None:
            raise RuntimeError(
                f"Provider catalog runtime grant requires tenant policy: {policy_name}"
            )
        actual_permissive, roles, command, using_expression, check_expression = policy
        if (
            actual_permissive != permissive
            or command != "ALL"
            or "public" not in {str(role).lower() for role in roles}
            or _normalized_policy_expression(using_expression) != expected_expression
            or _normalized_policy_expression(check_expression) != expected_expression
        ):
            raise RuntimeError(
                f"Provider catalog tenant policy is not valid: {policy_name}"
            )

    unexpected = bind.execute(
        sa.text(
            "SELECT privilege FROM unnest(CAST(:privileges AS text[])) AS privileges(privilege) "
            "WHERE has_table_privilege(:role_name, :table_name, privilege)"
        ),
        {
            "privileges": list(_UNEXPECTED_PRIVILEGES),
            "role_name": role_name,
            "table_name": f"public.{_PROVIDER_TABLE}",
        },
    ).scalars().all()
    if unexpected:
        raise RuntimeError(
            "Provider catalog runtime role has unexpected table privileges: "
            + ", ".join(sorted(unexpected))
        )

    unexpected_columns = []
    table = f"public.{_PROVIDER_TABLE}"
    for column_name in columns:
        for privilege in _UNEXPECTED_COLUMN_PRIVILEGES:
            has_privilege = bind.execute(
                sa.text(
                    "SELECT has_column_privilege("
                    ":role_name, :table_name, :column_name, :privilege)"
                ),
                {
                    "role_name": role_name,
                    "table_name": table,
                    "column_name": column_name,
                    "privilege": privilege,
                },
            ).scalar_one()
            if has_privilege:
                unexpected_columns.append(f"{column_name}:{privilege}")
    if unexpected_columns:
        raise RuntimeError(
            "Provider catalog runtime role has unexpected column privileges: "
            + ", ".join(sorted(unexpected_columns))
        )


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return

    role_name, quoted_role = _application_role(bind)
    _validate_provider_table(bind, role_name)
    preparer = bind.dialect.identifier_preparer
    table = f"public.{preparer.quote(_PROVIDER_TABLE)}"
    op.execute(
        f"GRANT {', '.join(_PROVIDER_RUNTIME_PRIVILEGES)} ON TABLE {table} TO {quoted_role}"
    )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return

    _, quoted_role = _application_role(bind)
    preparer = bind.dialect.identifier_preparer
    table = f"public.{preparer.quote(_PROVIDER_TABLE)}"
    op.execute(
        f"REVOKE {', '.join(_PROVIDER_RUNTIME_PRIVILEGES)} ON TABLE {table} FROM {quoted_role}"
    )
