"""Grant safe runtime access for tenant-scoped social-auth account lookup."""

from __future__ import annotations

import os

from alembic import op
import sqlalchemy as sa


revision = "20261029_sso_identity_runtime_lookup"
down_revision = "20261028_provider_catalog_read_grant"
branch_labels = None
depends_on = None

_EXTERNAL_IDENTITY_TABLE = "iam_external_identities"
_EXTERNAL_IDENTITY_PRIVILEGES = ("SELECT", "INSERT", "UPDATE")
_UNEXPECTED_TABLE_PRIVILEGES = ("DELETE", "REFERENCES", "TRIGGER", "TRUNCATE")
_EXPECTED_TENANT_POLICY = (
    "((tenant_id)::text = NULLIF(current_setting('app.tenant_id'::text, true), ''::text))"
)
_EXTERNAL_IDENTITY_LOOKUP_FUNCTION = "pesaguard_sso_lookup_external_identity"
_USER_EMAIL_LOOKUP_FUNCTION = "pesaguard_sso_lookup_user_email"
_LOOKUP_FUNCTIONS_SQL = (
    """
    CREATE OR REPLACE FUNCTION public.pesaguard_sso_lookup_external_identity(
        p_issuer text,
        p_subject text
    )
    RETURNS TABLE (tenant_id text, user_id text, status text)
    LANGUAGE SQL
    STABLE
    SECURITY DEFINER
    SET search_path TO pg_catalog, public
    SET row_security TO off
    AS $function$
        SELECT identity.tenant_id, identity.user_id, identity.status
        FROM public.iam_external_identities AS identity
        WHERE identity.issuer = p_issuer
          AND identity.subject = p_subject
        LIMIT 2
    $function$
    """,
    """
    CREATE OR REPLACE FUNCTION public.pesaguard_sso_lookup_user_email(
        p_email text
    )
    RETURNS TABLE (tenant_id text, user_id text, status text)
    LANGUAGE SQL
    STABLE
    SECURITY DEFINER
    SET search_path TO pg_catalog, public
    SET row_security TO off
    AS $function$
        SELECT account.tenant_id, account.id, account.status
        FROM public.user_accounts AS account
        WHERE lower(account.email) = lower(p_email)
        ORDER BY account.created_at DESC
        LIMIT 2
    $function$
    """,
)
_LOOKUP_FUNCTION_SIGNATURES = (
    f"public.{_EXTERNAL_IDENTITY_LOOKUP_FUNCTION}(text, text)",
    f"public.{_USER_EMAIL_LOOKUP_FUNCTION}(text)",
)


def _normalized_policy_expression(expression: str | None) -> str:
    return "".join((expression or "").lower().split())


def _application_role(bind: sa.engine.Connection) -> tuple[str, str]:
    role_name = os.getenv("PESAGUARD_APPLICATION_DB_ROLE", "").strip()
    if not role_name:
        raise RuntimeError("PESAGUARD_APPLICATION_DB_ROLE must name the SSO runtime role")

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


def _validate_lookup_function_owner(bind: sa.engine.Connection) -> None:
    owner = bind.execute(
        sa.text(
            "SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user"
        )
    ).one_or_none()
    if owner is None or not (owner[0] or owner[1]):
        raise RuntimeError(
            "SSO lookup functions must be installed by a trusted database role "
            "that can bypass forced tenant RLS"
        )


def _validate_external_identity_table(
    bind: sa.engine.Connection,
    role_name: str,
) -> None:
    inspector = sa.inspect(bind)
    if not inspector.has_table(_EXTERNAL_IDENTITY_TABLE, schema="public"):
        raise RuntimeError("SSO runtime grant table is missing")

    columns = {
        column["name"]
        for column in inspector.get_columns(_EXTERNAL_IDENTITY_TABLE, schema="public")
    }
    if not {"tenant_id", "issuer", "subject", "user_id", "status"}.issubset(columns):
        raise RuntimeError("SSO runtime grant table does not match its expected schema")

    table_security = bind.execute(
        sa.text(
            "SELECT c.relowner = r.oid, c.relrowsecurity, c.relforcerowsecurity "
            "FROM pg_class AS c "
            "JOIN pg_namespace AS n ON n.oid = c.relnamespace "
            "JOIN pg_roles AS r ON r.rolname = :role_name "
            "WHERE n.nspname = 'public' AND c.relname = :table_name"
        ),
        {"role_name": role_name, "table_name": _EXTERNAL_IDENTITY_TABLE},
    ).one_or_none()
    if (
        table_security is None
        or table_security[0]
        or not table_security[1]
        or not table_security[2]
    ):
        raise RuntimeError(
            "SSO runtime grant requires forced tenant RLS and application-role separation"
        )

    policies = {
        row[0]: row[1:]
        for row in bind.execute(
            sa.text(
                "SELECT policyname, permissive, roles, cmd, qual, with_check "
                "FROM pg_policies WHERE schemaname = 'public' AND tablename = :table_name"
            ),
            {"table_name": _EXTERNAL_IDENTITY_TABLE},
        )
    }
    expected_expression = _normalized_policy_expression(_EXPECTED_TENANT_POLICY)
    for policy_name, permissive in (
        ("pesaguard_tenant_isolation", "PERMISSIVE"),
        ("pesaguard_tenant_guard", "RESTRICTIVE"),
    ):
        policy = policies.get(policy_name)
        if policy is None:
            raise RuntimeError(f"SSO runtime grant requires tenant policy: {policy_name}")
        actual_permissive, roles, command, using_expression, check_expression = policy
        if (
            actual_permissive != permissive
            or command != "ALL"
            or "public" not in {str(role).lower() for role in roles}
            or _normalized_policy_expression(using_expression) != expected_expression
            or _normalized_policy_expression(check_expression) != expected_expression
        ):
            raise RuntimeError(f"SSO tenant policy is not valid: {policy_name}")

    unexpected = bind.execute(
        sa.text(
            "SELECT privilege FROM unnest(CAST(:privileges AS text[])) AS privileges(privilege) "
            "WHERE has_table_privilege(:role_name, :table_name, privilege)"
        ),
        {
            "privileges": list(_UNEXPECTED_TABLE_PRIVILEGES),
            "role_name": role_name,
            "table_name": f"public.{_EXTERNAL_IDENTITY_TABLE}",
        },
    ).scalars().all()
    if unexpected:
        raise RuntimeError(
            "SSO runtime role has unexpected external-identity privileges: "
            + ", ".join(sorted(unexpected))
        )


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return

    role_name, quoted_role = _application_role(bind)
    _validate_lookup_function_owner(bind)
    _validate_external_identity_table(bind, role_name)

    preparer = bind.dialect.identifier_preparer
    external_identity_table = (
        f"public.{preparer.quote(_EXTERNAL_IDENTITY_TABLE)}"
    )
    op.execute(f"GRANT USAGE ON SCHEMA public TO {quoted_role}")
    op.execute(
        f"GRANT {', '.join(_EXTERNAL_IDENTITY_PRIVILEGES)} "
        f"ON TABLE {external_identity_table} TO {quoted_role}"
    )
    for function_sql in _LOOKUP_FUNCTIONS_SQL:
        op.execute(function_sql)
    for signature in _LOOKUP_FUNCTION_SIGNATURES:
        op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM PUBLIC")
        op.execute(f"GRANT EXECUTE ON FUNCTION {signature} TO {quoted_role}")


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return

    _, quoted_role = _application_role(bind)
    for signature in _LOOKUP_FUNCTION_SIGNATURES:
        op.execute(f"REVOKE EXECUTE ON FUNCTION {signature} FROM {quoted_role}")
        op.execute(f"DROP FUNCTION IF EXISTS {signature}")

    preparer = bind.dialect.identifier_preparer
    table = f"public.{preparer.quote(_EXTERNAL_IDENTITY_TABLE)}"
    op.execute(
        f"REVOKE {', '.join(_EXTERNAL_IDENTITY_PRIVILEGES)} ON TABLE {table} FROM {quoted_role}"
    )
