"""Grant the application role least-privilege access for communications workers."""

from __future__ import annotations

import os

from alembic import op
import sqlalchemy as sa


revision = "20261022_communications_worker_runtime_grants"
down_revision = "20261022_password_reset_state_runtime_grants"
branch_labels = None
depends_on = None


_COMMUNICATION_WORKER_PRIVILEGES = {
    "communication_outbox_entries": ("SELECT", "UPDATE"),
    "communication_notifications": ("SELECT", "UPDATE"),
    "communication_attempts": ("INSERT",),
    "communication_incidents": ("SELECT", "INSERT", "UPDATE"),
}


def _application_role(bind: sa.engine.Connection) -> tuple[str, str]:
    role_name = os.getenv("PESAGUARD_APPLICATION_DB_ROLE", "").strip()
    if not role_name:
        raise RuntimeError(
            "PESAGUARD_APPLICATION_DB_ROLE must name the communications runtime role"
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
            "SELECT EXISTS (SELECT 1 FROM pg_roles AS elevated "
            "WHERE (elevated.rolsuper OR elevated.rolbypassrls) "
            "AND pg_has_role(:role_name, elevated.oid, 'MEMBER'))"
        ),
        {"role_name": role_name},
    ).scalar_one()
    if inherits_elevated_role:
        raise RuntimeError(
            "PESAGUARD_APPLICATION_DB_ROLE must not inherit superuser or "
            "BYPASSRLS privileges"
        )

    return role_name, bind.dialect.identifier_preparer.quote(role_name)


def _validate_communications_tables(
    bind: sa.engine.Connection, role_name: str
) -> None:
    inspector = sa.inspect(bind)
    tables = set(inspector.get_table_names(schema="public"))
    missing = set(_COMMUNICATION_WORKER_PRIVILEGES) - tables
    if missing:
        raise RuntimeError(
            "Communications worker grants require tables that are missing: "
            + ", ".join(sorted(missing))
        )

    for table_name in _COMMUNICATION_WORKER_PRIVILEGES:
        columns = {
            column["name"]
            for column in inspector.get_columns(table_name, schema="public")
        }
        if "tenant_id" not in columns:
            raise RuntimeError(
                f"Communications worker grant table must be tenant-scoped: {table_name}"
            )

    unsafe_tables = bind.execute(
        sa.text(
            "SELECT c.relname "
            "FROM pg_class AS c "
            "JOIN pg_namespace AS n ON n.oid = c.relnamespace "
            "JOIN pg_roles AS r ON r.rolname = :role_name "
            "WHERE n.nspname = 'public' "
            "AND c.relname = ANY(:table_names) "
            "AND (c.relowner = r.oid OR NOT c.relrowsecurity OR NOT c.relforcerowsecurity)"
        ),
        {
            "role_name": role_name,
            "table_names": list(_COMMUNICATION_WORKER_PRIVILEGES),
        },
    ).scalars().all()
    if unsafe_tables:
        raise RuntimeError(
            "Communications worker grants require non-owned tables with forced "
            "row-level security: "
            + ", ".join(sorted(unsafe_tables))
        )


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return

    role_name, role = _application_role(bind)
    _validate_communications_tables(bind, role_name)

    preparer = bind.dialect.identifier_preparer
    op.execute("GRANT USAGE ON SCHEMA public TO " + role)
    for table_name, privileges in _COMMUNICATION_WORKER_PRIVILEGES.items():
        table = f"public.{preparer.quote(table_name)}"
        op.execute(
            f"GRANT {', '.join(privileges)} ON TABLE {table} TO {role}"
        )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return

    _, role = _application_role(bind)
    preparer = bind.dialect.identifier_preparer
    for table_name, privileges in _COMMUNICATION_WORKER_PRIVILEGES.items():
        table = f"public.{preparer.quote(table_name)}"
        op.execute(
            f"REVOKE {', '.join(privileges)} ON TABLE {table} FROM {role}"
        )
