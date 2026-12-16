"""Canonicalize account, membership, invitation and API-key roles.

The accepted application roles are Owner, Super Admin, Analyst, and Auditor.
Legacy role values are mapped to the least-privilege canonical equivalent;
unknown values become Auditor. Account authorization versions are bumped so
previous role claims cannot remain active after this data migration.
"""

from alembic import op
import sqlalchemy as sa
import json


revision = "20261260_canonical_four_roles"
down_revision = "20261259_google_invitation_signup"
branch_labels = None
depends_on = None


ROLE_ALIASES = {
    "owner": "owner",
    "admin": "owner",
    "administrator": "owner",
    "security-admin": "owner",
    "organization-admin": "owner",
    "org-admin": "owner",
    "workspace-admin": "owner",
    "workspace-owner": "owner",
    "super-admin": "super-admin",
    "superadmin": "super-admin",
    "platform-admin": "super-admin",
    "analyst": "analyst",
    "accountant": "analyst",
    "finance": "analyst",
    "finance-officer": "analyst",
    "finance-manager": "analyst",
    "organization-manager": "analyst",
    "org-manager": "analyst",
    "department-admin": "analyst",
    "operator": "analyst",
    "operations": "analyst",
    "risk-investigator": "analyst",
    "auditor": "auditor",
    "compliance-officer": "auditor",
    "readonly": "auditor",
    "read-only": "auditor",
    "viewer": "auditor",
    "customer-user": "auditor",
    "member": "auditor",
}


def _canonical(value):
    if not isinstance(value, str):
        return "auditor"
    normalized = value.strip().lower().replace("_", "-").replace(" ", "-").replace("/", "-")
    return ROLE_ALIASES.get(normalized, "auditor")


def _update_roles(table_name, column_name, mapper):
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if not inspector.has_table(table_name):
        return
    table = sa.Table(table_name, sa.MetaData(), autoload_with=bind)
    columns = table.c.keys()
    if column_name not in columns:
        return
    id_column = "id" if "id" in columns else None
    if id_column is None:
        return
    for row in bind.execute(sa.select(table.c[id_column], table.c[column_name])).mappings():
        new_value = mapper(row[column_name])
        if new_value != row[column_name]:
            bind.execute(
                table.update().where(table.c[id_column] == row[id_column]).values({column_name: new_value})
            )


def _map_account_roles(value):
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except (TypeError, ValueError):
            value = []
    roles = value if isinstance(value, list) else []
    normalized = list(dict.fromkeys(_canonical(role) for role in roles))
    return normalized or ["auditor"]


def _canonical_invitation(value):
    role = _canonical(value)
    # Platform authority can only be assigned out of band by a platform operator.
    return "auditor" if role == "super-admin" else role


def _canonicalize_iam_roles(bind) -> None:
    inspector = sa.inspect(bind)
    if not inspector.has_table("iam_roles"):
        return
    roles = sa.Table("iam_roles", sa.MetaData(), autoload_with=bind)
    for row in bind.execute(sa.select(roles.c.id, roles.c.tenant_id, roles.c.name, roles.c.managed, roles.c.status)).mappings():
        name = row["name"] if isinstance(row["name"], str) else ""
        canonical = _canonical(name.removeprefix("builtin:")) if name.startswith("builtin:") else None
        canonical_builtin = f"builtin:{canonical}" if row["managed"] and canonical in {"owner", "analyst", "auditor"} else None
        target_exists = canonical_builtin is not None and bind.execute(
            sa.select(roles.c.id).where(
                roles.c.tenant_id == row["tenant_id"],
                roles.c.name == canonical_builtin,
                roles.c.id != row["id"],
            ).limit(1)
        ).first()
        if canonical_builtin is not None and not target_exists:
            bind.execute(roles.update().where(roles.c.id == row["id"]).values(
                name=canonical_builtin,
                managed=True,
                status=row["status"],
            ))
            continue

        # Custom, duplicate, and platform-wide IAM roles are retired. The
        # canonical role registry is the only permission source after upgrade.
        retired_name = f"retired:{str(row['id'])[:110]}"
        bind.execute(roles.update().where(roles.c.id == row["id"]).values(
            name=retired_name[:128],
            managed=False,
            status="disabled",
        ))


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if inspector.has_table("organization_invitations"):
        with op.batch_alter_table("organization_invitations") as batch_op:
            batch_op.drop_constraint("ck_org_invitations_role", type_="check")

    _update_roles("organization_memberships", "role", _canonical_invitation)
    _update_roles("api_key_records", "role", _canonical_invitation)

    if inspector.has_table("user_accounts"):
        table = sa.Table("user_accounts", sa.MetaData(), autoload_with=bind)
        for row in bind.execute(sa.select(table.c.id, table.c.roles, table.c.authorization_version)).mappings():
            roles = _map_account_roles(row["roles"])
            bind.execute(
                table.update().where(table.c.id == row["id"]).values(
                    roles=roles,
                    permissions=[],
                    authorization_version=int(row["authorization_version"] or 0) + 1,
                )
            )

    _update_roles("organization_invitations", "role", _canonical_invitation)
    _canonicalize_iam_roles(bind)
    if inspector.has_table("organization_invitations"):
        with op.batch_alter_table("organization_invitations") as batch_op:
            batch_op.create_check_constraint(
                "ck_org_invitations_role",
                "role IN ('owner', 'analyst', 'auditor')",
            )
    for table_name in ("organization_memberships", "api_key_records"):
        if inspector.has_table(table_name):
            with op.batch_alter_table(table_name) as batch_op:
                batch_op.create_check_constraint(
                    f"ck_{table_name}_role",
                    "role IN ('owner', 'analyst', 'auditor')",
                )
                if table_name == "api_key_records":
                    batch_op.alter_column("role", existing_type=sa.String(), server_default="auditor")


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    for table_name in ("organization_memberships", "api_key_records"):
        if inspector.has_table(table_name):
            with op.batch_alter_table(table_name) as batch_op:
                batch_op.drop_constraint(f"ck_{table_name}_role", type_="check")
                if table_name == "api_key_records":
                    batch_op.alter_column("role", existing_type=sa.String(), server_default="read-only")
    if inspector.has_table("organization_invitations"):
        with op.batch_alter_table("organization_invitations") as batch_op:
            batch_op.drop_constraint("ck_org_invitations_role", type_="check")

    def old_role(value):
        return {"owner": "admin", "super-admin": "platform-admin", "analyst": "finance", "auditor": "read-only"}.get(value, "read-only")

    _update_roles("organization_memberships", "role", old_role)
    _update_roles("api_key_records", "role", old_role)
    _update_roles("organization_invitations", "role", lambda role: {
        "owner": "admin", "analyst": "finance", "auditor": "read-only"
    }.get(role, "read-only"))
    if inspector.has_table("user_accounts"):
        table = sa.Table("user_accounts", sa.MetaData(), autoload_with=bind)
        for row in bind.execute(sa.select(table.c.id, table.c.roles, table.c.authorization_version)).mappings():
            roles = row["roles"] if isinstance(row["roles"], list) else []
            restored = list(dict.fromkeys(old_role(role) for role in roles)) or ["read-only"]
            bind.execute(
                table.update().where(table.c.id == row["id"]).values(
                    roles=restored,
                    permissions=[],
                    authorization_version=int(row["authorization_version"] or 0) + 1,
                )
            )
    if inspector.has_table("organization_invitations"):
        with op.batch_alter_table("organization_invitations") as batch_op:
            batch_op.create_check_constraint(
                "ck_org_invitations_role",
                "role IN ('admin', 'finance', 'read-only')",
            )
