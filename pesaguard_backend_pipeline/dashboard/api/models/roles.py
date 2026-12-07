"""Compatibility interface backed by the API's canonical RBAC registry."""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Mapping

from pesaguard.modules.identity.auth_rbac import AuthRBAC


# Preserve imports used by older dashboard modules while translating their
# vocabulary to the current API permission names.
PERM_MANAGE_SETTINGS = "manage:settings"
PERM_VIEW_SETTINGS = "read:settings"
PERM_MANAGE_CONNECTORS = "manage:providers"
PERM_VIEW_AUDIT_LOG = "read:audit_logs"
PERM_RESOLVE_DISCREPANCIES = "resolve:discrepancies"
PERM_VIEW_DISCREPANCIES = "read:discrepancies"
PERM_MANAGE_WEBHOOKS = "manage:webhooks"


@dataclass(frozen=True)
class RoleDefinition:
    name: str
    permissions: frozenset[str]


_ROLE_DEFINITIONS = {
    name: RoleDefinition(name, frozenset(permissions))
    for name, permissions in AuthRBAC.ROLE_PERMISSIONS.items()
}
ROLES: Mapping[str, RoleDefinition] = MappingProxyType(_ROLE_DEFINITIONS)
ALL_PERMISSIONS = frozenset(
    permission
    for role in ROLES.values()
    for permission in role.permissions
)

_PERMISSION_ALIASES = {
    "view:settings": PERM_VIEW_SETTINGS,
    "view:discrepancies": PERM_VIEW_DISCREPANCIES,
    "view:connectors": "read:providers",
    "manage:connectors": PERM_MANAGE_CONNECTORS,
    "view:audit_log": PERM_VIEW_AUDIT_LOG,
}


def is_valid_role(role: str | None) -> bool:
    return AuthRBAC.normalize_role_name(role) is not None


def has_permission(role: str | None, permission: str) -> bool:
    normalized_role = AuthRBAC.normalize_role_name(role)
    if normalized_role is None or not isinstance(permission, str):
        return False
    required = _PERMISSION_ALIASES.get(permission.strip().lower(), permission.strip().lower())
    return required in AuthRBAC.ROLE_PERMISSIONS[normalized_role]


def enforce_permission(role: str, permission: str, tenant_id: str = "default") -> None:
    if not has_permission(role, permission):
        normalized_role = AuthRBAC.normalize_role_name(role) or "unknown"
        raise PermissionError(
            f"Access denied for role '{normalized_role}' on tenant '{tenant_id}': "
            f"missing required permission '{permission}'."
        )
