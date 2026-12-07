"""Compatibility exports for the canonical API RBAC registry.

The former independent registry included a ``super_admin`` wildcard role that
did not match the API's tenant/platform role boundary. All callers now resolve
roles through ``AuthRBAC`` and ``super-admin`` is the sole cross-tenant role.
"""

from dashboard.api.models.roles import (  # noqa: F401
    ALL_PERMISSIONS,
    PERM_MANAGE_CONNECTORS,
    PERM_MANAGE_SETTINGS,
    PERM_MANAGE_WEBHOOKS,
    PERM_RESOLVE_DISCREPANCIES,
    PERM_VIEW_AUDIT_LOG,
    PERM_VIEW_DISCREPANCIES,
    PERM_VIEW_SETTINGS,
    ROLES,
    RoleDefinition,
    enforce_permission,
    has_permission,
    is_valid_role,
)
