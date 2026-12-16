"""Database-backed organization role bindings for invitation access."""

from __future__ import annotations

import uuid

from pesaguard.modules.identity.auth_rbac import AuthRBAC


def bind_organization_role(
    session,
    *,
    tenant_id: str,
    organization_id: str,
    user_id: str,
    role_name: str,
    granted_by: str,
) -> None:
    """Bind a canonical built-in role to an accepted organization membership."""
    from pesaguard_backend_pipeline.models import (
        IAMPermission,
        IAMRole,
        IAMRoleBinding,
        IAMRolePermission,
    )

    role_name = AuthRBAC.normalize_role_name(role_name)
    if role_name is None or role_name == "super-admin":
        raise ValueError("Unsupported organization role")

    role = session.query(IAMRole).filter_by(
        tenant_id=tenant_id,
        name=f"builtin:{role_name}",
    ).with_for_update().first()
    if role is None:
        role = IAMRole(
            id=f"role_{uuid.uuid4().hex[:20]}",
            tenant_id=tenant_id,
            name=f"builtin:{role_name}",
            description=f"PesaGuard managed {role_name} organization role",
            managed=True,
        )
        session.add(role)
        session.flush()

    for permission_name in AuthRBAC.ROLE_PERMISSIONS[role_name]:
        permission = session.query(IAMPermission).filter_by(name=permission_name).first()
        if permission is None:
            resource, action = permission_name.split(":", 1)
            permission = IAMPermission(
                id=f"perm_{uuid.uuid4().hex[:20]}",
                name=permission_name,
                resource=resource,
                action=action,
            )
            session.add(permission)
            session.flush()
        role_permission = session.query(IAMRolePermission).filter_by(
            role_id=role.id,
            permission_id=permission.id,
        ).first()
        if role_permission is None:
            session.add(IAMRolePermission(
                id=f"roleperm_{uuid.uuid4().hex[:20]}",
                role_id=role.id,
                permission_id=permission.id,
            ))

    bindings = session.query(IAMRoleBinding).filter_by(
        tenant_id=tenant_id,
        subject_type="user",
        subject_id=user_id,
        scope_type="organization",
        scope_id=organization_id,
    ).with_for_update().all()
    binding = next((item for item in bindings if item.role_id == role.id), None)
    for existing in bindings:
        if existing.role_id != role.id and existing.status == "active":
            existing.status = "revoked"
    if binding is None:
        session.add(IAMRoleBinding(
            id=f"binding_{uuid.uuid4().hex[:20]}",
            tenant_id=tenant_id,
            subject_type="user",
            subject_id=user_id,
            role_id=role.id,
            scope_type="organization",
            scope_id=organization_id,
            granted_by=granted_by,
        ))
    elif binding.status != "active":
        binding.status = "active"
