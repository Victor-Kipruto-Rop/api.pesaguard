"""Least-privilege authorization regression tests (deny by default)."""

import sys
from pathlib import Path

HERE = Path(__file__).resolve()
TREE_ROOT = HERE.parents[1]  # pesaguard_backend_pipeline/
REPO_ROOT = HERE.parents[2]  # repo root
# Prefer the working-tree files over any installed/top-level copies.
for candidate in (str(TREE_ROOT), str(REPO_ROOT)):
    if candidate in sys.path:
        sys.path.remove(candidate)
    sys.path.insert(0, candidate)

import pytest
from flask import Flask

from authorization_policy import (
    ENDPOINT_EXEMPTIONS,
    ENDPOINT_PERMISSIONS,
    ROUTE_AUDIT_RESOLVED_CONFLICTS,
    ROUTE_AUDIT_UNMAPPED_WITH_RUNTIME_PERMISSION,
    is_forbidden_customer_scope,
    is_internal_scope,
    required_permission_for,
    safe_public_error,
    validate_customer_scopes,
    validate_route_audit_records,
)
import authorization_policy as tree_policy


def test_registry_rejects_wildcards_and_internal_scopes():
    for scope in ["*", "manage:*", "internal:key-sync", "internal:core-api",
                  "admin:users", "database:read", "system:admin",
                  "service:publish", "unknown:permission"]:
        if scope == "unknown:permission":
            assert not is_forbidden_customer_scope(scope)
        else:
            assert is_forbidden_customer_scope(scope), scope
        with pytest.raises(ValueError):
            validate_customer_scopes([scope])


def test_internal_scopes_never_customer_visible():
    assert is_internal_scope("internal:key-sync")
    assert is_internal_scope("service:publish")
    assert not is_internal_scope("read:analytics")


def test_customer_scopes_must_be_known_and_sorted():
    assert validate_customer_scopes(["read:discrepancies", "read:analytics"]) == [
        "read:analytics", "read:discrepancies"]
    with pytest.raises(ValueError):
        validate_customer_scopes([])
    with pytest.raises(ValueError):
        validate_customer_scopes(["read:analytics", "nope:missing"])


def test_safe_errors_never_leak_internal_reasons():
    assert safe_public_error("tenant_mismatch") == "access_denied"
    assert safe_public_error("missing_scope") == "insufficient_scope"
    assert safe_public_error("credential_revoked") == "authentication_required"
    assert safe_public_error("something_new") == "access_denied"


def test_every_mapped_endpoint_requires_known_permission():
    # ENDPOINT_PERMISSIONS and CORE_PERMISSIONS come from the same tree
    # module object (bulk:operations exists in the working tree).
    assert len(ENDPOINT_PERMISSIONS) >= 20
    assert "bulk:operations" in tree_policy.CORE_PERMISSIONS
    for endpoint, permission in ENDPOINT_PERMISSIONS.items():
        assert permission in tree_policy.CORE_PERMISSIONS, endpoint


def test_unmapped_endpoint_denies():
    assert required_permission_for("GET", "/nope/missing") is None


def test_import_read_routes_require_transaction_read_permission():
    for path in ("/api/v1/imports", "/api/v1/imports/options", "/api/v1/imports/summary"):
        assert required_permission_for("GET", path) == "read:transactions"
    assert required_permission_for("POST", "/api/v1/imports") == "write:imports"
    assert required_permission_for("POST", "/api/v1/imports/<import_id>/retry") == "write:imports"


def test_normalize_machine_scopes_rejects_privileged():
    from auth_rbac import AuthRBAC
    assert AuthRBAC.normalize_machine_scopes(["read:analytics"]) == ["read:analytics"]
    # Security-critical violations still raise (fail closed at issuance).
    for bad in (["*"], ["manage:*"], ["internal:key-sync"], ["admin:x"],
                ["manage:all_tenants"], ["manage:security"], ["audit:read"],
                ["events:read"], ["fraud:write"], ["service:publish"],
                ["write:imports"]):
        with pytest.raises(ValueError):
            AuthRBAC.normalize_machine_scopes(bad)
    assert AuthRBAC.normalize_machine_scopes(["usage:read"]) == ["read:usage"]
    assert AuthRBAC.normalize_machine_scopes(["transactions:read"]) == ["read:transactions"]
    with pytest.raises(ValueError):
        AuthRBAC.normalize_machine_scopes(["transactions:read", "audit:read"])


def test_role_grants_are_subset_of_registry():
    """Every permission a role can grant must exist in the registry."""
    from auth_rbac import AuthRBAC
    missing = {
        permission
        for grants in AuthRBAC.ROLE_PERMISSIONS.values()
        for permission in grants
        if permission not in tree_policy.CORE_PERMISSIONS
    }
    assert missing == set(), f"role grants missing from registry: {sorted(missing)}"


def test_only_four_canonical_roles_exist_and_analysis_roles_are_read_only():
    from auth_rbac import AuthRBAC

    assert set(AuthRBAC.ROLE_PERMISSIONS) == {"super-admin", "owner", "analyst", "auditor"}
    assert AuthRBAC.normalize_role_name("admin") == "owner"
    assert AuthRBAC.normalize_role_name("finance") == "analyst"
    assert AuthRBAC.normalize_role_name("read-only") == "auditor"
    assert AuthRBAC.normalize_role_name("platform-admin") == "super-admin"
    analyst_permissions = set(AuthRBAC.ROLE_PERMISSIONS["analyst"])
    auditor_permissions = set(AuthRBAC.ROLE_PERMISSIONS["auditor"])
    for permissions in (analyst_permissions, auditor_permissions):
        assert "read:transactions" in permissions
        assert "read:analytics" in permissions
        assert not any(permission.startswith(("manage:", "delete:")) for permission in permissions)
    assert analyst_permissions <= {
        "read:discrepancies", "read:transactions", "read:analytics", "read:settings",
        "read:providers", "read:usage", "read:metrics", "read:reports", "read:revenue",
        "read:communications", "read:team_directory", "generate:reports", "execute:reconciliation",
        "review:discrepancies", "write:investigation_notes",
    }
    assert "generate:reports" in auditor_permissions
    assert "read:organization_documents" not in analyst_permissions
    assert "read:organization_documents" in auditor_permissions
    assert not any(permission.startswith(("write:", "execute:", "review:", "resolve:"))
                   for permission in auditor_permissions)
    assert "manage:all_tenants" in AuthRBAC.ROLE_PERMISSIONS["super-admin"]
    assert "manage:all_tenants" not in AuthRBAC.ROLE_PERMISSIONS["owner"]


def test_owner_is_the_canonical_tenant_administrator_role():
    from auth_rbac import AuthRBAC

    assert AuthRBAC._get_permissions_for_roles(["owner"]) == AuthRBAC._get_permissions_for_roles(["admin"])
    owner_permissions = set(AuthRBAC._get_permissions_for_roles(["organization-admin"]))
    assert "write:imports" in owner_permissions
    assert "write:transactions" not in owner_permissions
    assert "write:imports" not in AuthRBAC._get_permissions_for_roles(["analyst"])
    assert "write:imports" not in AuthRBAC._get_permissions_for_roles(["auditor"])


def test_organization_scoped_roles_do_not_receive_tenant_wide_provider_access():
    from auth_rbac import AuthRBAC

    analyst_permissions = set(AuthRBAC._get_permissions_for_roles(["analyst"]))
    assert "read:providers" in analyst_permissions
    assert "manage:providers" not in analyst_permissions
    assert "resolve:discrepancies" not in analyst_permissions


def test_discrepancy_replay_permission_is_limited_to_operator_roles():
    from auth_rbac import AuthRBAC

    permitted_roles = {"owner", "super-admin"}
    for role in permitted_roles:
        assert "resolve:discrepancies" in AuthRBAC._get_permissions_for_roles([role])

    for role in ("analyst", "auditor"):
        assert "resolve:discrepancies" not in AuthRBAC._get_permissions_for_roles([role])


@pytest.mark.parametrize(
    ("legacy_role", "canonical_role"),
    [
        ("Accountant", "analyst"),
        ("Viewer", "auditor"),
        ("Workspace Admin", "owner"),
        ("Workspace Owner", "owner"),
    ],
)
def test_legacy_role_names_normalize_before_permission_assignment(legacy_role, canonical_role):
    from auth_rbac import AuthRBAC

    assert AuthRBAC.normalize_role_name(legacy_role) == canonical_role
    assert AuthRBAC._normalize_roles_for_token([legacy_role]) == [canonical_role]


@pytest.mark.parametrize(
    ("legacy_role", "canonical_role"),
    [
        ("finance_officer", "analyst"),
        ("finance-manager", "analyst"),
        ("compliance-officer", "auditor"),
        ("risk-investigator", "analyst"),
        ("security-admin", "owner"),
    ],
)
def test_api_role_aliases_normalize_consistently(legacy_role, canonical_role):
    from auth_rbac import AuthRBAC

    assert AuthRBAC.normalize_role_name(legacy_role) == canonical_role
    assert AuthRBAC.has_permission_for_roles([legacy_role], "read:discrepancies") == (
        "read:discrepancies" in AuthRBAC.ROLE_PERMISSIONS[canonical_role]
    )


def test_tenant_admin_does_not_inherit_platform_admin_authority():
    from auth_rbac import AuthRBAC

    tenant_admin = type("Principal", (), {"roles": ["owner"]})()
    platform_admin = type("Principal", (), {"roles": ["super-admin"]})()

    assert AuthRBAC.has_role(tenant_admin, "owner")
    assert not AuthRBAC.has_role(tenant_admin, "super-admin")
    assert not AuthRBAC.has_permission_for_roles(tenant_admin.roles, "manage:all_tenants")
    assert AuthRBAC.has_role(platform_admin, "super-admin")
    assert AuthRBAC.has_permission_for_roles(platform_admin.roles, "manage:all_tenants")


def test_machine_denied_scopes_never_issue():
    from auth_rbac import AuthRBAC
    for scope in ["manage:all_tenants", "manage:tenant_isolation"]:
        with pytest.raises(ValueError):
            AuthRBAC.normalize_machine_scopes([scope])
        with pytest.raises(ValueError):
            validate_customer_scopes([scope])


def _read_route_audit():
    data = (REPO_ROOT / "routes_audit.txt").read_bytes()
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = data.decode("utf-16")
    return text.splitlines()


def test_route_inventory_has_explicit_permissions_or_exemptions():
    counts = validate_route_audit_records(_read_route_audit())

    assert counts == {
        "routes": len(ENDPOINT_PERMISSIONS) + len(ENDPOINT_EXEMPTIONS),
        "mapped": len(ENDPOINT_PERMISSIONS),
        "exempt": len(ENDPOINT_EXEMPTIONS),
    }
    assert not (set(ENDPOINT_PERMISSIONS) & set(ENDPOINT_EXEMPTIONS))
    assert all(
        required_permission_for(*endpoint.split(" ", 1)) is None
        for endpoint in ENDPOINT_EXEMPTIONS
    )


def test_bare_authenticated_routes_enforce_mapped_permissions_and_deny_unknown_routes(monkeypatch):
    import auth_rbac
    from auth_rbac import require_auth

    principal = type(
        "Principal",
        (),
        {
            "user_id": "policy-test-user",
            "tenant_id": "policy-test-tenant",
            "principal_type": "dev_user",
            "permissions": [],
            "roles": [],
            "email_verified": True,
            "onboarding_completed": True,
        },
    )()
    monkeypatch.setattr(auth_rbac.AuthRBAC, "verify_token", classmethod(lambda _cls, _token: principal))
    monkeypatch.setattr(
        auth_rbac.AuthRBAC,
        "check_permission",
        classmethod(lambda _cls, user, permission: permission in user.permissions),
    )
    monkeypatch.setattr(auth_rbac, "dev_auth_bypass_active_for_request", lambda: False)

    app = Flask(__name__)
    app.config.update(TESTING=True)

    @app.get("/api/v1/search")
    @require_auth()
    def search():
        return {"ok": True}

    @app.get("/__unclassified")
    @require_auth()
    def unclassified():
        return {"ok": True}

    client = app.test_client()
    headers = {"Authorization": "Bearer policy-test-token"}
    denied = client.get("/api/v1/search", headers=headers)
    assert denied.status_code == 403
    assert denied.get_json()["error"] == "insufficient_scope"

    principal.permissions = ["read:workspace_search"]
    allowed = client.get("/api/v1/search", headers=headers)
    assert allowed.status_code == 200

    unknown = client.get("/__unclassified", headers=headers)
    assert unknown.status_code == 503
    assert unknown.get_json()["error"] == "authorization_policy_unavailable"


def test_workspace_search_permission_is_limited_to_existing_read_access(monkeypatch):
    from auth_rbac import AuthRBAC

    monkeypatch.setattr(
        AuthRBAC,
        "_assigned_role_permissions",
        classmethod(lambda _cls, _user, resource_id=None: set()),
    )
    principal = type(
        "Principal",
        (),
        {
            "principal_type": "user",
            "permissions": ["read:reports"],
        },
    )()
    assert AuthRBAC.check_permission(principal, "read:workspace_search")

    principal.permissions = []
    assert not AuthRBAC.check_permission(principal, "read:workspace_search")


def test_current_membership_role_overrides_stale_token_role_and_revoked_membership():
    import uuid
    from datetime import UTC, datetime

    from app_4_advanced_features import SessionLocal
    from auth_rbac import AuthRBAC
    from models import Organization, OrganizationMembership, UserAccount, UserSession
    from pesaguard.modules.identity.role_bindings import bind_organization_role

    suffix = uuid.uuid4().hex[:12]
    tenant_id = f"authz-{suffix}"
    user_id = f"authz-user-{suffix}"
    organization_id = f"authz-org-{suffix}"
    session_id = f"authz-session-{suffix}"
    with SessionLocal() as session:
        account = UserAccount(
            id=user_id,
            tenant_id=tenant_id,
            username="Authorization test user",
            email=f"{user_id}@example.test",
            roles=["owner"],
            permissions=[],
            attributes={
                "email_verified": True,
                "onboarding_completed": True,
                "organization_id": organization_id,
            },
            status="active",
        )
        session.add_all([
            account,
            Organization(
                id=organization_id,
                tenant_id=tenant_id,
                name="Authorization Test Organization",
                slug=organization_id,
                status="active",
            ),
            OrganizationMembership(
                id=f"authz-membership-{suffix}",
                tenant_id=tenant_id,
                user_id=user_id,
                organization_id=organization_id,
                role="auditor",
                active=True,
            ),
            UserSession(
                id=session_id,
                tenant_id=tenant_id,
                user_id=user_id,
                organization_id=organization_id,
                active=True,
                state="ACTIVE",
                issued_at=datetime.now(UTC),
                last_activity_at=datetime.now(UTC),
                session_metadata={},
            ),
        ])
        bind_organization_role(
            session,
            tenant_id=tenant_id,
            organization_id=organization_id,
            user_id=user_id,
            role_name="owner",
            granted_by="test",
        )
        bind_organization_role(
            session,
            tenant_id=tenant_id,
            organization_id=organization_id,
            user_id=user_id,
            role_name="auditor",
            granted_by="test",
        )
        session.commit()
        token = AuthRBAC.generate_token(
            user_id=user_id,
            username="Authorization test user",
            tenant_id=tenant_id,
            roles=["owner"],
            session_id=session_id,
            organization_id=organization_id,
            database_session=session,
        )

    principal = AuthRBAC.verify_token(token)
    assert principal is not None
    assert principal.roles == ["auditor"]
    assert "read:transactions" in principal.permissions
    assert "manage:users" not in principal.permissions

    with SessionLocal() as session:
        membership = session.query(OrganizationMembership).filter_by(
            tenant_id=tenant_id,
            user_id=user_id,
            organization_id=organization_id,
        ).one()
        membership.active = False
        session.commit()

    principal_without_membership = AuthRBAC.verify_token(token)
    assert principal_without_membership is not None
    assert principal_without_membership.organization_id is None
    assert "manage:users" not in principal_without_membership.permissions


def test_route_inventory_validator_rejects_new_and_inconsistent_routes():
    audit = _read_route_audit()
    with pytest.raises(ValueError, match="unclassified route"):
        validate_route_audit_records(audit + ["GET /new/route -> UNMAPPED"])

    with pytest.raises(ValueError, match="inconsistent classification"):
        validate_route_audit_records(
            audit + ["GET /health -> read:analytics"]
        )


def test_runtime_resource_decorators_resolve_stale_unmapped_audit_rows():
    source = (TREE_ROOT / "app_4_advanced_features.py").read_text(
        encoding="utf-8"
    ).splitlines()
    reconciled = {
        **ROUTE_AUDIT_UNMAPPED_WITH_RUNTIME_PERMISSION,
        **ROUTE_AUDIT_RESOLVED_CONFLICTS,
    }

    for endpoint, permission in reconciled.items():
        method, path = endpoint.split(" ", 1)
        decorator = (
            f'@_idempotent_route("{path}", methods=["{method}"])'
        )
        route_indexes = [
            index for index, line in enumerate(source)
            if line.strip() == decorator
        ]
        assert route_indexes, f"runtime route not found: {endpoint}"
        assert any(
            any(
                f'@require_resource_access("{permission}",' in line
                for line in source[index + 1:index + 7]
            )
            for index in route_indexes
        ), f"runtime scope decorator missing for {endpoint}"
