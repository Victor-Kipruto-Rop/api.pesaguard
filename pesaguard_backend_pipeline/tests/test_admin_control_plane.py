from __future__ import annotations

import importlib
import sys
import types
from datetime import UTC, datetime, timedelta

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("sqlalchemy")

from fastapi.testclient import TestClient
from fastapi import HTTPException, Response
from flask import Flask
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from pesaguard_backend_pipeline.auth_rbac import AuthRBAC, User, require_auth
from pesaguard_backend_pipeline.models import (
    AuditEvent,
    Base,
    Discrepancy,
    Organization,
    Transaction,
    UserIdentity,
)

MODULE = "pesaguard_backend_pipeline.fastapi_app"
DASHBOARD = "pesaguard_backend_pipeline.api.dashboard_app"


@pytest.fixture()
def control_plane(monkeypatch):
    stub_flask = Flask("stub-dashboard")
    stub = types.ModuleType(DASHBOARD)
    stub.create_app = lambda: stub_flask
    stub._cors_allowed_origins = lambda: {"http://testserver"}
    monkeypatch.setitem(sys.modules, DASHBOARD, stub)
    monkeypatch.delitem(sys.modules, MODULE, raising=False)

    module = importlib.import_module(MODULE)
    yield module
    sys.modules.pop(MODULE, None)


def _principal(
    roles: list[str],
    permissions: list[str] | None = None,
    *,
    mfa_verified: bool = True,
) -> User:
    principal = User(
        user_id="admin-user",
        username="admin",
        tenant_id="admin-tenant",
        roles=roles,
        permissions=permissions or [],
    )
    principal.mfa_verified = mfa_verified
    return principal


def _authorize_as(monkeypatch, control_plane, principal):
    admin_api = importlib.import_module("pesaguard_backend_pipeline.admin_api")
    monkeypatch.setattr(
        admin_api.AuthRBAC,
        "verify_token",
        lambda _token: principal,
    )
    monkeypatch.setattr(
        admin_api.AuthRBAC,
        "check_permission",
        lambda _user, permission: permission == "manage:all_tenants"
        and "manage:all_tenants" in principal.permissions,
    )
    monkeypatch.setattr(
        admin_api.AuthRBAC,
        "has_verified_mfa_session",
        classmethod(lambda _cls, user: bool(getattr(user, "mfa_verified", False))),
    )


def test_legacy_admin_module_is_platform_domain_module():
    legacy = importlib.import_module("pesaguard_backend_pipeline.admin_api")
    platform_admin = importlib.import_module("pesaguard.modules.platform_admin.api")
    assert legacy is platform_admin


def test_admin_routes_reject_missing_and_invalid_sessions(control_plane, monkeypatch):
    client = TestClient(control_plane.app)
    assert client.get("/api/v1/admin/session").status_code == 401

    admin_api = importlib.import_module("pesaguard_backend_pipeline.admin_api")
    monkeypatch.setattr(
        admin_api.AuthRBAC,
        "verify_token",
        lambda _token: None,
    )
    assert client.get(
        "/api/v1/admin/session",
        headers={"Authorization": "Bearer expired"},
    ).status_code == 401


@pytest.mark.parametrize(
    "roles, permissions",
    [
        (["admin"], ["manage:all_tenants"]),
        (["platform-admin"], []),
        (["support"], ["manage:all_tenants"]),
    ],
)
@pytest.mark.parametrize("path", ["session", "overview", "performance", "users", "roles", "mpesa/integrations"])
def test_admin_routes_reject_tenant_or_incomplete_roles(
    control_plane,
    monkeypatch,
    roles,
    permissions,
    path,
):
    _authorize_as(monkeypatch, control_plane, _principal(roles, permissions))
    response = TestClient(control_plane.app).get(
        f"/api/v1/admin/{path}",
        headers={"Authorization": "Bearer valid"},
    )
    assert response.status_code == 403


def test_admin_session_requires_global_platform_permission(control_plane, monkeypatch):
    _authorize_as(
        monkeypatch,
        control_plane,
        _principal(["platform-admin"], ["manage:all_tenants"]),
    )
    response = TestClient(control_plane.app).get(
        "/api/v1/admin/session",
        headers={"Authorization": "Bearer valid"},
    )
    assert response.status_code == 200
    assert response.json() == {
        "id": "admin-user",
        "username": "admin",
        "role": "super-admin",
    }

    admin_api = importlib.import_module("pesaguard_backend_pipeline.admin_api")
    monkeypatch.setattr(
        admin_api,
        "build_health_payload",
        lambda: {
            "status": "degraded",
            "checks": {"database": {"status": "ok", "error": "must not leak"}},
        },
    )
    health = TestClient(control_plane.app).get(
        "/api/v1/admin/services",
        headers={"Authorization": "Bearer valid"},
    )
    assert health.status_code == 200
    assert health.json()["checks"]["database"] == {"status": "ok"}


def test_admin_routes_require_mfa_verified_session(control_plane, monkeypatch):
    _authorize_as(
        monkeypatch,
        control_plane,
        _principal(["super-admin"], ["manage:all_tenants"], mfa_verified=False),
    )
    response = TestClient(control_plane.app).get(
        "/api/v1/admin/session",
        headers={"Authorization": "Bearer valid"},
    )
    assert response.status_code == 403
    assert response.json()["detail"]["error"] == "admin_mfa_required"


def test_mfa_verification_uses_the_live_persisted_user_session(monkeypatch):
    auth_rbac = importlib.import_module("pesaguard.modules.identity.auth_rbac")
    from pesaguard_backend_pipeline.models import UserSession

    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine, tables=[UserSession.__table__])
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    monkeypatch.setattr(auth_rbac, "_RevocationSession", factory)
    monkeypatch.setattr(auth_rbac, "_revocation_store_checked", True)

    with factory() as session:
        session.add_all(
            [
                UserSession(
                    id="verified-admin-session",
                    tenant_id="admin-tenant",
                    user_id="admin-user",
                    state="ACTIVE",
                    active=True,
                    mfa_verified=True,
                ),
                UserSession(
                    id="unverified-admin-session",
                    tenant_id="admin-tenant",
                    user_id="admin-user",
                    state="ACTIVE",
                    active=True,
                    mfa_verified=False,
                ),
                UserSession(
                    id="revoked-admin-session",
                    tenant_id="admin-tenant",
                    user_id="admin-user",
                    state="REVOKED",
                    active=False,
                    mfa_verified=True,
                ),
            ]
        )
        session.commit()

    principal = _principal(["super-admin"], ["manage:all_tenants"])
    principal.session_id = "verified-admin-session"
    assert auth_rbac.AuthRBAC.has_verified_mfa_session(principal) is True
    principal.session_id = "unverified-admin-session"
    assert auth_rbac.AuthRBAC.has_verified_mfa_session(principal) is False
    principal.session_id = "revoked-admin-session"
    assert auth_rbac.AuthRBAC.has_verified_mfa_session(principal) is False
    engine.dispose()


def test_flask_platform_admin_mutations_also_require_verified_mfa(monkeypatch):
    principal = _principal(["super-admin"], ["manage:all_tenants"])
    monkeypatch.setattr(AuthRBAC, "verify_token", lambda _token: principal)
    monkeypatch.setattr(
        AuthRBAC,
        "check_permission",
        lambda _user, permission: permission == "manage:all_tenants",
    )
    mfa_state = {"verified": False}
    monkeypatch.setattr(
        AuthRBAC,
        "has_verified_mfa_session",
        classmethod(lambda _cls, _user: mfa_state["verified"]),
    )
    app = Flask("platform-admin-mfa-test")

    @app.post("/admin/sensitive-change")
    @require_auth("manage:all_tenants")
    def sensitive_change():
        return {"status": "accepted"}, 200

    client = app.test_client()
    headers = {"Authorization": "Bearer platform-admin-session"}
    denied = client.post("/admin/sensitive-change", headers=headers)
    assert denied.status_code == 403
    assert denied.get_json()["error"] == "admin_mfa_required"

    mfa_state["verified"] = True
    accepted = client.post("/admin/sensitive-change", headers=headers)
    assert accepted.status_code == 200


def test_email_studio_preview_is_limited_to_platform_admins(control_plane, monkeypatch):
    client = TestClient(control_plane.app)
    assert client.post(
        "/api/v1/admin/email-studio/preview",
        json={"key": "report_generation_completed"},
    ).status_code == 401

    tenant_principal = _principal(["admin"], ["manage:all_tenants"])
    _authorize_as(monkeypatch, control_plane, tenant_principal)
    denied = client.post(
        "/api/v1/admin/email-studio/preview",
        headers={"Authorization": "Bearer valid"},
        json={"key": "report_generation_completed"},
    )
    assert denied.status_code == 403

    platform_principal = _principal(["platform-admin"], ["manage:all_tenants"])
    _authorize_as(monkeypatch, control_plane, platform_principal)
    preview = client.post(
        "/api/v1/admin/email-studio/preview",
        headers={"Authorization": "Bearer valid"},
        json={"key": "report_generation_completed"},
    )
    assert preview.status_code == 200
    assert "no-store" in preview.headers["cache-control"]
    assert "<!doctype html>" in preview.json()["html"]

    secure = client.post(
        "/api/v1/admin/email-studio/preview",
        headers={"Authorization": "Bearer valid"},
        json={"key": "password_reset"},
    )
    assert secure.status_code == 400


def test_platform_admin_email_test_send_is_audited_atomically(control_plane, monkeypatch):
    admin_api = importlib.import_module("pesaguard.modules.platform_admin.api")
    from pesaguard.modules.audit.action_audit import ActionAuditEntry, AuditOutboxEntry

    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine, expire_on_commit=False)()
    session.add(UserIdentity(
        user_id="admin-user",
        tenant_id="admin-tenant",
        external_id="admin-external",
        email="admin@example.com",
        email_verified=True,
        status="ACTIVE",
    ))
    session.commit()
    monkeypatch.setattr(
        admin_api,
        "queue_catalog_email",
        lambda *_args, **_kwargs: object(),
    )

    with pytest.raises(HTTPException) as invalid_reason:
        admin_api.admin_email_studio_test_send(
            {"key": "report_generation_completed", "reason": "short"},
            _principal(["super-admin"], ["manage:all_tenants"]),
            session,
            Response(),
            idempotency_key="audit-send-invalid",
        )
    assert invalid_reason.value.status_code == 400

    response = Response()
    result = admin_api.admin_email_studio_test_send(
        {
            "key": "report_generation_completed",
            "reason": "Validated delivery template before release.",
        },
        _principal(["super-admin"], ["manage:all_tenants"]),
        session,
        response,
        idempotency_key="audit-send-001",
    )

    assert result["status"] == "queued"
    assert response.headers["Cache-Control"] == "no-store"
    audit = session.query(ActionAuditEntry).filter_by(
        tenant_id="admin-tenant",
        action="platform_admin.email_test_send_queued",
        resource_id="report_generation_completed",
    ).one()
    assert audit.actor_id == "admin-user"
    assert audit.details["reason"] == "Validated delivery template before release."
    assert session.query(AuditOutboxEntry).filter_by(
        audit_id=audit.id,
        tenant_id="admin-tenant",
    ).count() == 1
    session.close()
    engine.dispose()


def test_admin_activity_merges_action_and_business_audit_ledgers(
    control_plane,
    monkeypatch,
):
    _authorize_as(
        monkeypatch,
        control_plane,
        _principal(["super-admin"], ["manage:all_tenants"]),
    )
    admin_api = importlib.import_module("pesaguard.modules.platform_admin.api")
    from pesaguard.modules.audit.action_audit import ActionAuditRecord, persist_audit_event

    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        persist_audit_event(
            session,
            ActionAuditRecord(
                tenant_id="tenant-admin-activity",
                actor="admin-user",
                actor_id="admin-user",
                actor_type="user",
                action="platform_admin.organization_lifecycle_changed",
                category="security",
                resource_type="organization",
                resource_id="org-admin-activity",
                details={"reason": "Validated administrative activity."},
            ),
        )
        session.add(
            AuditEvent(
                id="business-audit-admin-activity",
                tenant_id="tenant-admin-activity",
                event_key="business-audit-admin-activity",
                event_type="onboarding.application_reviewed",
                aggregate_type="application",
                aggregate_id="app-admin-activity",
                actor="admin-user",
                payload_hash="a" * 64,
                created_at=datetime.now(UTC) - timedelta(days=1),
            )
        )
        session.commit()

    def test_session():
        with Session(engine) as session:
            yield session

    control_plane.app.dependency_overrides[admin_api.get_admin_session] = test_session
    client = TestClient(control_plane.app)
    headers = {"Authorization": "Bearer valid"}
    first_page = client.get(
        "/api/v1/admin/activity",
        params={"limit": 1, "offset": 0},
        headers=headers,
    )
    second_page = client.get(
        "/api/v1/admin/activity",
        params={"limit": 1, "offset": 1},
        headers=headers,
    )

    assert first_page.status_code == 200
    assert second_page.status_code == 200
    assert first_page.json()["total"] == 2
    assert first_page.json()["items"][0]["event_type"] == (
        "platform_admin.organization_lifecycle_changed"
    )
    assert first_page.json()["items"][0]["details"]["reason"] == (
        "Validated administrative activity."
    )
    assert second_page.json()["items"][0]["event_type"] == (
        "onboarding.application_reviewed"
    )
    assert second_page.json()["items"][0]["details"] == {}

    control_plane.app.dependency_overrides.clear()
    engine.dispose()


def test_email_template_preview_routes_are_admin_only_safe_and_read_only(
    control_plane,
    monkeypatch,
):
    client = TestClient(control_plane.app)
    catalog_path = "/api/v1/admin/email-templates/catalog"
    assert client.get(catalog_path).status_code == 401

    _authorize_as(
        monkeypatch,
        control_plane,
        _principal(["admin"], ["manage:all_tenants"]),
    )
    denied = client.get(
        catalog_path,
        headers={"Authorization": "Bearer valid"},
    )
    assert denied.status_code == 403

    _authorize_as(
        monkeypatch,
        control_plane,
        _principal(["platform-admin"], ["manage:all_tenants"]),
    )
    email_catalog = importlib.import_module("communications.email_catalog")
    mailer = importlib.import_module("communications.mailer")

    def reject_delivery(*_args, **_kwargs):
        raise AssertionError("Preview requests must never queue or send email.")

    for module in (email_catalog, mailer):
        for name in dir(module):
            if name.startswith(("queue_", "send_", "dispatch_")) and callable(getattr(module, name)):
                monkeypatch.setattr(module, name, reject_delivery)

    headers = {"Authorization": "Bearer valid"}
    catalog_response = client.get(catalog_path, headers=headers)
    assert catalog_response.status_code == 200
    assert "no-store" in catalog_response.headers["cache-control"]
    catalog = catalog_response.json()
    from communications.email_catalog import EMAIL_CATALOG

    assert catalog["total_registered"] == len(EMAIL_CATALOG)
    assert catalog["total_successfully_rendered"] == len(EMAIL_CATALOG)
    assert catalog["total_rendering_errors"] == 0
    assert all(
        template["preview_url"].startswith("/communications/email-templates/preview/")
        for template in catalog["templates"]
    )

    secure_preview_response = client.get(
        "/api/v1/admin/email-templates/password_reset/preview",
        headers=headers,
    )
    assert secure_preview_response.status_code == 200
    assert "no-store" in secure_preview_response.headers["cache-control"]
    secure_preview = secure_preview_response.json()
    assert secure_preview["validation"]["passed"] is True
    assert secure_preview["sample_values"]["recipient_email"] == "victor@example.test"
    assert secure_preview["sample_values"]["action_url"].startswith("https://example.invalid/")
    assert all(link["safe"] for link in secure_preview["links"])

    missing = client.get(
        "/api/v1/admin/email-templates/not-a-template/preview",
        headers=headers,
    )
    assert missing.status_code == 404


def test_admin_registers_are_paginated_and_do_not_return_payment_personal_data(
    control_plane,
    monkeypatch,
):
    _authorize_as(
        monkeypatch,
        control_plane,
        _principal(["platform-admin"], ["manage:all_tenants"]),
    )
    admin_api = importlib.import_module("pesaguard_backend_pipeline.admin_api")
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(
        engine,
        tables=[Organization.__table__, Transaction.__table__, Discrepancy.__table__],
    )
    with Session(engine) as session:
        session.add_all(
            [
                Organization(
                    id="org-a",
                    tenant_id="tenant-a",
                    name="Alpha Finance",
                    slug="alpha-finance",
                ),
                Organization(
                    id="org-b",
                    tenant_id="tenant-b",
                    name="Beta Finance",
                    slug="beta-finance",
                    status="suspended",
                ),
                Transaction(
                    id="txn-a",
                    tenant_id="tenant-a",
                    organization_id="org-a",
                    provider_account_id="provider-a",
                    trans_id="receipt-a",
                    trans_amount="10.25",
                    currency="KES",
                    msisdn="+254700000001",
                    business_short_code="123456",
                    trans_time="2026-12-01T10:00:00",
                    raw_payload={"private": "must not be returned"},
                ),
                Discrepancy(
                    id="receipt-a-duplicate",
                    trans_id="receipt-a",
                    tenant_id="tenant-a",
                    source_type="transaction",
                    source_transaction_id="txn-a",
                    anomaly_type="duplicate",
                ),
            ]
        )
        session.commit()

    def test_session():
        with Session(engine) as session:
            yield session

    control_plane.app.dependency_overrides[admin_api.get_admin_session] = test_session
    client = TestClient(control_plane.app)
    headers = {"Authorization": "Bearer valid"}

    organizations = client.get(
        "/api/v1/admin/organizations",
        params={"search": "Alpha", "limit": 1},
        headers=headers,
    )
    assert organizations.status_code == 200
    assert organizations.json()["total"] == 1
    assert organizations.json()["items"][0]["id"] == "org-a"
    suspended = client.get("/api/v1/admin/organizations?status=suspended", headers=headers)
    assert suspended.status_code == 200
    assert suspended.json()["total"] == 1
    assert suspended.json()["items"][0]["id"] == "org-b"

    transactions = client.get(
        "/api/v1/admin/transactions",
        params={"tenant_id": "tenant-a", "limit": 1},
        headers=headers,
    )
    assert transactions.status_code == 200
    payload = transactions.json()
    assert payload["total"] == 1
    assert payload["items"][0]["amount"] == "10.25"
    assert "msisdn" not in payload["items"][0]
    assert "raw_payload" not in payload["items"][0]
    assert "+254700000001" not in transactions.text

    exceptions = client.get(
        "/api/v1/admin/exceptions",
        params={"search": "receipt-a", "tenant_id": "tenant-a"},
        headers=headers,
    )
    assert exceptions.status_code == 200
    assert exceptions.json()["total"] == 1
    assert exceptions.json()["items"][0]["id"] == "receipt-a-duplicate"

    control_plane.app.dependency_overrides.clear()
    engine.dispose()


def test_pending_organization_filter_groups_only_submitted_workspace_stages(
    control_plane,
    monkeypatch,
):
    _authorize_as(monkeypatch, control_plane, _principal(["super-admin"], ["manage:all_tenants"]))
    admin_api = importlib.import_module("pesaguard_backend_pipeline.admin_api")
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool,
    )
    Base.metadata.create_all(engine, tables=[Organization.__table__])
    states = (
        "pending_verification", "pending_approval", "pending_provisioning", "pending",
        "draft", "active", "suspended", "rejected",
    )
    with Session(engine) as session:
        session.add_all([
            Organization(
                id=f"org-{state}", tenant_id=f"tenant-{state}", name=f"Workspace {state}",
                slug=f"workspace-{state}", status=state,
            )
            for state in states
        ])
        session.commit()

    def test_session():
        with Session(engine) as session:
            yield session

    control_plane.app.dependency_overrides[admin_api.get_admin_session] = test_session
    client = TestClient(control_plane.app)
    headers = {"Authorization": "Bearer valid"}
    try:
        first = client.get("/api/v1/admin/organizations", params={"status": "pending", "limit": 2}, headers=headers)
        second = client.get("/api/v1/admin/organizations", params={"status": "pending", "limit": 2, "offset": 2}, headers=headers)
        assert first.status_code == second.status_code == 200
        first, second = first.json(), second.json()
        assert first["total"] == second["total"] == 4
        assert first["status_filter"] == second["status_filter"] == "pending"
        assert {item["status"] for item in first["items"] + second["items"]} == set(states[:4])
        exact = client.get("/api/v1/admin/organizations", params={"status": "pending_approval"}, headers=headers)
        assert exact.status_code == 200
        assert [item["status"] for item in exact.json()["items"]] == ["pending_approval"]
    finally:
        control_plane.app.dependency_overrides.clear()
        engine.dispose()


def test_user_directory_filters_admin_roles_and_never_exposes_credentials(control_plane, monkeypatch):
    from pesaguard_backend_pipeline.models import UserAccount
    _authorize_as(monkeypatch, control_plane, _principal(["super-admin"], ["manage:all_tenants"]))
    admin_api = importlib.import_module("pesaguard_backend_pipeline.admin_api")
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine, tables=[UserAccount.__table__])
    with Session(engine) as session:
        session.add_all([
            UserAccount(id="owner", tenant_id="tenant-a", username="Owner", email="owner@example.test", roles=["owner"],
                        password_hash="NEVER-EXPOSE", password_salt="NEVER-EXPOSE", attributes={"email_verified": True, "secret": "NEVER-EXPOSE"}),
            UserAccount(id="analyst", tenant_id="tenant-b", username="Analyst", roles=["analyst"]),
            UserAccount(id="legacy", tenant_id="tenant-c", username="Legacy admin", roles=["platform_admin"]),
            UserAccount(id="unknown", tenant_id="tenant-d", username="Unknown", roles=["auditor"]),
        ])
        session.commit()
        # Simulate pre-migration rows without invoking current write-boundary normalization.
        session.execute(UserAccount.__table__.update().where(UserAccount.id == "unknown").values(roles=["invented-role"]))
        session.execute(UserAccount.__table__.update().where(UserAccount.id == "legacy").values(roles=["platform_admin"]))
        session.commit()
    def test_session():
        with Session(engine) as session:
            yield session
    control_plane.app.dependency_overrides[admin_api.get_admin_session] = test_session
    try:
        client = TestClient(control_plane.app)
        headers = {"Authorization": "Bearer valid"}
        users = client.get("/api/v1/admin/users", headers=headers)
        assert users.status_code == 200
        assert users.json()["total"] == 4
        assert "NEVER-EXPOSE" not in users.text
        assert all("password_hash" not in row and "attributes" not in row for row in users.json()["items"])
        assert next(row for row in users.json()["items"] if row["id"] == "unknown")["roles"] == ["auditor"]
        admins = client.get("/api/v1/admin/users?administrators=true&limit=1", headers=headers)
        assert admins.json()["total"] == 2
        assert len(admins.json()["items"]) == 1
        found = client.get("/api/v1/admin/users?search=owner@example.test", headers=headers)
        assert found.json()["total"] == 1
        assert client.get("/api/v1/admin/users?status=unknown", headers=headers).status_code == 422
        roles = client.get("/api/v1/admin/roles", headers=headers).json()["items"]
        assert {row["name"] for row in roles} == {"super-admin", "owner", "analyst", "auditor"}
        assert all("manage:all_tenants" not in row["permissions"] for row in roles if row["scope"] == "tenant")
    finally:
        control_plane.app.dependency_overrides.clear()
        engine.dispose()


@pytest.mark.parametrize("principal", [
    _principal(["owner"], ["manage:all_tenants"]),
    _principal(["super-admin"], []),
    _principal(["super-admin"], ["manage:all_tenants"], mfa_verified=False),
])
def test_mpesa_mutations_require_platform_permission_and_live_mfa(control_plane, monkeypatch, principal):
    _authorize_as(monkeypatch, control_plane, principal)
    response = TestClient(control_plane.app).post(
        "/api/v1/admin/mpesa/integrations/integration-a/c2b",
        headers={"Authorization": "Bearer valid", "Idempotency-Key": "test-action-001"},
        json={"enabled": True, "reason": "Verified C2B service configuration"},
    )
    assert response.status_code == 403
