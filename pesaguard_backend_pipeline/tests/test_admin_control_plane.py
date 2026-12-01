from __future__ import annotations

import importlib
import sys
import types

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("sqlalchemy")

from fastapi.testclient import TestClient
from flask import Flask
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from pesaguard_backend_pipeline.auth_rbac import User
from pesaguard_backend_pipeline.models import (
    Base,
    Discrepancy,
    Organization,
    Transaction,
)

MODULE = "pesaguard_backend_pipeline.fastapi_app"
DASHBOARD = "pesaguard_backend_pipeline.api.dashboard_app"


@pytest.fixture()
def control_plane(monkeypatch):
    stub_flask = Flask("stub-dashboard")
    stub = types.ModuleType(DASHBOARD)
    stub.create_app = lambda: stub_flask
    monkeypatch.setitem(sys.modules, DASHBOARD, stub)
    monkeypatch.delitem(sys.modules, MODULE, raising=False)

    module = importlib.import_module(MODULE)
    yield module
    sys.modules.pop(MODULE, None)


def _principal(roles: list[str], permissions: list[str] | None = None) -> User:
    return User(
        user_id="admin-user",
        username="admin",
        tenant_id="admin-tenant",
        roles=roles,
        permissions=permissions or [],
    )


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
    ],
)
def test_admin_routes_reject_tenant_or_incomplete_roles(
    control_plane,
    monkeypatch,
    roles,
    permissions,
):
    _authorize_as(monkeypatch, control_plane, _principal(roles, permissions))
    response = TestClient(control_plane.app).get(
        "/api/v1/admin/session",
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
        "role": "platform-admin",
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
                ),
                Transaction(
                    id="txn-a",
                    tenant_id="tenant-a",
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
