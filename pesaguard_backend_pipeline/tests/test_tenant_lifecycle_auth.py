"""Production authentication must honor tenant and platform lifecycle state."""

import hashlib

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import auth_rbac
from models import ApiKeyRecord, Base, PlatformIdentity, ServiceIdentity, TenantRecord, UserAccount


@pytest.fixture
def registry_session(monkeypatch):
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    auth_rbac._RevocationBase.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    monkeypatch.setattr(auth_rbac, "_RevocationSession", factory)
    monkeypatch.setattr(auth_rbac, "_ensure_revocation_store_ready", lambda: None)
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    monkeypatch.delenv("PESAGUARD_ENV", raising=False)
    monkeypatch.delenv("ENVIRONMENT", raising=False)
    monkeypatch.delenv("FLASK_ENV", raising=False)
    try:
        yield factory
    finally:
        engine.dispose()


@pytest.mark.parametrize(
    ("tenant_status", "platform_status", "expected"),
    [
        ("active", "active", True),
        ("suspended", "active", False),
        ("provisioning", "active", False),
        ("active", "suspended", False),
        ("active", "decommissioned", False),
    ],
)
def test_production_auth_requires_active_tenant_and_platform(
    registry_session, tenant_status, platform_status, expected
):
    with registry_session() as session:
        session.add(PlatformIdentity(
            id="platform-a",
            name="PesaGuard",
            slug="pesaguard",
            status=platform_status,
        ))
        session.add(TenantRecord(
            tenant_id="tenant-a",
            platform_id="platform-a",
            name="Tenant A",
            slug="tenant-a",
            status=tenant_status,
        ))
        session.add(UserAccount(
            id="user-a",
            username="user-a",
            tenant_id="tenant-a",
            roles=["admin"],
            permissions=[],
            status="active",
            authorization_version=3,
        ))
        session.commit()

    assert auth_rbac._account_is_active_and_current("user-a", "tenant-a", 3) is expected


def test_production_auth_fails_closed_when_tenant_registry_entry_is_missing(registry_session):
    with registry_session() as session:
        session.add(PlatformIdentity(
            id="platform-a",
            name="PesaGuard",
            slug="pesaguard",
            status="active",
        ))
        session.add(UserAccount(
            id="user-a",
            username="user-a",
            tenant_id="tenant-a",
            roles=["admin"],
            permissions=[],
            status="active",
            authorization_version=1,
        ))
        session.commit()

    assert auth_rbac._account_is_active_and_current("user-a", "tenant-a", 1) is False


def test_production_auth_still_checks_account_authorization_version(registry_session):
    with registry_session() as session:
        session.add(PlatformIdentity(
            id="platform-a",
            name="PesaGuard",
            slug="pesaguard",
            status="active",
        ))
        session.add(TenantRecord(
            tenant_id="tenant-a",
            platform_id="platform-a",
            name="Tenant A",
            slug="tenant-a",
            status="active",
        ))
        session.add(UserAccount(
            id="user-a",
            username="user-a",
            tenant_id="tenant-a",
            roles=["admin"],
            permissions=[],
            status="active",
            authorization_version=4,
        ))
        session.commit()

    assert auth_rbac._account_is_active_and_current("user-a", "tenant-a", 3) is False


@pytest.mark.parametrize(
    ("tenant_status", "platform_status", "expected"),
    [("active", "active", True), ("suspended", "active", False), ("active", "suspended", False)],
)
def test_production_machine_principal_requires_active_tenant_and_platform(
    registry_session, tenant_status, platform_status, expected
):
    with registry_session() as session:
        session.add(PlatformIdentity(
            id="platform-machine",
            name="Machine Platform",
            slug="machine-platform",
            status=platform_status,
        ))
        session.add(TenantRecord(
            tenant_id="tenant-machine",
            platform_id="platform-machine",
            name="Machine Tenant",
            slug="machine-tenant",
            status=tenant_status,
        ))
        session.add(ServiceIdentity(
            id="service-machine",
            tenant_id="tenant-machine",
            name="machine-worker",
            status="active",
            scopes=["transactions:read"],
            authorization_version=5,
        ))
        session.commit()

    principal = auth_rbac.AuthRBAC._verify_machine_principal(
        "service",
        "service-machine",
        "tenant-machine",
        5,
        ["transactions:read"],
    )
    assert (principal is not None) is expected


@pytest.mark.parametrize(
    ("tenant_status", "platform_status", "expected"),
    [("active", "active", True), ("suspended", "active", False), ("active", "suspended", False)],
)
def test_production_api_key_requires_active_tenant_and_platform(
    registry_session, tenant_status, platform_status, expected
):
    key = "pk_lifecycle-test-secret"
    with registry_session() as session:
        session.add(PlatformIdentity(
            id="platform-api-key",
            name="API Key Platform",
            slug="api-key-platform",
            status=platform_status,
        ))
        session.add(TenantRecord(
            tenant_id="tenant-api-key",
            platform_id="platform-api-key",
            name="API Key Tenant",
            slug="api-key-tenant",
            status=tenant_status,
        ))
        session.add(ApiKeyRecord(
            id="api-key-record",
            tenant_id="tenant-api-key",
            key_hash=hashlib.sha256(key.encode("utf-8")).hexdigest(),
            key_prefix="pk_lifecycle",
            scopes=["transactions:read"],
            active=True,
        ))
        session.commit()

    principal = auth_rbac.AuthRBAC.verify_api_key(key)
    assert (principal is not None) is expected
