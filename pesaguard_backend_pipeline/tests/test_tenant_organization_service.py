from __future__ import annotations

import importlib

import pytest
from flask import Flask
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from pesaguard.modules.audit.action_audit import ActionAuditEntry, AuditOutboxEntry
from models import Base, OrganizationApproval, OrganizationMembership, UserAccount
from tenant_organization_service import TenantOrganizationService


def test_legacy_organization_imports_use_domain_modules():
    legacy_service = importlib.import_module("tenant_organization_service")
    canonical_service = importlib.import_module(
        "pesaguard.modules.organizations.application.service"
    )
    assert legacy_service.TenantOrganizationService is (
        canonical_service.TenantOrganizationService
    )
    legacy_routes = importlib.import_module("tenant_org_routes")
    canonical_routes = importlib.import_module(
        "pesaguard.modules.organizations.presentation.routes"
    )
    assert legacy_routes is canonical_routes


def test_organization_routes_use_the_host_session_factory():
    routes = importlib.import_module(
        "pesaguard.modules.organizations.presentation.routes"
    )
    app = Flask(__name__)

    def session_factory():
        return object()

    routes.configure_organization_session_factory(app, session_factory)

    with app.app_context():
        assert routes._resolve_session_factory() is session_factory


def test_organization_routes_require_a_configured_host_session_factory():
    routes = importlib.import_module(
        "pesaguard.modules.organizations.presentation.routes"
    )
    app = Flask(__name__)

    with app.app_context(), pytest.raises(RuntimeError, match="not configured"):
        routes._resolve_session_factory()

    with pytest.raises(RuntimeError, match="application context"):
        routes._resolve_session_factory()


def _build_service():
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    return TenantOrganizationService(session_factory=sessionmaker(bind=engine, expire_on_commit=False))


def test_organization_service_supports_tenant_scoped_orgs_and_teams():
    service = _build_service()
    with service._session() as session:
        session.add(UserAccount(
            id="user-1",
            username="user-1",
            tenant_id="tenant-a",
            roles=["owner"],
            permissions=[],
            status="active",
            attributes={"email_verified": True, "onboarding_completed": True},
        ))
        session.add(UserAccount(
            id="user-2",
            username="user-2",
            tenant_id="tenant-a",
            roles=["operator"],
            permissions=[],
            status="active",
        ))
        session.commit()

    org = service.create_organization(
        name="Acme Finance",
        tenant_id="tenant-a",
        owner_user_id="user-1",
        settings={"region": "eu-west-1"},
    )
    team = service.create_team(org["id"], "Finance", tenant_id="tenant-a")
    department = service.create_department(org["id"], "Treasury", team_id=team["id"], tenant_id="tenant-a")

    membership = service.add_user_to_organization(
        user_id="user-2",
        tenant_id="tenant-a",
        organization_id=org["id"],
        team_id=team["id"],
        department_id=department["id"],
        role="analyst",
    )

    assert org["tenant_id"] == "tenant-a"
    assert org["status"] == "draft"
    assert team["tenant_id"] == "tenant-a"
    assert department["tenant_id"] == "tenant-a"
    assert membership["tenant_id"] == "tenant-a"
    assert membership["role"] == "analyst"
    with service._session() as session:
        owner_membership = session.query(OrganizationMembership).filter_by(
            tenant_id="tenant-a",
            organization_id=org["id"],
            user_id="user-1",
            role="owner",
            active=True,
        ).one()
        approval = session.query(OrganizationApproval).filter_by(
            tenant_id="tenant-a",
            organization_id=org["id"],
            request_type="create",
            status="pending",
        ).one()
        assert owner_membership is not None
        assert approval.requested_by == "user-1"
        audit_entries = session.query(ActionAuditEntry).filter_by(
            tenant_id="tenant-a",
        ).all()
        audited_actions = {entry.action for entry in audit_entries}
        assert {
            "organization.created",
            "organization.membership.created",
            "organization.approval.requested",
            "organization.team.created",
            "organization.department.created",
        } <= audited_actions
        assert all(entry.event_hash and entry.tenant_sequence for entry in audit_entries)
        assert session.query(AuditOutboxEntry).filter_by(tenant_id="tenant-a").count() == len(audit_entries)
    assert service.get_organization_by_slug("tenant-a", "acme-finance") is not None
    assert service.get_organization_by_slug("tenant-b", "acme-finance") is None


def test_organization_service_tracks_configuration_limits_and_usage():
    service = _build_service()
    with service._session() as session:
        session.add(UserAccount(
            id="northwind-owner",
            username="northwind-owner",
            tenant_id="tenant-a",
            roles=["owner"],
            permissions=[],
            status="active",
            attributes={"email_verified": True, "onboarding_completed": True},
        ))
        session.commit()
    org = service.create_organization(
        "Northwind",
        tenant_id="tenant-a",
        owner_user_id="northwind-owner",
    )

    service.upsert_tenant_configuration("tenant-a", {"data_residency": "eu", "feature_flags": {"alerting": True}})
    service.set_limit("tenant-a", org["id"], "api_requests", 3, "monthly")

    assert service.record_usage("tenant-a", org["id"], "api_requests", 1)["current_usage"] == 1
    assert service.check_limit("tenant-a", org["id"], "api_requests", 2) is True

    service.record_usage("tenant-a", org["id"], "api_requests", 2)
    assert service.check_limit("tenant-a", org["id"], "api_requests", 1) is False

    summary = service.get_usage_summary("tenant-a", org["id"])
    assert summary["usage"]["api_requests"]["current_usage"] == 3
    assert summary["config"]["data_residency"] == "eu"


def test_organization_owner_must_belong_to_the_same_tenant():
    service = _build_service()
    with service._session() as session:
        session.add(UserAccount(
            id="user-b",
            username="user-b",
            tenant_id="tenant-b",
            roles=["owner"],
            permissions=[],
            status="active",
        ))
        session.commit()

    try:
        service.create_organization(
            "Cross Tenant Owner",
            tenant_id="tenant-a",
            owner_user_id="user-b",
        )
    except ValueError as error:
        assert str(error) == "Organization owner not found for tenant"
    else:
        raise AssertionError("cross-tenant organization owner was accepted")


def test_organization_creation_rolls_back_when_audit_persistence_fails(monkeypatch):
    service = _build_service()
    with service._session() as session:
        session.add(UserAccount(
            id="audit-failure-owner",
            username="audit-failure-owner",
            tenant_id="tenant-a",
            roles=["owner"],
            permissions=[],
            status="active",
            attributes={"email_verified": True, "onboarding_completed": True},
        ))
        session.commit()

    def fail_audit(*args, **kwargs):
        raise RuntimeError("audit persistence unavailable")

    monkeypatch.setattr(
        "pesaguard.modules.organizations.application.service.persist_audit_event",
        fail_audit,
    )
    with pytest.raises(RuntimeError, match="audit persistence unavailable"):
        service.create_organization(
            "Audit Failure Organization",
            tenant_id="tenant-a",
            owner_user_id="audit-failure-owner",
        )

    with service._session() as session:
        from models import Organization

        assert session.query(Organization).filter_by(
            tenant_id="tenant-a",
            name="Audit Failure Organization",
        ).count() == 0
        assert session.query(OrganizationMembership).filter_by(
            tenant_id="tenant-a",
            user_id="audit-failure-owner",
        ).count() == 0


def test_organization_service_rejects_duplicate_tenant_registration():
    service = _build_service()
    with service._session() as session:
        session.add(UserAccount(
            id="duplicate-owner",
            username="duplicate-owner",
            tenant_id="tenant-a",
            roles=["owner"],
            permissions=[],
            status="active",
            attributes={"email_verified": True, "onboarding_completed": True},
        ))
        session.commit()

    service.create_organization(
        "Duplicate Finance",
        tenant_id="tenant-a",
        owner_user_id="duplicate-owner",
    )
    with pytest.raises(ValueError, match="already exists"):
        service.create_organization(
            "Duplicate Finance",
            tenant_id="tenant-a",
            owner_user_id="duplicate-owner",
        )
