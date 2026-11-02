from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import api.dashboard_app as dashboard_api
from auth_rbac import User
from models import Base, Organization, OrganizationMembership, UserAccount
from organization_verification_service import create_case
from tenant_context import current_tenant_id


def test_dashboard_api_denies_pending_organization_members(monkeypatch):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, expire_on_commit=False)
    tenant_id = "tenant-pending-dashboard"
    user_id = "pending-dashboard-owner"

    with session_factory() as session:
        organization = Organization(
            id="org-pending-dashboard",
            tenant_id=tenant_id,
            name="Pending organization",
            slug="pending-organization",
            owner_user_id=user_id,
            settings={"registration_status": "Yes"},
        )
        session.add_all([
            organization,
            UserAccount(
                id=user_id,
                tenant_id=tenant_id,
                username="pending-owner",
                attributes={"onboarding": {"required": False}},
            ),
            OrganizationMembership(
                id="membership-pending-dashboard",
                tenant_id=tenant_id,
                user_id=user_id,
                organization_id=organization.id,
                role="owner",
                active=True,
            ),
        ])
        session.flush()
        create_case(session, organization, user_id)
        session.commit()

    principal = User(
        user_id=user_id,
        username="pending-owner",
        tenant_id=tenant_id,
        roles=["owner"],
        permissions=[],
    )
    monkeypatch.setattr(dashboard_api, "_api_auth_required", lambda: True)
    monkeypatch.setattr(
        dashboard_api.AuthRBAC,
        "verify_token",
        staticmethod(lambda _token: principal),
    )
    monkeypatch.setattr(
        dashboard_api.api_rate_limiter,
        "is_allowed",
        lambda *_args: (True, {}),
    )
    monkeypatch.setattr(
        dashboard_api,
        "_open_session",
        lambda read_only=None: _scoped_session(session_factory, tenant_id),
    )

    try:
        with dashboard_api.app.test_client() as client:
            response = client.get(
                "/api/v1/metrics/merchants",
                headers={"Authorization": "Bearer test-token"},
            )

        assert response.status_code == 403
        assert response.get_json()["error"] == "organization_approval_required"
        assert response.get_json()["verification_status"] == "verification_unavailable"
    finally:
        Base.metadata.drop_all(engine)
        engine.dispose()


def _scoped_session(session_factory, expected_tenant_id):
    assert current_tenant_id() == expected_tenant_id
    return session_factory()
