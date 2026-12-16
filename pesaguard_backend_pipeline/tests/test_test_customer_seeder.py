from __future__ import annotations

import importlib
import secrets

import pytest
from auth_rbac import configure_revocation_store
from operations.seed_test_customer import (
    seed_test_customer,
    validate_local_target,
    verify_customer_access,
)


def test_seeder_refuses_production_and_non_sqlite_targets(monkeypatch, tmp_path):
    database_url = f"sqlite:///{tmp_path / 'customer.sqlite3'}"
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    with pytest.raises(ValueError, match="production"):
        validate_local_target(database_url, "test")

    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "test")
    monkeypatch.delenv("DATABASE_URL", raising=False)
    with pytest.raises(ValueError, match="Only isolated SQLite"):
        validate_local_target("postgresql://localhost/pesaguard", "test")


def test_seeded_customer_logs_in_and_reaches_dashboard(monkeypatch, tmp_path):
    from app_4_advanced_features import app as auth_app
    import app_4_advanced_features as auth_module

    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "test")
    monkeypatch.setenv("PESAGUARD_ENV", "test")
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("FLASK_ENV", "test")
    monkeypatch.setenv("NODE_ENV", "test")
    monkeypatch.setenv("JWT_SECRET_KEY", secrets.token_urlsafe(48))
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'customer.sqlite3'}")
    monkeypatch.setenv("PESAGUARD_API_AUTH_REQUIRED", "1")

    import app_2

    dashboard_module = importlib.reload(app_2)
    dashboard_module.Base.metadata.create_all(dashboard_module.engine)
    from action_audit import Base as AuditBase
    from auth_rbac import _RevocationBase

    AuditBase.metadata.create_all(dashboard_module.primary_engine)
    _RevocationBase.metadata.create_all(dashboard_module.primary_engine)
    dashboard_module.app.config.update(TESTING=True)

    monkeypatch.setitem(auth_app.config, "TESTING", True)
    monkeypatch.setattr(auth_module, "SessionLocal", dashboard_module.SessionLocal)
    configure_revocation_store(
        dashboard_module.primary_engine,
        dashboard_module.SessionLocal,
    )
    monkeypatch.setattr(auth_module, "_send_login_detected_alert", lambda *_args: None)
    monkeypatch.setattr(auth_module, "_queue_suspicious_sign_in_alert", lambda *_args: None)

    first = seed_test_customer(dashboard_module.SessionLocal)
    refreshed = seed_test_customer(
        dashboard_module.SessionLocal,
        email=first.email,
    )
    assert refreshed.user_id == first.user_id
    with pytest.raises(ValueError, match="role must be auditor or owner"):
        seed_test_customer(dashboard_module.SessionLocal, role="super-admin")
    owner = seed_test_customer(dashboard_module.SessionLocal, role="owner")

    with dashboard_module.SessionLocal() as session:
        from models import (
            OnboardingApplicationDecision,
            OnboardingSubmission,
            Organization,
            OrganizationApproval,
            OrganizationMembership,
            PasswordCredential,
            UserAccount,
            UserIdentity,
            UserSession,
        )

        assert session.query(UserAccount).filter_by(id=first.user_id).count() == 1
        owner_account = session.query(UserAccount).filter_by(id=owner.user_id).one()
        owner_membership = session.query(OrganizationMembership).filter_by(user_id=owner.user_id).one()
        owner_organization = session.query(Organization).filter_by(id=owner.organization_id).one()
        assert owner_account.roles == ["owner"]
        assert owner_membership.role == "owner"
        assert owner_organization.owner_user_id == owner.user_id
        assert session.query(UserIdentity).filter_by(user_id=first.user_id).one().phone_verified is True
        assert session.query(Organization).filter_by(id=first.organization_id).count() == 1
        assert session.query(OrganizationMembership).filter_by(user_id=first.user_id).count() == 1
        suffix = first.user_id.removeprefix("test-customer-")
        assert session.query(OrganizationApproval).filter_by(id=f"test-approval-{suffix}").count() == 1
        assert session.query(OnboardingSubmission).filter_by(organization_id=first.organization_id).count() == 1
        assert session.query(OnboardingApplicationDecision).filter_by(organization_id=first.organization_id).count() == 1
        assert session.query(PasswordCredential).filter_by(
            user_id=first.user_id,
            status="ACTIVE",
        ).count() == 1

    result = verify_customer_access(
        refreshed,
        session_factory=dashboard_module.SessionLocal,
        database_engine=dashboard_module.primary_engine,
    )
    assert result["login"] == "passed"
    assert result["access_token_validation"] == "passed"
    assert result["active_session"] == "validated_then_revoked"
    assert result["onboarding_destination"] == "dashboard"
    assert result["dashboard_overview"] == "passed"
    assert result["dashboard_setup_status"] == "passed"
    owner_result = verify_customer_access(
        owner,
        session_factory=dashboard_module.SessionLocal,
        database_engine=dashboard_module.primary_engine,
    )
    assert owner_result["login"] == "passed"
    assert owner_result["role"] == "owner"
    assert owner_result["access_token_validation"] == "passed"
    assert owner_result["onboarding_destination"] == "dashboard"
    assert owner_result["dashboard_overview"] == "passed"
    assert owner_result["dashboard_setup_status"] == "passed"
    with dashboard_module.SessionLocal() as session:
        assert session.query(UserSession).filter_by(
            user_id=first.user_id,
            active=True,
        ).count() == 0
        assert session.query(UserSession).filter_by(
            user_id=owner.user_id,
            active=True,
        ).count() == 0
    assert auth_app.config["TESTING"] is True
