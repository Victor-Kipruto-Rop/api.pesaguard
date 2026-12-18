"""Withdrawal route regressions; no real providers or production data."""

from datetime import datetime, timezone
from importlib import import_module
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, call

import pytest
from flask import Flask
from sqlalchemy.exc import SQLAlchemyError

from pesaguard.modules.onboarding import workflow_routes as routes

@pytest.fixture
def withdrawal(monkeypatch):
    # Other suites reload this module; the package attribute can retain the old
    # object while the route imports the current module from sys.modules.
    email_catalog = import_module("communications.email_catalog")
    app = Flask(__name__)
    app.config["TESTING"] = True
    # Exercise the real blueprint route with a trusted synthetic principal. The
    # focused tests below are for result persistence, not the auth decorator.
    app.register_blueprint(routes.bp)
    endpoint = f"{routes.bp.name}.withdraw_self_service_application"
    app.view_functions[endpoint] = routes.withdraw_self_service_application.__wrapped__
    session = Mock()
    session.begin_nested.side_effect = [MagicMock(), MagicMock()]
    models = {}

    def query(model):
        return models.setdefault(model, Mock())

    session.query.side_effect = query
    context_manager = Mock()
    context_manager.__enter__ = Mock(return_value=session)
    context_manager.__exit__ = Mock(return_value=False)
    monkeypatch.setattr(routes, "_session_factory", lambda: lambda: context_manager)
    monkeypatch.setattr(routes, "_principal", lambda: object())
    monkeypatch.setattr(routes, "_tenant_id", lambda _: "tenant-test")
    monkeypatch.setattr(routes, "_user_id", lambda _: "owner-test")
    monkeypatch.setattr(routes, "_now", lambda: datetime(2026, 12, 16, tzinfo=timezone.utc))
    monkeypatch.setattr(routes, "_event", Mock())
    monkeypatch.setattr(routes, "app_url", lambda path: f"https://app.example.test{path}")
    monkeypatch.setattr(
        email_catalog, "catalog_admin_action_url", Mock(return_value="https://admin.example.test/onboarding")
    )
    monkeypatch.setattr(email_catalog, "queue_catalog_email_for_account", Mock(return_value=object()))
    monkeypatch.setattr(email_catalog, "queue_catalog_email_for_platform_admins", Mock(return_value=0))

    original = SimpleNamespace(
        id="submission-test",
        organization_id="organization-test",
        application_reference="PG-ORIGINAL",
        application_status="SUBMITTED",
        activation_workflow_id="workflow-test",
    )
    owner = SimpleNamespace(id="owner-test")
    organization = SimpleNamespace(id="organization-test", owner_user_id=owner.id, name="Test Works")
    query(routes.OnboardingSubmission).filter_by().with_for_update().first.return_value = original
    query(routes.Organization).filter_by().with_for_update().first.return_value = organization
    query(routes.OnboardingReapplication).filter_by().order_by().first.return_value = None
    query(routes.UserAccount).filter_by().one_or_none.return_value = owner
    query(routes.OrganizationApproval).filter_by().with_for_update().one_or_none.return_value = None
    query(routes.OnboardingInformationRequest).filter().with_for_update().all.return_value = []
    query(routes.OnboardingVerificationRequest).filter().with_for_update().all.return_value = []
    query(routes.OnboardingProvisioningJob).filter_by().with_for_update().all.return_value = []
    replacement = SimpleNamespace(id="replacement-test", application_reference="PG-RESTART")
    monkeypatch.setattr(routes, "_create_onboarding_restart_draft", Mock(return_value=replacement))
    return SimpleNamespace(
        post=lambda: app.test_client().post("/auth/onboarding/applications/PG-ORIGINAL/withdraw", json={}),
        query=query,
        session=session,
        original=original,
        replacement=replacement,
        owner=owner,
        email_catalog=email_catalog,
    )


def test_completed_withdrawal_replay_returns_the_same_reference(withdrawal):
    withdrawal.original.application_status = "WITHDRAWN"
    withdrawal.replacement.application_status = "UNDER_REVIEW"
    withdrawal.query(routes.OnboardingReapplication).filter_by().order_by().first.return_value = (
        SimpleNamespace(new_submission_id=withdrawal.replacement.id)
    )
    withdrawal.query(routes.OnboardingSubmission).filter_by().one_or_none.return_value = withdrawal.replacement

    response = withdrawal.post()

    assert response.status_code == 200
    assert response.json == {
        "application_reference": "PG-ORIGINAL",
        "status": "WITHDRAWN",
        "new_application_reference": "PG-RESTART",
    }
    routes._create_onboarding_restart_draft.assert_not_called()
    withdrawal.email_catalog.queue_catalog_email_for_account.assert_not_called()
    withdrawal.email_catalog.queue_catalog_email_for_platform_admins.assert_not_called()
    withdrawal.session.commit.assert_not_called()


def test_withdrawal_does_not_depend_on_admin_email_recipients(withdrawal, caplog):
    response = withdrawal.post()

    assert response.status_code == 200
    assert response.json["new_application_reference"] == "PG-RESTART"
    assert withdrawal.original.application_status == "WITHDRAWN"
    withdrawal.session.commit.assert_called_once_with()
    withdrawal.session.rollback.assert_not_called()
    withdrawal.email_catalog.queue_catalog_email_for_account.assert_called_once()
    _, kwargs = withdrawal.email_catalog.queue_catalog_email_for_account.call_args
    assert kwargs["account"] is withdrawal.owner
    assert kwargs["key"] == "organization_application_withdrawn"
    assert kwargs["action_url"] == "https://app.example.test/onboarding"
    assert kwargs["idempotency_key"] == "application-withdrawn-email:submission-test"
    assert kwargs["details"]["new_application_reference"] == "PG-RESTART"
    assert "no eligible platform admin" in caplog.text


def test_withdrawal_succeeds_if_owner_receipt_is_suppressed(withdrawal, caplog):
    withdrawal.email_catalog.queue_catalog_email_for_account.return_value = None

    response = withdrawal.post()

    assert response.status_code == 200
    assert response.json["status"] == "WITHDRAWN"
    withdrawal.session.commit.assert_called_once_with()
    withdrawal.session.rollback.assert_not_called()
    withdrawal.email_catalog.queue_catalog_email_for_platform_admins.assert_called_once()
    assert "receipt was not queued" in caplog.text


@pytest.mark.parametrize("failing_notice", ["applicant", "admin"])
def test_withdrawal_survives_an_outbox_error(withdrawal, failing_notice, caplog):
    applicant = withdrawal.email_catalog.queue_catalog_email_for_account
    admin = withdrawal.email_catalog.queue_catalog_email_for_platform_admins
    (applicant if failing_notice == "applicant" else admin).side_effect = SQLAlchemyError("outbox failed")

    response = withdrawal.post()

    assert response.status_code == 200
    assert response.json["new_application_reference"] == "PG-RESTART"
    assert withdrawal.original.application_status == "WITHDRAWN"
    routes._event.assert_called_once()
    assert routes._event.call_args.kwargs["event_type"] == "application_withdrawn"
    applicant.assert_called_once()
    admin.assert_called_once()
    assert [method for method in withdrawal.session.method_calls if method in (
        call.flush(), call.begin_nested(), call.commit()
    )] == [call.flush(), call.begin_nested(), call.begin_nested(), call.commit()]
    withdrawal.session.rollback.assert_not_called()
    assert "SQLAlchemyError" in caplog.text


def test_withdrawal_fails_when_core_persistence_cannot_flush(withdrawal):
    withdrawal.session.flush.side_effect = SQLAlchemyError("withdrawal audit write failed")

    response = withdrawal.post()

    assert response.status_code == 503
    assert response.json == {"error": "application_withdrawal_unavailable"}
    withdrawal.session.commit.assert_not_called()
    withdrawal.session.rollback.assert_called_once_with()
    withdrawal.email_catalog.queue_catalog_email_for_account.assert_not_called()
    withdrawal.email_catalog.queue_catalog_email_for_platform_admins.assert_not_called()


def test_withdrawal_keeps_core_and_admin_writes_when_receipt_savepoint_fails(withdrawal):
    from sqlalchemy import create_engine, text
    from sqlalchemy.orm import Session

    engine = create_engine("sqlite://")
    with engine.begin() as connection:
        connection.execute(text("CREATE TABLE writes (kind TEXT PRIMARY KEY)"))
    with Session(engine) as db:
        write = text("INSERT INTO writes VALUES (:kind)")
        withdrawal.session.begin_nested.side_effect = db.begin_nested
        withdrawal.session.commit.side_effect = db.commit
        withdrawal.session.rollback.side_effect = db.rollback

        def create_restart(*args, **kwargs):
            db.execute(write, {"kind": "withdrawal_and_restart"})
            return withdrawal.replacement

        def queue_receipt(*args, **kwargs):
            db.execute(write, {"kind": "applicant_notice"})
            db.execute(write, {"kind": "applicant_notice"})

        routes._create_onboarding_restart_draft.side_effect = create_restart
        withdrawal.email_catalog.queue_catalog_email_for_account.side_effect = queue_receipt
        def queue_admin(*args, **kwargs):
            db.execute(write, {"kind": "admin_notice"})
            return 1

        withdrawal.email_catalog.queue_catalog_email_for_platform_admins.side_effect = queue_admin

        response = withdrawal.post()

        assert response.status_code == 200
        assert db.execute(text("SELECT kind FROM writes ORDER BY kind")).scalars().all() == [
            "admin_notice", "withdrawal_and_restart",
        ]
    engine.dispose()
