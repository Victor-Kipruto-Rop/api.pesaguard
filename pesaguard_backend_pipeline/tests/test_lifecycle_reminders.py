from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from flask import Flask, g
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from pesaguard_backend_pipeline.communications import lifecycle, worker
from pesaguard_backend_pipeline.communications.core.interfaces import ProviderMessage
from pesaguard_backend_pipeline.communications.lifecycle_routes import create_lifecycle_blueprint
from pesaguard_backend_pipeline.communications.models import CommunicationNotification
from pesaguard_backend_pipeline.models import (
    Base, OnboardingInformationRequest, OnboardingSubmission,
    Organization, OrganizationMembership, UserAccount, UserSession,
)

NOW = datetime.now(timezone.utc)


@pytest.fixture
def sessions(monkeypatch):
    monkeypatch.setenv("PESAGUARD_LIFECYCLE_UNSUBSCRIBE_KEY", "test-secret-only-" * 4)
    from sqlalchemy.pool import StaticPool
    engine = create_engine("sqlite://", poolclass=StaticPool)
    Base.metadata.create_all(engine)
    yield sessionmaker(bind=engine)
    engine.dispose()


def seed(db, *, status="active", consent=None, idle=32):
    account = UserAccount(id="user", tenant_id="tenant", username="user", email="user@example.test",
                          attributes={"email_verified": True, "onboarding_current_step": "organization"})
    if consent is not None:
        lifecycle.change_preference(account, True, NOW - timedelta(days=consent))
    org = Organization(id="org", tenant_id="tenant", name="Store", slug="store", owner_user_id=account.id, status=status)
    db.add_all([
        account, org,
        OrganizationMembership(id="member", tenant_id="tenant", organization_id=org.id, user_id=account.id, role="owner"),
        UserSession(id="session", tenant_id="tenant", user_id=account.id, last_activity_at=NOW - timedelta(days=idle)),
    ])
    if status == "active":
        from workspace_activation_fixtures import seed_application
        seed_application(db, org.tenant_id, org.id, account.id, status="ACTIVE", provisioning="ACTIVE",
                         approved=True, created_at=NOW - timedelta(days=1))
    db.commit()
    return account, org


def notifications(db):
    return db.query(CommunicationNotification).all()


@pytest.mark.parametrize(("idle", "expected"), [(29, None), (31, "inactive_30"), (49, None),
                                                (62, "inactive_60"), (76, None)])
def test_inactivity_windows_respect_optin_and_cap(sessions, idle, expected):
    with sessions() as db:
        account, _ = seed(db, consent=90, idle=idle)
        assert lifecycle.enqueue_due_lifecycle_reminders(db, now=NOW)[0] == int(expected is not None)
        db.commit()
        assert lifecycle.enqueue_due_lifecycle_reminders(db, now=NOW)[0] == 0
        if expected:
            note, = notifications(db)
            assert note.template_id == f"lifecycle.{expected}"
            assert "Unsubscribe" in note.message
            assert lifecycle.lifecycle_reminder_is_current(db, note, now=NOW)
            assert account.status == "active" and db.get(UserSession, "session").active


def test_unconsented_users_never_get_marketing_and_getting_started_requires_active_membership(sessions):
    with sessions() as db:
        account, org = seed(db)
        assert lifecycle.enqueue_due_lifecycle_reminders(db, now=NOW)[0] == 0
        lifecycle.change_preference(account, True, NOW - timedelta(days=8))
        db.get(UserSession, "session").last_activity_at = NOW
        db.get(OrganizationMembership, "member").active = False
        db.commit()
        assert lifecycle.enqueue_due_lifecycle_reminders(db, now=NOW)[0] == 0
        db.get(OrganizationMembership, "member").active = True
        db.commit()
        assert lifecycle.enqueue_due_lifecycle_reminders(db, now=NOW)[0] == 1
        assert notifications(db)[0].template_id == "lifecycle.getting_started"


@pytest.mark.parametrize("stop", ["new_activity", "unsubscribe", "changed_email", "workspace_suspended"])
def test_worker_rechecks_marketing_before_provider_dispatch(sessions, monkeypatch, stop):
    monkeypatch.setenv("PESAGUARD_LIFECYCLE_REMINDERS_ENABLED", "true")
    calls = []

    class Provider:
        def send(self, req):
            calls.append(req)
            return ProviderMessage(provider="fake", provider_message_id="test", status="accepted")

    with sessions() as db:
        account, org = seed(db, consent=90, idle=32)
        worker.schedule_reminders_once(db)
        db.commit()
        assert len(notifications(db)) == 1
        if stop == "new_activity":
            db.get(UserSession, "session").last_activity_at = NOW
        if stop == "unsubscribe":
            lifecycle.change_preference(account, False, NOW)
        if stop == "changed_email":
            account.email = "new@example.test"
        if stop == "workspace_suspended":
            org.status = "suspended"
        db.commit()
        assert worker.process_outbox_once(db, provider_factory=Provider, publish_events=False) == 1
        assert notifications(db)[0].status == "cancelled"
        assert calls == []


def test_draft_is_transactional_and_submission_cancels_queued_reminder(sessions):
    with sessions() as db:
        _, org = seed(db, status="draft")
        org.settings = {"onboarding_state": {"last_saved_at": (NOW - timedelta(days=4)).isoformat()}}
        db.commit()
        assert lifecycle.enqueue_due_lifecycle_reminders(db, now=NOW)[0] == 1
        note, = notifications(db)
        assert note.template_id == "lifecycle.draft_resume"
        assert "Unsubscribe" not in note.message
        assert lifecycle.lifecycle_reminder_is_current(db, note, now=NOW)
        db.add(OnboardingSubmission(id="app", tenant_id="tenant", organization_id="org", requested_by_user_id="user",
            application_reference="PG-1", application_status="SUBMITTED", activation_workflow_id="job", idempotency_key="unique"))
        db.flush()
        assert not lifecycle.lifecycle_reminder_is_current(db, note, now=NOW)


def test_action_reminder_only_for_outstanding_applicant_requests(sessions):
    with sessions() as db:
        seed(db, status="pending")
        db.add(OnboardingSubmission(id="app", tenant_id="tenant", organization_id="org", requested_by_user_id="user",
            application_reference="PG-1", application_status="ACTION_REQUIRED", activation_workflow_id="job", idempotency_key="unique"))
        db.flush()
        correction = OnboardingInformationRequest(
            id="correction", tenant_id="tenant", organization_id="org", submission_id="app", decision_id="decision",
            section="documents", responsible_party="representative", requested_by_user_id="staff", encrypted_request="secret",
            requested_at=NOW - timedelta(days=4), status="open",
        )
        db.add(correction)
        db.flush()
        assert lifecycle.enqueue_due_lifecycle_reminders(db, now=NOW)[0] == 0
        correction.responsible_party = "applicant"
        db.flush()
        assert lifecycle.enqueue_due_lifecycle_reminders(db, now=NOW)[0] == 1
        note, = notifications(db)
        assert note.template_id == "lifecycle.application_action"
        assert "secret" not in note.message
        assert "https://app.pesaguard.co.ke/onboarding/status" in note.message
        correction.status = "responded"
        db.flush()
        assert not lifecycle.lifecycle_reminder_is_current(db, note, now=NOW)


def test_consent_api_and_one_click_unsubscribe_are_separate_from_login(sessions):
    with sessions() as db:
        seed(db)
    app = Flask(__name__)

    def require_auth():
        def decorate(fn):
            def wrapped():
                g.user = SimpleNamespace(principal_type="user", session_id="session", user_id="user", tenant_id="tenant")
                return fn()
            return wrapped
        return decorate

    app.register_blueprint(create_lifecycle_blueprint(sessions, require_auth))
    client = app.test_client()
    prefs = "/auth/email/preferences"
    assert client.get(prefs).json == {"marketing_email": False}
    assert client.patch(prefs, json={"marketing_email": "yes"}).status_code == 400
    assert client.patch(prefs, json={"marketing_email": True}).json == {"marketing_email": True}
    with sessions() as db:
        token = lifecycle.unsubscribe_token(db.get(UserAccount, "user"))
    link = f"{lifecycle.UNSUBSCRIBE_PATH}?account=user&token={token}"
    assert client.get(link).status_code == 200
    assert client.get(prefs).json == {"marketing_email": True}
    assert client.post(link, data={"List-Unsubscribe": "One-Click"}).status_code == 200
    assert client.get(prefs).json == {"marketing_email": False}
    assert client.patch(prefs, json={"marketing_email": True}).json == {"marketing_email": True}
    assert client.post(link, data={"List-Unsubscribe": "One-Click"}).status_code == 200
    assert client.get(prefs).json == {"marketing_email": True}


def test_superseded_action_stops_queued_reminder(sessions):
    from workspace_activation_fixtures import seed_application

    with sessions() as db:
        account, org = seed(db, status="pending")
        app = seed_application(db, org.tenant_id, org.id, account.id,
                               status="ACTION_REQUIRED", created_at=NOW - timedelta(days=5))
        db.add(OnboardingInformationRequest(
            id="correction", tenant_id=org.tenant_id, organization_id=org.id,
            submission_id=app.id, decision_id="old-decision", section="documents",
            responsible_party="applicant", requested_by_user_id="staff",
            encrypted_request="not shared", requested_at=NOW - timedelta(days=4), status="open",
        ))
        db.commit()
        assert lifecycle.enqueue_due_lifecycle_reminders(db, now=NOW)[0] == 1
        note, = notifications(db)
        assert lifecycle.lifecycle_reminder_is_current(db, note, now=NOW)
        seed_application(db, org.tenant_id, org.id, account.id, status="SUBMITTED", created_at=NOW)
        db.flush()
        assert not lifecycle.lifecycle_reminder_is_current(db, note, now=NOW)


def test_marketing_needs_confirmed_activation_and_only_the_dedicated_key(sessions, monkeypatch):
    from workspace_activation_fixtures import seed_application

    with sessions() as db:
        user, org = seed(db, consent=90, idle=32)
        monkeypatch.delenv("PESAGUARD_LIFECYCLE_UNSUBSCRIBE_KEY")
        assert lifecycle.unsubscribe_token(user) == ""
        assert lifecycle.enqueue_due_lifecycle_reminders(db, now=NOW)[0] == 0
        monkeypatch.delenv("JWT_SECRET_KEY", raising=False)
        monkeypatch.setenv("PESAGUARD_LIFECYCLE_UNSUBSCRIBE_KEY", "dedicated-test-key-" * 4)
        assert lifecycle.unsubscribe_token(user)
        assert lifecycle.enqueue_due_lifecycle_reminders(db, now=NOW)[0] == 1
        note, = notifications(db)
        assert "https://app.pesaguard.co.ke/dashboard" in note.message
        assert 'data-pesaguard-email-shell="1"' in note.metadata_json["html"]
        assert "https://api.pesaguard.co.ke/auth/email/marketing/unsubscribe?" in note.message
        seed_application(db, org.tenant_id, org.id, user.id, status="SUBMITTED",
                         created_at=NOW + timedelta(seconds=1))
        db.flush()
        assert not lifecycle.lifecycle_reminder_is_current(db, note, now=NOW)


def test_scoped_worker_boot_and_settings_need_no_api_jwt():
    import os
    import subprocess
    import sys

    from infra.service_env import service_values

    settings = {
        "JWT_SECRET_KEY": "api-test-key-not-for-worker",
        "PESAGUARD_LIFECYCLE_REMINDERS_ENABLED": "false",
        "PESAGUARD_LIFECYCLE_UNSUBSCRIBE_KEY": "dedicated-fixture-key-" * 4,
        "PESAGUARD_LIFECYCLE_API_ORIGIN": "https://api.staging.pesaguard.co.ke",
        "PESAGUARD_LIFECYCLE_APP_ORIGIN": "https://app.staging.pesaguard.co.ke",
    }
    scoped = service_values("communications_worker", settings)
    assert "JWT_SECRET_KEY" not in scoped
    assert scoped == {k: v for k, v in settings.items() if k != "JWT_SECRET_KEY"}
    assert service_values("dashboard_api", settings)["PESAGUARD_LIFECYCLE_UNSUBSCRIBE_KEY"] == scoped[
        "PESAGUARD_LIFECYCLE_UNSUBSCRIBE_KEY"
    ]
    for service in ("migrate", "webhook_receiver", "reconciliation_job", "workflow_scheduler", "rq_worker"):
        assert "PESAGUARD_LIFECYCLE_UNSUBSCRIBE_KEY" not in service_values(service, settings)

    env = {key: value for key, value in os.environ.items() if key not in {"JWT_SECRET_KEY", "JWT_KEYS_JSON"}}
    env.update(scoped, PESAGUARD_COMMUNICATIONS_WORKER_ONLY="1", PYTHON_DOTENV_DISABLED="1",
               DATABASE_URL="sqlite://")
    script = """
import sys
from pesaguard_backend_pipeline.communications.worker import (
    _session_factory, process_outbox_once, schedule_reminders_once,
)
from pesaguard_backend_pipeline.models import Base
with _session_factory() as session:
    Base.metadata.create_all(session.get_bind())
    assert schedule_reminders_once(session) == ""
    assert process_outbox_once(session, publish_events=False) == 0
assert "pesaguard_backend_pipeline.auth_rbac" not in sys.modules
"""
    result = subprocess.run([sys.executable, "-c", script], env=env, capture_output=True, text=True, timeout=20)
    assert result.returncode == 0, result.stderr
