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
    monkeypatch.setenv("JWT_SECRET_KEY", "test-secret-only-" * 4)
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
