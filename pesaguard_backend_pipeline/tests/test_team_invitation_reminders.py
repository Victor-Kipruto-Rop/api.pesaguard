from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from pesaguard_backend_pipeline.communications.models import (
    CommunicationNotification,
    CommunicationOutboxEntry,
)
from pesaguard_backend_pipeline.communications.team_invitation_reminders import (
    TEAM_INVITATION_REMINDER_TEMPLATE,
    enqueue_due_team_invitation_reminders,
    team_invitation_reminder_is_current,
)
from pesaguard_backend_pipeline.models import Base, Organization, OrganizationInvitation

NOW = datetime(2026, 12, 16, 12, tzinfo=timezone.utc)


@pytest.fixture
def session(monkeypatch):
    for key in ("PESAGUARD_ENV", "ENVIRONMENT", "FLASK_ENV", "PESAGUARD_LIFECYCLE_APP_ORIGIN", "PESAGUARD_APP_URL", "PESAGUARD_EMAIL_APP_ORIGIN"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "test")
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        yield db
    engine.dispose()


def _seed_invitation(session, key, *, tenant="team-a", organization_status="active", canonical=True, **overrides):
    row = OrganizationInvitation(
        id=f"invitation-{key}",
        tenant_id=tenant,
        organization_id=f"organization-{key}",
        email=f"recipient-{key}@example.test",
        role="finance",
        purpose="TEAM_MEMBER",
        invitation_type="team",
        status="pending",
        provider_status="accepted",
        token_digest=f"secret-digest-{key}",
        invited_by_user_id=f"admin-{key}",
        created_at=NOW - timedelta(days=3),
        expires_at=NOW + timedelta(days=2),
    )
    for attribute, value in overrides.items():
        setattr(row, attribute, value)
    session.add(Organization(
        id=row.organization_id,
        tenant_id=tenant,
        name="<North & Partners>",
        slug=f"north-{key}",
        status=organization_status,
        owner_user_id=f"admin-{key}",
    ))
    session.add(row)
    if canonical and organization_status == "active":
        from workspace_activation_fixtures import seed_application
        seed_application(session, tenant, row.organization_id, f"admin-{key}", status="ACTIVE",
                         provisioning="ACTIVE", approved=True, created_at=NOW - timedelta(days=1))
    session.commit()
    return row


def _one_notification(session):
    return session.query(CommunicationNotification).one()


def test_only_eligible_team_invite_is_durably_queued_once_without_rotation(session, monkeypatch):
    from pesaguard_backend_pipeline.communications import mailer

    def forbidden(**_kwargs):
        pytest.fail("The scheduler must not call any provider")

    monkeypatch.setattr(mailer, "send_transactional_email", forbidden)
    invited = _seed_invitation(session, "eligible")
    previous = (invited.token_digest, invited.expires_at, invited.last_sent_at, invited.resend_count, invited.status)
    _seed_invitation(session, "fresh", created_at=NOW - timedelta(hours=47))
    _seed_invitation(session, "manual-resend", last_sent_at=NOW - timedelta(hours=6))
    _seed_invitation(session, "expired-by-time", expires_at=NOW)
    _seed_invitation(session, "too-late", expires_at=NOW + timedelta(minutes=30))
    _seed_invitation(session, "accepted", status="accepted")
    _seed_invitation(session, "revoked", status="revoked")
    _seed_invitation(session, "expired", status="expired")
    _seed_invitation(session, "provider-failed", provider_status="failed")
    _seed_invitation(session, "provider-unknown", provider_status="unknown")
    _seed_invitation(session, "inactive-org", organization_status="pending_verification")
    _seed_invitation(session, "assisted", purpose="ASSISTED_ONBOARDING_ADMIN", invitation_type="onboarding_admin")

    assert enqueue_due_team_invitation_reminders(session, now=NOW) == 1
    session.commit()
    assert enqueue_due_team_invitation_reminders(session, now=NOW + timedelta(minutes=30)) == 0
    notification = _one_notification(session)
    assert notification.template_id == TEAM_INVITATION_REMINDER_TEMPLATE
    assert notification.tenant_id == invited.tenant_id
    assert notification.correlation_id == invited.id
    assert notification.recipient == invited.email
    assert notification.status == "queued"
    assert session.query(CommunicationOutboxEntry).one().notification_id == notification.id
    assert (invited.token_digest, invited.expires_at, invited.last_sent_at, invited.resend_count, invited.status) == previous
    assert "http://localhost:5173/accept-invite" in notification.message
    assert "original PesaGuard invitation email" in notification.message
    assert "&lt;North &amp; Partners&gt;" in notification.metadata_json["html"]
    assert "token=" not in notification.metadata_json["html"]
    assert invited.token_digest not in str(notification.metadata_json)


def test_batches_are_bounded_ordered_and_not_starved_by_completed_reminders(session):
    early = _seed_invitation(session, "earliest", expires_at=NOW + timedelta(hours=4))
    later = _seed_invitation(session, "later", expires_at=NOW + timedelta(days=1))
    assert enqueue_due_team_invitation_reminders(session, now=NOW, limit=0) == 0
    assert enqueue_due_team_invitation_reminders(session, now=NOW, limit=1) == 1
    session.commit()
    assert _one_notification(session).correlation_id == early.id
    assert enqueue_due_team_invitation_reminders(session, now=NOW, limit=1) == 1
    session.commit()
    assert {r.correlation_id for r in session.query(CommunicationNotification)} == {early.id, later.id}


def test_caller_can_rollback_before_queue_is_persisted(session):
    _seed_invitation(session, "rollback")
    assert enqueue_due_team_invitation_reminders(session, now=NOW) == 1
    session.rollback()
    assert session.query(CommunicationNotification).count() == 0
    assert session.query(CommunicationOutboxEntry).count() == 0


@pytest.mark.parametrize("change", [
    {"status": "accepted", "accepted_at": NOW},
    {"status": "revoked", "revoked_at": NOW},
    {"status": "expired"},
    {"expires_at": NOW + timedelta(minutes=5)},
    {"provider_status": "failed"},
    {"email": "different@example.test"},
    {"last_sent_at": NOW - timedelta(hours=49)},  # new delivery even beyond the cooldown
    {"organization_status": "rejected"},
])
def test_send_time_guard_rejects_stale_or_changed_invitation(session, change):
    invitation = _seed_invitation(session, "change")
    assert enqueue_due_team_invitation_reminders(session, now=NOW) == 1
    session.commit()
    notification = _one_notification(session)
    assert team_invitation_reminder_is_current(session, notification, now=NOW)

    if "organization_status" in change:
        organization = session.get(Organization, invitation.organization_id)
        organization.status = change["organization_status"]
    else:
        for attribute, value in change.items():
            setattr(invitation, attribute, value)
    session.commit()

    assert not team_invitation_reminder_is_current(session, notification, now=NOW)


def test_send_time_guard_requires_correct_invitation_tenant_and_destination(session):
    _seed_invitation(session, "scope")
    assert enqueue_due_team_invitation_reminders(session, now=NOW) == 1
    notification = _one_notification(session)
    assert team_invitation_reminder_is_current(session, notification, now=NOW)
    previous = notification.tenant_id
    notification.tenant_id = "unrelated-tenant"
    assert not team_invitation_reminder_is_current(session, notification, now=NOW)
    notification.tenant_id = previous
    notification.metadata_json = {**notification.metadata_json, "organization_id": "unrelated-org"}
    assert not team_invitation_reminder_is_current(session, notification, now=NOW)


@pytest.mark.parametrize(("scenario", "expected_status"), [
    ("pending", "accepted"),
    ("accepted", "cancelled"),
    ("revoked", "cancelled"),
    ("expired", "cancelled"),
    ("disabled", "cancelled"),
])
def test_worker_schedules_and_only_dispatches_current_invitation(session, monkeypatch, scenario, expected_status):
    from pesaguard_backend_pipeline.communications import mailer
    from pesaguard_backend_pipeline.communications.worker import process_outbox_once, schedule_reminders_once

    # The public worker entry point uses a live clock. Keep timestamps relative
    # to it while the other unit tests stay fully deterministic.
    monkeypatch.setitem(globals(), "NOW", datetime.now(timezone.utc))
    invitation = _seed_invitation(session, scenario)
    calls = []

    def fake_send(**kwargs):
        calls.append(kwargs)
        return mailer.MailResult(ok=True, message_id="fake-invite-reminder", provider="resend")

    monkeypatch.setattr(mailer, "send_transactional_email", fake_send)
    monkeypatch.setenv("PESAGUARD_LIFECYCLE_REMINDERS_ENABLED", "false")
    schedule_reminders_once(session)
    session.commit()
    assert session.query(CommunicationNotification).count() == 0

    monkeypatch.setenv("PESAGUARD_LIFECYCLE_REMINDERS_ENABLED", "true")
    schedule_reminders_once(session)
    session.commit()
    assert calls == []
    if scenario in {"accepted", "revoked"}:
        invitation.status = scenario
    elif scenario == "expired":
        invitation.expires_at = NOW - timedelta(minutes=1)
    elif scenario == "disabled":
        monkeypatch.setenv("PESAGUARD_LIFECYCLE_REMINDERS_ENABLED", "false")
    session.commit()

    assert process_outbox_once(session, worker_id="test-reminder-worker", publish_events=False) == 1
    assert _one_notification(session).status == expected_status
    assert session.query(CommunicationOutboxEntry).one().status == "completed"
    assert len(calls) == (1 if scenario == "pending" else 0)
    if scenario == "pending":
        assert calls[0]["to"] == invitation.email
        assert "original PesaGuard invitation email" in calls[0]["text"]
    assert process_outbox_once(session, worker_id="test-reminder-worker", publish_events=False) == 0


def test_inactive_canonical_workspace_cannot_queue_or_send_an_invitation_reminder(session):
    from workspace_activation_fixtures import seed_application

    _seed_invitation(session, "raw-active", canonical=False)
    assert enqueue_due_team_invitation_reminders(session, now=NOW) == 0
    invite = _seed_invitation(session, "activated")
    assert enqueue_due_team_invitation_reminders(session, now=NOW) == 1
    note = _one_notification(session)
    assert team_invitation_reminder_is_current(session, note, now=NOW)
    seed_application(session, invite.tenant_id, invite.organization_id, invite.invited_by_user_id,
                     status="SUBMITTED", created_at=NOW + timedelta(seconds=1))
    session.flush()
    assert not team_invitation_reminder_is_current(session, note, now=NOW)


@pytest.mark.parametrize("runtime,app_origin,foreign_origin", [
    ("development", "http://localhost:5173", "https://app.pesaguard.co.ke"),
    ("test", "http://localhost:5173", "https://app.pesaguard.co.ke"),
    ("staging", "https://app.staging.pesaguard.co.ke", "https://app.pesaguard.co.ke"),
    ("production", "https://app.pesaguard.co.ke", "https://app.staging.pesaguard.co.ke"),
])
def test_team_reminder_is_tokenless_and_rejects_cross_environment_send(
    session, monkeypatch, runtime, app_origin, foreign_origin,
):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", runtime)
    invite = _seed_invitation(session, "staging")
    assert enqueue_due_team_invitation_reminders(session, now=NOW) == 1
    note = _one_notification(session)
    expected = app_origin + "/accept-invite"
    assert expected in note.message and f'href="{expected}"' in note.metadata_json["html"]
    assert invite.token_digest not in note.message
    assert "?token=" not in note.metadata_json["html"]
    assert team_invitation_reminder_is_current(session, note, now=NOW)
    monkeypatch.setenv("PESAGUARD_LIFECYCLE_APP_ORIGIN", foreign_origin)
    assert not team_invitation_reminder_is_current(session, note, now=NOW)
    _seed_invitation(session, "staging-second")
    assert enqueue_due_team_invitation_reminders(session, now=NOW) == 0
