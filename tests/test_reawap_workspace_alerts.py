from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from pesaguard_backend_pipeline.communications import whatsapp_alerts as wa
from pesaguard_backend_pipeline.models import Organization, OrganizationMembership, UserAccount, UserIdentity
from pesaguard.modules.notifications.models import (
    CommunicationDeliveryReport, CommunicationNotification, CommunicationOutboxEntry,
    CommunicationWebhookEvent,
)
from infra.service_env import service_values


@pytest.fixture
def pilot(monkeypatch):
    for key, value in {
        "ENABLED": "1", "PILOT_TENANT_ID": "tenant-a", "PILOT_ORGANIZATION_ID": "org-a",
        "NUMBER_ID": "fixture-sender",
    }.items():
        monkeypatch.setenv(f"PESAGUARD_REAWAP_{key}", value)
    with Session(create_engine("sqlite+pysqlite:///:memory:")) as db:
        for table in (
            Organization, UserAccount, UserIdentity, OrganizationMembership,
            CommunicationNotification, CommunicationOutboxEntry, CommunicationWebhookEvent, CommunicationDeliveryReport,
        ):
            table.__table__.create(db.connection())
        account = UserAccount(id="user-a", tenant_id="tenant-a", username="alex", email="alex@example.test",
                              status="active", password_hash="fixture", attributes={"email_verified": True})
        identity = UserIdentity(user_id="user-a", tenant_id="tenant-a", external_id="user-a", status="ACTIVE",
                                phone_verified=True, phone_verified_at=datetime.now(UTC), phone="+254700123456")
        membership = OrganizationMembership(id="member-a", tenant_id="tenant-a", organization_id="org-a",
                                            user_id="user-a", role="analyst", active=True)
        db.add_all([Organization(id="org-a", tenant_id="tenant-a", name="Fixture", slug="fixture", status="active"),
                    account, identity, membership])
        db.flush()
        yield db, account, identity, membership


def configure(db, account, enabled=True):
    events = wa.DEFAULT_EVENTS.copy()
    events["daily_digest"] = True
    return wa.preference_state(db, account, "org-a", update=(enabled, events))


def queue(db, event_id="critical-1", kind="urgent_reconciliation", organization="org-a"):
    return wa.queue_alert(db, tenant_id="tenant-a", organization_id=organization,
                          user_id="user-a", event_id=event_id, kind=kind)


def receipt(db, status, event_id, message_id="provider-message-a", recipient="+254700123456"):
    wa.process_verified_event(db, SimpleNamespace(
        event_id=event_id, number_id="fixture-sender", kind=f"message.{status}", message_id=message_id,
        status=status, recipient=recipient, opt_out=status == "received",
    ), payload_hash="fixture-hash")


def test_preference_requires_current_verified_phone_and_scope(pilot, monkeypatch):
    db, account, identity, _ = pilot
    assert wa.preference_state(db, account, "org-a")["whatsapp_opt_in"] is False
    with pytest.raises(PermissionError):
        wa.preference_state(db, account, "wrong-org", update=(True, wa.DEFAULT_EVENTS))
    identity.phone_verified = False
    with pytest.raises(PermissionError):
        configure(db, account)
    identity.phone_verified = True
    assert configure(db, account)["whatsapp_opt_in"] is True
    assert wa.preference_state(db, account, "org-a")["phone_verified"] is True
    identity.phone_verified_at += timedelta(seconds=1)
    assert not wa.preference_state(db, account, "org-a")["whatsapp_opt_in"]
    assert queue(db) is None
    configure(db, account)
    monkeypatch.setenv("PESAGUARD_REAWAP_NUMBER_ID", "replacement-sender")
    assert not wa.preference_state(db, account, "org-a")["whatsapp_opt_in"]
    assert queue(db) is None


def test_outbox_safe_copy_scoping_and_dedup(pilot):
    db, account, _, membership = pilot
    assert queue(db) is None
    configure(db, account)
    assert queue(db, organization="other") is None
    assert queue(db, kind="routine_payment") is None
    row = queue(db)
    assert row is not None and row.status == "queued"
    assert row.provider_outcome == "not_submitted"
    assert row.id == queue(db).id
    assert row.recipient.startswith("wa-user:")
    assert "+254700123456" not in row.recipient
    assert "+254700123456" not in row.message
    assert "critical-1" not in row.message
    assert db.query(CommunicationOutboxEntry).count() == 1
    membership.role = "auditor"
    assert queue(db, event_id="later") is None


def test_receipts_out_of_order_before_acceptance_no_false_delivery(pilot, monkeypatch):
    db, account, _, _ = pilot
    configure(db, account)
    row = queue(db)
    assert row is not None
    fallbacks = []
    monkeypatch.setattr(wa, "enqueue_email_fallback", lambda *args: fallbacks.append(args))
    receipt(db, "delivered", "first", recipient="+254700000000")
    receipt(db, "delivered", "delivered")
    assert row.status == "queued"
    assert db.query(CommunicationWebhookEvent).count() == 2
    row.status = "accepted"
    row.provider_outcome = "accepted"
    row.provider_message_id = "provider-message-a"
    db.flush()
    wa.replay_pending_receipts(db)
    assert row.status == "delivered"
    assert row.delivered_at
    receipt(db, "read", "read")
    receipt(db, "sent", "late-sent")
    receipt(db, "failed", "late-failed")
    receipt(db, "read", "read")
    assert row.status == "opened"
    assert row.provider_outcome == "delivered"
    assert db.query(CommunicationDeliveryReport).count() == 4
    assert not fallbacks
    for audit in db.query(CommunicationWebhookEvent):
        assert "+254700123456" not in repr(audit.payload)
    for report in db.query(CommunicationDeliveryReport):
        assert "recipient_hash" not in report.raw_payload


def test_stop_persists_while_paused_and_prevents_queued_send(pilot, monkeypatch):
    db, account, _, _ = pilot
    configure(db, account)
    assert queue(db) is not None
    monkeypatch.setenv("PESAGUARD_REAWAP_ENABLED", "0")
    receipt(db, "received", "stop")
    assert wa.preference_state(db, account, "org-a")["whatsapp_opt_in"] is False
    monkeypatch.setenv("PESAGUARD_REAWAP_ENABLED", "1")
    assert queue(db, event_id="future") is None


def test_signed_terminal_failure_falls_back_once(pilot, monkeypatch):
    db, account, _, _ = pilot
    configure(db, account)
    row = queue(db)
    row.status = "sent"
    row.provider_outcome = "accepted"
    row.provider_message_id = "provider-message-a"
    db.flush()
    fallbacks = []
    monkeypatch.setattr(wa, "enqueue_email_fallback", lambda *args: fallbacks.append(args))
    receipt(db, "failed", "failure")
    receipt(db, "failed", "failure-copy")
    assert row.status == "failed"
    assert len(fallbacks) == 1


def test_credentials_are_scoped():
    env = {"PESAGUARD_REAWAP_API_KEY": "fixture-key", "PESAGUARD_REAWAP_WEBHOOK_SECRET": "fixture-secret",
           "PESAGUARD_REAWAP_ENABLED": "1"}
    assert "PESAGUARD_REAWAP_API_KEY" not in service_values("dashboard_api", env)
    assert "PESAGUARD_REAWAP_WEBHOOK_SECRET" in service_values("dashboard_api", env)
    assert "PESAGUARD_REAWAP_API_KEY" in service_values("communications_worker", env)
    assert "PESAGUARD_REAWAP_WEBHOOK_SECRET" not in service_values("communications_worker", env)
    assert service_values("reconciliation_job", env) == {"PESAGUARD_REAWAP_ENABLED": "1"}
