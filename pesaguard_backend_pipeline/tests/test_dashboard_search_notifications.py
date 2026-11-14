from datetime import datetime, timezone
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
from flask import Flask
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from auth_rbac import AuthRBAC
from models import Base, Discrepancy, UserIdentity
from workflow_models import TenantWorkflowRecord
from pesaguard_backend_pipeline.communications.models import (
    CommunicationNotification, CommunicationOutboxEntry, CommunicationPreference, CommunicationSmsDevice,
)
from dashboard_search_notifications import (
    UserNotification,
    create_dashboard_search_notifications_blueprint,
)


@pytest.fixture
def inbox_client(monkeypatch):
    engine = create_engine("sqlite://")
    SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)
    Base.metadata.create_all(engine)
    for model in (UserNotification, CommunicationNotification, CommunicationOutboxEntry, CommunicationPreference, CommunicationSmsDevice):
        model.__table__.create(bind=engine, checkfirst=True)
    def session_factory(read_only=None):
        return SessionLocal()

    principal = SimpleNamespace(
        tenant_id="tenant-a",
        user_id="user-a",
        permissions=["read:discrepancies"],
    )
    monkeypatch.setattr(AuthRBAC, "check_permission", staticmethod(
        lambda user, permission: permission in user.permissions
    ))
    app = Flask(__name__)
    app.register_blueprint(create_dashboard_search_notifications_blueprint(
        session_factory=session_factory,
        require_auth_fn=lambda *_args, **_kwargs: (lambda view: view),
        current_user_fn=lambda: principal,
    ))
    app.config["TESTING"] = True
    with app.test_client() as client:
        yield client, SessionLocal, principal
    engine.dispose()


def test_global_search_is_tenant_scoped_and_permission_filtered(inbox_client):
    client, SessionLocal, _ = inbox_client
    with SessionLocal() as session:
        session.add_all([
            Discrepancy(
                id="disc-a", tenant_id="tenant-a", trans_id="TX-ALPHA",
                anomaly_type="missing_payment", status="needs_review",
                severity="critical", details="Alpha missing payment",
                resolved=False, detected_at=datetime.now(timezone.utc),
            ),
            Discrepancy(
                id="disc-b", tenant_id="tenant-b", trans_id="TX-ALPHA",
                anomaly_type="missing_payment", status="needs_review",
                severity="critical", details="Other tenant record",
                resolved=False, detected_at=datetime.now(timezone.utc),
            ),
        ])
        session.commit()

    response = client.get("/api/v1/search?q=ALPHA&types=discrepancies")
    assert response.status_code == 200
    payload = response.get_json()
    assert [item["id"] for item in payload["items"]] == ["disc-a"]
    assert payload["searched_types"] == ["discrepancies"]


def test_search_skips_resource_types_without_permission(inbox_client):
    client, _, principal = inbox_client
    principal.permissions = []
    response = client.get("/api/v1/search?q=alpha&types=discrepancies")
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["items"] == []
    assert payload["restricted_types"] == ["discrepancies"]


def test_notification_inbox_is_per_user_and_read_state_is_durable(inbox_client):
    client, SessionLocal, _ = inbox_client
    with SessionLocal() as session:
        session.add_all([
            UserNotification(
                id="notice-a", tenant_id="tenant-a", user_id="user-a",
                title="Reconciliation completed", body="Your run completed.",
                category="reconciliation",
            ),
            UserNotification(
                id="notice-b", tenant_id="tenant-a", user_id="user-b",
                title="Private notice", body="This belongs to another user.",
                category="system",
            ),
        ])
        session.commit()

    listing = client.get("/api/v1/notifications")
    assert listing.status_code == 200
    payload = listing.get_json()
    assert payload["unread_count"] == 1
    assert [item["id"] for item in payload["items"]] == ["notice-a"]

    marked = client.patch("/api/v1/notifications/notice-a/read")
    assert marked.status_code == 200
    assert client.get("/api/v1/notifications/unread-count").get_json()["unread_count"] == 0

    with SessionLocal() as session:
        item = session.query(UserNotification).filter_by(id="notice-a").one()
        assert item.read_at is not None



def test_workflow_lifecycle_emits_a_user_notification(inbox_client):
    client, SessionLocal, _ = inbox_client
    with SessionLocal() as session:
        session.add(TenantWorkflowRecord(
            id="wf-reconcile-a",
            tenant_id="tenant-a",
            domain="reconciliation_run",
            status="completed",
            title="Daily M-Pesa reconciliation",
            payload={},
            created_by="user-a",
            updated_by="user-a",
            version=1,
        ))
        session.commit()

    response = client.get("/api/v1/notifications")
    assert response.status_code == 200
    item = response.get_json()["items"][0]
    assert item["title"] == "Reconciliation Run created"
    assert item["action_url"] == "/reconciliation-runs?record=wf-reconcile-a"


def test_workflow_notification_queues_email_and_policy_approved_textbee_sms(inbox_client, monkeypatch):
    client, SessionLocal, _ = inbox_client
    class FakeProvider:
        def __init__(self, name):
            self.name = name
        def validate_recipient(self, channel, recipient):
            return recipient

    from pesaguard_backend_pipeline.communications.providers import factory
    monkeypatch.setattr(factory, "build_resend_email_provider", lambda: FakeProvider("resend"))
    monkeypatch.setattr(factory, "build_sms_provider", lambda: FakeProvider("textbee"))
    with SessionLocal() as session:
        session.add(UserIdentity(
            user_id="user-a", tenant_id="tenant-a", external_id="idp:user-a",
            email="operator@example.test", email_verified=True,
            phone="+254712345678", phone_verified=True, status="ACTIVE",
        ))
        session.add(CommunicationSmsDevice(
            id="sms-device-a", tenant_id="tenant-a", provider="textbee",
            provider_device_id="device-a", inbox_number="+254700000000",
            enabled=1, is_default=1,
        ))
        session.commit()
        session.add(TenantWorkflowRecord(
            id="wf-fraud-a", tenant_id="tenant-a", domain="fraud_investigation",
            status="confirmed", title="High-risk activity confirmed", payload={"risk_score": 99},
            created_by="user-a", updated_by="user-a", version=1,
        ))
        session.commit()

    with SessionLocal() as session:
        inbox_item = session.query(UserNotification).filter_by(tenant_id="tenant-a", user_id="user-a").one()
        deliveries = session.query(CommunicationNotification).filter_by(tenant_id="tenant-a").all()
        assert inbox_item is not None
        assert {item.channel for item in deliveries} == {"email", "sms"}
        assert all(item.status == "queued" for item in deliveries)
        assert session.query(CommunicationOutboxEntry).count() == 2
        assert inbox_item.metadata_json["deliveries"]["email"]["status"] == "queued"
        assert inbox_item.metadata_json["deliveries"]["sms"]["status"] == "queued"

    response = client.get("/api/v1/notifications")
    item = response.get_json()["items"][0]
    assert item["deliveries"]["in_app"]["status"] == "unread"
    assert item["deliveries"]["email"]["status"] == "queued"
    assert item["deliveries"]["sms"]["status"] == "queued"


def test_policy_approved_kafka_event_is_mirrored_into_in_app_inbox(inbox_client):
    _, SessionLocal, _ = inbox_client
    from pesaguard_backend_pipeline.communications.worker import _enqueue_dashboard_in_app_event
    with SessionLocal() as session:
        session.add(UserIdentity(
            user_id="user-a", tenant_id="tenant-a", external_id="idp:user-a",
            email="operator@example.test", email_verified=True, status="ACTIVE",
        ))
        session.commit()
        event = {
            "tenant_id": "tenant-a",
            "recipient_user_id": "user-a",
            "event": "fraud.confirmed",
            "event_id": "fraud-event-001",
            "context": {"title": "Fraud alert", "summary": "A confirmed fraud event needs review."},
        }
        assert _enqueue_dashboard_in_app_event(session, event, "fraud-event-001") is True
        session.commit()
        assert _enqueue_dashboard_in_app_event(session, event, "fraud-event-001") is False
        assert session.query(UserNotification).filter_by(tenant_id="tenant-a", user_id="user-a").count() == 1

def test_identity_endpoint_exposes_verified_permission_context(inbox_client):
    client, _, _ = inbox_client
    response = client.get("/api/v1/iam/identity")
    assert response.status_code == 200
    subject = response.get_json()["data"]["subject"]
    assert subject["id"] == "user-a"
    assert subject["permissions"] == ["read:discrepancies"]
