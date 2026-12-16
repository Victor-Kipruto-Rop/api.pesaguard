"""Test the public status feed against production-shaped provider receipts in SQLite."""
import base64
import hashlib
import hmac
import json
import time
from datetime import datetime, timedelta, timezone

import pytest

import public_status_operations
from models import EmailNotification
from pesaguard_backend_pipeline.communications.models import CommunicationDeliveryReport
from test_public_status import _production_email_urls, public_status_client  # noqa: F401

@pytest.mark.parametrize(("event_type", "matched", "age_minutes", "sign", "expected"), [
    ("email.delivered", True, 1, True, "operational"),
    ("email.delivered", True, 61, True, "unknown"),
    ("email.delivered", True, -5, True, "unknown"),
    ("email.delivered", True, 1, False, "unknown"),
    ("email.delivered", False, 1, True, "unknown"),
    ("email.failed", True, 1, True, "unknown"),
    ("email.sent", True, 1, True, "unknown"),
])
def test_public_email_delivery_uses_only_recent_signed_matched_receipts(
    public_status_client, monkeypatch, event_type, matched, age_minutes, sign, expected,
):
    client, _, deliveries, session_factory = public_status_client
    signing_key = b"test-provider-evidence-signing-key"
    monkeypatch.setenv("RESEND_WEBHOOK_SECRET", "whsec_" + base64.b64encode(signing_key).decode("ascii"))
    heartbeat_token = "heartbeat-secret-thats-long-enough-for-tests"
    monkeypatch.setenv("PESAGUARD_STATUS_HEARTBEAT_TOKEN", heartbeat_token)
    assert client.post(
        "/internal/status/heartbeat",
        headers={"Authorization": "Bearer " + heartbeat_token},
        json={"serviceId": "notifications-email", "instanceId": "test-worker", "status": "operational",
              "environment": "production"},
    ).status_code == 202

    def delivery_service():
        status = client.get("/public/status")
        assert status.status_code == 503
        return next(row for row in status.get_json()["services"] if row["id"] == "notifications")

    assert delivery_service()["status"] == "unknown"

    private_recipient = "privacy-test-user@example.com"
    provider_message_id = "redacted-provider-message-id"
    if matched:
        with session_factory() as session:
            session.add(EmailNotification(
                id="email-evidence-fixture",
                tenant_id="tenant-not-in-public-output",
                recipient_email=private_recipient,
                report_type="password_reset",
                subject="Do not expose this subject",
                status="sent",
                provider="resend",
                provider_message_id=provider_message_id,
                delivery_status="accepted",
                correlation_id="email-evidence-test",
            ))
            session.commit()

    now = datetime.now(timezone.utc)
    body = json.dumps({
        "type": event_type,
        "created_at": (now - timedelta(minutes=age_minutes)).isoformat(),
        # This timestamp is when the email was created, not when the event happened.
        "data": {"created_at": now.isoformat(), "email_id": provider_message_id, "to": [private_recipient]},
    }).encode()
    event_id = "redacted-provider-event-id"
    timestamp = str(int(time.time()))
    signed = event_id.encode() + b"." + timestamp.encode() + b"." + body
    digest = base64.b64encode(hmac.new(signing_key, signed, hashlib.sha256).digest()).decode()
    response = client.post("/webhooks/resend", data=body, headers={
        "svix-id": event_id,
        "svix-timestamp": timestamp,
        "svix-signature": "v1," + (digest if sign else "invalid"),
        "Content-Type": "application/json",
    })
    assert response.status_code == (200 if sign else 400)
    service = delivery_service()
    assert service["status"] == expected
    assert service["verified"] is (expected == "operational")
    serialized = json.dumps(service)
    for private_value in (private_recipient, provider_message_id, event_id, "tenant-not-in-public-output",
                          "Do not expose this subject"):
        assert private_value not in serialized
    assert not deliveries

    if expected == "operational":
        monkeypatch.setattr(public_status_operations, "_now", lambda: now + timedelta(hours=2))
        assert delivery_service()["status"] == "unknown"
        assert delivery_service()["verified"] is False


def test_public_status_still_serves_core_health_when_receipt_storage_is_unavailable(public_status_client):
    client, _, _, session_factory = public_status_client
    with session_factory() as session:
        CommunicationDeliveryReport.__table__.drop(session.get_bind())

    status = client.get("/public/status")
    assert status.status_code == 503
    services = {item["id"]: item for item in status.get_json()["services"]}
    assert services["core-api"]["status"] == "operational"
    assert services["notifications"]["status"] == "unknown"
    assert services["notifications"]["verified"] is False


def test_unverified_email_worker_rows_and_projected_availability_cannot_prove_delivery():
    from public_status_catalog import aggregate_service_statuses

    raw = [
        {"id": "notifications-email", "status": "operational", "instancesReporting": 1, "verified": False},
        {"id": "kafka", "status": "operational"},
        {"id": "redis", "status": "operational"},
    ]
    projected = [{"id": "notifications", "status": "operational", "verified": False}]
    for rows in (raw, projected):
        notification = next(service for service in aggregate_service_statuses(rows)
                            if service["id"] == "notifications")
        assert notification["status"] == "unknown"
        assert notification["verified"] is False
