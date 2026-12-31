from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
import re
from concurrent.futures import TimeoutError as FutureTimeoutError

import pytest
from flask import Flask
from sqlalchemy import create_engine
from sqlalchemy.schema import CreateTable
from sqlalchemy.orm import sessionmaker
from datetime import datetime, timedelta, timezone
from sqlalchemy.pool import StaticPool

from pesaguard_backend_pipeline.communications.models import (
    CommunicationDeliveryReport,
    CommunicationEmailDeliveryCapability,
    CommunicationNotification,
    CommunicationOutboxEntry,
    CommunicationPreference,
    CommunicationWebhookEvent,
)
from models import (
    Base,
    EmailNotification,
    PublicStatusEmailWebhookEvent,
    PublicStatusHeartbeat,
    PublicStatusIncident,
    PublicStatusMaintenance,
    PublicStatusSnapshot,
    PublicStatusSubscription,
)
import public_status
import public_status_operations
import public_status_rq


@pytest.mark.parametrize("status_code,body,expected", [
    (200, {"password_enabled": True, "mfa": True}, "operational"),
    (200, {"password_enabled": True}, "degraded"),
    (503, {}, "outage"),
])
def test_api_performance_probe_uses_application_route_contract(monkeypatch, status_code, body, expected):
    class Response:
        def __init__(self):
            self.status_code = status_code

        def json(self):
            return body

        def close(self):
            pass

    monkeypatch.setattr(public_status.requests, "get", lambda *_a, **_kw: Response())
    result = public_status._probe_site(
        "api-performance", "API Performance & Availability",
        "https://api.pesaguard.co.ke/auth/sign-in/options",
    )
    assert result["status"] == expected


@pytest.fixture(autouse=True)
def _production_email_urls(monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    monkeypatch.setenv("PESAGUARD_PUBLIC_API_BASE_URL", "https://api.pesaguard.co.ke")


@pytest.fixture()
def public_status_client(monkeypatch):
    monkeypatch.setenv("JWT_SECRET_KEY", "test-status-signing-secret-with-32-bytes")
    monkeypatch.setenv("PESAGUARD_STATUS_MONITOR_TOKEN", "monitor-token-that-is-long-enough")
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine, tables=[
        PublicStatusSubscription.__table__,
        PublicStatusSnapshot.__table__,
        PublicStatusIncident.__table__,
        PublicStatusMaintenance.__table__,
        PublicStatusHeartbeat.__table__,
        PublicStatusEmailWebhookEvent.__table__,
        EmailNotification.__table__,
    ])
    with engine.begin() as connection:
        connection.execute(CreateTable(CommunicationWebhookEvent.__table__))
        connection.execute(CreateTable(CommunicationDeliveryReport.__table__))
        connection.execute(CreateTable(CommunicationNotification.__table__))
        connection.execute(CreateTable(CommunicationOutboxEntry.__table__))
        connection.execute(CreateTable(CommunicationPreference.__table__))
        connection.execute(CreateTable(CommunicationEmailDeliveryCapability.__table__))
    session_factory = sessionmaker(bind=engine, expire_on_commit=False)
    health = {
        "status": "ok",
        "checks": {
            "database": {"status": "ok"},
            "kafka": {"status": "ok"},
            "redis": {"status": "ok"},
            "daraja": {"status": "ok"},
        },
    }
    monkeypatch.setattr(public_status, "_site_services", lambda: [
        {"id": "api-performance", "name": "Public API endpoint", "status": "operational"},
        {"id": "public-website", "name": "Public website", "status": "operational"},
        {"id": "tenant-dashboard", "name": "Dashboard", "status": "operational"},
        {"id": "developer-platform", "name": "Developer platform", "status": "operational"},
        {"id": "documentation", "name": "Documentation", "status": "operational"},
        {"id": "status-site", "name": "Status website", "status": "operational"},
    ])
    monkeypatch.setattr(public_status_rq, "attach_rq_evidence", lambda payload, _health: payload)
    deliveries = []

    def send_email(recipient, subject, text, html):
        deliveries.append({"recipient": recipient, "subject": subject, "text": text, "html": html})
        return True, None

    app = Flask(__name__)
    app.register_blueprint(public_status.create_public_status_blueprint(
        session_factory,
        lambda: health,
        email_sender=send_email,
    ))
    app.register_blueprint(
        public_status_operations.create_public_status_operations_blueprint(session_factory)
    )
    with app.test_client() as client:
        yield client, health, deliveries, session_factory
    engine.dispose()


def _confirmed_status_subscriber(session_factory, *, preferences=None):
    with session_factory() as session:
        subscriber = PublicStatusSubscription(
            id="a" * 32,
            email="status@example.com",
            email_hash=public_status._digest("status@example.com"),
            confirmed=True,
            notification_preferences=preferences or {
                "service_status": True,
                "incidents": True,
                "maintenance": True,
            },
            confirmed_at=datetime.now(timezone.utc),
        )
        session.add(subscriber)
        session.commit()


def test_public_status_lists_each_backend_check_and_deployed_site(public_status_client):
    client, _, _, _ = public_status_client
    response = client.get("/public/status")

    assert response.status_code == 503
    payload = response.get_json()
    ids = {service["id"] for service in payload["services"]}
    assert ids == {"dashboard", "core-api", "payment-processing", "payment-reconciliation", "notifications"}
    assert payload["overall"]["status"] == "unknown"
    assert all(service["status"] == "unknown" for service in payload["services"] if service["id"] != "core-api")
    assert next(service for service in payload["services"] if service["id"] == "core-api")["status"] == "operational"
    assert payload["verified"] is True
    assert payload["measurementContractVersion"] == 1
    measurements = {measurement["id"]: measurement for measurement in payload["measurements"]}
    assert len(measurements) == 15
    assert measurements["database"]["verified"] is True
    assert measurements["authentication-access"]["status"] == "unknown"
    assert measurements["authentication-access"]["verified"] is False
    assert all(measurement["environment"] == "production" for measurement in measurements.values())
    assert all(measurement["observedAt"] and measurement["validUntil"] and measurement["source"] for measurement in measurements.values())


def test_cached_daraja_evidence_keeps_its_actual_observation_time(public_status_client):
    client, health, _, _ = public_status_client
    observed = datetime.now(timezone.utc) - timedelta(seconds=45)
    health["checks"]["daraja"]["checkedAt"] = observed.isoformat().replace("+00:00", "Z")
    measurement = next(item for item in client.get("/public/status").get_json()["measurements"] if item["id"] == "daraja")
    assert measurement["observedAt"] == observed.isoformat().replace("+00:00", "Z")
    assert measurement["status"] == "operational"

    health["checks"]["daraja"]["checkedAt"] = (observed - timedelta(minutes=2)).isoformat().replace("+00:00", "Z")
    measurement = next(item for item in client.get("/public/status").get_json()["measurements"] if item["id"] == "daraja")
    assert measurement["status"] == "unknown"
    assert measurement["verified"] is False


@pytest.mark.parametrize("dependency", ["database", "redis", "kafka", "daraja"])
def test_dependency_failure_is_reflected_in_public_measurements(public_status_client, dependency):
    client, health, _, _ = public_status_client
    health["checks"][dependency]["status"] = "failed"
    response = client.get("/public/status")
    assert response.status_code == 503
    body = response.get_json()
    measurement = next(item for item in body["measurements"] if item["id"] == dependency)
    assert measurement["status"] == "outage"
    assert measurement["verified"] is True
    assert body["overall"]["status"] != "operational"
    affected = {
        "database": "core-api",
        "redis": "core-api",
        "kafka": "payment-processing",
        "daraja": "payment-processing",
    }[dependency]
    category = next(item for item in body["services"] if item["id"] == affected)
    assert category["status"] != "operational"


def test_public_status_probe_urls_use_canonical_domains():
    assert public_status.STATUS_SITE_URL == "https://status.pesaguard.co.ke/"
    probe_urls = {url for _, _, url in public_status.SITE_PROBES}
    assert "https://api.pesaguard.co.ke/auth/sign-in/options" in probe_urls
    assert "https://www.pesaguard.co.ke/" in probe_urls
    assert "https://app.pesaguard.co.ke/" in probe_urls
    assert "https://docs.pesaguard.co.ke/" in probe_urls
    assert "https://docs.pesaguard.co.ke/" in probe_urls
    assert "https://status.pesaguard.co.ke/" in probe_urls
    assert not any("victorkipruto.com" in url for url in probe_urls)


def test_public_site_outage_degrades_the_overall_status(public_status_client, monkeypatch):
    client, _, _, _ = public_status_client
    monkeypatch.setattr(public_status, "_site_services", lambda: [
        {"id": "tenant-dashboard", "name": "Dashboard", "status": "outage"},
    ])

    response = client.get("/public/status")

    assert response.status_code == 503
    assert response.get_json()["overall"]["status"] == "partial_outage"


def test_email_subscribe_confirm_monitor_change_and_unsubscribe(public_status_client):
    client, health, deliveries, session_factory = public_status_client
    response = client.post("/public/status/subscriptions", json={"email": "Updates@Example.com"})

    assert response.status_code == 202
    assert response.get_json()["message"].startswith("Check your email")
    assert len(deliveries) == 1
    assert deliveries[0]["recipient"] == "updates@example.com"
    confirmation_token = re.search(r"[#?]confirm=([A-Za-z0-9_-]+)", deliveries[0]["text"]).group(1)

    confirmed = client.post(
        "/public/status/subscriptions/confirm",
        json={"token": confirmation_token},
    )
    assert confirmed.status_code == 200
    with session_factory() as session:
        subscription = session.query(PublicStatusSubscription).one()
        assert subscription.confirmed is True
        assert subscription.email_hash

    monitor_headers = {"Authorization": "Bearer monitor-token-that-is-long-enough"}
    initial = client.post("/public/status/monitor", headers=monitor_headers)
    assert initial.status_code == 200
    assert initial.get_json()["emails_sent"] == 0
    assert len(deliveries) == 1

    health["status"] = "degraded"
    health["checks"]["kafka"]["status"] = "failed"
    changed = client.post("/public/status/monitor", headers=monitor_headers)
    assert changed.status_code == 200
    assert changed.get_json()["emails_sent"] == 1
    assert len(deliveries) == 2
    assert "event processing: outage" in deliveries[-1]["text"].lower()
    assert "unsubscribe=" in deliveries[-1]["text"]

    unchanged = client.post("/public/status/monitor", headers=monitor_headers)
    assert unchanged.status_code == 200
    assert unchanged.get_json()["emails_sent"] == 0
    assert len(deliveries) == 2

    unsubscribe_token = re.search(r"[#?]unsubscribe=([A-Fa-f0-9.]+)", deliveries[-1]["text"]).group(1)
    removed = client.post(
        "/public/status/subscriptions/unsubscribe",
        json={"token": unsubscribe_token},
    )
    assert removed.status_code == 200
    with session_factory() as session:
        assert session.query(PublicStatusSubscription).count() == 0


def test_incident_catalog_events_queue_once_with_management_and_unsubscribe_links(public_status_client):
    client, _, _, session_factory = public_status_client
    _confirmed_status_subscriber(session_factory)
    headers = {"Authorization": "Bearer monitor-token-that-is-long-enough"}

    baseline = client.post("/public/status/monitor", headers=headers)
    assert baseline.status_code == 200
    assert baseline.get_json()["emails_queued"] == 0

    now = datetime.now(timezone.utc)
    with session_factory() as session:
        session.add(PublicStatusIncident(
            id="incident-a",
            title="Payment processing disruption",
            description="Some payment confirmations are delayed.",
            severity="major",
            status="investigating",
            services=["core-api"],
            timeline=[{
                "status": "investigating",
                "description": "The team is investigating delayed confirmations.",
                "timestamp": now.isoformat(),
            }],
            source="operator",
            is_public=True,
            created_at=now,
            updated_at=now,
        ))
        session.commit()

    opened = client.post("/public/status/monitor", headers=headers)
    assert opened.status_code == 200
    assert opened.get_json()["emails_sent"] == 0
    assert opened.get_json()["emails_queued"] == 1

    with session_factory() as session:
        incident = session.query(PublicStatusIncident).one()
        incident.status = "identified"
        incident.severity = "critical"
        incident.description = "Payment confirmations are delayed for some users."
        incident.updated_at = now + timedelta(minutes=5)
        incident.timeline = list(incident.timeline) + [{
            "status": "identified",
            "description": "A mitigation is being deployed.",
            "timestamp": incident.updated_at.isoformat(),
        }]
        session.commit()

    updated = client.post("/public/status/monitor", headers=headers)
    assert updated.status_code == 200
    assert updated.get_json()["emails_queued"] == 1

    with session_factory() as session:
        incident = session.query(PublicStatusIncident).one()
        incident.status = "resolved"
        incident.resolved_at = now + timedelta(minutes=20)
        incident.updated_at = incident.resolved_at
        incident.timeline = list(incident.timeline) + [{
            "status": "resolved",
            "description": "Payment confirmations have recovered.",
            "timestamp": incident.resolved_at.isoformat(),
        }]
        session.commit()

    resolved = client.post("/public/status/monitor", headers=headers)
    assert resolved.status_code == 200
    assert resolved.get_json()["emails_queued"] == 1
    repeated = client.post("/public/status/monitor", headers=headers)
    assert repeated.status_code == 200
    assert repeated.get_json()["emails_queued"] == 0

    with session_factory() as session:
        notifications = session.query(CommunicationNotification).order_by(
            CommunicationNotification.created_at
        ).all()
        assert [notification.template_id for notification in notifications] == [
            "email.catalog.service_incident_opened",
            "email.catalog.service_incident_update",
            "email.catalog.service_incident_resolved",
        ]
        assert session.query(CommunicationOutboxEntry).count() == 3
        for notification in notifications:
            metadata = notification.metadata_json
            assert metadata["headers"]["List-Unsubscribe-Post"] == "List-Unsubscribe=One-Click"
            assert "api.pesaguard.co.ke/public/status/subscriptions/unsubscribe?token=" in metadata["headers"]["List-Unsubscribe"]
            assert "Manage notification preferences" in metadata["text"]
            assert "Unsubscribe:" in metadata["text"]
            assert "href=\"https://status.pesaguard.co.ke/#manage=" in metadata["html"]
            assert "href=\"https://status.pesaguard.co.ke/#unsubscribe=" in metadata["html"]
            assert "https://status.pesaguard.co.ke/incidents.html" in metadata["html"]


def test_scheduled_maintenance_catalog_email_respects_subscription_opt_in(public_status_client):
    client, _, _, session_factory = public_status_client
    _confirmed_status_subscriber(
        session_factory,
        preferences={"service_status": True, "incidents": True, "maintenance": True},
    )
    headers = {"Authorization": "Bearer monitor-token-that-is-long-enough"}
    assert client.post("/public/status/monitor", headers=headers).status_code == 200

    start = datetime.now(timezone.utc) + timedelta(days=2)
    with session_factory() as session:
        session.add(PublicStatusMaintenance(
            id="maintenance-a",
            title="Database maintenance",
            description="Database services may be briefly unavailable.",
            status="scheduled",
            services=["database"],
            timeline=[{
                "status": "scheduled",
                "description": "Maintenance window announced.",
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }],
            scheduled_start=start,
            scheduled_end=start + timedelta(hours=1),
            expected_duration="1 hour",
            is_public=True,
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
        ))
        session.commit()

    response = client.post("/public/status/monitor", headers=headers)
    assert response.status_code == 200
    assert response.get_json()["emails_queued"] == 1
    with session_factory() as session:
        notification = session.query(CommunicationNotification).one()
        assert notification.template_id == "email.catalog.scheduled_maintenance_announcement"
        assert "Database maintenance" in notification.metadata_json["text"]
        assert "https://status.pesaguard.co.ke/maintenance.html" in notification.metadata_json["html"]
        assert session.query(CommunicationOutboxEntry).count() == 1


def test_incident_catalog_notification_is_suppressed_when_category_is_opted_out(public_status_client):
    client, _, _, session_factory = public_status_client
    _confirmed_status_subscriber(
        session_factory,
        preferences={"service_status": True, "incidents": False, "maintenance": True},
    )
    headers = {"Authorization": "Bearer monitor-token-that-is-long-enough"}
    assert client.post("/public/status/monitor", headers=headers).status_code == 200

    now = datetime.now(timezone.utc)
    with session_factory() as session:
        session.add(PublicStatusIncident(
            id="incident-opted-out",
            title="Incident",
            description="Impact details.",
            severity="minor",
            status="investigating",
            services=["core-api"],
            timeline=[],
            source="operator",
            is_public=True,
            created_at=now,
            updated_at=now,
        ))
        session.commit()

    response = client.post("/public/status/monitor", headers=headers)
    assert response.status_code == 200
    assert response.get_json()["emails_queued"] == 0
    with session_factory() as session:
        assert session.query(CommunicationNotification).count() == 0


def test_status_catalog_notification_respects_global_email_channel_opt_out(public_status_client):
    client, _, _, session_factory = public_status_client
    _confirmed_status_subscriber(session_factory)
    with session_factory() as session:
        session.add(CommunicationPreference(
            id="status-email-opt-out",
            tenant_id="public-status",
            recipient="status@example.com",
            channels=[],
        ))
        session.commit()
    headers = {"Authorization": "Bearer monitor-token-that-is-long-enough"}
    assert client.post("/public/status/monitor", headers=headers).status_code == 200

    now = datetime.now(timezone.utc)
    with session_factory() as session:
        session.add(PublicStatusIncident(
            id="incident-global-opt-out",
            title="Incident",
            description="Impact details.",
            severity="minor",
            status="investigating",
            services=["core-api"],
            timeline=[],
            source="operator",
            is_public=True,
            created_at=now,
            updated_at=now,
        ))
        session.commit()

    response = client.post("/public/status/monitor", headers=headers)
    assert response.status_code == 200
    assert response.get_json()["emails_queued"] == 0
    with session_factory() as session:
        assert session.query(CommunicationNotification).count() == 0


def test_subscription_rejects_invalid_addresses_and_monitor_requires_secret(public_status_client):
    client, _, _, _ = public_status_client
    assert client.post("/public/status/subscriptions", json={"email": "not-an-email"}).status_code == 400
    assert client.post("/public/status/monitor").status_code == 401
    assert client.post(
        "/public/status/monitor",
        headers={"Authorization": "Bearer incorrect"},
    ).status_code == 401



def test_monitor_persists_snapshots_and_public_history_endpoint_is_read_only(public_status_client):
    client, health, _, session_factory = public_status_client
    headers = {"Authorization": "Bearer monitor-token-that-is-long-enough"}

    monitored = client.post("/public/status/monitor", headers=headers)
    assert monitored.status_code == 200
    with session_factory() as session:
        assert session.query(PublicStatusSnapshot).count() == 1

    response = client.get("/public/status/history")
    assert response.status_code == 200
    payload = response.get_json()
    assert "no-store" in response.headers.get("Cache-Control", "")
    assert payload["verified"] is True
    assert payload["dataSource"] == "PesaGuard API public status monitor"
    assert payload["periods"]["24h"] is None
    assert all(item["uptime"] is None for item in payload["history"])
    assert isinstance(payload["services"], list)
    assert isinstance(payload["recentDowntime"], list)


def test_history_endpoint_calculates_percentages_only_with_sufficient_coverage(public_status_client):
    client, health, _, session_factory = public_status_client
    current = datetime.now(timezone.utc)
    service_payload = [
        {"id": category["id"], "status": "operational"}
        for category in public_status.PUBLIC_SERVICE_CATEGORIES
    ]
    with session_factory() as session:
        for index in range(289):
            checked_at = current - timedelta(hours=24) + timedelta(minutes=5 * index)
            session.add(PublicStatusSnapshot(
                checked_at=checked_at,
                overall_status="operational",
                services=service_payload,
                fingerprint="a" * 64,
            ))
        session.commit()

    response = client.get("/public/status/history")
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["verified"] is True
    assert payload["periods"]["24h"] == "100.00%"
    assert payload["periodCoverage"]["24h"] >= 99.9
    assert payload["periodCoverage"]["7d"] < 20
    assert payload["periods"]["7d"] is None
    assert payload["services"]
    assert payload["services"][0]["periods"]["24h"] == "100.00%"
    assert payload["services"][0]["periodCoverage"]["24h"] >= 99.9
    assert any("serviceId" in item for item in payload["history"])
    assert any("serviceId" not in item for item in payload["history"])


def test_history_does_not_bridge_monitoring_gaps(public_status_client):
    client, health, _, session_factory = public_status_client
    current = datetime.now(timezone.utc)
    services = public_status.build_public_status_payload(health)["services"]
    with session_factory() as session:
        session.add(PublicStatusSnapshot(
            checked_at=current - timedelta(hours=2),
            overall_status="operational",
            services=services,
            fingerprint="b" * 64,
        ))
        session.add(PublicStatusSnapshot(
            checked_at=current,
            overall_status="operational",
            services=services,
            fingerprint="b" * 64,
        ))
        session.commit()

    payload = client.get("/public/status/history").get_json()
    assert payload["periods"]["24h"] is None
    assert payload["periods"]["7d"] is None


def test_site_probe_timeout_is_reported_as_unknown_not_raised(monkeypatch):
    class TimedOutProbe:
        def result(self, timeout):
            raise FutureTimeoutError()

    monkeypatch.setattr(public_status, "SITE_PROBES", (
        ("public-website", "Public website", "https://www.pesaguard.co.ke/"),
    ))
    monkeypatch.setattr(public_status, "_site_cache", {"checked_at": 0.0, "services": []})
    monkeypatch.setattr(public_status._site_probe_pool, "submit", lambda *args: TimedOutProbe())
    app = Flask(__name__)

    with app.app_context():
        services = public_status._site_services()

    assert services == [{
        "id": "public-website",
        "name": "Public website",
        "status": "unknown",
        "description": "The public HTTP reachability check timed out.",
    }]


def test_public_incident_and_maintenance_endpoints_require_operations_token(public_status_client, monkeypatch):
    client, _, _, session_factory = public_status_client
    monkeypatch.setenv("PESAGUARD_STATUS_OPERATIONS_TOKEN", "status-operations-secret-that-is-long-enough")

    unauthorized = client.post("/internal/status/incidents", json={})
    assert unauthorized.status_code == 401

    headers = {
        "Authorization": "Bearer status-operations-secret-that-is-long-enough",
        "X-Operator-Id": "test-operator",
        "X-Operator-Reason": "Validate the status operations integration in automated tests.",
    }
    incident = client.post("/internal/status/incidents", headers=headers, json={
        "title": "Daraja connectivity disruption",
        "description": "OAuth requests are failing.",
        "severity": "major",
        "status": "investigating",
        "services": ["daraja", "core-api"],
    })
    assert incident.status_code == 201
    incident_id = incident.get_json()["incident"]["id"]

    public_incidents = client.get("/public/status/incidents")
    assert public_incidents.status_code == 200
    assert public_incidents.get_json()["verified"] is True
    assert public_incidents.get_json()["incidents"][0]["id"] == incident_id
    assert "auditLog" not in public_incidents.get_json()["incidents"][0]
    private_incidents = client.get("/internal/status/incidents", headers=headers)
    assert private_incidents.status_code == 200
    assert private_incidents.get_json()["incidents"][0]["auditLog"][0]["reason"]

    update = client.post(f"/internal/status/incidents/{incident_id}/updates", headers=headers, json={
        "status": "resolved",
        "message": "Daraja OAuth connectivity has recovered.",
    })
    assert update.status_code == 200
    assert update.get_json()["incident"]["status"] == "resolved"

    maintenance = client.post("/internal/status/maintenance", headers=headers, json={
        "title": "Database maintenance",
        "description": "PostgreSQL maintenance window.",
        "services": ["database", "core-api"],
        "scheduledStart": "2026-11-08T01:00:00Z",
        "scheduledEnd": "2026-11-08T02:00:00Z",
        "expectedDuration": "1 hour",
    })
    assert maintenance.status_code == 201
    maintenance_id = maintenance.get_json()["maintenance"]["id"]

    public_maintenance = client.get("/public/status/maintenance")
    assert public_maintenance.status_code == 200
    assert public_maintenance.get_json()["maintenance"][0]["id"] == maintenance_id
    assert "auditLog" not in public_maintenance.get_json()["maintenance"][0]
    private_maintenance = client.get("/internal/status/maintenance", headers=headers)
    assert private_maintenance.status_code == 200
    assert private_maintenance.get_json()["maintenance"][0]["auditLog"][0]["reason"]

    update = client.post(f"/internal/status/maintenance/{maintenance_id}/updates", headers=headers, json={
        "status": "cancelled",
        "message": "Maintenance postponed.",
    })
    assert update.status_code == 200
    assert update.get_json()["maintenance"]["status"] == "cancelled"


def test_monitor_automatically_opens_and_resolves_incident(public_status_client):
    client, health, _, session_factory = public_status_client
    headers = {"Authorization": "Bearer monitor-token-that-is-long-enough"}

    health["status"] = "degraded"
    health["checks"]["kafka"]["status"] = "failed"
    response = client.post("/public/status/monitor", headers=headers)
    assert response.status_code == 200
    with session_factory() as session:
        incident = session.query(PublicStatusIncident).filter_by(source="monitor").one()
        assert incident.status == "investigating"
        incident_id = incident.id

    health["status"] = "ok"
    health["checks"]["kafka"]["status"] = "ok"
    response = client.post("/public/status/monitor", headers=headers)
    assert response.status_code == 200
    with session_factory() as session:
        incident = session.get(PublicStatusIncident, incident_id)
        assert incident.status == "resolved"
        assert incident.resolved_at is not None




def test_authenticated_worker_heartbeat_is_published_and_expires(public_status_client, monkeypatch):
    client, _, _, session_factory = public_status_client
    monkeypatch.setenv("PESAGUARD_STATUS_HEARTBEAT_TOKEN", "heartbeat-secret-that-is-at-least-32-characters")
    headers = {"Authorization": "Bearer heartbeat-secret-that-is-at-least-32-characters"}

    response = client.post("/internal/status/heartbeat", headers=headers, json={
        "serviceId": "reconciliation",
        "instanceId": "worker-01",
        "status": "operational",
        "latencyMs": 42,
        "environment": "production",
    })
    assert response.status_code == 202
    wrong_environment = client.post("/internal/status/heartbeat", headers=headers, json={
        "serviceId": "reconciliation", "instanceId": "worker-02",
        "status": "operational", "environment": "staging",
    })
    assert wrong_environment.status_code == 400
    missing_status = client.post("/internal/status/heartbeat", headers=headers, json={
        "serviceId": "reconciliation", "instanceId": "worker-02",
        "environment": "production",
    })
    assert missing_status.status_code == 400

    status = client.get("/public/status")
    service = next(item for item in status.get_json()["services"] if item["id"] == "payment-reconciliation")
    assert service["status"] == "unknown"
    measurement = next(item for item in status.get_json()["measurements"] if item["id"] == "reconciliation")
    assert measurement["status"] == "unknown"
    assert measurement["source"] == "worker-heartbeat"
    with session_factory() as session:
        assert session.query(PublicStatusHeartbeat).filter_by(service_id="reconciliation").one().latency_ms == 42

    with session_factory() as session:
        record = session.query(PublicStatusHeartbeat).filter_by(service_id="reconciliation").one()
        record.last_seen_at = datetime.now(timezone.utc) - timedelta(minutes=5)
        session.commit()

    status = client.get("/public/status")
    service = next(item for item in status.get_json()["services"] if item["id"] == "payment-reconciliation")
    assert service["status"] == "unknown"




def test_incident_and_maintenance_changes_notify_confirmed_status_subscribers(public_status_client, monkeypatch):
    client, _, deliveries, session_factory = public_status_client
    monkeypatch.setenv("PESAGUARD_STATUS_OPERATIONS_TOKEN", "status-operations-secret-that-is-long-enough")
    headers = {
        "Authorization": "Bearer status-operations-secret-that-is-long-enough",
        "X-Operator-Id": "test-operator",
        "X-Operator-Reason": "Validate status notifications in automated tests.",
    }
    monitor_headers = {"Authorization": "Bearer monitor-token-that-is-long-enough"}

    response = client.post("/public/status/subscriptions", json={"email": "ops@example.com"})
    assert response.status_code == 202
    token = re.search(r"[#?]confirm=([A-Za-z0-9_-]+)", deliveries[-1]["text"]).group(1)
    assert client.post("/public/status/subscriptions/confirm", json={"token": token}).status_code == 200

    assert client.post("/public/status/monitor", headers=monitor_headers).status_code == 200
    baseline_email_count = len(deliveries)

    incident = client.post("/internal/status/incidents", headers=headers, json={
        "title": "Developer portal incident",
        "description": "Developer portal requests are degraded.",
        "severity": "major",
        "services": ["developer-platform"],
    })
    assert incident.status_code == 201
    incident_id = incident.get_json()["incident"]["id"]
    opened = client.post("/public/status/monitor", headers=monitor_headers)
    assert opened.status_code == 200
    assert opened.get_json()["emails_queued"] == 1
    assert len(deliveries) == baseline_email_count
    with session_factory() as session:
        notification = session.query(CommunicationNotification).one()
        assert notification.template_id == "email.catalog.service_incident_opened"
        assert "Developer portal incident" in notification.metadata_json["text"]

    resolved = client.patch(f"/internal/status/incidents/{incident_id}", headers=headers, json={
        "status": "resolved",
        "message": "The developer portal has recovered.",
    })
    assert resolved.status_code == 200
    resolved = client.post("/public/status/monitor", headers=monitor_headers)
    assert resolved.status_code == 200
    assert resolved.get_json()["emails_queued"] == 1
    with session_factory() as session:
        notifications = session.query(CommunicationNotification).order_by(
            CommunicationNotification.created_at
        ).all()
        assert notifications[-1].template_id == "email.catalog.service_incident_resolved"
        assert "resolved" in notifications[-1].metadata_json["text"].lower()
        assert "Developer portal incident" in notifications[-1].metadata_json["text"]

    maintenance_start = datetime.now(timezone.utc) + timedelta(days=2)
    maintenance = client.post("/internal/status/maintenance", headers=headers, json={
        "title": "API database maintenance",
        "description": "Planned database upgrade.",
        "services": ["database", "core-api"],
        "scheduledStart": maintenance_start.isoformat(),
        "scheduledEnd": (maintenance_start + timedelta(hours=1)).isoformat(),
    })
    assert maintenance.status_code == 201
    maintenance_id = maintenance.get_json()["maintenance"]["id"]
    scheduled = client.post("/public/status/monitor", headers=monitor_headers)
    assert scheduled.status_code == 200
    assert scheduled.get_json()["emails_queued"] == 1
    with session_factory() as session:
        notifications = session.query(CommunicationNotification).order_by(
            CommunicationNotification.created_at
        ).all()
        assert notifications[-1].template_id == "email.catalog.scheduled_maintenance_announcement"
        assert "API database maintenance" in notifications[-1].metadata_json["text"]

    cancelled = client.patch(f"/internal/status/maintenance/{maintenance_id}", headers=headers, json={
        "status": "cancelled",
        "message": "The window has been postponed.",
    })
    assert cancelled.status_code == 200
    cancelled_response = client.post("/public/status/monitor", headers=monitor_headers)
    assert cancelled_response.status_code == 200
    assert cancelled_response.get_json()["emails_sent"] == 1
    assert "cancelled" in deliveries[-1]["text"]


def test_maintenance_window_auto_completes_after_scheduled_end(public_status_client, monkeypatch):
    client, _, _, session_factory = public_status_client
    monkeypatch.setenv("PESAGUARD_STATUS_OPERATIONS_TOKEN", "status-operations-secret-that-is-long-enough")
    headers = {
        "Authorization": "Bearer status-operations-secret-that-is-long-enough",
        "X-Operator-Id": "test-operator",
        "X-Operator-Reason": "Validate status notifications in automated tests.",
    }
    response = client.post("/internal/status/maintenance", headers=headers, json={
        "title": "Past database maintenance",
        "description": "This window is already over.",
        "services": ["database"],
        "scheduledStart": "2026-11-05T01:00:00Z",
        "scheduledEnd": "2026-11-05T02:00:00Z",
    })
    assert response.status_code == 201
    maintenance_id = response.get_json()["maintenance"]["id"]

    response = client.get("/public/status/maintenance")
    assert response.status_code == 200
    item = next(value for value in response.get_json()["maintenance"] if value["id"] == maintenance_id)
    assert item["status"] == "completed"
    with session_factory() as session:
        record = session.get(PublicStatusMaintenance, maintenance_id)
        assert record.status == "completed"
        assert record.timeline[-1]["status"] == "completed"




def test_developer_platform_incidents_and_maintenance_merge_into_central_status(public_status_client, monkeypatch):
    client, _, _, _ = public_status_client
    monkeypatch.setenv("PESAGUARD_STATUS_DEVELOPER_API_BASE_URL", "https://docs.pesaguard.co.ke")
    public_status_operations._DEVELOPER_SOURCE_CACHE.update({
        "checked_at": 0.0, "status": "not_configured", "incidents": [], "maintenance": None,
    })

    class Response:
        def __init__(self, payload):
            self.payload = payload
        def raise_for_status(self):
            return None
        def json(self):
            return self.payload

    def fake_get(url, **kwargs):
        if url.endswith("/api/v1/status/incidents"):
            return Response({"data": [{
                "id": "dev-incident-1",
                "title": "Developer API latency",
                "severity": "MAJOR",
                "status": "INVESTIGATING",
                "affectedServices": ["API"],
                "summary": "Developer API latency is elevated.",
                "startedAt": "2026-11-06T10:00:00Z",
                "resolvedAt": None,
                "updates": [{
                    "id": "update-1",
                    "message": "Investigation started.",
                    "createdAt": "2026-11-06T10:05:00Z",
                }],
            }]})
        return Response({"data": {
            "overallStatus": "MAINTENANCE",
            "components": [
                {"service": "API", "status": "OPERATIONAL"},
                {"service": "DASHBOARD", "status": "UNKNOWN"},
                {"service": "AUTHENTICATION", "status": "UNKNOWN"},
                {"service": "WEBHOOKS", "status": "UNKNOWN"},
            ],
            "maintenanceMode": True,
            "maintenanceMessage": "Developer platform database maintenance.",
            "maintenanceStartsAt": "2026-11-06T10:00:00Z",
            "estimatedRecoveryAt": "2026-11-06T11:00:00Z",
        }})

    monkeypatch.setattr(public_status_operations.requests, "get", fake_get)
    status = client.get("/public/status").get_json()
    assert "externalSources" not in status
    assert not any(item["id"] == "developer-platform-dev-incident-1" for item in status["activeIncidents"])
    assert not any(item["id"] == "developer-platform-runtime-maintenance" for item in status["activeMaintenance"])

    incidents = client.get("/public/status/incidents").get_json()
    assert "sourceStatus" not in incidents
    assert not any(item["id"] == "developer-platform-dev-incident-1" for item in incidents["incidents"])

    maintenance = client.get("/public/status/maintenance").get_json()
    assert "sourceStatus" not in maintenance
    assert not any(item["id"] == "developer-platform-runtime-maintenance" for item in maintenance["maintenance"])




def test_subscription_preferences_are_saved_and_retrieved(public_status_client):
    client, _, deliveries, session_factory = public_status_client
    response = client.post("/public/status/subscriptions", json={
        "email": "prefs@example.com",
        "preferences": {"service_status": False, "incidents": True, "maintenance": False},
    })
    assert response.status_code == 202
    with session_factory() as session:
        subscription = session.query(PublicStatusSubscription).one()
        token = public_status._unsubscribe_token(subscription.id)
        assert subscription.notification_preferences == {
            "service_status": False, "incidents": True, "maintenance": False,
        }
    confirmed = re.search(r"[#?]confirm=([A-Za-z0-9_-]+)", deliveries[0]["text"]).group(1)
    assert client.post("/public/status/subscriptions/confirm", json={"token": confirmed}).status_code == 200
    current = client.get("/public/status/subscriptions/preferences", query_string={"token": token})
    assert current.status_code == 200
    assert current.get_json()["preferences"]["incidents"] is True
    updated = client.post("/public/status/subscriptions/preferences", json={
        "token": token,
        "preferences": {"service_status": True, "incidents": False, "maintenance": True},
    })
    assert updated.status_code == 200
    assert client.post("/public/status/subscriptions/preferences", json={
        "token": token, "preferences": {"service_status": False, "incidents": False, "maintenance": False},
    }).status_code == 400


def test_resend_webhook_signature_deduplicates_and_suppresses_complaints(public_status_client, monkeypatch):
    client, _, _, session_factory = public_status_client
    signing_key = b"status-webhook-test-secret"
    webhook_secret = "whsec_" + base64.b64encode(signing_key).decode("ascii")
    monkeypatch.setenv("RESEND_WEBHOOK_SECRET", webhook_secret)
    with session_factory() as session:
        subscription = PublicStatusSubscription(
            id="a" * 32, email="complaint@example.com",
            email_hash=public_status._digest("complaint@example.com"),
            confirmed=True, last_provider_message_id="re_test_email_123",
        )
        session.add(subscription)
        session.commit()

    body = json.dumps({
        "type": "email.complained",
        "data": {"email_id": "re_test_email_123", "to": ["complaint@example.com"]},
    }, separators=(",", ":")).encode()
    message_id = "msg_resend_test_1"
    timestamp = str(int(time.time()))
    signed = message_id.encode() + b"." + timestamp.encode() + b"." + body
    signature = base64.b64encode(hmac.new(signing_key, signed, hashlib.sha256).digest()).decode()
    headers = {
        "svix-id": message_id,
        "svix-timestamp": timestamp,
        "svix-signature": "v1," + signature,
        "Content-Type": "application/json",
    }
    response = client.post("/webhooks/resend", data=body, headers=headers)
    assert response.status_code == 200
    assert response.get_json()["status"] == "accepted"
    duplicate = client.post("/webhooks/resend", data=body, headers=headers)
    assert duplicate.status_code == 200
    assert duplicate.get_json()["status"] == "duplicate"
    with session_factory() as session:
        subscription = session.get(PublicStatusSubscription, "a" * 32)
        assert subscription.confirmed is False
        assert session.query(PublicStatusEmailWebhookEvent).count() == 1


def test_resend_webhook_updates_auth_email_delivery_with_verified_full_payload(public_status_client, monkeypatch):
    client, _, _, session_factory = public_status_client
    from pesaguard.workers import status_webhook_evidence
    recorded_outcomes = []
    monkeypatch.setattr(status_webhook_evidence, "record_webhook_outcome", lambda source, outcome: recorded_outcomes.append((source, outcome)))
    signing_key = b"auth-email-webhook-test-secret"
    monkeypatch.setenv("RESEND_WEBHOOK_SECRET", "whsec_" + base64.b64encode(signing_key).decode("ascii"))
    with session_factory() as session:
        session.add(EmailNotification(
            id="auth-reset-email-1",
            tenant_id="auth-tenant-1",
            recipient_email="person@example.com",
            report_type="password_reset",
            subject="Reset your PesaGuard password",
            status="sent",
            provider="resend",
            provider_message_id="re_auth_reset_email_1",
            delivery_status="accepted",
            correlation_id="recovery-route-test",
        ))
        session.commit()

    payload = {
        "type": "email.delivered",
        "created_at": "2025-01-01T00:00:00Z",
        "data": {"email_id": "re_auth_reset_email_1", "to": ["person@example.com"]},
    }
    body = json.dumps(payload, separators=(",", ":")).encode()
    message_id = "msg_auth_email_delivered_1"
    timestamp = str(int(time.time()))
    signed = message_id.encode() + b"." + timestamp.encode() + b"." + body
    signature = base64.b64encode(hmac.new(signing_key, signed, hashlib.sha256).digest()).decode()
    headers = {
        "svix-id": message_id,
        "svix-timestamp": timestamp,
        "svix-signature": "v1," + signature,
        "Content-Type": "application/json",
    }

    response = client.post("/webhooks/resend", data=body, headers=headers)
    assert response.status_code == 200
    assert response.get_json()["communications"] == "processed"
    duplicate = client.post("/webhooks/resend", data=body, headers=headers)
    assert duplicate.status_code == 200
    assert duplicate.get_json()["status"] == "duplicate"
    assert recorded_outcomes == [("resend", "success")]
    with session_factory() as session:
        notification = session.get(EmailNotification, "auth-reset-email-1")
        assert notification.delivery_status == "delivered"
        assert notification.delivered_at is not None
        webhook_event = session.query(CommunicationWebhookEvent).filter_by(
            provider_event_id=message_id,
            event_type="email.delivered",
        ).one()
        assert webhook_event.payload == payload
        assert webhook_event.payload_hash == hashlib.sha256(body).hexdigest()
        assert session.query(CommunicationDeliveryReport).count() == 1


def test_canonical_resend_webhook_updates_assisted_onboarding_notification(
    public_status_client,
    monkeypatch,
):
    client, _, _, session_factory = public_status_client
    signing_key = b"assisted-delivery-webhook-test-secret"
    monkeypatch.setenv(
        "RESEND_WEBHOOK_SECRET",
        "whsec_" + base64.b64encode(signing_key).decode("ascii"),
    )
    provider_message_id = "re_assisted_request_ack_1"
    with session_factory() as session:
        notification = CommunicationNotification(
            id="assisted-notification-1",
            tenant_id="pesaguard-assisted-onboarding",
            channel="email",
            recipient="applicant@example.com",
            message="Assisted request acknowledgement",
            priority="normal",
            status="accepted",
            idempotency_key="assisted-request:request-1:requester",
            provider="resend",
            provider_message_id=provider_message_id,
            metadata_json={"purpose": "assisted_onboarding_request_acknowledgement"},
        )
        session.add(notification)
        session.commit()

    payload = {
        "type": "email.delivered",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "data": {"email_id": provider_message_id, "to": ["applicant@example.com"]},
    }
    body = json.dumps(payload, separators=(",", ":")).encode()
    event_id = "msg_assisted_request_delivered_1"
    timestamp = str(int(time.time()))
    signed = event_id.encode() + b"." + timestamp.encode() + b"." + body
    signature = base64.b64encode(
        hmac.new(signing_key, signed, hashlib.sha256).digest(),
    ).decode()
    headers = {
        "svix-id": event_id,
        "svix-timestamp": timestamp,
        "svix-signature": f"v1,{signature}",
        "Content-Type": "application/json",
    }

    response = client.post("/webhooks/resend", data=body, headers=headers)
    assert response.status_code == 200
    assert response.get_json()["communications"] == "processed"
    duplicate = client.post("/webhooks/resend", data=body, headers=headers)
    assert duplicate.status_code == 200
    assert duplicate.get_json()["status"] == "duplicate"
    assert duplicate.get_json()["communications"] == "duplicate"

    with session_factory() as session:
        notification = session.get(CommunicationNotification, "assisted-notification-1")
        assert notification.status == "delivered"
        assert notification.delivered_at is not None
        event = session.query(CommunicationWebhookEvent).filter_by(
            provider="resend",
            provider_event_id=event_id,
            event_type="email.delivered",
        ).one()
        assert event.tenant_id == "pesaguard-assisted-onboarding"
        assert event.processing_status == "processed"
        assert event.payload_hash == hashlib.sha256(body).hexdigest()
        report = session.query(CommunicationDeliveryReport).filter_by(
            provider="resend",
            provider_event_id=event_id,
        ).one()
        assert report.notification_id == notification.id
        assert report.tenant_id == "pesaguard-assisted-onboarding"
        assert report.status == "delivered"


@pytest.mark.parametrize(("event_type", "matched", "age_minutes", "sign", "expected"), [
    ("email.delivered", True, 1, True, "operational"),
    ("email.delivered", True, 57, True, "operational"),
    ("email.delivered", True, 59, True, "unknown"),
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
    assert delivery_service()["verified"] is False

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
    payload = client.get("/public/status").get_json()
    evidence = next(row for row in payload["measurements"] if row["id"] == "notifications-email")
    assert evidence["status"] == expected
    assert evidence["verified"] is (expected == "operational")
    assert evidence["source"] == ("provider-delivery-receipt" if expected == "operational" else "worker-heartbeat")
    assert evidence["environment"] == "production"
    measured_at = datetime.fromisoformat(evidence["observedAt"])
    valid_until = datetime.fromisoformat(evidence["validUntil"])
    assert valid_until - measured_at == timedelta(seconds=120)
    if expected == "operational":
        assert measured_at >= now
    serialized = json.dumps(payload)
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


def test_resend_webhook_rejects_invalid_and_stale_signatures(public_status_client, monkeypatch):
    client, _, _, _ = public_status_client
    signing_key = b"status-webhook-test-secret"
    monkeypatch.setenv("RESEND_WEBHOOK_SECRET", "whsec_" + base64.b64encode(signing_key).decode("ascii"))
    body = b'{"type":"email.delivered","data":{"email_id":"re_test"}}'
    response = client.post("/webhooks/resend", data=body, headers={
        "svix-id": "msg-invalid", "svix-timestamp": str(int(time.time())),
        "svix-signature": "v1,not-a-valid-signature",
    })
    assert response.status_code == 400
    stale = client.post("/webhooks/resend", data=body, headers={
        "svix-id": "msg-stale", "svix-timestamp": str(int(time.time()) - 600),
        "svix-signature": "v1,not-a-valid-signature",
    })
    assert stale.status_code == 400


def test_resend_webhook_requires_signing_secret(public_status_client, monkeypatch):
    client, _, _, _ = public_status_client
    monkeypatch.delenv("RESEND_WEBHOOK_SECRET", raising=False)
    assert client.post("/webhooks/resend", data=b"{}").status_code == 503



def test_rfc8058_one_click_unsubscribe_uses_api_query_token(public_status_client):
    client, _, _, session_factory = public_status_client
    with session_factory() as session:
        subscription = PublicStatusSubscription(
            id="b" * 32, email="oneclick@example.com",
            email_hash=public_status._digest("oneclick@example.com"), confirmed=True,
        )
        session.add(subscription)
        session.commit()
        token = public_status._unsubscribe_token(subscription.id)
    response = client.post(
        "/public/status/subscriptions/unsubscribe",
        query_string={"token": token},
        data="List-Unsubscribe=One-Click",
        content_type="application/x-www-form-urlencoded",
    )
    assert response.status_code == 200
    with session_factory() as session:
        assert session.get(PublicStatusSubscription, "b" * 32) is None


def test_status_email_uses_api_one_click_unsubscribe_header(monkeypatch):
    captured = {}

    class FakeMailer:
        def __init__(self, max_workers=1):
            pass
        def configuration_error(self):
            return None
        def send_email(self, recipient, subject, html, text, **kwargs):
            captured.update(kwargs)
            return True, "provider-message-id"

    monkeypatch.setattr(public_status, "EmailService", FakeMailer)
    app = Flask(__name__)
    with app.app_context():
        success, provider_id = public_status._deliver_email(
            "subscriber@example.com",
            "PesaGuard status update",
            "Update",
            "<p>Update</p>",
            idempotency_key="stable-key",
            unsubscribe_url="https://status.pesaguard.co.ke/?unsubscribe=abc123.def456",
            event_type="incident_update",
        )
    assert success is True
    assert provider_id == "provider-message-id"
    assert captured["headers"]["List-Unsubscribe"] == (
        "<https://api.pesaguard.co.ke/public/status/subscriptions/unsubscribe?token=abc123.def456>"
    )
    assert captured["headers"]["List-Unsubscribe-Post"] == "List-Unsubscribe=One-Click"


def test_status_event_detection_returns_all_changed_categories():
    previous = {
        "overall": "operational",
        "services": {"api": "operational"},
        "incidents": {},
        "maintenance": {},
    }
    current = {
        "overall": "degraded",
        "services": {"api": "degraded"},
        "incidents": {"incident-1": "investigating"},
        "maintenance": {"maintenance-1": "scheduled"},
    }
    payload = {
        "recentIncidents": [{"id": "incident-1", "title": "Callback delay", "status": "investigating"}],
        "recentMaintenance": [{"id": "maintenance-1", "title": "Database maintenance", "status": "scheduled"}],
    }
    events = public_status._status_events(previous, current, payload)
    assert {category for _, category, _ in events} == {"service_status", "incidents", "maintenance"}
    assert {event for event, _, _ in events} == {
        "service_status_change", "incident_opened", "maintenance_scheduled",
    }



def test_developer_api_probe_uses_only_a_configured_pesaguard_origin(monkeypatch):
    monkeypatch.setenv("PESAGUARD_STATUS_DEVELOPER_API_BASE_URL", "https://docs.pesaguard.co.ke")
    monkeypatch.delenv("PESAGUARD_STATUS_DEVELOPER_API_URL", raising=False)
    monkeypatch.setitem(public_status._site_cache, "checked_at", 0.0)
    monkeypatch.setitem(public_status._site_cache, "services", [])
    observed = []

    def fake_probe(service_id, name, url):
        observed.append((service_id, url))
        return {"id": service_id, "name": name, "status": "operational"}

    monkeypatch.setattr(public_status, "_probe_site", fake_probe)
    services = public_status._site_services()
    assert any(item["id"] == "developer-api" for item in services)
    assert ("developer-api", "https://docs.pesaguard.co.ke/health/ready") in observed

    monkeypatch.setenv("PESAGUARD_STATUS_DEVELOPER_API_URL", "https://legacy.onrender.com/health/ready")
    monkeypatch.delenv("PESAGUARD_STATUS_DEVELOPER_API_BASE_URL", raising=False)
    monkeypatch.setitem(public_status._site_cache, "checked_at", 0.0)
    observed.clear()
    with Flask(__name__).app_context():
        services = public_status._site_services()
    assert not any(item["id"] == "developer-api" for item in services)
    assert not any(service_id == "developer-api" for service_id, _ in observed)
    monkeypatch.setenv("PESAGUARD_STATUS_DEVELOPER_API_BASE_URL", "https://legacy.onrender.com")
    assert public_status_operations._developer_platform_operations()["status"] == "invalid_configuration"




def test_status_event_detection_notifies_new_timeline_updates_without_state_change():
    previous = {
        "overall": "operational", "services": {"api": "operational"},
        "incidents": {"incident-1": "investigating"},
        "incident_updates": {"incident-1": "2026-11-06T10:00:00Z"},
        "maintenance": {"maintenance-1": "scheduled"},
        "maintenance_updates": {"maintenance-1": "2026-11-06T10:00:00Z"},
    }
    current = {
        "overall": "operational", "services": {"api": "operational"},
        "incidents": {"incident-1": "investigating"},
        "incident_updates": {"incident-1": "2026-11-06T10:05:00Z"},
        "maintenance": {"maintenance-1": "scheduled"},
        "maintenance_updates": {"maintenance-1": "2026-11-06T10:06:00Z"},
    }
    payload = {
        "recentIncidents": [{"id": "incident-1", "status": "investigating", "updated": "2026-11-06T10:05:00Z"}],
        "recentMaintenance": [{"id": "maintenance-1", "status": "scheduled", "updated": "2026-11-06T10:06:00Z"}],
    }
    events = public_status._status_events(previous, current, payload)
    assert {(event, category) for event, category, _ in events} == {
        ("incident_update", "incidents"), ("maintenance_update", "maintenance"),
    }


def test_provider_delivery_cannot_hide_missing_email_worker(public_status_client, monkeypatch):
    client, _, _, _ = public_status_client
    monkeypatch.setattr(public_status_operations, "_has_recent_email_delivery", lambda *_: True)
    payload = client.get("/public/status").get_json()
    service = next(row for row in payload["services"] if row["id"] == "notifications")
    measurement = next(row for row in payload["measurements"] if row["id"] == "notifications-email")
    assert service["status"] == "unknown"
    assert service["verified"] is False
    assert measurement["status"] == "unknown"


def test_email_pipeline_evidence_requires_clear_backlog_and_provider_outcome(public_status_client):
    _, _, _, session_factory = public_status_client
    now = datetime.now(timezone.utc)
    with session_factory() as session:
        notification = CommunicationNotification(
            id="email-pipeline-evidence", tenant_id="private-tenant", channel="email",
            recipient="private@example.com", message="private message",
            idempotency_key="email-pipeline-evidence", status="queued",
            provider_outcome="not_submitted", created_at=now, updated_at=now,
        )
        entry = CommunicationOutboxEntry(
            id="email-pipeline-outbox", notification_id=notification.id,
            tenant_id=notification.tenant_id, status="pending", available_at=now,
            created_at=now,
        )
        session.add_all((notification, entry))
        session.commit()
        assert public_status_operations._email_pipeline_state(session, now) == "unknown"
        assert public_status_operations._email_pipeline_state(session, now + timedelta(minutes=6)) == "degraded"
        entry.status = "completed"
        notification.provider_outcome = "accepted"
        session.commit()
        assert public_status_operations._email_pipeline_state(session, now) == "unknown"
        notification.provider_outcome = "delivered"
        session.commit()
        assert public_status_operations._email_pipeline_state(session, now) == "operational"
        notification.provider_outcome = "failed"
        session.commit()
        assert public_status_operations._email_pipeline_state(session, now) == "degraded"


def test_email_delivery_cannot_hide_pending_work(public_status_client, monkeypatch):
    client, _, _, session_factory = public_status_client
    monkeypatch.setattr(public_status_operations, "_has_recent_email_delivery", lambda *_: True)
    token = "heartbeat-secret-thats-long-enough-for-tests"
    monkeypatch.setenv("PESAGUARD_STATUS_HEARTBEAT_TOKEN", token)
    assert client.post(
        "/internal/status/heartbeat",
        headers={"Authorization": "Bearer " + token},
        json={"serviceId": "notifications-email", "instanceId": "test-worker",
              "status": "operational", "environment": "production"},
    ).status_code == 202
    now = datetime.now(timezone.utc)
    with session_factory() as session:
        session.add(CommunicationNotification(
            id="pending-email-evidence", tenant_id="private-tenant", channel="email",
            recipient="private@example.com", message="private message",
            idempotency_key="pending-email-evidence", status="queued",
            provider_outcome="not_submitted", created_at=now, updated_at=now,
        ))
        session.add(CommunicationOutboxEntry(
            id="pending-email-outbox", notification_id="pending-email-evidence",
            tenant_id="private-tenant", status="pending", available_at=now, created_at=now,
        ))
        session.commit()
    payload = client.get("/public/status").get_json()
    measurement = next(row for row in payload["measurements"] if row["id"] == "notifications-email")
    assert measurement["status"] == "unknown"
    assert measurement["verified"] is False
    with session_factory() as session:
        entry = session.get(CommunicationOutboxEntry, "pending-email-outbox")
        entry.available_at = now - timedelta(minutes=6)
        session.commit()
    payload = client.get("/public/status").get_json()
    measurement = next(row for row in payload["measurements"] if row["id"] == "notifications-email")
    assert measurement["status"] == "degraded"
    assert measurement["verified"] is True
    assert measurement["source"] == "provider-outbox-outcome"


def _signed_resend_receipt(client, monkeypatch, event_type, data, *, event_id="msg_test", occurred=None):
    key = b"local-only-webhook-fixture"
    monkeypatch.setenv("RESEND_WEBHOOK_SECRET", "whsec_" + base64.b64encode(key).decode())
    body = json.dumps({"type": event_type, "created_at": occurred, "data": data}).encode()
    timestamp = str(int(time.time()))
    signed = b".".join([event_id.encode(), timestamp.encode(), body])
    digest = base64.b64encode(hmac.new(key, signed, hashlib.sha256).digest()).decode()
    return client.post("/webhooks/resend", data=body, headers={
        "svix-id": event_id, "svix-timestamp": timestamp, "svix-signature": "v1," + digest,
    })


@pytest.mark.parametrize("sender", ["Other <sender@another.example>", "onboarding@resend.dev", None])
def test_resend_foreign_complaint_cannot_suppress_by_recipient(public_status_client, monkeypatch, sender):
    client, _, _, factory = public_status_client
    with factory() as db:
        db.add(PublicStatusSubscription(
            id="a" * 32, email="subscriber@example.com", confirmed=True,
            email_hash=public_status._digest("subscriber@example.com"), last_provider_message_id="local",
        ))
        db.commit()
    response = _signed_resend_receipt(client, monkeypatch, "email.complained", {
        "email_id": "foreign", "from": sender, "to": ["subscriber@example.com"],
    })
    assert response.status_code == 200
    assert response.get_json() == {"status": "ignored"}
    with factory() as db:
        assert db.get(PublicStatusSubscription, "a" * 32).confirmed
        assert db.query(CommunicationWebhookEvent).count() == 0
        assert db.query(PublicStatusEmailWebhookEvent).count() == 0


def test_resend_old_suppression_preserves_new_consent(public_status_client, monkeypatch):
    client, _, _, factory = public_status_client
    now = datetime.now(timezone.utc)
    with factory() as db:
        db.add(PublicStatusSubscription(
            id="a" * 32, email="subscriber@example.com", confirmed=True, confirmed_at=now,
            email_hash=public_status._digest("subscriber@example.com"), last_provider_message_id="local",
        ))
        db.commit()
    response = _signed_resend_receipt(client, monkeypatch, "email.suppressed", {
        "email_id": "local", "created_at": (now + timedelta(hours=1)).isoformat(),
    }, occurred=(now - timedelta(days=1)).isoformat())
    assert response.status_code == 200
    with factory() as db:
        assert db.get(PublicStatusSubscription, "a" * 32).confirmed
        assert db.query(CommunicationWebhookEvent).count() == 0
        assert db.query(PublicStatusEmailWebhookEvent).one().occurred_at.date() == (now - timedelta(days=1)).date()


def test_resend_minimal_pending_receipt_can_match_late_auth_email(public_status_client, monkeypatch):
    client, _, _, factory = public_status_client
    monkeypatch.setenv("RESEND_FROM_EMAIL", "Billing <billing@example.org>")
    data = {"email_id": "late", "from": "Billing <billing@example.org>", "to": ["person@example.com"],
            "subject": "Private", "tags": {"secret": "private"}}
    created = "2026-01-01T00:00:00Z"
    response = _signed_resend_receipt(client, monkeypatch, "email.delivered", data, occurred=created)
    assert response.get_json()["communications"] == "pending_review"
    with factory() as db:
        event = db.query(CommunicationWebhookEvent).one()
        assert event.tenant_id is None
        assert event.payload == {"type": "email.delivered", "data": {"email_id": "late"}, "created_at": created}
        assert db.query(PublicStatusEmailWebhookEvent).one().recipient_hash is None
        db.add(EmailNotification(
            id="auth", tenant_id="tenant-a", recipient_email="person@example.com", report_type="password_reset",
            subject="Private", status="sent", provider="resend", provider_message_id="late",
            delivery_status="accepted", correlation_id="late-auth",
        ))
        db.commit()
    for expected in ("processed", "duplicate"):
        response = _signed_resend_receipt(client, monkeypatch, "email.delivered", data, occurred=created)
        assert response.get_json()["communications"] == expected
    with factory() as db:
        assert db.get(EmailNotification, "auth").delivery_status == "delivered"
        assert db.query(CommunicationDeliveryReport).count() == 1
        assert db.query(CommunicationWebhookEvent).one().tenant_id == "tenant-a"
        db.query(CommunicationDeliveryReport).delete()
        db.commit()
    response = _signed_resend_receipt(client, monkeypatch, "email.delivered", data, occurred=created)
    assert response.status_code == 503


def test_resend_failed_commit_requires_retry(public_status_client, monkeypatch, caplog):
    from sqlalchemy.exc import IntegrityError

    client, _, _, factory = public_status_client
    monkeypatch.setenv("RESEND_FROM_EMAIL", "status@example.org")
    data = {"email_id": "local", "from": "status@example.org"}

    def fail_commit(_session):
        raise IntegrityError("private-sql-marker", {}, Exception("private-error-marker"))

    with monkeypatch.context() as patch:
        patch.setattr(factory.class_, "commit", fail_commit)
        response = _signed_resend_receipt(client, monkeypatch, "email.sent", data)
    assert response.status_code == 503
    assert "private-sql-marker" not in caplog.text and "private-error-marker" not in caplog.text
    with factory() as db:
        assert db.query(CommunicationWebhookEvent).count() == db.query(PublicStatusEmailWebhookEvent).count() == 0
    assert _signed_resend_receipt(client, monkeypatch, "email.sent", data).status_code == 200
    conflict = _signed_resend_receipt(client, monkeypatch, "email.sent", dict(data, email_id="other"))
    assert conflict.status_code == 409
