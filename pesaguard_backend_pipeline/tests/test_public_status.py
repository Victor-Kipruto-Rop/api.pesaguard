from __future__ import annotations

import re
from concurrent.futures import TimeoutError as FutureTimeoutError

import pytest
from flask import Flask
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from models import Base, PublicStatusSubscription
import public_status


@pytest.fixture()
def public_status_client(monkeypatch):
    monkeypatch.setenv("JWT_SECRET_KEY", "test-status-signing-secret-with-32-bytes")
    monkeypatch.setenv("PESAGUARD_STATUS_MONITOR_TOKEN", "monitor-token-that-is-long-enough")
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine, tables=[PublicStatusSubscription.__table__])
    session_factory = sessionmaker(bind=engine, expire_on_commit=False)
    health = {
        "status": "ok",
        "checks": {
            "database": {"status": "ok", "type": "postgresql"},
            "kafka": {"status": "ok"},
            "redis": {"status": "ok"},
            "daraja": {"status": "ok"},
            "webhook_ingestion": {"status": "ok"},
        },
    }
    monkeypatch.setattr(public_status, "_site_services", lambda: [
        {"id": "public-website", "name": "Public Website", "status": "operational"},
        {"id": "tenant-dashboard", "name": "Tenant Dashboard", "status": "operational"},
        {"id": "developer-platform", "name": "Developer Platform", "status": "operational"},
        {"id": "documentation", "name": "Documentation", "status": "operational"},
        {"id": "developer-api", "name": "Developer API", "status": "operational"},
    ])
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
    with app.test_client() as client:
        yield client, health, deliveries, session_factory
    engine.dispose()


def test_public_status_publishes_all_requested_services(public_status_client):
    client, _, _, _ = public_status_client
    response = client.get("/public/status")

    assert response.status_code == 200
    payload = response.get_json()
    services = {service["id"]: service for service in payload["services"]}
    assert {service["name"] for service in payload["services"]} == {
        "Public Website",
        "Tenant Dashboard",
        "Developer Platform",
        "Documentation",
        "Core API",
        "Developer API",
        "Authentication & Access",
        "Organization Onboarding & Verification",
        "M-Pesa Daraja Integration",
        "Transaction Ingestion",
        "Transaction Processing",
        "Reconciliation Engine",
        "Risk & Fraud Detection",
        "Reports & Data Exports",
        "Webhooks",
        "Notifications & Email Delivery",
        "Background Processing",
        "Database Services",
        "API Performance & Availability",
    }
    assert len(services) == 19
    assert services["public-website"]["status"] == "operational"
    assert services["tenant-dashboard"]["status"] == "operational"
    assert services["developer-platform"]["status"] == "operational"
    assert services["documentation"]["status"] == "operational"
    assert services["developer-api"]["status"] == "operational"
    assert services["daraja"]["status"] == "operational"
    assert services["database"]["status"] == "operational"
    assert services["transaction-processing"]["status"] == "unknown"
    assert services["reconciliation"]["status"] == "unknown"
    assert services["notifications-email"]["status"] == "unknown"
    assert services["background-processing"]["status"] == "unknown"
    assert isinstance(services["api-performance"]["latency"], int)
    assert services["api-performance"]["latency"] >= 0
    assert payload["verified"] is False


def test_public_status_publishes_every_requested_health_check(public_status_client):
    client, _, _, _ = public_status_client
    response = client.get("/public/status")

    assert response.status_code == 200
    payload = response.get_json()
    checks = {check["name"]: check for check in payload["healthChecks"]}
    expected = {
        "Overall API health",
        "Application liveness",
        "Application startup status",
        "Application readiness",
        "PostgreSQL database health",
        "Database connection pool status",
        "Redis health",
        "Queue system health",
        "Background worker health",
        "Kafka/Redpanda health",
        "Reconciliation engine health",
        "Transaction ingestion health",
        "M-Pesa Daraja integration health",
        "Callback processing health",
        "Webhook delivery health",
        "Fraud and risk detection service health",
        "Notification service health",
        "Authentication service health",
        "Organization onboarding service health",
        "Organization verification service health",
        "Tenant isolation safeguards",
        "Audit logging health",
        "File storage health",
        "Report generation health",
        "Data export health",
        "Scheduled jobs health",
        "Email delivery health",
        "WebSocket connection health",
        "Server-Sent Events (SSE) health",
        "API response latency",
        "API error rate",
        "Request throughput",
        "CPU utilization",
        "Memory utilization",
        "Disk utilization",
        "Database query performance",
        "Queue backlog and processing delays",
        "Failed and retried jobs",
        "Transaction processing latency",
        "Reconciliation completion rate",
        "Callback processing latency",
        "Integration connectivity status",
        "Rate-limiting service health",
        "Secrets and configuration validation",
        "TLS certificate validity",
        "Metrics collection health",
        "Logging pipeline health",
        "Distributed tracing health",
        "Alert delivery health",
        "External uptime monitoring",
        "Dependency timeout detection",
        "Service degradation detection",
        "Incident detection and recovery",
        "Graceful shutdown status",
        "Health-check history",
        "Service uptime statistics",
        "Health-check response time",
        "Dependency failure history",
        "Resource exhaustion detection",
        "Automated health-check tests",
    }

    assert set(checks) == expected
    assert all(check["status"] in {"operational", "degraded", "outage", "unknown"} for check in checks.values())
    assert checks["PostgreSQL database health"]["status"] == "operational"
    assert checks["Queue system health"]["status"] == "unknown"
    assert checks["Health-check history"]["status"] == "unknown"
    assert checks["API response latency"]["value"] is None
    assert checks["Authentication service health"]["status"] == "unknown"
    assert checks["Organization onboarding service health"]["status"] == "unknown"
    assert checks["Fraud and risk detection service health"]["status"] == "unknown"
    assert checks["TLS certificate validity"]["status"] == "unknown"
    assert checks["Rate-limiting service health"]["status"] == "unknown"
    assert checks["Integration connectivity status"]["status"] == "unknown"


def test_unmeasured_capabilities_are_not_inferred_from_api_readiness(public_status_client):
    client, _, _, _ = public_status_client

    response = client.get("/public/status")
    checks = {check["id"]: check for check in response.get_json()["healthChecks"]}

    assert checks["background-worker-health"]["status"] == "unknown"
    assert checks["reconciliation-engine-health"]["status"] == "unknown"
    assert checks["database-connection-pool-status"]["status"] == "unknown"
    assert checks["authentication-service-health"]["status"] == "unknown"
    assert checks["queue-system-health"]["status"] == "unknown"


def test_configured_queue_and_worker_signals_are_published(public_status_client):
    client, health, _, _ = public_status_client
    health["status"] = "degraded"
    health["checks"].update({
        "queue": {"status": "ok"},
        "worker": {"status": "ok"},
        "scheduled_jobs": {"status": "failed"},
        "notification": {"status": "ok"},
        "callback_processing": {"status": "ok"},
        "integrations": {"status": "ok"},
    })

    response = client.get("/public/status")
    checks = {check["id"]: check for check in response.get_json()["healthChecks"]}

    assert checks["queue-system-health"]["status"] == "operational"
    assert checks["background-worker-health"]["status"] == "operational"
    assert checks["scheduled-jobs-health"]["status"] == "outage"
    assert checks["notification-service-health"]["status"] == "operational"
    assert checks["callback-processing-health"]["status"] == "operational"
    assert checks["integration-connectivity-status"]["status"] == "operational"
    assert checks["service-degradation-detection"]["status"] == "degraded"


def test_postgresql_health_is_unknown_when_the_database_probe_is_not_postgresql(public_status_client):
    client, health, _, _ = public_status_client
    health["checks"]["database"]["type"] = "sqlite"

    response = client.get("/public/status")
    checks = {check["id"]: check for check in response.get_json()["healthChecks"]}

    assert checks["postgresql-database-health"]["status"] == "unknown"


def test_transaction_ingestion_fails_when_its_database_dependency_fails(public_status_client):
    client, health, _, _ = public_status_client
    health["checks"]["database"]["status"] = "failed"

    response = client.get("/public/status")
    checks = {check["id"]: check for check in response.get_json()["healthChecks"]}

    assert checks["transaction-ingestion-health"]["status"] == "outage"


def test_measured_metrics_use_thresholds_and_unknown_without_a_threshold(public_status_client):
    client, health, _, _ = public_status_client
    health["metrics"] = {
        "request_p95_ms": 2500,
        "error_rate": 0.5,
        "db_query_p95_ms": 12,
        "request_rate_per_second": 10,
    }

    response = client.get("/public/status")
    checks = {check["id"]: check for check in response.get_json()["healthChecks"]}

    assert checks["api-response-latency"]["status"] == "degraded"
    assert checks["api-error-rate"]["status"] == "outage"
    assert checks["api-error-rate"]["value"] == 50
    assert "process-local" in checks["api-error-rate"]["description"]
    assert checks["database-query-performance"]["status"] == "operational"
    assert checks["request-throughput"]["status"] == "unknown"
    assert "no status threshold" in checks["request-throughput"]["description"]


def test_webhook_readiness_failure_is_visible_on_status_page(public_status_client):
    client, health, _, _ = public_status_client
    health["checks"]["webhook_ingestion"]["status"] = "failed"

    response = client.get("/public/status")
    services = {service["id"]: service for service in response.get_json()["services"]}

    assert response.status_code == 503
    assert services["webhooks"]["status"] == "outage"
    assert services["transaction-ingestion"]["status"] == "outage"


def test_public_site_outage_degrades_the_overall_status(public_status_client, monkeypatch):
    client, _, _, _ = public_status_client
    monkeypatch.setattr(public_status, "_site_services", lambda: [
        {"id": "public-website", "name": "Public website", "status": "outage"},
    ])

    response = client.get("/public/status")

    assert response.status_code == 503
    assert response.get_json()["overall"]["status"] == "outage"


def test_email_subscribe_confirm_monitor_change_and_unsubscribe(public_status_client):
    client, health, deliveries, session_factory = public_status_client
    response = client.post("/public/status/subscriptions", json={"email": "Updates@Example.com"})

    assert response.status_code == 202
    assert response.get_json()["message"].startswith("Check your email")
    assert len(deliveries) == 1
    assert deliveries[0]["recipient"] == "updates@example.com"
    confirmation_token = re.search(r"\?confirm=([A-Za-z0-9_-]+)", deliveries[0]["text"]).group(1)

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
    assert "Core API: degraded" in deliveries[-1]["text"]
    assert "unsubscribe=" in deliveries[-1]["text"]

    unchanged = client.post("/public/status/monitor", headers=monitor_headers)
    assert unchanged.status_code == 200
    assert unchanged.get_json()["emails_sent"] == 0
    assert len(deliveries) == 2

    unsubscribe_token = re.search(r"\?unsubscribe=([A-Fa-f0-9.]+)", deliveries[-1]["text"]).group(1)
    removed = client.post(
        "/public/status/subscriptions/unsubscribe",
        json={"token": unsubscribe_token},
    )
    assert removed.status_code == 200
    with session_factory() as session:
        assert session.query(PublicStatusSubscription).count() == 0


def test_subscription_rejects_invalid_addresses_and_monitor_requires_secret(public_status_client):
    client, _, _, _ = public_status_client
    assert client.post("/public/status/subscriptions", json={"email": "not-an-email"}).status_code == 400
    assert client.post("/public/status/monitor").status_code == 401
    assert client.post(
        "/public/status/monitor",
        headers={"Authorization": "Bearer incorrect"},
    ).status_code == 401


def test_site_probe_timeout_is_reported_as_unknown_not_raised(monkeypatch):
    class TimedOutProbe:
        def result(self, timeout):
            raise FutureTimeoutError()

    monkeypatch.setattr(public_status, "SITE_PROBES", (
        ("public-website", "Public website", "https://pesaguard.co.ke/"),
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


def test_developer_api_probe_requires_a_successful_health_response(monkeypatch):
    class Response:
        status_code = 404

        def close(self):
            pass

    monkeypatch.setattr(public_status.requests, "get", lambda *args, **kwargs: Response())

    result = public_status._probe_site(
        "developer-api",
        "Developer API",
        "http://developer-api/actuator/health/readiness",
        require_success=True,
    )

    assert result["status"] == "outage"


def test_developer_api_probe_can_set_the_expected_internal_host_header(monkeypatch):
    class Response:
        status_code = 200

        def close(self):
            pass

    observed_headers = {}

    def get(url, **kwargs):
        observed_headers.update(kwargs.get("headers") or {})
        return Response()

    monkeypatch.setattr(public_status.requests, "get", get)

    result = public_status._probe_site(
        "developer-api",
        "Developer API",
        "http://developer_backend:8080/actuator/health/readiness",
        require_success=True,
        host_header="127.0.0.1:8080",
    )

    assert result["status"] == "operational"
    assert observed_headers == {"Host": "127.0.0.1:8080"}


def test_connection_refusal_is_reported_as_an_outage(monkeypatch):
    def fail_to_connect(*args, **kwargs):
        raise public_status.requests.ConnectionError("private host detail")

    monkeypatch.setattr(public_status.requests, "get", fail_to_connect)

    result = public_status._probe_site(
        "public-website",
        "Public Website",
        "http://public_site:3000/",
    )

    assert result["status"] == "outage"
    assert "private host detail" not in str(result)
