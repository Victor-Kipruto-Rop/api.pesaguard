"""Public status feed and opt-in email change notifications."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from threading import Lock
from time import monotonic
from typing import Any, Callable

from flask import Blueprint, current_app, jsonify, request
import requests
from sqlalchemy.exc import IntegrityError

from email_service import EmailService
from models import PublicStatusSubscription

STATUS_SITE_URL = "https://status.pesaguard.victorkipruto.com/"
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
TOKEN_TTL = timedelta(hours=24)
SITE_PROBES = (
    (
        "public-website",
        "Public Website",
        os.getenv("PESAGUARD_STATUS_PUBLIC_WEBSITE_URL", "https://pesaguard.co.ke/"),
    ),
    (
        "tenant-dashboard",
        "Tenant Dashboard",
        os.getenv(
            "PESAGUARD_STATUS_TENANT_DASHBOARD_URL",
            os.getenv("PESAGUARD_DASHBOARD_URL", "https://dashboard.pesaguard.victorkipruto.com/"),
        ),
    ),
    (
        "developer-platform",
        "Developer Platform",
        os.getenv(
            "PESAGUARD_STATUS_DEVELOPER_PLATFORM_URL",
            os.getenv("PESAGUARD_DEVELOPER_URL", "https://developers.pesaguard.victorkipruto.com/"),
        ),
    ),
    (
        "documentation",
        "Documentation",
        os.getenv(
            "PESAGUARD_STATUS_DOCUMENTATION_URL",
            "https://docs.pesaguard.victorkipruto.com/",
        ),
    ),
)
DEVELOPER_API_HEALTH_URL = os.getenv("PESAGUARD_DEVELOPER_API_HEALTH_URL", "").strip()
DEVELOPER_API_HEALTH_HOST = os.getenv("PESAGUARD_DEVELOPER_API_HEALTH_HOST", "").strip()
_SITE_CACHE_SECONDS = 30
_site_cache_lock = Lock()
_site_cache: dict[str, Any] = {"checked_at": 0.0, "services": []}
_site_probe_pool = ThreadPoolExecutor(
    max_workers=len(SITE_PROBES) + 1,
    thread_name_prefix="status-site-probe",
)

HEALTH_CHECK_DEFINITIONS = (
    ("overall-api-health", "Overall API health", "Application", "api", None, None),
    ("application-liveness", "Application liveness", "Application", "liveness", None, None),
    ("application-startup-status", "Application startup status", "Application", "startup", None, None),
    ("application-readiness", "Application readiness", "Application", "readiness", None, None),
    ("postgresql-database-health", "PostgreSQL database health", "Dependencies", "postgresql", None, None),
    ("database-connection-pool-status", "Database connection pool status", "Dependencies", "database_pool", None, None),
    ("redis-health", "Redis health", "Dependencies", "redis", None, None),
    ("queue-system-health", "Queue system health", "Dependencies", "queue", None, None),
    ("background-worker-health", "Background worker health", "Dependencies", "worker", None, None),
    ("kafka-redpanda-health", "Kafka/Redpanda health", "Dependencies", "kafka", None, None),
    ("reconciliation-engine-health", "Reconciliation engine health", "Financial processing", "reconciliation", None, None),
    ("transaction-ingestion-health", "Transaction ingestion health", "Financial processing", "transaction_ingestion", None, None),
    ("mpesa-daraja-integration-health", "M-Pesa Daraja integration health", "Financial processing", "daraja", None, None),
    ("callback-processing-health", "Callback processing health", "Financial processing", "callback_processing", None, None),
    ("webhook-delivery-health", "Webhook delivery health", "Financial processing", "webhook_delivery", None, None),
    ("fraud-risk-detection-health", "Fraud and risk detection service health", "Financial processing", "risk", None, None),
    ("notification-service-health", "Notification service health", "Communications", "notification", None, None),
    ("authentication-service-health", "Authentication service health", "Platform services", "authentication", None, None),
    ("organization-onboarding-service-health", "Organization onboarding service health", "Platform services", "onboarding", None, None),
    ("organization-verification-service-health", "Organization verification service health", "Platform services", "verification", None, None),
    ("tenant-isolation-safeguards", "Tenant isolation safeguards", "Platform services", "tenant_isolation", None, None),
    ("audit-logging-health", "Audit logging health", "Platform services", "audit_logging", None, None),
    ("file-storage-health", "File storage health", "Platform services", "file_storage", None, None),
    ("report-generation-health", "Report generation health", "Platform services", "reports", None, None),
    ("data-export-health", "Data export health", "Platform services", "exports", None, None),
    ("scheduled-jobs-health", "Scheduled jobs health", "Platform services", "scheduled_jobs", None, None),
    ("email-delivery-health", "Email delivery health", "Communications", "email", None, None),
    ("websocket-connection-health", "WebSocket connection health", "Realtime", "realtime", None, None),
    ("sse-connection-health", "Server-Sent Events (SSE) health", "Realtime", "realtime", None, None),
    ("api-response-latency", "API response latency", "Performance metrics", "api", "request_p95_ms", "ms"),
    ("api-error-rate", "API error rate", "Performance metrics", "api", "error_rate", "ratio"),
    ("request-throughput", "Request throughput", "Performance metrics", "api", "request_rate_per_second", "requests/s"),
    ("cpu-utilization", "CPU utilization", "Resources", "api", "cpu_percent", "%"),
    ("memory-utilization", "Memory utilization", "Resources", "api", "ram_percent", "%"),
    ("disk-utilization", "Disk utilization", "Resources", "api", "disk_percent", "%"),
    ("database-query-performance", "Database query performance", "Performance metrics", "database", "db_query_p95_ms", "ms"),
    ("queue-backlog-processing-delays", "Queue backlog and processing delays", "Performance metrics", "redis", "queue_backlog", "jobs"),
    ("failed-retried-jobs", "Failed and retried jobs", "Performance metrics", "redis", "event_retries", "jobs"),
    ("transaction-processing-latency", "Transaction processing latency", "Financial processing", "transaction", "transaction_processing_p95_ms", "ms"),
    ("reconciliation-completion-rate", "Reconciliation completion rate", "Financial processing", "reconciliation", "reconciliation_completion_rate", "%"),
    ("callback-processing-latency", "Callback processing latency", "Financial processing", "webhook_ingestion", "callback_processing_p95_ms", "ms"),
    ("integration-connectivity-status", "Integration connectivity status", "Integrations", "integrations", None, None),
    ("rate-limiting-service-health", "Rate-limiting service health", "Platform services", "rate_limiting", None, None),
    ("secrets-configuration-validation", "Secrets and configuration validation", "Platform services", "configuration", None, None),
    ("tls-certificate-validity", "TLS certificate validity", "Integrations", "tls_certificate", None, None),
    ("metrics-collection-health", "Metrics collection health", "Observability", "metrics", None, None),
    ("logging-pipeline-health", "Logging pipeline health", "Observability", "logging", None, None),
    ("distributed-tracing-health", "Distributed tracing health", "Observability", "tracing", None, None),
    ("alert-delivery-health", "Alert delivery health", "Observability", "alerts", None, None),
    ("external-uptime-monitoring", "External uptime monitoring", "Observability", "external_sites", None, None),
    ("dependency-timeout-detection", "Dependency timeout detection", "Resilience", "api", "timeouts", "timeouts"),
    ("service-degradation-detection", "Service degradation detection", "Resilience", "api", None, None),
    ("incident-detection-recovery", "Incident detection and recovery", "Resilience", None, None, None),
    ("graceful-shutdown-status", "Graceful shutdown status", "Resilience", "shutdown", None, None),
    ("health-check-history", "Health-check history", "History", None, None, None),
    ("service-uptime-statistics", "Service uptime statistics", "History", None, None, None),
    ("health-check-response-time", "Health-check response time", "Performance metrics", "api", "health_check_response_ms", "ms"),
    ("dependency-failure-history", "Dependency failure history", "History", None, None, None),
    ("resource-exhaustion-detection", "Resource exhaustion detection", "Resources", "api", "resource_pressure", None),
    ("automated-health-check-tests", "Automated health-check tests", "Quality", None, None, None),
)


def _probe_site(
    service_id: str,
    name: str,
    url: str,
    require_success: bool = False,
    host_header: str = "",
) -> dict[str, Any]:
    latency_ms = None
    try:
        headers = {"Host": host_header} if host_header else None
        started = monotonic()
        response = requests.get(
            url,
            headers=headers,
            timeout=(1, 2),
            allow_redirects=False,
            stream=True,
        )
        latency_ms = round((monotonic() - started) * 1000)
        try:
            successful = 200 <= response.status_code < 300
            reachable = response.status_code < 400
            status = "operational" if (successful if require_success else reachable) else "outage"
        finally:
            response.close()
    except requests.Timeout:
        status = "unknown"
    except requests.ConnectionError:
        status = "outage"
    except requests.RequestException:
        status = "unknown"
    result: dict[str, Any] = {
        "id": service_id,
        "name": name,
        "status": status,
        "description": "Public HTTP reachability check from the PesaGuard API.",
    }
    if latency_ms is not None:
        result["latency"] = latency_ms
    return result


def _site_services() -> list[dict[str, str]]:
    now = monotonic()
    with _site_cache_lock:
        if now - _site_cache["checked_at"] < _SITE_CACHE_SECONDS:
            return list(_site_cache["services"])
    futures = [
        _site_probe_pool.submit(_probe_site, service_id, name, url)
        for service_id, name, url in SITE_PROBES
    ]
    probes = list(SITE_PROBES)
    if DEVELOPER_API_HEALTH_URL:
        probes.append(("developer-api", "Developer API", DEVELOPER_API_HEALTH_URL))
    services = []
    deadline = monotonic() + 4
    if DEVELOPER_API_HEALTH_URL:
        futures.append(_site_probe_pool.submit(
            _probe_site,
            "developer-api",
            "Developer API",
            DEVELOPER_API_HEALTH_URL,
            True,
            DEVELOPER_API_HEALTH_HOST,
        ))
    for (service_id, name, _), future in zip(probes, futures):
        try:
            services.append(future.result(timeout=max(0, deadline - monotonic())))
        except FutureTimeoutError:
            current_app.logger.warning("Public status HTTP probe timed out for %s.", service_id)
            services.append({
                "id": service_id,
                "name": name,
                "status": "unknown",
                "description": "The public HTTP reachability check timed out.",
            })
        except Exception:
            current_app.logger.exception("Public status HTTP probe failed for %s.", service_id)
            services.append({
                "id": service_id,
                "name": name,
                "status": "unknown",
                "description": "The public HTTP reachability check failed.",
            })
    with _site_cache_lock:
        _site_cache["checked_at"] = monotonic()
        _site_cache["services"] = services
    return list(services)


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _status_secret() -> bytes:
    secret = os.getenv("JWT_SECRET_KEY", "").encode("utf-8")
    if len(secret) < 32:
        raise RuntimeError("JWT_SECRET_KEY must be configured to sign status unsubscribe links.")
    return hmac.new(secret, b"pesaguard-public-status-unsubscribe-v1", hashlib.sha256).digest()


def _unsubscribe_token(subscription_id: str) -> str:
    signature = hmac.new(
        _status_secret(),
        subscription_id.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
    return f"{subscription_id}.{signature}"


def _valid_unsubscribe_token(token: str) -> str | None:
    try:
        subscription_id, signature = token.split(".", 1)
    except ValueError:
        return None
    if not re.fullmatch(r"[a-f0-9]{32}", subscription_id):
        return None
    expected = _unsubscribe_token(subscription_id).split(".", 1)[1]
    return subscription_id if hmac.compare_digest(signature, expected) else None


def build_public_status_payload(
    health: dict[str, Any],
    *,
    include_external_probes: bool = True,
) -> dict[str, Any]:
    """Map internal dependency details to a small, safe public health contract."""
    status_map = {"ok": "operational", "degraded": "degraded", "failed": "outage"}
    raw_status = health.get("status")
    api_status = status_map.get(raw_status, "unknown")
    checked_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    checks = health.get("checks")
    checks = checks if isinstance(checks, dict) else {}

    def check_status(check_id: str) -> str:
        check = checks.get(check_id)
        check_status = check.get("status") if isinstance(check, dict) else None
        return status_map.get(check_status, "unknown")

    def combine_statuses(*statuses: str) -> str:
        if "outage" in statuses:
            return "outage"
        if "degraded" in statuses:
            return "degraded"
        return "operational" if all(status == "operational" for status in statuses) else "unknown"

    metrics = health.get("metrics")
    metrics = metrics if isinstance(metrics, dict) else {}
    direct_statuses = {
        "liveness": "application_liveness",
        "startup": "application_startup",
        "readiness": "application_readiness",
        "database_pool": "database_pool",
        "worker": "worker",
        "reconciliation": "reconciliation",
        "risk": "risk",
        "notification": "notification",
        "authentication": "authentication",
        "onboarding": "onboarding",
        "verification": "verification",
        "tenant_isolation": "tenant_isolation",
        "audit_logging": "audit_logging",
        "file_storage": "file_storage",
        "reports": "reports",
        "exports": "exports",
        "scheduled_jobs": "scheduled_jobs",
        "email": "email",
        "realtime": "realtime",
        "configuration": "configuration",
        "metrics": "metrics",
        "logging": "logging",
        "tracing": "tracing",
        "alerts": "alerts",
        "shutdown": "shutdown",
    }

    def metric_status(metric_name: str, value: float) -> str:
        if metric_name in {
            "request_p95_ms",
            "db_query_p95_ms",
            "transaction_processing_p95_ms",
            "callback_processing_p95_ms",
            "health_check_response_ms",
        }:
            return "outage" if value >= 5000 else "degraded" if value >= 2000 else "operational"
        if metric_name in {"error_rate"}:
            return "outage" if value >= 0.2 else "degraded" if value >= 0.05 else "operational"
        if metric_name in {"cpu_percent", "ram_percent", "disk_percent"}:
            return "outage" if value >= 95 else "degraded" if value >= 85 else "operational"
        if metric_name == "queue_backlog":
            return "outage" if value >= 5000 else "degraded" if value >= 1000 else "operational"
        if metric_name in {"timeouts", "event_retries"}:
            return "outage" if value >= 100 else "degraded" if value > 0 else "operational"
        if metric_name == "reconciliation_completion_rate":
            return "outage" if value < 90 else "degraded" if value < 98 else "operational"
        return "unknown"

    def health_check_status(source: str | None, check_id: str) -> tuple[str, str]:
        if source == "api":
            if check_id == "overall-api-health":
                return api_status, "Core API dependency readiness"
            if check_id == "service-degradation-detection":
                return api_status, "Aggregate Core API readiness state"
            return "unknown", "no direct API performance measurement is configured"
        if source == "external_sites":
            site_statuses = [service.get("status") for service in probed_services.values()]
            if not site_statuses:
                return "unknown", "no external HTTP probes are configured"
            if "outage" in site_statuses:
                return "outage", "configured external HTTP probes"
            if "degraded" in site_statuses:
                return "degraded", "configured external HTTP probes"
            if all(status == "operational" for status in site_statuses):
                return "operational", "configured external HTTP probes"
            return "unknown", "one or more configured external HTTP probes are inconclusive"

        if source == "postgresql":
            database = checks.get("database")
            if not isinstance(database, dict) or database.get("type") not in {"postgresql", "postgres"}:
                return "unknown", "PostgreSQL dialect is not confirmed by the database probe"
            return check_status("database"), "Core API PostgreSQL connectivity"
        if source == "transaction_ingestion":
            status = combine_statuses(
                check_status("database"),
                check_status("webhook_ingestion"),
            )
            return status, "Core API database and inbound webhook readiness checks"

        check_id = direct_statuses.get(source or "", source)
        if check_id in checks:
            return check_status(check_id), f"Core API {check_id} check"
        return "unknown", "no health signal is configured"

    probed_services = (
        {service["id"]: service for service in _site_services()}
        if include_external_probes
        else {}
    )
    health_checks = []
    for check_id, name, category, source, metric_name, unit in HEALTH_CHECK_DEFINITIONS:
        status, provenance = health_check_status(source, check_id)
        value = metrics.get(metric_name) if metric_name else None
        if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value):
            status = metric_status(metric_name, float(value))
            if metric_name == "health_check_response_ms":
                provenance = "this health-check build"
            elif metric_name in {"request_p95_ms", "error_rate", "timeouts", "db_query_p95_ms"}:
                provenance = "process-local backend telemetry"
            else:
                provenance = "backend telemetry"
            threshold_description = (
                "configured status thresholds are applied."
                if status != "unknown"
                else "no status threshold is configured."
            )
            description = (
                f"Measured from {provenance} ({metric_name}); "
                f"{threshold_description}"
            )
            if metric_name == "error_rate":
                value = round(float(value) * 100, 3)
                unit = "%"
        else:
            value = None
            if metric_name:
                status = "unknown"
            description = (
                "No direct measurement is available; " + provenance + "."
                if source
                else "No persistent health history or automated test result is connected."
            )
        health_check = {
            "id": check_id,
            "name": name,
            "category": category,
            "status": status,
            "description": description,
            "value": value,
            "unit": unit,
            "source": provenance,
        }
        health_checks.append(health_check)

    webhook_status = combine_statuses(
        check_status("webhook_ingestion"),
        check_status("webhook_delivery"),
    )
    transaction_ingestion_status, _ = health_check_status(
        "transaction_ingestion",
        "transaction-ingestion-health",
    )
    services = [
        probed_services.get("public-website", {
            "id": "public-website", "name": "Public Website", "status": "unknown",
            "description": "No public HTTP reachability measurement is available.",
        }),
        probed_services.get("tenant-dashboard", {
            "id": "tenant-dashboard", "name": "Tenant Dashboard", "status": "unknown",
            "description": "No dashboard HTTP reachability measurement is available.",
        }),
        probed_services.get("developer-platform", {
            "id": "developer-platform", "name": "Developer Platform", "status": "unknown",
            "description": "No developer platform HTTP reachability measurement is available.",
        }),
        probed_services.get("documentation", {
            "id": "documentation", "name": "Documentation", "status": "unknown",
            "description": "No documentation HTTP reachability measurement is available.",
        }),
        {
            "id": "core-api",
            "name": "Core API",
            "status": api_status,
            "description": "Status derived from Core API dependency readiness.",
        },
        probed_services.get("developer-api", {
            "id": "developer-api", "name": "Developer API", "status": "unknown",
            "description": "No developer API health-check URL is configured.",
        }),
        {
            "id": "authentication-access",
            "name": "Authentication & Access",
            "status": check_status("authentication"),
            "description": "Authentication and access-control health reported by the Core API.",
        },
        {
            "id": "organization-onboarding",
            "name": "Organization Onboarding & Verification",
            "status": check_status("onboarding"),
            "description": "Organization onboarding and verification health reported by the Core API.",
        },
        {
            "id": "daraja",
            "name": "M-Pesa Daraja Integration",
            "status": check_status("daraja"),
            "description": "Daraja OAuth connectivity reported by the Core API.",
        },
        {
            "id": "transaction-ingestion",
            "name": "Transaction Ingestion",
            "status": transaction_ingestion_status,
            "description": "Inbound webhook readiness and database connectivity reported by the Core API.",
        },
        {
            "id": "transaction-processing",
            "name": "Transaction Processing",
            "status": "unknown",
            "description": "No transaction-worker heartbeat is currently exposed to status monitoring.",
        },
        {
            "id": "reconciliation",
            "name": "Reconciliation Engine",
            "status": "unknown",
            "description": "No reconciliation-worker heartbeat is currently exposed to status monitoring.",
        },
        {
            "id": "risk-fraud",
            "name": "Risk & Fraud Detection",
            "status": check_status("risk"),
            "description": "Risk and fraud service health reported by the Core API.",
        },
        {
            "id": "reports-exports",
            "name": "Reports & Data Exports",
            "status": check_status("reports"),
            "description": "Report generation and data export health reported by the Core API.",
        },
        {
            "id": "webhooks",
            "name": "Webhooks",
            "status": webhook_status,
            "description": "Inbound webhook readiness, including signature and tenant configuration.",
        },
        {
            "id": "notifications-email",
            "name": "Notifications & Email Delivery",
            "status": "unknown",
            "description": "No end-to-end email delivery health check is currently exposed.",
        },
        {
            "id": "background-processing",
            "name": "Background Processing",
            "status": "unknown",
            "description": "No queue-worker health signal is currently exposed to status monitoring.",
        },
        {
            "id": "database",
            "name": "Database Services",
            "status": check_status("database"),
            "description": "Relational database connectivity reported by the Core API.",
        },
        {
            "id": "api-performance",
            "name": "API Performance & Availability",
            "status": "unknown",
            "description": (
                "No aggregate API performance threshold is configured; API health remains "
                "available in the individual health checks."
            ),
        },
    ]
    service_statuses = {service["status"] for service in services}
    if "outage" in service_statuses:
        overall = "outage"
    elif "degraded" in service_statuses:
        overall = "degraded"
    else:
        overall = api_status

    descriptions = {
        "operational": "Core API dependencies and measured services report operational; some capabilities remain unverified.",
        "degraded": "One or more measured API dependencies or public sites report reduced health.",
        "outage": "One or more measured API dependencies or public sites report a failure.",
        "unknown": "The API returned an unrecognized health state; service health cannot be confirmed.",
    }
    labels = {
        "operational": "Monitored services operational",
        "degraded": "Degraded performance",
        "outage": "Service disruption detected",
        "unknown": "Status unavailable",
    }
    return {
        "version": "1.0.0",
        "generatedAt": checked_at,
        "lastUpdated": checked_at,
        "dataSource": "PesaGuard API health checks",
        "verified": (
            overall != "unknown"
            and all(check["status"] != "unknown" for check in health_checks)
            and all(service["status"] != "unknown" for service in services)
        ),
        "note": (
            "Health checks use direct backend signals only. Unsupported capabilities and "
            "unavailable metrics are reported as unknown, never inferred from API or "
            "database connectivity. Health history and automated test results are not connected."
        ),
        "overall": {
            "status": overall,
            "label": labels[overall],
            "description": descriptions[overall],
        },
        "services": services,
        "healthChecks": health_checks,
    }


def _deliver_email(recipient: str, subject: str, text: str, html: str) -> tuple[bool, str | None]:
    """Send one email using the existing TLS-configured SMTP service."""
    try:
        mailer = EmailService(max_workers=1)
        configuration_error = mailer.configuration_error()
        if configuration_error:
            return False, configuration_error
        sent, error = mailer.send_email(recipient, subject, html, text)
        return sent, error
    except Exception:
        current_app.logger.exception("Public status email delivery failed.")
        return False, "email delivery failed"


def _fingerprint(payload: dict[str, Any]) -> str:
    stable = {
        "overall": (payload.get("overall") or {}).get("status"),
        "services": sorted(
            (service.get("id"), service.get("status"))
            for service in payload.get("services", [])
            if isinstance(service, dict)
        ),
    }
    serialized = json.dumps(stable, sort_keys=True, separators=(",", ":"))
    return _digest(serialized)


def create_public_status_blueprint(
    session_factory: Callable[[], Any],
    health_payload_provider: Callable[[], dict[str, Any]],
    email_sender: Callable[[str, str, str, str], tuple[bool, str | None]] | None = None,
) -> Blueprint:
    blueprint = Blueprint("public_status", __name__)
    send_email = email_sender or _deliver_email

    @blueprint.get("/public/status")
    def public_status():
        started = monotonic()
        health = health_payload_provider()
        payload = build_public_status_payload(health)
        api_performance = next(
            service for service in payload["services"]
            if service["id"] == "api-performance"
        )
        api_performance["latency"] = round((monotonic() - started) * 1000)
        code = 200 if payload["overall"]["status"] == "operational" else 503
        return jsonify(payload), code

    @blueprint.post("/public/status/subscriptions")
    def subscribe():
        payload = request.get_json(silent=True)
        address = payload.get("email") if isinstance(payload, dict) else None
        if not isinstance(address, str) or len(address) > 254 or not EMAIL_PATTERN.fullmatch(address.strip()):
            return jsonify({"error": "invalid_email", "message": "Enter a valid email address."}), 400
        address = address.strip().lower()

        mailer = EmailService(max_workers=1) if email_sender is None else None
        if mailer is not None and mailer.configuration_error():
            current_app.logger.error("Status subscriptions are disabled because SMTP is not configured.")
            return jsonify({
                "error": "email_delivery_unavailable",
                "message": "Email updates are temporarily unavailable. Please try again later.",
            }), 503

        token = secrets.token_urlsafe(32)
        session = session_factory()
        try:
            email_hash = _digest(address)
            subscription = session.query(PublicStatusSubscription).filter_by(email_hash=email_hash).one_or_none()
            if subscription is not None and subscription.confirmed:
                return jsonify({
                    "message": "If this address can receive status updates, a confirmation email has been sent.",
                }), 202
            if subscription is None:
                subscription = PublicStatusSubscription(
                    id=uuid.uuid4().hex,
                    email=address,
                    email_hash=email_hash,
                )
                session.add(subscription)
            subscription.confirmation_token_hash = _digest(token)
            subscription.confirmation_expires_at = datetime.now(timezone.utc) + TOKEN_TTL
            subscription.email = address
            session.commit()
            confirm_url = f"{STATUS_SITE_URL}?confirm={token}"
            unsubscribe_url = f"{STATUS_SITE_URL}?unsubscribe={_unsubscribe_token(subscription.id)}"
            text = (
                "Confirm your PesaGuard status email subscription by opening:\n"
                f"{confirm_url}\n\n"
                "If you did not request this, ignore this email. To remove this pending request:\n"
                f"{unsubscribe_url}"
            )
            html = (
                '<p>Confirm your PesaGuard status email subscription:</p>'
                f'<p><a href="{confirm_url}">Review and confirm subscription</a></p>'
                '<p>If you did not request this, ignore this email. You can also '
                f'<a href="{unsubscribe_url}">remove this request</a>.</p>'
            )
            sent, error = send_email(address, "Confirm PesaGuard status updates", text, html)
            if not sent:
                current_app.logger.error("Status subscription confirmation email was not delivered: %s", error)
                return jsonify({
                    "error": "confirmation_delivery_failed",
                    "message": "The confirmation email could not be sent. Please try again later.",
                }), 502
            return jsonify({
                "message": "Check your email for a link to confirm your status subscription.",
            }), 202
        except IntegrityError:
            session.rollback()
            return jsonify({
                "message": "If this address can receive status updates, a confirmation email has been sent.",
            }), 202
        except Exception:
            session.rollback()
            current_app.logger.exception("Unable to create a public status subscription.")
            return jsonify({
                "error": "subscription_unavailable",
                "message": "The subscription could not be created. Please try again later.",
            }), 503
        finally:
            session.close()

    @blueprint.post("/public/status/subscriptions/confirm")
    def confirm_subscription():
        payload = request.get_json(silent=True)
        token = payload.get("token") if isinstance(payload, dict) else None
        if not isinstance(token, str) or len(token) > 128:
            return jsonify({"error": "invalid_confirmation", "message": "This confirmation link is invalid or expired."}), 400
        session = session_factory()
        try:
            subscription = session.query(PublicStatusSubscription).filter_by(
                confirmation_token_hash=_digest(token),
                confirmed=False,
            ).one_or_none()
            now = datetime.now(timezone.utc)
            if (subscription is None or subscription.confirmation_expires_at is None or
                    subscription.confirmation_expires_at.replace(tzinfo=timezone.utc) < now):
                return jsonify({"error": "invalid_confirmation", "message": "This confirmation link is invalid or expired."}), 400
            subscription.confirmed = True
            subscription.confirmed_at = now
            subscription.confirmation_token_hash = None
            subscription.confirmation_expires_at = None
            session.commit()
            return jsonify({"message": "Your PesaGuard status email subscription is confirmed."}), 200
        except Exception:
            session.rollback()
            current_app.logger.exception("Unable to confirm a public status subscription.")
            return jsonify({"error": "confirmation_unavailable", "message": "The subscription could not be confirmed."}), 503
        finally:
            session.close()

    @blueprint.post("/public/status/subscriptions/unsubscribe")
    def unsubscribe():
        payload = request.get_json(silent=True)
        token = payload.get("token") if isinstance(payload, dict) else None
        subscription_id = _valid_unsubscribe_token(token) if isinstance(token, str) and len(token) <= 128 else None
        if subscription_id is None:
            return jsonify({"error": "invalid_unsubscribe", "message": "This unsubscribe link is invalid."}), 400
        session = session_factory()
        try:
            subscription = session.get(PublicStatusSubscription, subscription_id)
            if subscription is not None:
                session.delete(subscription)
                session.commit()
            return jsonify({"message": "This email address has been unsubscribed from status updates."}), 200
        except Exception:
            session.rollback()
            current_app.logger.exception("Unable to remove a public status subscription.")
            return jsonify({"error": "unsubscribe_unavailable", "message": "The subscription could not be removed."}), 503
        finally:
            session.close()

    @blueprint.post("/public/status/monitor")
    def monitor_status():
        expected_token = os.getenv("PESAGUARD_STATUS_MONITOR_TOKEN", "")
        supplied = request.headers.get("Authorization", "")
        if len(expected_token) < 32:
            return jsonify({"error": "monitor_not_configured"}), 503
        if not supplied.startswith("Bearer ") or not hmac.compare_digest(
                supplied[7:].strip(), expected_token):
            return jsonify({"error": "unauthorized"}), 401

        try:
            payload = build_public_status_payload(health_payload_provider())
            fingerprint = _fingerprint(payload)
            session = session_factory()
            sent_count = 0
            failed_count = 0
            try:
                subscribers = session.query(PublicStatusSubscription).filter_by(confirmed=True).all()
                for subscriber in subscribers:
                    if subscriber.last_status_fingerprint is None:
                        subscriber.last_status_fingerprint = fingerprint
                        continue
                    if subscriber.last_status_fingerprint == fingerprint:
                        continue

                    unsubscribe_url = (
                        f"{STATUS_SITE_URL}?unsubscribe={_unsubscribe_token(subscriber.id)}"
                    )
                    lines = [
                        f"Status: {payload['overall']['label']}",
                        f"Updated: {payload['lastUpdated']}",
                        "",
                        "Covered services:",
                    ]
                    lines.extend(
                        f"- {service['name']}: {service['status']}"
                        for service in payload["services"]
                    )
                    lines.extend(["", f"Manage this subscription: {unsubscribe_url}"])
                    text = "\n".join(lines)
                    html_services = "".join(
                        f"<li>{service['name']}: {service['status']}</li>"
                        for service in payload["services"]
                    )
                    html = (
                        f"<p>PesaGuard service status changed: <strong>{payload['overall']['label']}</strong></p>"
                        f"<p>Updated: {payload['lastUpdated']}</p>"
                        f"<ul>{html_services}</ul>"
                        f'<p><a href="{unsubscribe_url}">Unsubscribe from status emails</a></p>'
                    )
                    sent, error = send_email(
                        subscriber.email,
                        f"PesaGuard status update: {payload['overall']['label']}",
                        text,
                        html,
                    )
                    if sent:
                        subscriber.last_status_fingerprint = fingerprint
                        sent_count += 1
                    else:
                        failed_count += 1
                        current_app.logger.error(
                            "Public status change email delivery failed for subscription id=%s: %s",
                            subscriber.id,
                            error,
                        )
                session.commit()
            except Exception:
                session.rollback()
                raise
            finally:
                session.close()
            if failed_count:
                return jsonify({
                    "status": "partial_failure",
                    "emails_sent": sent_count,
                    "emails_failed": failed_count,
                }), 502
            return jsonify({"status": "ok", "emails_sent": sent_count}), 200
        except Exception:
            current_app.logger.exception("Public status monitoring job failed.")
            return jsonify({"error": "status_monitor_failed"}), 503

    return blueprint
