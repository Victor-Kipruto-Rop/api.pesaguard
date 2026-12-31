"""Public status feed and opt-in email change notifications."""

from __future__ import annotations

import hashlib
import base64
import html as html_lib
import hmac
import json
import os
import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from threading import Lock
from time import monotonic
from typing import Any, Callable
from urllib.parse import parse_qs, urlparse

from flask import Blueprint, current_app, jsonify, request
import requests
from sqlalchemy.exc import IntegrityError

from email_service import EmailService
from communications.urls import api_url, status_url
from models import PublicStatusEmailWebhookEvent, PublicStatusSnapshot, PublicStatusSubscription
from public_status_catalog import (
    PUBLIC_SERVICE_CATEGORIES,
    aggregate_service_statuses,
    overall_status,
    public_status_payload,
)
from status_email_templates import render_status_email

STATUS_SITE_URL = "https://status.pesaguard.co.ke/"
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
TOKEN_TTL = timedelta(hours=24)
SITE_PROBES = (
    ("api-performance", "API Performance & Availability", "https://api.pesaguard.co.ke/auth/sign-in/options"),
    ("public-website", "Public Website", "https://www.pesaguard.co.ke/"),
    ("tenant-dashboard", "Tenant Dashboard", "https://app.pesaguard.co.ke/"),
    ("developer-platform", "Developer Platform", "https://docs.pesaguard.co.ke/"),
    ("documentation", "Documentation", "https://docs.pesaguard.co.ke/"),
    ("status-site", "Status Website", STATUS_SITE_URL),
)
_SITE_CACHE_SECONDS = 30
_site_cache_lock = Lock()
_site_cache: dict[str, Any] = {"checked_at": 0.0, "services": []}
_site_probe_pool = ThreadPoolExecutor(max_workers=12, thread_name_prefix="status-site-probe")


def _probe_site(service_id: str, name: str, url: str) -> dict[str, Any]:
    started = monotonic()
    latency_ms: float | None = None
    try:
        response = requests.get(url, timeout=(1, 2), allow_redirects=False, stream=True)
        latency_ms = round((monotonic() - started) * 1000, 1)
        try:
            if 200 <= response.status_code < 400:
                status = "degraded" if latency_ms > 1000 else "operational"
                if service_id == "api-performance":
                    try:
                        body = response.json()
                        if (not isinstance(body, dict) or body.get("password_enabled") is not True
                                or body.get("mfa") is not True):
                            status = "degraded"
                    except ValueError:
                        status = "degraded"
            elif response.status_code == 429:
                status = "degraded"
            elif response.status_code >= 500:
                status = "outage"
            else:
                status = "degraded"
        finally:
            response.close()
    except requests.RequestException:
        status = "unknown"
    return {
        "id": service_id,
        "name": name,
        "status": status,
        "latency": latency_ms,
        "description": (
            "Public authentication route availability, response contract, and latency."
            if service_id == "api-performance"
            else "Public HTTP reachability check from the PesaGuard API."
        ),
    }


def _site_services() -> list[dict[str, str]]:
    probes = list(SITE_PROBES)
    developer_api_url = os.getenv("PESAGUARD_STATUS_DEVELOPER_API_URL", "").strip()
    developer_api_base = os.getenv("PESAGUARD_STATUS_DEVELOPER_API_BASE_URL", "").strip().rstrip("/")
    if not developer_api_url and developer_api_base:
        developer_api_url = developer_api_base + "/health/ready"
    if developer_api_url:
        parsed = urlparse(developer_api_url)
        local_probe = parsed.hostname in {"localhost", "127.0.0.1"} and parsed.scheme == "http"
        if (
            (parsed.scheme == "https" and parsed.hostname and (
                parsed.hostname == "pesaguard.co.ke"
                or parsed.hostname.endswith(".pesaguard.co.ke")
            ))
            or local_probe
        ) and not parsed.username and not parsed.password and not parsed.query and not parsed.fragment:
            probes.append(("developer-api", "Developer API readiness", developer_api_url))
        else:
            current_app.logger.warning("Ignoring invalid PESAGUARD_STATUS_DEVELOPER_API_URL; use an HTTPS PesaGuard host without credentials or query parameters.")
    now = monotonic()
    with _site_cache_lock:
        if now - _site_cache["checked_at"] < _SITE_CACHE_SECONDS:
            return list(_site_cache["services"])
    futures = [
        _site_probe_pool.submit(_probe_site, service_id, name, url)
        for service_id, name, url in probes
    ]
    services = []
    deadline = monotonic() + 4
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


def build_public_status_payload(health: dict[str, Any]) -> dict[str, Any]:
    """Map internal dependency details to a small, safe public health contract."""
    status_map = {"ok": "operational", "degraded": "degraded", "failed": "outage"}
    raw_status = health.get("status")
    overall = status_map.get(raw_status, "unknown")
    checked_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    check_names = {
        "database": ("Database Services", "Relational database connectivity."),
        "kafka": ("Event Processing", "Kafka broker connectivity."),
        "redis": ("Redis & Cache", "Redis connectivity."),
        "daraja": ("M-Pesa Daraja Integration", "Safaricom Daraja connectivity."),
    }
    checks = health.get("checks")
    checks = checks if isinstance(checks, dict) else {}
    services = [{
        "id": "core-api",
        "name": "Core API",
        "status": overall,
        "description": "Internal API readiness and dependency health.",
    }]
    for check_id, (name, description) in check_names.items():
        check = checks.get(check_id)
        check_status = check.get("status") if isinstance(check, dict) else None
        service = {
            "id": check_id,
            "name": name,
            "status": status_map.get(check_status, "unknown"),
            "description": description,
        }
        if check_id == "daraja" and isinstance(check, dict) and isinstance(check.get("checkedAt"), str):
            service["observedAt"] = check["checkedAt"]
        services.append(service)
    services.extend(_site_services())
    if not any(service.get("id") == "developer-api" for service in services):
        services.append({
            "id": "developer-api",
            "name": "Developer API",
            "status": "unknown",
            "description": "The developer portal backend has no configured production readiness probe yet.",
        })
    services.extend([
            {
                "id": "authentication-access",
                "name": "Authentication & Access",
                "status": "unknown",
                "description": "A dedicated authentication readiness signal has not been configured.",
            },
            {
                "id": "organization-onboarding",
                "name": "Organization Onboarding",
                "status": "unknown",
                "description": "A dedicated organization verification readiness signal has not been configured.",
            },
            {
                "id": "risk-fraud",
                "name": "Risk & Fraud",
                "status": "unknown",
                "description": "A dedicated risk and fraud readiness signal has not been configured.",
            },
            {
                "id": "reports-exports",
                "name": "Reports & Exports",
                "status": "unknown",
                "description": "A dedicated reporting readiness signal has not been configured.",
            },
    ])
    services.append({
            "id": "transaction-ingestion",
            "name": "Transaction ingestion",
            "status": "unknown",
            "description": "A dedicated ingestion-worker readiness signal has not been configured.",
        })
    service_statuses = {service["status"] for service in services}
    if "outage" in service_statuses:
        overall = "outage"
    elif "degraded" in service_statuses:
        overall = "degraded"

    descriptions = {
        "operational": "All measured API dependencies and reachable public sites report operational.",
        "degraded": "One or more measured API dependencies or public sites report reduced health.",
        "outage": "One or more measured API dependencies or public sites report a failure.",
        "unknown": "The API returned an unrecognized health state; service health cannot be confirmed.",
    }
    labels = {
        "operational": "Covered services operational",
        "degraded": "Degraded performance",
        "outage": "Service disruption detected",
        "unknown": "Status unavailable",
    }
    return {
        "version": "1.0.0",
        "generatedAt": checked_at,
        "lastUpdated": checked_at,
        "dataSource": "PesaGuard API health checks",
        "verified": overall != "unknown",
        "note": (
            "Live health is sourced from PesaGuard API dependency checks and external HTTP probes. "
            "Public incidents and maintenance windows are loaded from the PesaGuard operations registry. "
            "Uptime history is based on persisted monitor samples; services without a direct health signal "
            "remain unknown."
        ),
        "overall": {
            "status": overall,
            "label": labels[overall],
            "description": descriptions[overall],
        },
        "services": services,
    }


MONITOR_MEASUREMENT_IDS = (
    "core-api", "api-performance", "database", "redis", "kafka", "daraja",
    "tenant-dashboard", "authentication-access", "transaction-ingestion",
    "transaction-processing", "background-processing", "webhooks",
    "reconciliation", "workflow-scheduler", "notifications-email",
)


def _monitor_measurements(
    payload: dict[str, Any], *, functional_evidence: dict[str, dict] | None = None
) -> list[dict[str, Any]]:
    """Expose bounded, sanitized dependency evidence without changing public categories."""
    from public_status_operations import EMAIL_DELIVERY_OBSERVATION_SECONDS, EMAIL_DELIVERY_SOURCE, EMAIL_FAILURE_SOURCE

    environment = os.getenv("PESAGUARD_ENVIRONMENT", "development").strip().lower()
    observed = datetime.now(timezone.utc)
    services = {item.get("id"): item for item in payload.get("services", []) if isinstance(item, dict)}
    measurements = []
    permitted_functional_sources = {
        "authentication-access": ("production-authenticated-session", "production-auth-response"),
        **dict.fromkeys(("transaction-ingestion", "transaction-processing", "background-processing", "webhooks"),
                        "production-payment-receipt"),
        "reconciliation": "production-reconciliation-run",
        "workflow-scheduler": "production-scheduler-execution",
    }
    for service_id in MONITOR_MEASUREMENT_IDS:
        service = services.get(service_id, {})
        evidence = (functional_evidence or {}).get(service_id)
        if (environment == "production" and evidence and evidence.get("id") == service_id
                and evidence.get("source") in (
                    permitted_functional_sources.get(service_id)
                    if isinstance(permitted_functional_sources.get(service_id), tuple)
                    else (permitted_functional_sources.get(service_id),)
                )
                and evidence.get("environment") == environment and evidence.get("verified") is True):
            # A recent functional success must never erase a current worker,
            # queue, or provider failure observed by another direct probe.
            severity = {"operational": 0, "degraded": 1, "outage": 2}
            candidate = evidence.get("status")
            if candidate in severity and severity.get(service.get("status"), -1) <= severity[candidate]:
                try:
                    evidence_at = datetime.fromisoformat(evidence["observedAt"].replace("Z", "+00:00"))
                    expires_at = datetime.fromisoformat(evidence["validUntil"].replace("Z", "+00:00"))
                    fresh = (evidence_at.tzinfo is not None and expires_at.tzinfo is not None
                             and evidence_at <= observed + timedelta(seconds=5)
                             and expires_at > observed)
                    if service_id in {
                        "transaction-processing", "background-processing", "webhooks",
                        "reconciliation", "workflow-scheduler",
                    }:
                        heartbeat_at = datetime.fromisoformat(service["lastSeenAt"].replace("Z", "+00:00"))
                        fresh = (fresh and heartbeat_at.tzinfo is not None
                                 and timedelta(0) <= observed - heartbeat_at <= timedelta(seconds=120))
                except (KeyError, TypeError, ValueError, AttributeError):
                    fresh = False
                if fresh:
                    measurements.append(evidence)
                    continue
        status = service.get("status", "unknown")
        if status not in {"operational", "degraded", "outage", "maintenance", "unknown"}:
            status = "unknown"
        source = "worker-heartbeat" if service_id in {
            "transaction-ingestion", "transaction-processing", "background-processing",
            "webhooks", "reconciliation", "workflow-scheduler", "notifications-email",
        } else "api-health-check" if service_id in {
            "core-api", "database", "redis", "kafka", "daraja",
        } else "http-probe" if service_id in {"api-performance", "tenant-dashboard"} else "unconfigured"
        if (
            service_id == "notifications-email"
            and status == "operational"
            and service.get("verified") is True
            and service.get("evidenceSource") == EMAIL_DELIVERY_SOURCE
        ):
            source = EMAIL_DELIVERY_SOURCE
        if (service_id == "notifications-email" and status == "degraded"
                and service.get("verified") is True
                and service.get("evidenceSource") == EMAIL_FAILURE_SOURCE):
            source = EMAIL_FAILURE_SOURCE
        if service.get("evidenceSource") == "rq-queue" and service_id in {
            "transaction-processing", "background-processing",
        }:
            source = "rq-queue"
        if service.get("evidenceSource") == "import-outcome" and service_id == "transaction-ingestion":
            source = "import-outcome"
        if service.get("evidenceSource") == "workflow-cycle" and service_id == "workflow-scheduler":
            source = "workflow-cycle"
        if service.get("evidenceSource") == "reconciliation-progress" and service_id == "reconciliation":
            source = "reconciliation-progress"
        if service.get("evidenceSource") == "webhook-progress" and service_id == "webhooks":
            source = "webhook-progress"
        observed_at = observed
        source_observed_at = (
            service.get("evidenceObservedAt") if source in {EMAIL_DELIVERY_SOURCE, EMAIL_FAILURE_SOURCE}
            else service.get("observedAt")
        )
        if source_observed_at and source in {
            EMAIL_DELIVERY_SOURCE, EMAIL_FAILURE_SOURCE, "api-health-check", "rq-queue", "workflow-cycle",
            "import-outcome", "reconciliation-progress", "webhook-progress",
        }:
            try:
                observed_at = datetime.fromisoformat(source_observed_at.replace("Z", "+00:00"))
                if observed_at.tzinfo is None:
                    raise ValueError("naive observation")
            except (TypeError, ValueError, AttributeError):
                observed_at = observed
                status = "unknown"
        if source == "worker-heartbeat":
            heartbeat_at = service.get("lastSeenAt")
            try:
                observed_at = datetime.fromisoformat(heartbeat_at.replace("Z", "+00:00")) if heartbeat_at else observed
                if observed_at.tzinfo is None:
                    raise ValueError("naive heartbeat")
            except (TypeError, ValueError, AttributeError):
                observed_at = observed
                status = "unknown"
        # A process heartbeat is liveness evidence, not evidence of queue progress,
        # delivery, or successful financial processing.
        if source in {"unconfigured", "worker-heartbeat"}:
            status = "unknown"
        validity = observed_at + timedelta(
            seconds=EMAIL_DELIVERY_OBSERVATION_SECONDS if source == EMAIL_DELIVERY_SOURCE else 120
        )
        if source in {"rq-queue", "workflow-cycle", "import-outcome", "reconciliation-progress", "webhook-progress"} and status == "operational":
            heartbeat_at = service.get("lastSeenAt")
            try:
                heartbeat_time = datetime.fromisoformat(heartbeat_at.replace("Z", "+00:00"))
                if heartbeat_time.tzinfo is None:
                    raise ValueError("naive heartbeat")
                validity = min(validity, heartbeat_time + timedelta(seconds=120))
            except (TypeError, ValueError, AttributeError):
                status = "unknown"
        if validity <= observed_at:
            validity = observed_at + timedelta(seconds=1)
            status = "unknown"
        if validity <= observed or observed_at > observed + timedelta(seconds=5):
            status = "unknown"
        measurements.append({
            "id": service_id,
            "status": status,
            "verified": status != "unknown",
            "observedAt": observed_at.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
            "source": source,
            "environment": environment,
            "validUntil": validity.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
        })
    return measurements


def _deliver_email(
    recipient: str,
    subject: str,
    text: str,
    html: str,
    *,
    idempotency_key: str | None = None,
    unsubscribe_url: str | None = None,
    event_type: str = "status_update",
) -> tuple[bool, str | None]:
    """Deliver through Resend (preferred) or the explicitly selected SMTP fallback."""
    try:
        mailer = EmailService(max_workers=1)
        configuration_error = mailer.configuration_error()
        if configuration_error:
            return False, configuration_error
        headers = {}
        if unsubscribe_url:
            parsed_unsubscribe = urlparse(unsubscribe_url)
            token = parse_qs(parsed_unsubscribe.query).get("unsubscribe", []) or parse_qs(parsed_unsubscribe.fragment).get("unsubscribe", [])
            if token:
                one_click_url = api_url(
                    "/public/status/subscriptions/unsubscribe",
                    query={"token": token[0]},
                )
                headers["List-Unsubscribe"] = f"<{one_click_url}>"
                headers["List-Unsubscribe-Post"] = "List-Unsubscribe=One-Click"
        return mailer.send_email(
            recipient, subject, html, text,
            idempotency_key=idempotency_key,
            headers=headers or None,
            tags=[{"name": "product", "value": "status"}, {"name": "event", "value": event_type[:64]}],
        )
    except Exception:
        current_app.logger.exception("Public status email delivery failed.")
        return False, "email delivery failed"


STATUS_NOTIFICATION_CATEGORIES = {"service_status", "incidents", "maintenance"}


def _notification_preferences(value: Any) -> dict[str, bool] | None:
    if value is None:
        return {"service_status": True, "incidents": True, "maintenance": True}
    if not isinstance(value, dict) or set(value) - STATUS_NOTIFICATION_CATEGORIES:
        return None
    if any(key in value and not isinstance(value[key], bool) for key in STATUS_NOTIFICATION_CATEGORIES):
        return None
    preferences = {key: value.get(key, False) is True for key in STATUS_NOTIFICATION_CATEGORIES}
    return preferences if any(preferences.values()) else None


def _status_event_snapshot(payload: dict[str, Any]) -> dict[str, Any]:
    incidents = payload.get("recentIncidents") or payload.get("activeIncidents") or []
    maintenance = payload.get("recentMaintenance") or payload.get("activeMaintenance") or []
    return {
        "overall": (payload.get("overall") or {}).get("status"),
        "services": {
            str(item.get("id")): str(item.get("status") or "unknown")
            for item in payload.get("services", []) if isinstance(item, dict) and item.get("id")
        },
        "incidents": {
            str(item.get("id")): str(item.get("status") or "unknown")
            for item in incidents if isinstance(item, dict) and item.get("id")
        },
        "incident_updates": {
            str(item.get("id")): str(item.get("updated") or (
                (item.get("timeline") or [{}])[-1].get("timestamp") if isinstance(item.get("timeline"), list) and item.get("timeline") else ""
            ))
            for item in incidents if isinstance(item, dict) and item.get("id")
        },
        "maintenance": {
            str(item.get("id")): str(item.get("status") or "unknown")
            for item in maintenance if isinstance(item, dict) and item.get("id")
        },
        "maintenance_updates": {
            str(item.get("id")): str(item.get("updated") or (
                (item.get("timeline") or [{}])[-1].get("timestamp") if isinstance(item.get("timeline"), list) and item.get("timeline") else ""
            ))
            for item in maintenance if isinstance(item, dict) and item.get("id")
        },
    }


def _status_events(previous: dict[str, Any] | None, current: dict[str, Any], payload: dict[str, Any]) -> list[tuple[str, str, dict[str, Any] | None]]:
    """Return every independently changed notification category for this poll."""
    previous = previous if isinstance(previous, dict) else {}
    events: list[tuple[str, str, dict[str, Any] | None]] = []
    old_incidents = previous.get("incidents") if isinstance(previous.get("incidents"), dict) else {}
    new_incidents = current.get("incidents") if isinstance(current.get("incidents"), dict) else {}
    incident_rows = payload.get("recentIncidents") or payload.get("activeIncidents") or []
    incident_by_id = {str(item.get("id")): item for item in incident_rows if isinstance(item, dict) and item.get("id")}
    old_incident_updates = previous.get("incident_updates") if isinstance(previous.get("incident_updates"), dict) else {}
    new_incident_updates = current.get("incident_updates") if isinstance(current.get("incident_updates"), dict) else {}
    for incident_id, status in new_incidents.items():
        incident = incident_by_id.get(incident_id)
        if incident and incident.get("source") == "monitor":
            continue
        if incident_id not in old_incidents and status != "resolved":
            events.append(("incident_opened", "incidents", incident))
        elif old_incidents.get(incident_id) != status:
            events.append(("incident_resolved" if status == "resolved" else "incident_update", "incidents", incident))
        elif old_incident_updates.get(incident_id) != new_incident_updates.get(incident_id):
            events.append(("incident_update", "incidents", incident))

    old_maintenance = previous.get("maintenance") if isinstance(previous.get("maintenance"), dict) else {}
    new_maintenance = current.get("maintenance") if isinstance(current.get("maintenance"), dict) else {}
    maintenance_rows = payload.get("recentMaintenance") or payload.get("activeMaintenance") or []
    maintenance_by_id = {str(item.get("id")): item for item in maintenance_rows if isinstance(item, dict) and item.get("id")}
    old_maintenance_updates = previous.get("maintenance_updates") if isinstance(previous.get("maintenance_updates"), dict) else {}
    new_maintenance_updates = current.get("maintenance_updates") if isinstance(current.get("maintenance_updates"), dict) else {}
    for maintenance_id, status in new_maintenance.items():
        if maintenance_id not in old_maintenance:
            if status == "in-progress":
                event_type = "maintenance_started"
            elif status == "scheduled":
                event_type = "maintenance_scheduled"
            else:
                continue
            events.append((event_type, "maintenance", maintenance_by_id.get(maintenance_id)))
        elif old_maintenance.get(maintenance_id) != status:
            event_type = {
                "in-progress": "maintenance_started",
                "completed": "maintenance_completed",
                "cancelled": "maintenance_cancelled",
            }.get(status, "maintenance_scheduled")
            events.append((event_type, "maintenance", maintenance_by_id.get(maintenance_id)))
        elif old_maintenance_updates.get(maintenance_id) != new_maintenance_updates.get(maintenance_id):
            events.append(("maintenance_update", "maintenance", maintenance_by_id.get(maintenance_id)))

    if previous.get("overall") != current.get("overall") or previous.get("services") != current.get("services"):
        events.append(("service_status_change", "service_status", None))
    return events


def _status_email_summary(record: dict[str, Any], fallback: str) -> str:
    parts = [
        value.strip()
        for value in (record.get("title"), record.get("description"))
        if isinstance(value, str) and value.strip()
    ]
    return ": ".join(parts)[:2000] or fallback


def _fingerprint(payload: dict[str, Any]) -> str:
    stable = {
        "overall": (payload.get("overall") or {}).get("status"),
        "services": sorted(
            (service.get("id"), service.get("status"))
            for service in payload.get("services", [])
            if isinstance(service, dict)
        ),
        "incidents": sorted(
            (item.get("id"), item.get("status"), item.get("severity"), item.get("updated"), item.get("title"))
            for item in payload.get("recentIncidents", payload.get("activeIncidents", []))
            if isinstance(item, dict)
        ),
        "maintenance": sorted(
            (item.get("id"), item.get("status"), item.get("updated"), item.get("scheduledStart"), item.get("scheduledEnd"), item.get("description"))
            for item in payload.get("recentMaintenance", payload.get("activeMaintenance", []))
            if isinstance(item, dict)
        ),
    }
    serialized = json.dumps(stable, sort_keys=True, separators=(",", ":"))
    return _digest(serialized)



HISTORY_RANGES = {
    "24h": timedelta(hours=24),
    "7d": timedelta(days=7),
    "30d": timedelta(days=30),
    "90d": timedelta(days=90),
}
MAX_SAMPLE_GAP = timedelta(minutes=10)
MIN_PERIOD_COVERAGE = 0.80
MIN_DAILY_COVERAGE = 0.50
TRACKED_STATUSES = {"operational", "degraded", "outage"}


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _sample_status(record: PublicStatusSnapshot, service_id: str | None = None) -> str:
    if not service_id:
        return overall_status(aggregate_service_statuses(record.services or []))
    for service in aggregate_service_statuses(record.services or []):
        if service["id"] == service_id:
            return service["status"]
    return "unknown"


def _sample_intervals(
    records: list[PublicStatusSnapshot],
    now: datetime,
    cutoff: datetime,
    service_id: str | None = None,
) -> list[tuple[datetime, datetime, str]]:
    ordered = sorted(records, key=lambda item: _as_utc(item.checked_at))
    intervals = []
    for index, record in enumerate(ordered):
        start = _as_utc(record.checked_at)
        next_start = _as_utc(ordered[index + 1].checked_at) if index + 1 < len(ordered) else now
        end = min(next_start, start + MAX_SAMPLE_GAP, now)
        start = max(start, cutoff)
        status = _sample_status(record, service_id)
        if end > start and status in TRACKED_STATUSES | {"unknown", "maintenance"}:
            intervals.append((start, end, status))
    return intervals


def _percentage(intervals: list[tuple[datetime, datetime, str]]) -> str | None:
    known = [item for item in intervals if item[2] in TRACKED_STATUSES]
    measured = sum((end - start).total_seconds() for start, end, _ in known)
    if measured <= 0:
        return None
    available = sum(
        (end - start).total_seconds()
        for start, end, status in known
        if status in {"operational", "degraded"}
    )
    # Do not publish a percentage from a sparse sample set.
    # Coverage is checked by the caller against the requested window.
    return f"{(available / measured) * 100:.2f}%"


def _period_percentage(
    records: list[PublicStatusSnapshot],
    now: datetime,
    duration: timedelta,
    service_id: str | None = None,
) -> str | None:
    cutoff = now - duration
    intervals = _sample_intervals(records, now, cutoff, service_id)
    measured = sum(
        (end - start).total_seconds()
        for start, end, status in intervals
        if status in TRACKED_STATUSES
    )
    if measured < duration.total_seconds() * MIN_PERIOD_COVERAGE:
        return None
    return _percentage(intervals)


def _period_coverage(
    records: list[PublicStatusSnapshot],
    now: datetime,
    duration: timedelta,
    service_id: str | None = None,
) -> float:
    intervals = _sample_intervals(records, now, now - duration, service_id)
    measured = sum(
        (end - start).total_seconds()
        for start, end, status in intervals
        if status in TRACKED_STATUSES
    )
    return round(min(100.0, measured / duration.total_seconds() * 100), 2)


def _daily_history(
    records: list[PublicStatusSnapshot],
    now: datetime,
    service_id: str | None = None,
    service_name: str | None = None,
) -> list[dict[str, Any]]:
    cutoff = now - HISTORY_RANGES["90d"]
    buckets: dict[str, dict[str, Any]] = {}
    for start, end, status in _sample_intervals(records, now, cutoff, service_id):
        if status not in TRACKED_STATUSES:
            continue
        day = start.date().isoformat()
        bucket = buckets.setdefault(day, {"seconds": 0.0, "available": 0.0, "statuses": {}})
        seconds = (end - start).total_seconds()
        bucket["seconds"] += seconds
        bucket["statuses"][status] = bucket["statuses"].get(status, 0.0) + seconds
        if status in {"operational", "degraded"}:
            bucket["available"] += seconds

    rows = []
    for day, bucket in sorted(buckets.items()):
        seconds = bucket["seconds"]
        # A day with sparse checks is visible as a status marker, not a fabricated percentage.
        status = next(
            (candidate for candidate in ("outage", "degraded", "operational") if bucket["statuses"].get(candidate, 0) > 0),
            "unknown",
        )
        row: dict[str, Any] = {
            "date": day,
            "status": status,
            "coveragePercent": round(min(100.0, seconds / 86400 * 100), 2),
            "uptime": f"{(bucket['available'] / seconds) * 100:.2f}%" if seconds >= 86400 * MIN_DAILY_COVERAGE else None,
        }
        if service_id:
            row["serviceId"] = service_id
            row["service"] = service_name or service_id
        rows.append(row)
    return rows


def _format_duration(seconds: float) -> str:
    minutes = max(1, int(seconds // 60))
    if minutes < 60:
        return f"{minutes}m"
    hours, remainder = divmod(minutes, 60)
    return f"{hours}h {remainder}m" if remainder else f"{hours}h"


def _recent_downtime(records: list[PublicStatusSnapshot], now: datetime) -> list[dict[str, str]]:
    if not records:
        return []
    targets: list[tuple[str | None, str]] = [(None, "PesaGuard overall")]
    targets.extend(
        (category["id"], category["name"])
        for category in PUBLIC_SERVICE_CATEGORIES
    )
    events = []
    for service_id, service_name in targets:
        active: dict[str, Any] | None = None
        intervals = _sample_intervals(records, now, now - HISTORY_RANGES["90d"], service_id)
        for start, end, status in intervals:
            if status == "outage":
                if active and start - active["end"] <= MAX_SAMPLE_GAP:
                    active["end"] = end
                else:
                    if active:
                        events.append(active)
                    active = {"service": service_name, "start": start, "end": end}
            elif active:
                events.append(active)
                active = None
        if active:
            events.append(active)
    events.sort(key=lambda item: item["start"], reverse=True)
    return [{
        "service": item["service"],
        "date": item["start"].isoformat().replace("+00:00", "Z"),
        "duration": _format_duration((item["end"] - item["start"]).total_seconds()),
        "description": "A monitored outage was observed. Only intervals between checks no more than ten minutes apart are counted.",
    } for item in events[:10]]


def build_public_status_history(session_factory: Callable[[], Any]) -> dict[str, Any]:
    """Return time-weighted uptime only where monitoring coverage is sufficient."""
    now = datetime.now(timezone.utc)
    session = session_factory()
    try:
        records = session.query(PublicStatusSnapshot).filter(
            PublicStatusSnapshot.checked_at >= now - HISTORY_RANGES["90d"] - MAX_SAMPLE_GAP
        ).order_by(PublicStatusSnapshot.checked_at.asc()).all()
    finally:
        session.close()

    periods = {
        name: _period_percentage(records, now, duration)
        for name, duration in HISTORY_RANGES.items()
    }
    period_coverage = {
        name: _period_coverage(records, now, duration)
        for name, duration in HISTORY_RANGES.items()
    }
    latest = records[-1] if records else None
    latest_services = aggregate_service_statuses(
        latest.services if latest and isinstance(latest.services, list) else []
    )
    services = []
    for service in latest_services:
        service_id = str(service["id"])
        service_name = str(service.get("name") or service_id)
        service_periods = {
            name: _period_percentage(records, now, duration, service_id)
            for name, duration in HISTORY_RANGES.items()
        }
        service_coverage = {
            name: _period_coverage(records, now, duration, service_id)
            for name, duration in HISTORY_RANGES.items()
        }
        services.append({
            "id": service_id,
            "name": service_name,
            "status": str(service.get("status") or "unknown"),
            "uptime": service_periods["90d"],
            "periods": service_periods,
            "periodCoverage": service_coverage,
        })

    history = _daily_history(records, now)
    for service in services:
        history.extend(_daily_history(records, now, service["id"], service["name"]))
    history.sort(key=lambda item: (item["date"], item.get("serviceId", "")))

    return {
        "version": "1.0.0",
        "generatedAt": now.isoformat().replace("+00:00", "Z"),
        "lastUpdated": _as_utc(latest.checked_at).isoformat().replace("+00:00", "Z") if latest else None,
        "dataSource": "PesaGuard API public status monitor",
        "verified": bool(records),
        "note": (
            "Uptime is calculated from approximately one-minute monitoring samples. Gaps longer than ten minutes and "
            "unknown or maintenance intervals are excluded. Period percentages are published only after "
            "at least 80% of the requested period has measured coverage; daily percentages require 50% coverage. Operational and degraded intervals count as available; outages count as unavailable; unknown, maintenance, and long gaps are excluded."
        ),
        "overall": periods["90d"],
        "periods": periods,
        "periodCoverage": period_coverage,
        "services": services,
        "history": history,
        "recentDowntime": _recent_downtime(records, now),
    }


def create_public_status_blueprint(
    session_factory: Callable[[], Any],
    health_payload_provider: Callable[[], dict[str, Any]],
    email_sender: Callable[[str, str, str, str], tuple[bool, str | None]] | None = None,
) -> Blueprint:
    blueprint = Blueprint("public_status", __name__)

    @blueprint.after_request
    def prevent_status_cache(response):
        response.headers["Cache-Control"] = "no-store, max-age=0, must-revalidate"
        response.headers["Pragma"] = "no-cache"
        return response

    def deliver_email(recipient, subject, text, html, *, idempotency_key=None, unsubscribe_url=None, event_type="status_update"):
        if email_sender is not None:
            return email_sender(recipient, subject, text, html)
        return _deliver_email(
            recipient, subject, text, html,
            idempotency_key=idempotency_key,
            unsubscribe_url=unsubscribe_url,
            event_type=event_type,
        )

    @blueprint.after_app_request
    def observe_authenticated_dashboard_response(response):
        if request.path in {"/auth/login", "/api/v1/auth/login"} and response.status_code >= 500:
            from pesaguard_backend_pipeline.status_dashboard_evidence import record_auth_failure
            record_auth_failure(
                environment=os.getenv("PESAGUARD_ENVIRONMENT", "development").strip().lower(),
                path=request.path, method=request.method, status_code=response.status_code,
            )
        if request.endpoint == "tenant_dashboard_overview" and response.status_code == 200:
            from flask import g
            from pesaguard_backend_pipeline.status_dashboard_evidence import record_dashboard_response
            record_dashboard_response(
                environment=os.getenv("PESAGUARD_ENVIRONMENT", "development").strip().lower(),
                method=request.method, endpoint=request.endpoint, origin=request.headers.get("Origin"),
                status_code=response.status_code, is_json=response.is_json, principal=getattr(g, "user", None),
            )
        return response

    @blueprint.get("/public/status")
    def public_status():
        health = health_payload_provider()
        payload = build_public_status_payload(health)
        from public_status_operations import attach_public_operations, attach_service_heartbeats
        from public_status_rq import attach_rq_evidence
        from public_status_workflow import attach_workflow_cycle_evidence
        from public_status_reconciliation import attach_reconciliation_evidence
        from public_status_webhooks import attach_webhook_evidence
        payload = attach_service_heartbeats(payload, session_factory, include_email_delivery=True)
        payload = attach_rq_evidence(payload, health)
        payload = attach_workflow_cycle_evidence(payload, health)
        payload = attach_reconciliation_evidence(payload, health)
        payload = attach_webhook_evidence(payload, health)
        payload = attach_public_operations(payload, session_factory)
        from pesaguard_backend_pipeline.payment_status_evidence import read_payment_evidence
        from pesaguard_backend_pipeline.reconciliation_status_evidence import read_reconciliation_evidence
        from pesaguard_backend_pipeline.status_dashboard_evidence import read_dashboard_evidence

        environment = os.getenv("PESAGUARD_ENVIRONMENT", "development").strip().lower()
        instant = datetime.now(timezone.utc)
        evidence = {
            **read_dashboard_evidence(environment=environment, now=instant),
            **read_payment_evidence(session_factory, environment=environment, now=instant),
            **read_reconciliation_evidence(session_factory, environment=environment, now=instant),
        }
        measurements = _monitor_measurements(payload, functional_evidence=evidence)
        measured_states = {item["id"]: item["status"] for item in measurements}
        for service in payload.get("services", []):
            if service.get("id") in measured_states:
                service["status"] = measured_states[service["id"]]
        payload = public_status_payload(payload)
        payload["measurementContractVersion"] = 1
        payload["measurements"] = measurements
        code = 200 if payload["overall"]["status"] == "operational" else 503
        return jsonify(payload), code

    @blueprint.get("/public/status/history")
    def public_status_history():
        return jsonify(build_public_status_history(session_factory))

    @blueprint.post("/public/status/subscriptions")
    def subscribe():
        payload = request.get_json(silent=True)
        address = payload.get("email") if isinstance(payload, dict) else None
        if not isinstance(address, str) or len(address) > 254 or not EMAIL_PATTERN.fullmatch(address.strip()):
            return jsonify({"error": "invalid_email", "message": "Enter a valid email address."}), 400
        address = address.strip().lower()

        mailer = EmailService(max_workers=1) if email_sender is None else None
        if mailer is not None and mailer.configuration_error():
            current_app.logger.error("Status subscriptions are disabled because email delivery is not configured.")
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
            preferences = _notification_preferences(payload.get("preferences") if isinstance(payload, dict) else None)
            if preferences is None:
                return jsonify({"error": "invalid_preferences", "message": "Select at least one notification category."}), 400
            if subscription is None:
                subscription = PublicStatusSubscription(
                    id=uuid.uuid4().hex,
                    email=address,
                    email_hash=email_hash,
                    notification_preferences=preferences,
                )
                session.add(subscription)
            subscription.notification_preferences = preferences
            subscription.confirmation_token_hash = _digest(token)
            subscription.confirmation_expires_at = datetime.now(timezone.utc) + TOKEN_TTL
            subscription.email = address
            session.commit()
            confirm_url = status_url("/", fragment={"confirm": token})
            unsubscribe_url = status_url(
                "/", fragment={"unsubscribe": _unsubscribe_token(subscription.id)}
            )
            subject, text, html = render_status_email(
                "subscription_confirmation",
                {
                    "message": "You requested operational email updates from PesaGuard. Confirm this address to activate the selected notification categories.",
                    "action_url": confirm_url,
                    "action_label": "Confirm email subscription",
                    "details": {
                        "Service status": "Enabled" if preferences["service_status"] else "Disabled",
                        "Incident updates": "Enabled" if preferences["incidents"] else "Disabled",
                        "Maintenance updates": "Enabled" if preferences["maintenance"] else "Disabled",
                    },
                },
            )
            text += f"\\n\\nManage preferences: {unsubscribe_url}\\nUnsubscribe: {unsubscribe_url}"
            html = html.replace("</body>", f'<p style="margin-top:16px;font-size:12px;color:#69776e;"><a href="{html_lib.escape(unsubscribe_url, quote=True)}">Manage preferences or unsubscribe</a></p></body>')
            sent, error = deliver_email(
                address, subject, text, html,
                idempotency_key=f"status-confirm-{subscription.id}-{_digest(token)}",
                unsubscribe_url=unsubscribe_url,
                event_type="subscription_confirmation",
            )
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

    @blueprint.get("/public/status/subscriptions/preferences")
    def get_subscription_preferences():
        token = request.args.get("token", "")
        subscription_id = _valid_unsubscribe_token(token) if isinstance(token, str) and len(token) <= 128 else None
        if subscription_id is None:
            return jsonify({"error": "invalid_subscription_token"}), 400
        session = session_factory()
        try:
            subscription = session.get(PublicStatusSubscription, subscription_id)
            if subscription is None or not subscription.confirmed:
                return jsonify({"error": "subscription_not_found"}), 404
            return jsonify({"preferences": _notification_preferences(subscription.notification_preferences) or {}}), 200
        finally:
            session.close()

    @blueprint.post("/public/status/subscriptions/preferences")
    def update_subscription_preferences():
        payload = request.get_json(silent=True)
        token = payload.get("token") if isinstance(payload, dict) else request.args.get("token")
        subscription_id = _valid_unsubscribe_token(token) if isinstance(token, str) and len(token) <= 128 else None
        preferences = _notification_preferences(payload.get("preferences") if isinstance(payload, dict) else None)
        if subscription_id is None or preferences is None:
            return jsonify({"error": "invalid_preferences", "message": "A valid subscription link and at least one category are required."}), 400
        session = session_factory()
        try:
            subscription = session.get(PublicStatusSubscription, subscription_id)
            if subscription is None or not subscription.confirmed:
                return jsonify({"error": "subscription_not_found"}), 404
            subscription.notification_preferences = preferences
            session.commit()
            manage_url = status_url(
                "/", fragment={"manage": _unsubscribe_token(subscription.id)}
            )
            subject, text, html = render_status_email(
                "subscription_preferences",
                {
                    "message": "Your PesaGuard status notification preferences have been saved.",
                    "action_url": manage_url,
                    "action_label": "Review preferences",
                    "details": {
                        "Service status": "Enabled" if preferences["service_status"] else "Disabled",
                        "Incident updates": "Enabled" if preferences["incidents"] else "Disabled",
                        "Maintenance updates": "Enabled" if preferences["maintenance"] else "Disabled",
                    },
                },
            )
            unsubscribe_url = status_url(
                "/", fragment={"unsubscribe": _unsubscribe_token(subscription.id)}
            )
            text += f"\\n\\nManage preferences: {manage_url}\\nUnsubscribe: {unsubscribe_url}"
            html = html.replace("</body>", f'<p style="margin-top:16px;font-size:12px;color:#69776e;"><a href="{html_lib.escape(unsubscribe_url, quote=True)}">Unsubscribe</a></p></body>')
            try:
                sent, provider_id = deliver_email(
                    subscription.email, subject, text, html,
                    idempotency_key=f"status-preferences-{subscription.id}-{_digest(json.dumps(preferences, sort_keys=True))}",
                    unsubscribe_url=unsubscribe_url,
                    event_type="subscription_preferences",
                )
                if sent:
                    subscription.last_provider_message_id = provider_id
                    session.commit()
                else:
                    current_app.logger.warning("Status preference receipt email could not be submitted for subscription id=%s.", subscription.id)
            except Exception:
                current_app.logger.exception("Status preference receipt email failed for subscription id=%s.", subscription.id)
            return jsonify({"message": "Your PesaGuard status notification preferences have been updated."}), 200
        except Exception:
            session.rollback()
            current_app.logger.exception("Unable to update public status notification preferences.")
            return jsonify({"error": "preferences_unavailable"}), 503
        finally:
            session.close()

    @blueprint.post("/public/status/subscriptions/unsubscribe")
    def unsubscribe():
        payload = request.get_json(silent=True)
        token = (
            payload.get("token")
            if isinstance(payload, dict)
            else request.args.get("token") or request.form.get("token")
        )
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

    @blueprint.post("/webhooks/resend")
    def resend_webhook():
        """Verify Resend/Svix signatures and process delivery/suppression events."""
        secret = os.getenv("RESEND_WEBHOOK_SECRET", "").strip()
        if not secret.startswith("whsec_"):
            return jsonify({"error": "webhook_not_configured"}), 503
        raw_body = request.get_data(cache=False, as_text=False)
        if not raw_body or len(raw_body) > 262144:
            return jsonify({"error": "invalid_payload"}), 400
        message_id = request.headers.get("svix-id", "")
        timestamp = request.headers.get("svix-timestamp", "")
        signature_header = request.headers.get("svix-signature", "")
        try:
            timestamp_int = int(timestamp)
            if abs(datetime.now(timezone.utc).timestamp() - timestamp_int) > 300:
                return jsonify({"error": "stale_webhook"}), 400
            signing_key = base64.b64decode(secret[6:], validate=True)
            signed_content = message_id.encode("utf-8") + b"." + timestamp.encode("utf-8") + b"." + raw_body
            expected = base64.b64encode(hmac.new(signing_key, signed_content, hashlib.sha256).digest()).decode("ascii")
            valid_signature = False
            for entry in signature_header.split():
                version, separator, candidate = entry.partition(",")
                if separator and version == "v1" and hmac.compare_digest(candidate, expected):
                    valid_signature = True
                    break
            if not message_id or not valid_signature:
                return jsonify({"error": "invalid_signature"}), 400
            event = json.loads(raw_body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, TypeError):
            return jsonify({"error": "invalid_webhook"}), 400

        event_type = event.get("type") if isinstance(event, dict) else None
        data = event.get("data") if isinstance(event, dict) else None
        if not isinstance(event_type, str) or len(event_type) > 64 or not isinstance(data, dict):
            return jsonify({"error": "invalid_event"}), 400
        from pesaguard_backend_pipeline.communications.mailer import is_configured_resend_sender
        from pesaguard_backend_pipeline.communications.webhooks import (
            _RESEND_EVENT_STATUSES,
            process_resend_delivery_event,
        )
        if event_type not in _RESEND_EVENT_STATUSES:
            return jsonify({"status": "ignored"}), 200
        provider_email_id = data.get("email_id") or data.get("id")
        if (not isinstance(provider_email_id, str) or not provider_email_id.strip()
                or len(provider_email_id) > 128 or len(message_id) > 128):
            return jsonify({"error": "invalid_event"}), 400
        provider_email_id = provider_email_id.strip()
        recipients = data.get("to") if isinstance(data.get("to"), list) else []
        recipient = next((item.strip().lower() for item in recipients if isinstance(item, str) and EMAIL_PATTERN.fullmatch(item.strip())), None)
        occurred = event.get("created_at")
        occurred_at = None
        if isinstance(occurred, str):
            try:
                parsed = datetime.fromisoformat(occurred.replace("Z", "+00:00"))
                occurred_at = parsed if parsed.tzinfo is not None else None
            except ValueError:
                occurred_at = None

        session = session_factory()
        try:
            previous = session.get(PublicStatusEmailWebhookEvent, message_id)
            if previous is not None and (
                previous.provider_email_id != provider_email_id or previous.event_type != event_type
            ):
                return jsonify({"error": "event_identity_mismatch"}), 409

            # Recipient identity alone is not evidence of which product sent mail.
            subscriber = session.query(PublicStatusSubscription).filter_by(
                last_provider_message_id=provider_email_id,
            ).with_for_update().one_or_none()
            communications_result = process_resend_delivery_event(
                session,
                provider_event_id=message_id,
                event_type=event_type,
                payload=event,
                raw_body=raw_body,
                retain_unmatched=subscriber is None and is_configured_resend_sender(data.get("from")),
            )
            outcome = communications_result["status"]
            if outcome == "ignored" and subscriber is None:
                return jsonify({"status": "ignored"}), 200
            if previous is not None and outcome in {"duplicate", "ignored"}:
                session.commit()
                return jsonify({"status": "duplicate", "communications": outcome}), 200
            if previous is None:
                session.add(PublicStatusEmailWebhookEvent(
                    provider_event_id=message_id,
                    event_type=event_type,
                    provider_email_id=provider_email_id,
                    recipient_hash=_digest(recipient) if recipient and subscriber is not None else None,
                    occurred_at=occurred_at,
                ))
            if previous is None and subscriber is not None and subscriber.confirmed and event_type in {
                "email.complained", "email.bounced", "email.suppressed",
            }:
                bounce = data.get("bounce") if isinstance(data.get("bounce"), dict) else {}
                bounce_type = str(data.get("bounce_type") or bounce.get("type") or "").lower()
                hard_bounce = event_type != "email.bounced" or "hard" in bounce_type or "permanent" in bounce_type
                confirmed_at = subscriber.confirmed_at
                if confirmed_at is not None and confirmed_at.tzinfo is None:
                    confirmed_at = confirmed_at.replace(tzinfo=timezone.utc)
                # A replay must never revoke a newer confirmation.
                current_consent = confirmed_at is None or (occurred_at is not None and occurred_at >= confirmed_at)
                if hard_bounce and current_consent:
                    subscriber.confirmed = False
                    subscriber.confirmed_at = None
                    subscriber.confirmation_token_hash = None
                    subscriber.confirmation_expires_at = None
            session.commit()
            if communications_result["status"] == "processed":
                from pesaguard.workers.status_webhook_evidence import record_webhook_outcome
                record_webhook_outcome("resend", "success")
            return jsonify({"status": "accepted", "communications": communications_result["status"]}), 200
        except Exception as exc:
            # A failed constraint may concern any table. A concurrent duplicate
            # can safely retry and take the committed-identity path above.
            session.rollback()
            from pesaguard.workers.status_webhook_evidence import record_webhook_outcome
            record_webhook_outcome("resend", "failure")
            current_app.logger.error("Resend webhook transaction failed (%s).", type(exc).__name__)
            return jsonify({"error": "webhook_processing_failed"}), 503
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
            health = health_payload_provider()
            payload = build_public_status_payload(health)
            from public_status_operations import attach_public_operations, attach_service_heartbeats, sync_monitor_incident
            from public_status_rq import attach_rq_evidence
            from public_status_workflow import attach_workflow_cycle_evidence
            from public_status_reconciliation import attach_reconciliation_evidence
            from public_status_webhooks import attach_webhook_evidence
            payload = attach_service_heartbeats(payload, session_factory)
            payload = attach_rq_evidence(payload, health)
            payload = attach_workflow_cycle_evidence(payload, health)
            payload = attach_reconciliation_evidence(payload, health)
            payload = attach_webhook_evidence(payload, health)
            payload = attach_public_operations(payload, session_factory)
            incident_session = session_factory()
            try:
                sync_monitor_incident(incident_session, payload)
                incident_session.commit()
            except Exception:
                incident_session.rollback()
                raise
            finally:
                incident_session.close()
            payload = attach_public_operations(payload, session_factory)
            fingerprint = _fingerprint(payload)
            payload["fingerprint"] = fingerprint
            session = session_factory()
            sent_count = 0
            queued_count = 0
            failed_count = 0
            try:
                checked_at = datetime.fromisoformat(payload["generatedAt"].replace("Z", "+00:00"))
                safe_services = [
                    {
                        "id": str(service["id"]),
                        "name": str(service.get("name") or service["id"]),
                        "status": str(service.get("status") or "unknown"),
                    }
                    for service in payload.get("services", [])
                    if isinstance(service, dict) and service.get("id")
                ]
                session.add(PublicStatusSnapshot(
                    checked_at=checked_at,
                    overall_status=str((payload.get("overall") or {}).get("status") or "unknown"),
                    services=safe_services,
                    fingerprint=fingerprint,
                ))
                session.query(PublicStatusSnapshot).filter(
                    PublicStatusSnapshot.checked_at < datetime.now(timezone.utc) - timedelta(days=100)
                ).delete(synchronize_session=False)
                subscribers = session.query(PublicStatusSubscription).filter_by(confirmed=True).all()
                for subscriber in subscribers:
                    event_snapshot = _status_event_snapshot(payload)
                    if subscriber.last_status_fingerprint is None:
                        subscriber.last_status_fingerprint = fingerprint
                        subscriber.last_status_snapshot = event_snapshot
                        continue
                    if subscriber.last_status_fingerprint == fingerprint:
                        continue

                    preferences = _notification_preferences(subscriber.notification_preferences) or {}
                    subscriber_failed = False
                    last_provider_id = None
                    for event_type, category, record in _status_events(subscriber.last_status_snapshot, event_snapshot, payload):
                        if preferences.get(category) is not True:
                            continue
                        record = record or {}
                        affected_services = record.get("services") or []
                        details = {
                            "Overall status": payload["overall"]["label"],
                            "Updated": payload["lastUpdated"],
                        }
                        message = f"{event_type.replace('_', ' ').capitalize()}. {payload['overall']['label']}."
                        action_url = status_url("/")
                        if category == "incidents":
                            details.update({
                                "Incident": record.get("title") or "PesaGuard service incident",
                                "Severity": record.get("severity") or "unknown",
                                "Incident state": record.get("status") or "unknown",
                                "Affected services": ", ".join(affected_services) or "See incident details",
                            })
                            message = str(record.get("description") or record.get("title") or message)
                            action_url += "incidents.html"
                        elif category == "maintenance":
                            details.update({
                                "Maintenance": record.get("title") or "PesaGuard maintenance",
                                "Maintenance state": record.get("status") or "unknown",
                                "Starts": record.get("scheduledStart") or "Not provided",
                                "Ends": record.get("scheduledEnd") or "Not provided",
                                "Affected services": ", ".join(affected_services) or "See maintenance details",
                            })
                            message = str(record.get("description") or record.get("title") or message)
                            action_url += "maintenance.html"
                        else:
                            details["Affected services"] = ", ".join(
                                f"{item.get('name', item.get('id', ''))}: {item.get('status')}"
                                for item in payload.get("services", [])
                                if item.get("status") in {"degraded", "outage"}
                            ) or "No affected services reported"

                        if event_type in {
                            "incident_opened",
                            "incident_update",
                            "incident_resolved",
                            "maintenance_scheduled",
                        } and isinstance(record.get("id"), str) and record["id"]:
                            from pesaguard_backend_pipeline.communications.email_catalog import (
                                queue_catalog_email_for_public_status_subscription,
                            )

                            affected_service_names = [
                                str(service.get("name") or service.get("id"))
                                for service in payload.get("services", [])
                                if isinstance(service, dict)
                                and service.get("id") in affected_services
                            ]
                            affected_services_text = ", ".join(affected_service_names) or "See status page"
                            updated_at = str(record.get("updated") or payload["lastUpdated"])
                            if event_type.startswith("incident_"):
                                timeline = record.get("timeline")
                                latest_update = (
                                    timeline[-1].get("description")
                                    if isinstance(timeline, list)
                                    and timeline
                                    and isinstance(timeline[-1], dict)
                                    else None
                                )
                                status_page_details = {
                                    "incident_id": str(record["id"]),
                                    "affected_service": affected_services_text,
                                }
                                impact_summary = _status_email_summary(record, "See incident status")
                                mitigation_progress = str(
                                    latest_update or "Investigation is in progress."
                                )
                                if event_type == "incident_opened":
                                    incident_details = {
                                        **status_page_details,
                                        "status_page_link": action_url,
                                        "incident_severity": str(record.get("severity") or "unknown"),
                                        "incident_declaration_timestamp": str(
                                            record.get("created") or updated_at
                                        ),
                                        "current_status": str(record.get("status") or "under investigation"),
                                        "customer_impact_summary": impact_summary,
                                        "affected_functionality": affected_services_text,
                                        "current_mitigation_status": mitigation_progress,
                                        "next_update_expectation": "No specific time has been announced for the next update.",
                                    }
                                elif event_type == "incident_update":
                                    incident_details = {
                                        **status_page_details,
                                        "status_page_link": action_url,
                                        "current_severity": str(record.get("severity") or "unknown"),
                                        "current_incident_status": str(record.get("status") or "under investigation"),
                                        "update_timestamp": updated_at,
                                        "known_impact": impact_summary,
                                        "mitigation_progress": mitigation_progress,
                                        "next_update_expectation": "No specific time has been announced for the next update.",
                                    }
                                else:
                                    started_at = record.get("created") or updated_at
                                    resolved_at = record.get("resolvedAt") or updated_at
                                    try:
                                        start = datetime.fromisoformat(str(started_at).replace("Z", "+00:00"))
                                        end = datetime.fromisoformat(str(resolved_at).replace("Z", "+00:00"))
                                        duration = str(max(end - start, timedelta(0)))
                                    except ValueError:
                                        duration = "Not available"
                                    incident_details = {
                                        **status_page_details,
                                        "incident_start_timestamp": str(started_at),
                                        "resolution_timestamp": str(resolved_at),
                                        "duration": duration,
                                        "resolution_summary": impact_summary,
                                        "confirmed_customer_impact": impact_summary,
                                        "current_service_status": ", ".join(
                                            f"{service.get('name', service.get('id'))}: {service.get('status')}"
                                            for service in payload.get("services", [])
                                            if isinstance(service, dict)
                                            and service.get("id") in affected_services
                                        ) or "Resolved",
                                    }
                                event_reference = _digest(
                                    f"{fingerprint}:{event_type}:{record['id']}"
                                )
                                token = _unsubscribe_token(subscriber.id)
                                queued = queue_catalog_email_for_public_status_subscription(
                                    session,
                                    subscription=subscriber,
                                    event_type=event_type,
                                    event_id=event_reference,
                                    action_url=action_url,
                                    details=incident_details,
                                    event_timestamp=updated_at,
                                    manage_url=status_url("/", fragment={"manage": token}),
                                    unsubscribe_url=status_url("/", fragment={"unsubscribe": token}),
                                    one_click_unsubscribe_url=api_url(
                                        "/public/status/subscriptions/unsubscribe",
                                        query={"token": token},
                                    ),
                                )
                                queued_count += int(queued is not None)
                                continue

                            maintenance_details: dict[str, object] = {
                                "maintenance_reference": str(record["id"]),
                                "affected_services": affected_services_text,
                                "maintenance_date": str(record.get("scheduledStart") or updated_at),
                                "start_time": str(record.get("scheduledStart") or updated_at),
                                "expected_end_time": str(record.get("scheduledEnd") or "Not provided"),
                                "timezone": "UTC",
                                "expected_downtime": str(record.get("expectedDuration") or "Not provided"),
                                "expected_customer_impact": str(
                                    _status_email_summary(record, "See maintenance details")
                                ),
                                "required_user_action": "Review the maintenance window and affected services.",
                                "status_page_link": action_url,
                            }
                            event_reference = _digest(
                                f"{fingerprint}:{event_type}:{record['id']}"
                            )
                            token = _unsubscribe_token(subscriber.id)
                            queued = queue_catalog_email_for_public_status_subscription(
                                session,
                                subscription=subscriber,
                                event_type=event_type,
                                event_id=event_reference,
                                action_url=action_url,
                                details=maintenance_details,
                                event_timestamp=updated_at,
                                manage_url=status_url("/", fragment={"manage": token}),
                                unsubscribe_url=status_url("/", fragment={"unsubscribe": token}),
                                one_click_unsubscribe_url=api_url(
                                    "/public/status/subscriptions/unsubscribe",
                                    query={"token": token},
                                ),
                            )
                            queued_count += int(queued is not None)
                            continue

                        subject, text, html = render_status_email(event_type, {
                            "message": message,
                            "action_url": action_url,
                            "action_label": "View update",
                            "details": details,
                        })
                        unsubscribe_url = status_url(
                            "/", fragment={"unsubscribe": _unsubscribe_token(subscriber.id)}
                        )
                        manage_url = status_url(
                            "/", fragment={"manage": _unsubscribe_token(subscriber.id)}
                        )
                        text += f"\\n\\nManage preferences: {manage_url}\\nUnsubscribe: {unsubscribe_url}"
                        html = html.replace("</body>", f'<p style="margin-top:16px;font-size:12px;color:#69776e;"><a href="{html_lib.escape(manage_url, quote=True)}">Manage notification preferences</a> · <a href="{html_lib.escape(unsubscribe_url, quote=True)}">Unsubscribe</a></p></body>')
                        event_key = _digest(f"{fingerprint}:{event_type}:{record.get('id', '')}")
                        sent, provider_id = deliver_email(
                            subscriber.email, subject, text, html,
                            idempotency_key=f"status-{subscriber.id}-{event_key}",
                            unsubscribe_url=unsubscribe_url,
                            event_type=event_type,
                        )
                        if sent:
                            last_provider_id = provider_id
                            sent_count += 1
                        else:
                            subscriber_failed = True
                            failed_count += 1
                            current_app.logger.error(
                                "Public status notification delivery failed subscription_id=%s event=%s error=%s",
                                subscriber.id, event_type, provider_id,
                            )
                    if not subscriber_failed:
                        subscriber.last_status_fingerprint = fingerprint
                        subscriber.last_status_snapshot = event_snapshot
                        if last_provider_id:
                            subscriber.last_provider_message_id = last_provider_id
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
                    "emails_queued": queued_count,
                    "emails_failed": failed_count,
                }), 502
            return jsonify({
                "status": "ok",
                "emails_sent": sent_count,
                "emails_queued": queued_count,
            }), 200
        except Exception:
            current_app.logger.exception("Public status monitoring job failed.")
            return jsonify({"error": "status_monitor_failed"}), 503

    return blueprint
