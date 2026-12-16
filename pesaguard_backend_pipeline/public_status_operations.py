"""Public incident and maintenance APIs for PesaGuard Status.

Public routes are read-only. Operator mutations require a dedicated,
high-entropy PESAGUARD_STATUS_OPERATIONS_TOKEN and are never exposed to browsers.
"""

from __future__ import annotations

import hmac
import os
import uuid
import threading
import time
import requests
from urllib.parse import urlparse
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from flask import Blueprint, jsonify, request
from sqlalchemy import and_, exists, or_, select, text
from sqlalchemy.exc import SQLAlchemyError

from models import PublicStatusHeartbeat, PublicStatusIncident, PublicStatusMaintenance
from public_status_catalog import sanitize_public_record

INCIDENT_STATES = {"investigating", "identified", "monitoring", "resolved"}
INCIDENT_SEVERITIES = {"minor", "major", "critical"}
MAINTENANCE_STATES = {"scheduled", "in-progress", "completed", "cancelled"}
ACTIVE_INCIDENT_STATES = {"investigating", "identified", "monitoring"}
ACTIVE_MAINTENANCE_STATES = {"scheduled", "in-progress"}
PUBLIC_SERVICE_IDS = {
    "core-api", "database", "kafka", "redis", "daraja", "api-performance",
    "public-website", "tenant-dashboard", "developer-platform", "documentation", "status-site",
    "developer-api", "authentication-access", "organization-onboarding", "risk-fraud", "reports-exports",
    "transaction-ingestion", "transaction-processing", "reconciliation", "notifications-email",
    "background-processing", "workflow-scheduler", "webhooks",
    "all",
}


HEARTBEAT_SERVICES = {
    "transaction-ingestion": "Transaction Ingestion",
    "transaction-processing": "Transaction Processing",
    "reconciliation": "Reconciliation Engine",
    "notifications-email": "Notifications & Email Delivery",
    "background-processing": "Background Processing",
    "workflow-scheduler": "Workflow Scheduler",
    "webhooks": "Webhook Ingestion",
}
HEARTBEAT_TTL_SECONDS = 120
EMAIL_DELIVERY_EVIDENCE_MAX_RECEIPTS = 64
EMAIL_DELIVERY_OBSERVATION_SECONDS = 120
# Any delivery confirmation must age out within an hour, even if the last
# measurement is still used during a missed poll. Reserve its full validity.
EMAIL_DELIVERY_EVIDENCE_TTL = timedelta(hours=1, seconds=-EMAIL_DELIVERY_OBSERVATION_SECONDS)
EMAIL_DELIVERY_SOURCE = "provider-delivery-receipt"
EMAIL_FAILURE_SOURCE = "provider-outbox-outcome"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str) or len(value) > 64:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc)


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _services(value: Any) -> list[str] | None:
    if not isinstance(value, list) or not value or len(value) > 30:
        return None
    result = []
    for item in value:
        if not isinstance(item, str) or not item.strip() or len(item) > 96:
            return None
        normalized = item.strip()
        if normalized not in PUBLIC_SERVICE_IDS:
            return None
        if normalized not in result:
            result.append(normalized)
    return result


def _timeline(status: str, message: str, timestamp: datetime | None = None) -> list[dict[str, str]]:
    return [{"status": status, "description": message, "timestamp": _iso(timestamp or _now())}]


def _incident_json(item: PublicStatusIncident) -> dict[str, Any]:
    return {
        "id": item.id,
        "title": item.title,
        "description": item.description,
        "severity": item.severity,
        "status": item.status,
        "services": item.services or [],
        "timeline": item.timeline or [],
        "created": _iso(item.created_at),
        "updated": _iso(item.updated_at),
        "resolvedAt": _iso(item.resolved_at),
        "source": item.source,
    }


def _maintenance_json(item: PublicStatusMaintenance) -> dict[str, Any]:
    return {
        "id": item.id,
        "title": item.title,
        "description": item.description,
        "status": item.status,
        "services": item.services or [],
        "timeline": item.timeline or [],
        "scheduledStart": _iso(item.scheduled_start),
        "scheduledEnd": _iso(item.scheduled_end),
        "expectedDuration": item.expected_duration,
        "created": _iso(item.created_at),
        "updated": _iso(item.updated_at),
    }


def _public_record(item: dict[str, Any], record_type: str) -> dict[str, Any] | None:
    return sanitize_public_record(item, record_type)


_DEVELOPER_SOURCE_LOCK = threading.Lock()
_DEVELOPER_SOURCE_CACHE: dict[str, Any] = {"checked_at": 0.0, "status": "not_configured", "incidents": [], "maintenance": None}


def _developer_platform_operations() -> dict[str, Any]:
    base = os.getenv("PESAGUARD_STATUS_DEVELOPER_API_BASE_URL", "").strip().rstrip("/")
    if not base:
        return {"status": "not_configured", "incidents": [], "maintenance": None}
    parsed = urlparse(base)
    local = parsed.hostname in {"localhost", "127.0.0.1"}
    if (
        parsed.scheme != ("http" if local else "https")
        or not parsed.hostname
        or (not local and not (
            parsed.hostname == "pesaguard.co.ke"
            or parsed.hostname.endswith(".pesaguard.co.ke")
            or parsed.hostname.endswith(".onrender.com")
        ))
        or parsed.username or parsed.password or parsed.query or parsed.fragment
        or parsed.path not in {"", "/"}
    ):
        return {"status": "invalid_configuration", "incidents": [], "maintenance": None}

    now_mono = time.monotonic()
    with _DEVELOPER_SOURCE_LOCK:
        if now_mono - _DEVELOPER_SOURCE_CACHE["checked_at"] < 30:
            return dict(_DEVELOPER_SOURCE_CACHE)
    result: dict[str, Any] = {"status": "unavailable", "incidents": [], "maintenance": None}
    try:
        incidents_response = requests.get(
            f"{base}/api/v1/status/incidents",
            headers={"Accept": "application/json", "User-Agent": "PesaGuard-Status/1.0"},
            timeout=(1, 2),
        )
        incidents_response.raise_for_status()
        incident_payload = incidents_response.json()
        incident_rows = incident_payload.get("data") if isinstance(incident_payload, dict) else None
        if not isinstance(incident_rows, list):
            raise ValueError("Developer platform incident response did not contain a data array.")
        mapped = []
        for item in incident_rows[:100]:
            if not isinstance(item, dict) or not item.get("id"):
                continue
            updates = item.get("updates") if isinstance(item.get("updates"), list) else []
            timeline = [
                {
                    "status": str(item.get("status", "unknown")).lower(),
                    "description": str(update.get("message", ""))[:5000],
                    "timestamp": update.get("createdAt"),
                }
                for update in updates if isinstance(update, dict)
            ]
            updated = updates[-1].get("createdAt") if updates and isinstance(updates[-1], dict) else (
                item.get("resolvedAt") or item.get("startedAt")
            )
            affected = [str(value).upper() for value in (item.get("affectedServices") or []) if isinstance(value, str)]
            mapped_services = []
            if not affected or "ALL" in affected:
                mapped_services.extend(["developer-api", "developer-platform"])
            else:
                for affected_service in affected:
                    if affected_service in {"API", "AUTHENTICATION"}:
                        mapped_services.append("developer-api")
                    elif affected_service == "DASHBOARD":
                        mapped_services.append("developer-platform")
                    elif affected_service == "WEBHOOKS":
                        mapped_services.append("webhooks")
            mapped.append({
                "id": "developer-platform-" + str(item["id"]),
                "title": str(item.get("title") or "Developer platform incident")[:180],
                "description": str(item.get("summary") or "A public incident is recorded by the developer platform.")[:5000],
                "severity": str(item.get("severity") or "major").lower(),
                "status": str(item.get("status") or "unknown").lower(),
                "services": list(dict.fromkeys(mapped_services)),
                "timeline": timeline,
                "created": item.get("startedAt"),
                "updated": updated,
                "resolvedAt": item.get("resolvedAt"),
                "source": "developer-platform",
            })
        result["incidents"] = mapped
        result["status"] = "connected"

        runtime_response = requests.get(
            f"{base}/api/v1/status",
            headers={"Accept": "application/json", "User-Agent": "PesaGuard-Status/1.0"},
            timeout=(2, 4),
        )
        runtime_response.raise_for_status()
        runtime_payload = runtime_response.json()
        runtime = runtime_payload.get("data") if isinstance(runtime_payload, dict) else None
        if isinstance(runtime, dict):
            components = runtime.get("components") if isinstance(runtime.get("components"), list) else []
            result["componentStatuses"] = {
                str(component.get("service", "")).upper(): str(component.get("status", "UNKNOWN")).lower()
                for component in components if isinstance(component, dict)
            }
        if isinstance(runtime, dict) and runtime.get("maintenanceMode") is True:
            start = runtime.get("maintenanceStartsAt") or _iso(_now())
            end = runtime.get("estimatedRecoveryAt")
            result["maintenance"] = {
                "id": "developer-platform-runtime-maintenance",
                "title": "Developer platform maintenance",
                "description": str(runtime.get("maintenanceMessage") or "The developer platform is in maintenance mode.")[:5000],
                "status": "in-progress",
                "services": ["developer-platform", "developer-api"],
                "timeline": [{"status": "in-progress", "description": str(runtime.get("maintenanceMessage") or "Maintenance mode enabled."), "timestamp": start}],
                "scheduledStart": start,
                "scheduledEnd": end,
                "expectedDuration": None,
                "created": start,
                "updated": runtime.get("maintenanceStartsAt") or start,
                "source": "developer-platform",
            }
    except (requests.RequestException, ValueError, TypeError) as exc:
        result["status"] = "unavailable"
        result["errorType"] = type(exc).__name__
    result["checked_at"] = now_mono
    with _DEVELOPER_SOURCE_LOCK:
        _DEVELOPER_SOURCE_CACHE.update(result)
    return result


def attach_public_operations(payload: dict[str, Any], session_factory: Callable[[], Any]) -> dict[str, Any]:
    """Attach verified public incident and maintenance state to the live status payload."""
    now = _now()
    session = session_factory()
    try:
        incidents = session.query(PublicStatusIncident).filter(
            PublicStatusIncident.is_public.is_(True),
        ).order_by(PublicStatusIncident.updated_at.desc()).limit(100).all()
        maintenance = session.query(PublicStatusMaintenance).filter(
            PublicStatusMaintenance.is_public.is_(True),
        ).order_by(PublicStatusMaintenance.updated_at.desc()).limit(100).all()
        maintenance_changed = False
        for item in maintenance:
            next_status = item.status
            if item.status in {"scheduled", "in-progress"}:
                scheduled_end = _as_utc(item.scheduled_end)
                scheduled_start = _as_utc(item.scheduled_start)
                if scheduled_end <= now:
                    next_status = "completed"
                elif scheduled_start <= now:
                    next_status = "in-progress"
            if next_status != item.status:
                item.status = next_status
                item.updated_at = now
                item.timeline = list(item.timeline or []) + _timeline(
                    next_status,
                    "Maintenance window automatically transitioned based on its scheduled start and end times.",
                    now,
                )
                item.audit_log = list(item.audit_log or []) + [{
                    "action": "maintenance.auto_transition",
                    "actor": "status-monitor",
                    "reason": "Maintenance lifecycle advanced from the configured schedule.",
                    "timestamp": _iso(now),
                }]
                maintenance_changed = True
        if maintenance_changed:
            session.commit()
        developer = _developer_platform_operations()
        developer_incidents = developer.get("incidents") or []
        developer_maintenance = developer.get("maintenance")
        local_incidents = [_incident_json(item) for item in incidents]
        local_maintenance = [_maintenance_json(item) for item in maintenance]
        active_incidents = [
            item for item in local_incidents + developer_incidents
            if item.get("status") in ACTIVE_INCIDENT_STATES
        ]
        active_maintenance = [
            item for item in local_maintenance
            if item.get("status") in ACTIVE_MAINTENANCE_STATES and item.get("scheduledEnd") and item["scheduledEnd"] >= _iso(now)
        ]
        if developer_maintenance:
            active_maintenance.append(developer_maintenance)
        recent_incidents = sorted(
            local_incidents + developer_incidents,
            key=lambda item: item.get("updated") or item.get("created") or "",
            reverse=True,
        )[:10]
        recent_maintenance = sorted(
            local_maintenance + ([developer_maintenance] if developer_maintenance else []),
            key=lambda item: item.get("updated") or item.get("created") or "",
            reverse=True,
        )[:10]
        maintenance_services = {
            service_id
            for item in local_maintenance
            if item.get("status") == "in-progress"
            for service_id in (item.get("services") or [])
        }
        if developer_maintenance:
            maintenance_services.update(developer_maintenance.get("services") or [])
        component_service_ids = {
            "API": "developer-api",
            "DASHBOARD": "developer-platform",
            "AUTHENTICATION": "developer-api",
            "WEBHOOKS": "webhooks",
        }
        status_rank = {"unknown": 0, "operational": 1, "maintenance": 2, "degraded": 3, "outage": 4}
        for component, service_id in component_service_ids.items():
            component_status = (developer.get("componentStatuses") or {}).get(component, "unknown")
            if component_status not in status_rank or component_status == "unknown":
                continue
            service = next((item for item in payload.get("services", []) if item.get("id") == service_id), None)
            if service is None:
                continue
            current_status = service.get("status", "unknown")
            if status_rank[component_status] > status_rank.get(current_status, 0):
                if current_status != "maintenance":
                    service["statusBeforeMaintenance"] = current_status
                service["status"] = component_status
                service["statusSource"] = "developer-platform"
        measured_states = {
            item.get("status") for item in payload.get("services", [])
            if isinstance(item, dict) and item.get("status") != "maintenance"
        }
        overall = payload.setdefault("overall", {})
        if "outage" in measured_states:
            overall.update({
                "status": "outage",
                "label": "Service Disruption",
                "description": "One or more measured PesaGuard services report an outage.",
            })
        elif "degraded" in measured_states and overall.get("status") != "outage":
            overall.update({
                "status": "degraded",
                "label": "Partial System Degradation",
                "description": "One or more measured PesaGuard services report reduced health.",
            })
        payload["verified"] = overall.get("status") != "unknown"
        for service in payload.get("services", []):
            if service.get("id") in maintenance_services:
                service["statusBeforeMaintenance"] = service.get("status", "unknown")
                service["status"] = "maintenance"
        payload["activeIncidents"] = active_incidents
        payload["activeMaintenance"] = active_maintenance
        payload["recentIncidents"] = recent_incidents
        payload["recentMaintenance"] = recent_maintenance
        developer_status = developer.get("status", "not_configured")
        payload["externalSources"] = {"developerPlatform": developer_status}
        if developer_status != "connected":
            suffix = "temporarily unavailable." if developer_status == "unavailable" else "not configured."
            payload["note"] = str(payload.get("note") or "").rstrip() + " Developer portal incident and maintenance source is " + suffix
        payload["operationsVerified"] = True
        return payload
    finally:
        session.close()


def sync_monitor_incident(session: Any, payload: dict[str, Any]) -> None:
    """Create/update/resolve one monitor-owned incident on real health transitions."""
    overall = (payload.get("overall") or {}).get("status", "unknown")
    if overall not in {"operational", "degraded", "outage"}:
        return
    services = payload.get("services") or []
    affected = [
        str(item.get("id"))
        for item in services
        if isinstance(item, dict) and (
            item.get("status") in {"degraded", "outage"}
            or item.get("statusBeforeMaintenance") in {"degraded", "outage"}
        )
    ]
    fingerprint = str(payload.get("fingerprint") or "")
    now = _now()
    active = session.query(PublicStatusIncident).filter(
        PublicStatusIncident.source == "monitor",
        PublicStatusIncident.status.in_(ACTIVE_INCIDENT_STATES),
    ).order_by(PublicStatusIncident.created_at.desc()).first()

    if overall in {"degraded", "outage"}:
        status = "investigating" if overall == "outage" else "identified"
        title = "PesaGuard service disruption" if overall == "outage" else "PesaGuard service degradation"
        description = (
            "Automated monitoring detected one or more services reporting an outage."
            if overall == "outage"
            else "Automated monitoring detected degraded service health."
        )
        if active is None:
            active = PublicStatusIncident(
                id=uuid.uuid4().hex,
                title=title,
                description=description,
                severity="critical" if overall == "outage" else "major",
                status=status,
                services=affected,
                timeline=_timeline(status, description, now),
                audit_log=[{
                    "action": "incident.auto_opened",
                    "actor": "status-monitor",
                    "reason": "Automated monitoring detected a service health disruption.",
                    "timestamp": _iso(now),
                }],
                source="monitor",
                fingerprint=fingerprint,
                is_public=True,
                created_at=now,
                updated_at=now,
            )
            session.add(active)
        elif active.fingerprint != fingerprint or active.status != status or active.services != affected:
            active.title = title
            active.description = description
            active.severity = "critical" if overall == "outage" else "major"
            active.status = status
            active.services = affected
            active.fingerprint = fingerprint
            active.updated_at = now
            active.timeline = list(active.timeline or []) + _timeline(
                status,
                "Monitoring detected a change in the affected services or severity.",
                now,
            )
            active.audit_log = list(active.audit_log or []) + [{
                "action": "incident.auto_updated",
                "actor": "status-monitor",
                "reason": "Automated monitoring detected a service health transition.",
                "timestamp": _iso(now),
            }]
    elif active is not None:
        active.status = "resolved"
        active.resolved_at = now
        active.updated_at = now
        active.timeline = list(active.timeline or []) + _timeline(
            "resolved",
            "Automated monitoring reports that all monitored services have recovered.",
            now,
        )
        active.audit_log = list(active.audit_log or []) + [{
            "action": "incident.auto_resolved",
            "actor": "status-monitor",
            "reason": "Automated monitoring reports that all monitored services have recovered.",
            "timestamp": _iso(now),
        }]


def _has_recent_email_delivery(session, now: datetime) -> bool:
    """Read only event timestamps, never message or recipient data."""
    from pesaguard_backend_pipeline.communications.models import (
        CommunicationDeliveryReport as Report,
        CommunicationWebhookEvent as Event,
    )

    cutoff = now - EMAIL_DELIVERY_EVIDENCE_TTL
    # Top-level created_at is when Resend created the event. data.created_at is
    # the message creation time; receipt time alone could bless an old replay.
    timestamps = (
        select(Event.payload["created_at"].as_string(), Event.received_at)
        .join(Report, and_(
            Report.provider == Event.provider,
            Report.provider_event_id == Event.provider_event_id,
        ))
        .where(
            Event.provider == "resend",
            Event.event_type == "email.delivered",
            Event.processing_status == "processed",
            Event.signature_valid == 1,
            Event.received_at >= cutoff,
            Event.received_at <= now,
            Report.status == "delivered",
        )
        .order_by(Event.received_at.desc(), Event.id)
        .limit(EMAIL_DELIVERY_EVIDENCE_MAX_RECEIPTS)
    )
    try:
        return any(
            cutoff <= occurred <= now and occurred <= _as_utc(received_at) + timedelta(seconds=5)
            for value, received_at in session.execute(timestamps)
            if (occurred := _parse_time(value)) is not None
        )
    except SQLAlchemyError:
        # Optional delivery evidence must not turn off the status feed.
        return False


def _email_pipeline_state(session, now: datetime) -> str:
    """Read aggregate email backlog and provider failures without recipient data."""
    from pesaguard_backend_pipeline.communications.models import (
        CommunicationNotification as Notification,
        CommunicationOutboxEntry as Outbox,
    )

    email_outbox = Outbox.__table__.join(
        Notification.__table__, Outbox.notification_id == Notification.id
    )
    email = Notification.channel == "email"
    failed = exists(select(1).select_from(email_outbox).where(
        email, Outbox.status == "dead_letter",
    ))
    failed = or_(failed, exists(select(1).select_from(Notification).where(
        email,
        # A failure must not age out while an older success receipt can still
        # make the signal operational. Both use the same bounded horizon.
        Notification.updated_at >= now - EMAIL_DELIVERY_EVIDENCE_TTL,
        Notification.provider_outcome.in_(("submission_rejected", "bounced", "complained", "failed")),
    )))
    stalled = exists(select(1).select_from(email_outbox).where(
        email,
        or_(
            and_(Outbox.status.in_(("pending", "retrying")),
                 Outbox.available_at <= now - timedelta(minutes=5)),
            and_(Outbox.status == "leased", Outbox.lease_expires_at <= now),
        ),
    ))
    pending = exists(select(1).select_from(email_outbox).where(
        email, Outbox.status.in_(("pending", "retrying", "leased")),
    ))
    unknown_outcome = exists(select(1).select_from(Notification).where(
        email, Notification.provider_outcome.in_(("accepted", "outcome_unknown")),
    ))
    try:
        if session.get_bind().dialect.name == "postgresql":
            session.execute(text("SET LOCAL statement_timeout = '250ms'"))
        has_failure, has_stall, has_pending, has_unknown = session.execute(
            select(failed, stalled, pending, unknown_outcome)
        ).one()
    except SQLAlchemyError:
        return "unknown"
    if has_failure or has_stall:
        return "degraded"
    if has_pending or has_unknown:
        return "unknown"
    return "operational"


def attach_service_heartbeats(
    payload: dict[str, Any], session_factory: Callable[[], Any], *,
    include_email_delivery: bool = False,
) -> dict[str, Any]:
    """Merge worker heartbeats into the public service registry; stale signals fail closed."""
    now = _now()
    session = session_factory()
    try:
        records = session.query(PublicStatusHeartbeat).all()
        by_service: dict[str, list[PublicStatusHeartbeat]] = {}
        expected_environment = os.getenv("PESAGUARD_ENVIRONMENT", "development").strip().lower()
        for record in records:
            if record.environment != expected_environment:
                continue
            by_service.setdefault(record.service_id, []).append(record)
        existing = {item.get("id"): item for item in payload.get("services", []) if isinstance(item, dict)}
        for service_id, service_name in HEARTBEAT_SERVICES.items():
            instances = by_service.get(service_id, [])
            states = []
            latencies = []
            latest_seen = None
            for instance in instances:
                seen = instance.last_seen_at
                if seen.tzinfo is None:
                    seen = seen.replace(tzinfo=timezone.utc)
                age = (now - seen.astimezone(timezone.utc)).total_seconds()
                states.append("unknown" if age < 0 or age > HEARTBEAT_TTL_SECONDS else instance.status)
                if instance.latency_ms is not None:
                    latencies.append(instance.latency_ms)
                if latest_seen is None or seen > latest_seen:
                    latest_seen = seen
            if not states:
                status = "unknown"
            elif "unknown" in states:
                status = "unknown"
            elif all(state == "outage" for state in states):
                status = "outage"
            elif "outage" in states or "degraded" in states:
                status = "degraded" if any(state != "outage" for state in states) else "outage"
            else:
                status = "operational"
            service = existing.get(service_id)
            if service is None:
                service = {
                    "id": service_id,
                    "name": service_name,
                    "description": "Authenticated worker-process heartbeat; queue lag and downstream delivery are not measured by this signal.",
                }
                payload.setdefault("services", []).append(service)
            service["status"] = status
            service["lastSeenAt"] = _iso(latest_seen)
            service["latency"] = min(latencies) if latencies else None
            service["latencyMs"] = min(latencies) if latencies else None
            service["instancesReporting"] = len(instances)
        if include_email_delivery:
            # The public observation path only: this must not change the
            # internal legacy monitor, notifications, or scheduled mail.
            delivered = _has_recent_email_delivery(session, now)
            pipeline_state = _email_pipeline_state(session, now)
            email_service = next(item for item in payload["services"] if item["id"] == "notifications-email")
            worker_ready = email_service.get("status") == "operational"
            email_service["status"] = (
                email_service["status"] if email_service.get("status") == "outage" else
                "degraded" if pipeline_state == "degraded" else
                "operational" if delivered and worker_ready and pipeline_state == "operational" else
                email_service["status"] if email_service.get("status") == "degraded" else
                "unknown"
            )
            delivery_verified = delivered and worker_ready and pipeline_state == "operational"
            failure_verified = pipeline_state == "degraded" and email_service["status"] == "degraded"
            email_service["verified"] = delivery_verified or failure_verified
            if failure_verified:
                email_service["evidenceSource"] = EMAIL_FAILURE_SOURCE
                email_service["evidenceObservedAt"] = _iso(now)
            elif delivery_verified:
                email_service["evidenceSource"] = EMAIL_DELIVERY_SOURCE
                email_service["evidenceObservedAt"] = _iso(now)
        return payload
    finally:
        session.close()


def _operator_audit(action: str) -> dict[str, str] | None:
    reason = request.headers.get("X-Operator-Reason", "").strip()
    actor = request.headers.get("X-Operator-Id", "status-operator").strip()
    if len(reason) < 8 or len(reason) > 1000 or not actor or len(actor) > 128:
        return None
    return {
        "action": action,
        "actor": actor,
        "reason": reason,
        "timestamp": _iso(_now()) or "",
    }


def create_public_status_operations_blueprint(session_factory: Callable[[], Any]) -> Blueprint:
    bp = Blueprint("public_status_operations", __name__)

    @bp.after_request
    def prevent_status_cache(response):
        response.headers["Cache-Control"] = "no-store, max-age=0, must-revalidate"
        response.headers["Pragma"] = "no-cache"
        return response

    def _authorized() -> bool:
        expected = os.getenv("PESAGUARD_STATUS_OPERATIONS_TOKEN", "")
        supplied = request.headers.get("Authorization", "")
        return (
            len(expected) >= 32
            and supplied.startswith("Bearer ")
            and hmac.compare_digest(supplied[7:].strip(), expected)
        )

    def _unauthorized():
        return jsonify({"error": "unauthorized", "message": "Status operations credentials are required."}), 401

    @bp.get("/public/status/incidents")
    def public_incidents():
        session = session_factory()
        try:
            records = session.query(PublicStatusIncident).filter(
                PublicStatusIncident.is_public.is_(True)
            ).order_by(PublicStatusIncident.updated_at.desc()).limit(100).all()
            developer = _developer_platform_operations()
            incidents = [
                public_item
                for item in [_incident_json(record) for record in records]
                + (developer.get("incidents") or [])
                if (public_item := _public_record(item, "incident")) is not None
            ]
            incidents.sort(key=lambda item: item.get("updated") or item.get("created") or "", reverse=True)
            return jsonify({
                "verified": True,
                "generatedAt": _iso(_now()),
                "incidents": incidents[:100],
            })
        finally:
            session.close()

    @bp.get("/public/status/maintenance")
    def public_maintenance():
        session = session_factory()
        try:
            records = session.query(PublicStatusMaintenance).filter(
                PublicStatusMaintenance.is_public.is_(True)
            ).order_by(PublicStatusMaintenance.scheduled_start.desc()).limit(100).all()
            now = _now()
            changed = False
            for record in records:
                next_status = record.status
                if record.status in {"scheduled", "in-progress"}:
                    scheduled_end = _as_utc(record.scheduled_end)
                    scheduled_start = _as_utc(record.scheduled_start)
                    if scheduled_end <= now:
                        next_status = "completed"
                    elif scheduled_start <= now:
                        next_status = "in-progress"
                if next_status != record.status:
                    record.status = next_status
                    record.updated_at = now
                    record.timeline = list(record.timeline or []) + _timeline(
                        next_status,
                        "Maintenance window automatically transitioned based on its scheduled start and end times.",
                        now,
                    )
                    record.audit_log = list(record.audit_log or []) + [{
                        "action": "maintenance.auto_transition",
                        "actor": "status-monitor",
                        "reason": "Maintenance lifecycle advanced from the configured schedule.",
                        "timestamp": _iso(now),
                    }]
                    changed = True
            if changed:
                session.commit()
            developer = _developer_platform_operations()
            maintenance = [
                public_item
                for item in [_maintenance_json(record) for record in records]
                if (public_item := _public_record(item, "maintenance")) is not None
            ]
            if developer.get("maintenance"):
                public_maintenance = _public_record(developer["maintenance"], "maintenance")
                if public_maintenance:
                    maintenance.append(public_maintenance)
            maintenance.sort(key=lambda item: item.get("scheduledStart") or "", reverse=True)
            return jsonify({
                "verified": True,
                "generatedAt": _iso(_now()),
                "maintenance": maintenance[:100],
            })
        finally:
            session.close()

    @bp.get("/internal/status/incidents")
    def internal_incidents():
        if not _authorized():
            return _unauthorized()
        session = session_factory()
        try:
            records = session.query(PublicStatusIncident).order_by(PublicStatusIncident.updated_at.desc()).limit(100).all()
            return jsonify({"incidents": [
                {**_incident_json(item), "isPublic": item.is_public, "auditLog": item.audit_log or []}
                for item in records
            ]})
        finally:
            session.close()

    @bp.get("/internal/status/maintenance")
    def internal_maintenance():
        if not _authorized():
            return _unauthorized()
        session = session_factory()
        try:
            records = session.query(PublicStatusMaintenance).order_by(PublicStatusMaintenance.updated_at.desc()).limit(100).all()
            return jsonify({"maintenance": [
                {**_maintenance_json(item), "isPublic": item.is_public, "auditLog": item.audit_log or []}
                for item in records
            ]})
        finally:
            session.close()

    @bp.post("/internal/status/incidents")
    def create_incident():
        if not _authorized():
            return _unauthorized()
        audit_entry = _operator_audit("incident.created")
        if audit_entry is None:
            return jsonify({"error": "operator_reason_required", "message": "Supply X-Operator-Reason and a valid X-Operator-Id."}), 400
        body = request.get_json(silent=True) or {}
        title, description = body.get("title"), body.get("description")
        severity, status = body.get("severity", "major"), body.get("status", "investigating")
        services = _services(body.get("services"))
        if (not isinstance(title, str) or not title.strip() or len(title) > 180
                or not isinstance(description, str) or not description.strip() or len(description) > 5000
                or severity not in INCIDENT_SEVERITIES or status not in INCIDENT_STATES
                or status == "resolved" or services is None
                or ("isPublic" in body and not isinstance(body["isPublic"], bool))):
            return jsonify({"error": "invalid_incident", "message": "Provide a title, description, valid severity/status and affected service IDs."}), 400
        now = _now()
        record = PublicStatusIncident(
            id=uuid.uuid4().hex, title=title.strip(), description=description.strip(),
            severity=severity, status=status, services=services,
            timeline=_timeline(status, body.get("update", description.strip()), now),
            audit_log=[audit_entry],
            source="operator", is_public=body.get("isPublic", True) is True,
            created_at=now, updated_at=now,
        )
        session = session_factory()
        try:
            session.add(record)
            session.commit()
            return jsonify({"incident": _incident_json(record)}), 201
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    @bp.patch("/internal/status/incidents/<incident_id>")
    def patch_incident(incident_id: str):
        if not _authorized():
            return _unauthorized()
        audit_entry = _operator_audit("incident.updated")
        if audit_entry is None:
            return jsonify({"error": "operator_reason_required"}), 400
        body = request.get_json(silent=True) or {}
        session = session_factory()
        try:
            record = session.get(PublicStatusIncident, incident_id)
            if record is None:
                return jsonify({"error": "incident_not_found"}), 404
            if "title" in body:
                if not isinstance(body["title"], str) or not body["title"].strip() or len(body["title"]) > 180:
                    return jsonify({"error": "invalid_title"}), 400
                record.title = body["title"].strip()
            if "description" in body:
                if not isinstance(body["description"], str) or not body["description"].strip() or len(body["description"]) > 5000:
                    return jsonify({"error": "invalid_description"}), 400
                record.description = body["description"].strip()
            if "severity" in body:
                if body["severity"] not in INCIDENT_SEVERITIES:
                    return jsonify({"error": "invalid_severity"}), 400
                record.severity = body["severity"]
            if "status" in body:
                if body["status"] not in INCIDENT_STATES:
                    return jsonify({"error": "invalid_status"}), 400
                record.status = body["status"]
                record.resolved_at = _now() if record.status == "resolved" else None
            if "services" in body:
                services = _services(body["services"])
                if services is None:
                    return jsonify({"error": "invalid_services"}), 400
                record.services = services
            if "isPublic" in body:
                if not isinstance(body["isPublic"], bool):
                    return jsonify({"error": "invalid_visibility"}), 400
                record.is_public = body["isPublic"]
            record.updated_at = _now()
            message = body.get("message")
            if isinstance(message, str) and message.strip():
                record.timeline = list(record.timeline or []) + _timeline(record.status, message.strip(), record.updated_at)
            record.audit_log = list(record.audit_log or []) + [audit_entry]
            session.commit()
            return jsonify({"incident": _incident_json(record)}), 200
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    @bp.post("/internal/status/incidents/<incident_id>/updates")
    def update_incident(incident_id: str):
        if not _authorized():
            return _unauthorized()
        audit_entry = _operator_audit("incident.update_appended")
        if audit_entry is None:
            return jsonify({"error": "operator_reason_required"}), 400
        body = request.get_json(silent=True) or {}
        message = body.get("message")
        status = body.get("status")
        if not isinstance(message, str) or not message.strip() or len(message) > 5000:
            return jsonify({"error": "invalid_update", "message": "An update message is required."}), 400
        if status is not None and status not in INCIDENT_STATES:
            return jsonify({"error": "invalid_status"}), 400
        session = session_factory()
        try:
            record = session.get(PublicStatusIncident, incident_id)
            if record is None:
                return jsonify({"error": "incident_not_found"}), 404
            if status:
                record.status = status
            record.updated_at = _now()
            if record.status == "resolved":
                record.resolved_at = record.updated_at
            else:
                record.resolved_at = None
            record.timeline = list(record.timeline or []) + _timeline(record.status, message.strip(), record.updated_at)
            record.audit_log = list(record.audit_log or []) + [audit_entry]
            session.commit()
            return jsonify({"incident": _incident_json(record)}), 200
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    @bp.post("/internal/status/maintenance")
    def create_maintenance():
        if not _authorized():
            return _unauthorized()
        audit_entry = _operator_audit("maintenance.created")
        if audit_entry is None:
            return jsonify({"error": "operator_reason_required"}), 400
        body = request.get_json(silent=True) or {}
        title, description = body.get("title"), body.get("description")
        services = _services(body.get("services"))
        start, end = _parse_time(body.get("scheduledStart")), _parse_time(body.get("scheduledEnd"))
        status = body.get("status", "scheduled")
        if (not isinstance(title, str) or not title.strip() or len(title) > 180
                or not isinstance(description, str) or not description.strip() or len(description) > 5000
                or services is None or start is None or end is None or end <= start
                or status not in MAINTENANCE_STATES
                or ("isPublic" in body and not isinstance(body["isPublic"], bool))
                or (isinstance(body.get("expectedDuration"), str) and len(body["expectedDuration"]) > 64)
                or (body.get("expectedDuration") is not None and not isinstance(body.get("expectedDuration"), str))):
            return jsonify({"error": "invalid_maintenance", "message": "Provide a title, description, affected service IDs and valid timezone-aware start/end times."}), 400
        now = _now()
        record = PublicStatusMaintenance(
            id=uuid.uuid4().hex, title=title.strip(), description=description.strip(),
            status=status, services=services, scheduled_start=start, scheduled_end=end,
            expected_duration=body.get("expectedDuration") if isinstance(body.get("expectedDuration"), str) else None,
            timeline=_timeline(status, body.get("update", description.strip()), now),
            audit_log=[audit_entry],
            is_public=body.get("isPublic", True) is True, created_at=now, updated_at=now,
        )
        session = session_factory()
        try:
            session.add(record)
            session.commit()
            return jsonify({"maintenance": _maintenance_json(record)}), 201
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    @bp.patch("/internal/status/maintenance/<maintenance_id>")
    def patch_maintenance(maintenance_id: str):
        if not _authorized():
            return _unauthorized()
        audit_entry = _operator_audit("maintenance.updated")
        if audit_entry is None:
            return jsonify({"error": "operator_reason_required"}), 400
        body = request.get_json(silent=True) or {}
        session = session_factory()
        try:
            record = session.get(PublicStatusMaintenance, maintenance_id)
            if record is None:
                return jsonify({"error": "maintenance_not_found"}), 404
            if "title" in body:
                if not isinstance(body["title"], str) or not body["title"].strip() or len(body["title"]) > 180:
                    return jsonify({"error": "invalid_title"}), 400
                record.title = body["title"].strip()
            if "description" in body:
                if not isinstance(body["description"], str) or not body["description"].strip() or len(body["description"]) > 5000:
                    return jsonify({"error": "invalid_description"}), 400
                record.description = body["description"].strip()
            if "services" in body:
                services = _services(body["services"])
                if services is None:
                    return jsonify({"error": "invalid_services"}), 400
                record.services = services
            if "scheduledStart" in body:
                start = _parse_time(body["scheduledStart"])
                if start is None:
                    return jsonify({"error": "invalid_scheduled_start"}), 400
                record.scheduled_start = start
            if "scheduledEnd" in body:
                end = _parse_time(body["scheduledEnd"])
                if end is None:
                    return jsonify({"error": "invalid_scheduled_end"}), 400
                record.scheduled_end = end
            if record.scheduled_end <= record.scheduled_start:
                return jsonify({"error": "invalid_window"}), 400
            if "expectedDuration" in body:
                value = body["expectedDuration"]
                if value is not None and (not isinstance(value, str) or len(value) > 64):
                    return jsonify({"error": "invalid_expected_duration"}), 400
                record.expected_duration = value
            if "status" in body:
                if body["status"] not in MAINTENANCE_STATES:
                    return jsonify({"error": "invalid_status"}), 400
                record.status = body["status"]
            if "isPublic" in body:
                if not isinstance(body["isPublic"], bool):
                    return jsonify({"error": "invalid_visibility"}), 400
                record.is_public = body["isPublic"]
            record.updated_at = _now()
            message = body.get("message")
            if isinstance(message, str) and message.strip():
                record.timeline = list(record.timeline or []) + _timeline(record.status, message.strip(), record.updated_at)
            record.audit_log = list(record.audit_log or []) + [audit_entry]
            session.commit()
            return jsonify({"maintenance": _maintenance_json(record)}), 200
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    @bp.post("/internal/status/maintenance/<maintenance_id>/updates")
    def update_maintenance(maintenance_id: str):
        if not _authorized():
            return _unauthorized()
        audit_entry = _operator_audit("maintenance.update_appended")
        if audit_entry is None:
            return jsonify({"error": "operator_reason_required"}), 400
        body = request.get_json(silent=True) or {}
        message, status = body.get("message"), body.get("status")
        if not isinstance(message, str) or not message.strip() or len(message) > 5000:
            return jsonify({"error": "invalid_update", "message": "An update message is required."}), 400
        if status is not None and status not in MAINTENANCE_STATES:
            return jsonify({"error": "invalid_status"}), 400
        session = session_factory()
        try:
            record = session.get(PublicStatusMaintenance, maintenance_id)
            if record is None:
                return jsonify({"error": "maintenance_not_found"}), 404
            if status:
                record.status = status
            record.updated_at = _now()
            record.timeline = list(record.timeline or []) + _timeline(record.status, message.strip(), record.updated_at)
            record.audit_log = list(record.audit_log or []) + [audit_entry]
            session.commit()
            return jsonify({"maintenance": _maintenance_json(record)}), 200
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    @bp.post("/internal/status/heartbeat")
    def ingest_heartbeat():
        expected = os.getenv("PESAGUARD_STATUS_HEARTBEAT_TOKEN", "")
        supplied = request.headers.get("Authorization", "")
        if len(expected) < 32 or not supplied.startswith("Bearer ") or not hmac.compare_digest(
            supplied[7:].strip(), expected
        ):
            return _unauthorized()
        body = request.get_json(silent=True) or {}
        service_id = body.get("serviceId")
        instance_id = body.get("instanceId", "default")
        status = body.get("status")
        latency = body.get("latencyMs")
        environment = body.get("environment")
        if service_id not in HEARTBEAT_SERVICES:
            return jsonify({"error": "unknown_service", "message": "This service is not in the approved heartbeat registry."}), 400
        if not isinstance(instance_id, str) or not instance_id.strip() or len(instance_id) > 96:
            return jsonify({"error": "invalid_instance_id"}), 400
        if status not in {"operational", "degraded", "outage"}:
            return jsonify({"error": "invalid_status"}), 400
        if latency is not None and (not isinstance(latency, int) or isinstance(latency, bool) or latency < 0 or latency > 60000):
            return jsonify({"error": "invalid_latency"}), 400
        expected_environment = os.getenv("PESAGUARD_ENVIRONMENT", "development").strip().lower()
        if environment != expected_environment:
            return jsonify({"error": "invalid_environment"}), 400
        now = _now()
        session = session_factory()
        try:
            record = session.query(PublicStatusHeartbeat).filter_by(
                service_id=service_id, instance_id=instance_id.strip()
            ).one_or_none()
            if record is None:
                record = PublicStatusHeartbeat(
                    id=uuid.uuid4().hex,
                    service_id=service_id,
                    service_name=HEARTBEAT_SERVICES[service_id],
                    instance_id=instance_id.strip(),
                    status=status,
                    latency_ms=latency,
                    environment=environment,
                    last_seen_at=now,
                    updated_at=now,
                )
                session.add(record)
            else:
                record.status = status
                record.latency_ms = latency
                record.environment = environment
                record.last_seen_at = now
                record.updated_at = now
            session.commit()
            return jsonify({
                "accepted": True,
                "serviceId": service_id,
                "instanceId": instance_id.strip(),
                "lastSeenAt": _iso(now),
                "expiresAfterSeconds": HEARTBEAT_TTL_SECONDS,
            }), 202
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    return bp
