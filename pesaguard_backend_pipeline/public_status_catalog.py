"""Canonical customer-facing service groups for the public status contract."""

from __future__ import annotations

from typing import Any


PUBLIC_SERVICE_CATEGORIES = (
    {
        "id": "dashboard",
        "name": "PesaGuard Dashboard",
        "description": "Application availability and customer access.",
        "dependencies": (
            "tenant-dashboard", "authentication-access", "core-api", "database", "redis",
        ),
    },
    {
        "id": "core-api",
        "name": "Core API",
        "description": "Backend availability and core application functionality.",
        "dependencies": ("core-api", "api-performance", "database", "redis"),
    },
    {
        "id": "payment-processing",
        "name": "Payment Processing",
        "description": "Payment integrations and transaction ingestion.",
        "dependencies": (
            "daraja",
            "database",
            "kafka",
            "transaction-ingestion",
            "transaction-processing",
            "webhooks",
            "background-processing",
        ),
    },
    {
        "id": "payment-reconciliation",
        "name": "Payment Reconciliation",
        "description": "Automated payment matching and reconciliation.",
        "dependencies": ("reconciliation", "kafka", "database", "workflow-scheduler"),
    },
    {
        "id": "notifications",
        "name": "Notifications",
        "description": "Payment alerts and critical notifications.",
        "dependencies": ("notifications-email", "kafka", "redis"),
    },
)

PUBLIC_SERVICE_IDS = frozenset(category["id"] for category in PUBLIC_SERVICE_CATEGORIES)
PUBLIC_SERVICE_NAMES = {
    category["id"]: category["name"] for category in PUBLIC_SERVICE_CATEGORIES
}
SERVICE_STATUSES = {
    "operational",
    "degraded",
    "partial_outage",
    "major_outage",
    "outage",
    "maintenance",
    "unknown",
}

_STATUS_RANK = {
    "operational": 0,
    "maintenance": 1,
    "unknown": 2,
    "degraded": 3,
    "partial_outage": 4,
    "outage": 5,
    "major_outage": 6,
}


def public_service_ids(service_ids: Any) -> list[str]:
    """Translate internal dependency references to customer-facing categories."""
    if not isinstance(service_ids, (list, tuple, set)):
        return []
    mapped: list[str] = []
    for service_id in service_ids:
        if not isinstance(service_id, str):
            continue
        if service_id == "all":
            return [category["id"] for category in PUBLIC_SERVICE_CATEGORIES]
        if service_id in PUBLIC_SERVICE_IDS:
            category_ids = [service_id]
        else:
            category_ids = [
                category["id"]
                for category in PUBLIC_SERVICE_CATEGORIES
                if service_id in category["dependencies"]
            ]
        for category_id in category_ids:
            if category_id not in mapped:
                mapped.append(category_id)
    return mapped


def sanitize_public_record(item: Any, record_type: str) -> dict[str, Any] | None:
    """Project approved records onto customer-facing categories and safe text."""
    if not isinstance(item, dict) or record_type not in {"incident", "maintenance"}:
        return None
    service_ids = public_service_ids(item.get("services", []))
    if not service_ids:
        return None
    names = ", ".join(PUBLIC_SERVICE_NAMES[service_id] for service_id in service_ids)
    if record_type == "incident":
        status = item.get("status")
        if status not in {"investigating", "identified", "monitoring", "resolved"}:
            return None
        result = {
            "title": f"{names} incident",
            "description": "Availability of one or more listed services is affected.",
            "status": status,
            "services": service_ids,
            "created": item.get("created") or item.get("startedAt"),
            "updated": item.get("updated") or item.get("updatedAt"),
            "resolvedAt": item.get("resolvedAt") or item.get("resolved"),
        }
        if item.get("severity") in {"minor", "major", "critical"}:
            result["severity"] = item["severity"]
        updates = item.get("timeline", item.get("updates", []))
        if not isinstance(updates, list):
            updates = []
        result["timeline"] = [
            {
                "status": update["status"] if update.get("status") in {"investigating", "identified", "monitoring", "resolved"} else "monitoring",
                "description": (
                    "Service recovery confirmed."
                    if update.get("status") == "resolved"
                    else "Service status update."
                ),
                "timestamp": update.get("timestamp") or update.get("createdAt"),
            }
            for update in updates
            if isinstance(update, dict) and (update.get("timestamp") or update.get("createdAt"))
        ]
    else:
        status = item.get("status")
        if status not in {"scheduled", "in-progress", "completed", "cancelled"}:
            return None
        result = {
            "title": f"{names} scheduled maintenance",
            "description": "Planned maintenance may temporarily affect these services.",
            "status": status,
            "services": service_ids,
            "scheduledStart": item.get("scheduledStart") or item.get("start") or item.get("maintenanceStartsAt"),
            "scheduledEnd": item.get("scheduledEnd") or item.get("end") or item.get("estimatedRecoveryAt"),
            "expectedDuration": item.get("expectedDuration"),
            "created": item.get("created") or item.get("createdAt"),
            "updated": item.get("updated") or item.get("updatedAt"),
        }
    if isinstance(item.get("id"), str):
        result["id"] = item["id"]
    return result


def aggregate_service_statuses(services: Any) -> list[dict[str, Any]]:
    """Collapse dependency measurements without upgrading unknown data."""
    rows = {
        str(service.get("id")): service for service in services or []
        if isinstance(service, dict) and service.get("id")
    }
    by_id = {service_id: str(row.get("status", "unknown")).lower() for service_id, row in rows.items()}
    is_projected_feed = bool(PUBLIC_SERVICE_IDS.intersection(by_id) - {"core-api"})
    email_id = "notifications" if is_projected_feed else "notifications-email"
    email_confirmed = rows.get(email_id, {}).get("verified") is True
    if not is_projected_feed and rows.get(email_id, {}).get("verified") is False:
        # Explicitly unverified observations must not be advertised as delivered.
        by_id["notifications-email"] = "unknown"
    elif is_projected_feed and rows.get(email_id, {}).get("verified") is False and by_id.get("notifications") == "operational":
        by_id["notifications"] = "unknown"
    result = []
    for category in PUBLIC_SERVICE_CATEGORIES:
        statuses = (
            [by_id.get(category["id"], "unknown")]
            if is_projected_feed
            else [
                by_id.get(dependency, "unknown")
                for dependency in category["dependencies"]
            ]
        )
        recognized = [status for status in statuses if status in SERVICE_STATUSES]
        if not recognized:
            status = "unknown"
        elif "major_outage" in recognized:
            status = "major_outage"
        elif "outage" in recognized or "partial_outage" in recognized:
            status = "outage"
        elif "degraded" in recognized:
            status = "degraded"
        elif "maintenance" in recognized:
            status = "maintenance"
        elif "unknown" in recognized or len(recognized) != len(statuses):
            status = "unknown"
        else:
            status = "operational"
        projected = {
            "id": category["id"],
            "name": category["name"],
            "description": category["description"],
            "status": status,
        }
        if category["id"] == "notifications":
            projected["verified"] = email_confirmed and status != "unknown"
        result.append(projected)
    return result


def overall_status(services: list[dict[str, Any]]) -> str:
    """Return a conservative aggregate; all five categories must be measured for all-clear."""
    statuses = [service["status"] for service in services]
    if "major_outage" in statuses:
        return "major_outage"
    if "outage" in statuses:
        return "partial_outage"
    if "degraded" in statuses:
        return "degraded"
    if "unknown" in statuses or len(statuses) != len(PUBLIC_SERVICE_CATEGORIES):
        return "unknown"
    if "maintenance" in statuses:
        return "maintenance"
    return "operational"


def public_status_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Sanitize a detailed monitor payload for the customer-facing API."""
    sanitized = dict(payload)
    services = aggregate_service_statuses(payload.get("services"))
    status = overall_status(services)
    labels = {
        "operational": "All systems operational",
        "degraded": "Degraded performance",
        "partial_outage": "Partial outage",
        "major_outage": "Major outage",
        "maintenance": "Maintenance in progress",
        "unknown": "Status unavailable",
    }
    descriptions = {
        "operational": "All five customer-facing service categories are operational.",
        "degraded": "One or more customer-facing services are operating with reduced performance.",
        "partial_outage": "A customer-facing service is unavailable.",
        "major_outage": "Multiple customer-facing services are unavailable.",
        "maintenance": "One or more customer-facing services are in maintenance.",
        "unknown": "Some service measurements are unavailable or unverified.",
    }
    sanitized["services"] = services
    sanitized["overall"] = {
        "status": status,
        "label": labels[status],
        "description": descriptions[status],
    }
    sanitized["verified"] = any(service["status"] != "unknown" for service in services)
    sanitized["note"] = (
        "Customer-facing service groups are derived from live monitoring. "
        "Unavailable or unverified measurements remain unknown."
    )
    sanitized.pop("externalSources", None)
    sanitized.pop("operationsVerified", None)
    for key in ("activeIncidents", "recentIncidents"):
        if isinstance(sanitized.get(key), list):
            sanitized[key] = [
                public_record
                for incident in sanitized[key]
                if (public_record := sanitize_public_record(incident, "incident")) is not None
            ]
    for key in ("activeMaintenance", "recentMaintenance"):
        if isinstance(sanitized.get(key), list):
            sanitized[key] = [
                public_record
                for window in sanitized[key]
                if (public_record := sanitize_public_record(window, "maintenance")) is not None
            ]
    return sanitized


def status_rank(status: str) -> int:
    return _STATUS_RANK.get(status, _STATUS_RANK["unknown"])
