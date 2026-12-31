"""Operational communication APIs: timelines, search, costs, health, incidents.

All endpoints are tenant-scoped by the authenticated principal. Dangerous
operations (replay, incident transitions, quota changes) require the
`manage:communications` permission.
"""
from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import datetime, timedelta, timezone

from flask import Blueprint, jsonify, request
from sqlalchemy import func, or_
from sqlalchemy.exc import IntegrityError

from pesaguard.modules.identity.auth_rbac import AuthRBAC

from .cost import cost_by_channel, cost_summary, wallet_health
from .core.state_machine import InvalidNotificationTransition
from .flags import snapshot as flags_snapshot
from .email_catalog_spec import EMAIL_CONTENT_SPECS
from .incidents import InvalidIncidentTransition, incident_payload, transition_incident
from .models import (
    CommunicationAttempt,
    CommunicationCampaign,
    CommunicationDeliveryReport,
    CommunicationIncident,
    CommunicationManualResolution,
    CommunicationNotification,
    CommunicationOutboxEntry,
    CommunicationSavedFilter,
    CommunicationTenantQuota,
    CommunicationWebhookEvent,
    CommunicationEmailDeliveryCapability,
)
from .outbox import replay_dead_letter
from .policy import NotificationPolicyEngine
from .providers.email import EmailProviderAnalytics
from .providers.health import all_provider_health
from .webhooks import ignore_webhook_event, replay_webhook_event

_RESOLUTION_ACTIONS = {
    "confirm_accepted",
    "confirm_delivered",
    "confirm_failed",
    "confirm_rejected",
    "confirm_no_submission",
    "schedule_retry",
    "keep_unresolved",
    "close_investigation",
}
_SAFE_EVIDENCE_REFERENCE = re.compile(r"^[A-Za-z0-9._:/#-]{3,512}$")
_SENSITIVE_REASON_VALUE = re.compile(
    r"(?i)\b(password|passcode|otp|token|secret|authorization|bearer)\b"
    r"(\s*[:=]\s*|\s+)[^\s,;]+"
)
_INTERNAL_EMAIL_TEMPLATE_IDS = frozenset(
    f"email.catalog.{key}"
    for key, spec in EMAIL_CONTENT_SPECS.items()
    if spec.audience == "internal"
)


def _mask_recipient(value: str) -> str:
    local, separator, domain = value.partition("@")
    if not separator or not local or not domain:
        return "redacted"
    return f"{local[:1]}***@{domain}"


def _safe_reason(value: str) -> str:
    return _SENSITIVE_REASON_VALUE.sub(r"\1\2[redacted]", value.strip())[:512]


def _operator_is_platform_admin(user) -> bool:
    return AuthRBAC.has_role(user, "super-admin")


def _provider_message_id_from_event(event: CommunicationWebhookEvent) -> str | None:
    payload = event.payload if isinstance(event.payload, dict) else {}
    data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
    value = data.get("email_id") or data.get("id")
    return value.strip() if isinstance(value, str) and value.strip() else None


def create_operations_blueprint(session_factory, require_auth_fn, current_user_fn, provider_router=None):
    blueprint = Blueprint("communications_operations", __name__, url_prefix="/api/v1/communications")

    def tenant_id():
        return getattr(current_user_fn(), "tenant_id", None)

    def _error(message: str, status: int = 400, code: str = "INVALID_REQUEST"):
        return jsonify({"error": {"code": code, "message": message}}), status

    def _hide_internal_catalog_messages(query, user):
        if _operator_is_platform_admin(user) or not _INTERNAL_EMAIL_TEMPLATE_IDS:
            return query
        return query.filter(or_(
            CommunicationNotification.template_id.is_(None),
            CommunicationNotification.template_id.notin_(_INTERNAL_EMAIL_TEMPLATE_IDS),
        ))

    @blueprint.get("/messages")
    @require_auth_fn("read:communications")
    def messages_route():
        user = current_user_fn()
        session = session_factory()
        try:
            query = _hide_internal_catalog_messages(
                session.query(CommunicationNotification).filter_by(tenant_id=tenant_id()),
                user,
            )
            filters = request.args
            for field in ("status", "channel", "provider", "template_id", "recipient", "correlation_id", "trace_id", "provider_message_id", "idempotency_key"):
                value = filters.get(field)
                if value:
                    query = query.filter(getattr(CommunicationNotification, field) == value)
            if filters.get("created_after"):
                query = query.filter(CommunicationNotification.created_at >= _parse_dt(filters["created_after"]))
            if filters.get("created_before"):
                query = query.filter(CommunicationNotification.created_at <= _parse_dt(filters["created_before"]))
            cursor = filters.get("cursor")
            if cursor:
                query = query.filter(CommunicationNotification.created_at < _parse_dt(cursor))
            limit = min(200, max(1, int(filters.get("limit", 50))))
            rows = query.order_by(CommunicationNotification.created_at.desc()).limit(limit + 1).all()
            next_cursor = None
            if len(rows) > limit:
                rows = rows[:limit]
                next_cursor = rows[-1].created_at.isoformat()
            return jsonify({"messages": [_message_summary(row) for row in rows], "next_cursor": next_cursor, "count": len(rows)})
        except ValueError as exc:
            return _error(str(exc))
        finally:
            session.close()

    @blueprint.get("/messages/<message_id>")
    @require_auth_fn("read:communications")
    def message_detail_route(message_id: str):
        user = current_user_fn()
        session = session_factory()
        try:
            notification = session.query(CommunicationNotification).filter_by(id=message_id, tenant_id=tenant_id()).one_or_none()
            if notification is None or (
                notification.template_id in _INTERNAL_EMAIL_TEMPLATE_IDS
                and not _operator_is_platform_admin(user)
            ):
                return _error("message not found", 404, "NOT_FOUND")
            attempts = session.query(CommunicationAttempt).filter_by(notification_id=notification.id).order_by(CommunicationAttempt.attempt_number.asc()).all()
            reports = session.query(CommunicationDeliveryReport).filter_by(notification_id=notification.id).order_by(CommunicationDeliveryReport.received_at.asc()).all()
            return jsonify({
                **_message_summary(notification),
                "message": notification.message,
                "failure_code": notification.failure_code,
                "failure_reason": notification.failure_reason,
                "latency": _latencies(notification, attempts),
                "attempts": [_attempt_payload(a) for a in attempts],
                "delivery_reports": [_report_payload(r) for r in reports],
                "timeline": _timeline(notification, attempts, reports),
            })
        finally:
            session.close()

    # --- saved filters -----------------------------------------------------------

    @blueprint.get("/saved-filters")
    @require_auth_fn("read:communications")
    def saved_filters_route():
        session = session_factory()
        try:
            rows = session.query(CommunicationSavedFilter).filter_by(tenant_id=tenant_id()).order_by(CommunicationSavedFilter.name.asc()).all()
            return jsonify([{"id": row.id, "name": row.name, "query": row.query, "created_at": row.created_at.isoformat()} for row in rows])
        finally:
            session.close()

    @blueprint.post("/saved-filters")
    @require_auth_fn("read:communications")
    def create_saved_filter_route():
        payload = request.get_json(silent=True) or {}
        name = str(payload.get("name") or "").strip()
        query = payload.get("query")
        if not name or not isinstance(query, dict):
            return _error("name and query object are required")
        session = session_factory()
        try:
            existing = session.query(CommunicationSavedFilter).filter_by(tenant_id=tenant_id(), name=name).one_or_none()
            if existing is not None:
                existing.query = query
                row = existing
            else:
                row = CommunicationSavedFilter(id=f"savedfilter_{uuid.uuid4().hex}", tenant_id=tenant_id(), owner_user_id=str(getattr(current_user_fn(), "user_id", "") or "") or None, name=name, query=query)
                session.add(row)
            session.commit()
            return jsonify({"id": row.id, "name": row.name, "query": row.query}), 201
        finally:
            session.close()

    @blueprint.delete("/saved-filters/<filter_id>")
    @require_auth_fn("read:communications")
    def delete_saved_filter_route(filter_id: str):
        session = session_factory()
        try:
            row = session.query(CommunicationSavedFilter).filter_by(id=filter_id, tenant_id=tenant_id()).one_or_none()
            if row is None:
                return _error("saved filter not found", 404, "NOT_FOUND")
            session.delete(row)
            session.commit()
            return jsonify({"deleted": True})
        finally:
            session.close()

    # --- cost intelligence ---------------------------------------------------------

    @blueprint.get("/analytics/costs")
    @require_auth_fn("read:communications")
    def costs_route():
        session = session_factory()
        try:
            return jsonify({
                "summary": cost_summary(session, tenant_id=tenant_id()),
                "by_channel": cost_by_channel(session, tenant_id=tenant_id()),
                "wallet_health": wallet_health(session),
            })
        finally:
            session.close()

    # --- provider health ------------------------------------------------------------

    @blueprint.get("/providers/health")
    @require_auth_fn("read:communications")
    def provider_health_route():
        session = session_factory()
        try:
            analytics = EmailProviderAnalytics(session=session)
            payload = {
                "providers": all_provider_health(session),
                "feature_flags": flags_snapshot(),
                "analytics": analytics.snapshot(session=session),
            }
            if provider_router is not None and hasattr(provider_router, "snapshot"):
                payload["circuits"] = provider_router.snapshot()
            return jsonify(payload)
        finally:
            session.close()

    # --- incidents -----------------------------------------------------------------

    @blueprint.get("/incidents")
    @require_auth_fn("read:communications")
    def incidents_route():
        session = session_factory()
        try:
            query = session.query(CommunicationIncident).filter(
                (CommunicationIncident.tenant_id == tenant_id()) | (CommunicationIncident.tenant_id.is_(None))
            )
            status = request.args.get("status")
            if status:
                query = query.filter(CommunicationIncident.status == status)
            rows = query.order_by(CommunicationIncident.last_seen_at.desc()).limit(200).all()
            return jsonify([incident_payload(row) for row in rows])
        finally:
            session.close()

    @blueprint.get("/incidents/<incident_id>")
    @require_auth_fn("read:communications")
    def incident_detail_route(incident_id: str):
        session = session_factory()
        try:
            incident = session.query(CommunicationIncident).filter_by(id=incident_id).filter(
                (CommunicationIncident.tenant_id == tenant_id())
                | (CommunicationIncident.tenant_id.is_(None))
            ).one_or_none()
            if incident is None:
                return _error("incident not found", 404, "NOT_FOUND")
            return jsonify(incident_payload(incident))
        finally:
            session.close()

    @blueprint.post("/incidents/<incident_id>/status")
    @require_auth_fn("manage:communications")
    def incident_status_route(incident_id: str):
        payload = request.get_json(silent=True) or {}
        target = str(payload.get("status") or "")
        session = session_factory()
        try:
            incident = session.query(CommunicationIncident).filter_by(id=incident_id).filter(
                (CommunicationIncident.tenant_id == tenant_id()) | (CommunicationIncident.tenant_id.is_(None))
            ).one_or_none()
            if incident is None:
                return _error("incident not found", 404, "NOT_FOUND")
            transition_incident(session, incident, target, actor=str(getattr(current_user_fn(), "user_id", "system")))
            session.commit()
            return jsonify(incident_payload(incident))
        except InvalidIncidentTransition as exc:
            session.rollback()
            return _error(str(exc), 409, "INVALID_TRANSITION")
        except ValueError as exc:
            session.rollback()
            return _error(str(exc))
        finally:
            session.close()

    # --- tenant quotas ---------------------------------------------------------------

    @blueprint.get("/quotas")
    @require_auth_fn("read:communications")
    def quotas_route():
        session = session_factory()
        try:
            rows = session.query(CommunicationTenantQuota).filter_by(tenant_id=tenant_id()).all()
            day_start = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
            utilization = {}
            for row in rows:
                if row.scope.endswith("_daily") or row.window == "daily":
                    used = session.query(CommunicationNotification).filter(
                        CommunicationNotification.tenant_id == tenant_id(),
                        CommunicationNotification.created_at >= day_start,
                    ).count()
                else:
                    used = session.query(CommunicationNotification).filter(
                        CommunicationNotification.tenant_id == tenant_id(),
                        CommunicationNotification.created_at >= day_start - timedelta(days=30),
                    ).count()
                utilization[row.scope] = {
                    "limit": row.limit_value,
                    "window": row.window,
                    "used": used,
                    "utilization_percent": round((used / row.limit_value) * 100, 1) if row.limit_value else None,
                }
            return jsonify({"quotas": utilization})
        finally:
            session.close()

    @blueprint.put("/quotas/<scope>")
    @require_auth_fn("manage:communications")
    def set_quota_route(scope: str):
        payload = request.get_json(silent=True) or {}
        try:
            limit_value = int(payload["limit_value"])
        except (KeyError, TypeError, ValueError):
            return _error("limit_value (integer) is required")
        session = session_factory()
        try:
            row = session.query(CommunicationTenantQuota).filter_by(tenant_id=tenant_id(), scope=scope).one_or_none()
            if row is None:
                row = CommunicationTenantQuota(id=f"quota_{uuid.uuid4().hex}", tenant_id=tenant_id(), scope=scope, limit_value=limit_value, window=str(payload.get("window", "daily")))
                session.add(row)
            else:
                row.limit_value = limit_value
                row.window = str(payload.get("window", row.window))
                row.updated_at = datetime.now(timezone.utc)
            session.commit()
            return jsonify({"scope": row.scope, "limit_value": row.limit_value, "window": row.window})
        finally:
            session.close()

    # --- webhook inbox administration -------------------------------------------------

    def scoped_webhook_events(session):
        # A signed receipt with no tenant may belong to a different application.
        # Only a platform operator can reconcile unassigned Resend events.
        user = current_user_fn()
        tenant = getattr(user, "tenant_id", None)
        own = CommunicationWebhookEvent.tenant_id == tenant if tenant else False
        unassigned = CommunicationWebhookEvent.tenant_id.is_(None)
        if not _operator_is_platform_admin(user):
            unassigned &= CommunicationWebhookEvent.provider != "resend"
        return session.query(CommunicationWebhookEvent).filter(or_(own, unassigned))

    @blueprint.get("/webhook-events")
    @require_auth_fn("read:communications")
    def webhook_events_route():
        session = session_factory()
        try:
            query = scoped_webhook_events(session)
            processing_status = request.args.get("processing_status")
            if processing_status:
                query = query.filter(CommunicationWebhookEvent.processing_status == processing_status)
            rows = query.order_by(CommunicationWebhookEvent.received_at.desc()).limit(200).all()
            return jsonify([{
                "id": row.id,
                "provider": row.provider,
                "provider_event_id": row.provider_event_id,
                "event_type": row.event_type,
                "processing_status": row.processing_status,
                "attempt_count": row.attempt_count,
                "received_at": row.received_at.isoformat() if row.received_at else None,
                "processed_at": row.processed_at.isoformat() if row.processed_at else None,
                "last_error": row.last_error,
                "payload_hash": row.payload_hash,
            } for row in rows])
        finally:
            session.close()

    @blueprint.post("/webhook-events/<event_id>/replay")
    @require_auth_fn("manage:communications")
    def webhook_replay_route(event_id: str):
        session = session_factory()
        try:
            event = scoped_webhook_events(session).filter_by(id=event_id).with_for_update().one_or_none()
            if event is None:
                return _error("webhook event not found", 404, "NOT_FOUND")
            result = replay_webhook_event(session, event_id)
            session.commit()
            return jsonify(result)
        except ValueError as exc:
            session.rollback()
            return _error(str(exc))
        finally:
            session.close()

    @blueprint.post("/webhook-events/<event_id>/ignore")
    @require_auth_fn("manage:communications")
    def webhook_ignore_route(event_id: str):
        session = session_factory()
        try:
            event = scoped_webhook_events(session).filter_by(id=event_id).with_for_update().one_or_none()
            if event is None:
                return _error("webhook event not found", 404, "NOT_FOUND")
            result = ignore_webhook_event(session, event_id)
            session.commit()
            return jsonify(result)
        except ValueError as exc:
            session.rollback()
            return _error(str(exc))
        finally:
            session.close()

    # --- dead letter administration ---------------------------------------------------

    @blueprint.get("/dead-letters")
    @require_auth_fn("read:communications")
    def dead_letters_route():
        user = current_user_fn()
        session = session_factory()
        try:
            query = session.query(CommunicationOutboxEntry, CommunicationNotification).join(
                CommunicationNotification, CommunicationNotification.id == CommunicationOutboxEntry.notification_id
            ).filter(
                CommunicationOutboxEntry.status == "dead_letter",
                CommunicationOutboxEntry.tenant_id == tenant_id(),
            )
            if not _operator_is_platform_admin(user):
                query = query.filter(or_(
                    CommunicationNotification.template_id.is_(None),
                    CommunicationNotification.template_id.notin_(_INTERNAL_EMAIL_TEMPLATE_IDS),
                ))
            rows = query.order_by(CommunicationOutboxEntry.created_at.desc()).limit(200).all()
            return jsonify([{
                "entry_id": entry.id,
                "notification_id": notification.id,
                "channel": notification.channel,
                "recipient": notification.recipient,
                "attempt_count": entry.attempt_count,
                "max_attempts": entry.max_attempts,
                "last_error": entry.last_error,
                "failure_code": notification.failure_code,
                "provider_outcome": notification.provider_outcome,
                "provider_message_id": notification.provider_message_id,
                "created_at": entry.created_at.isoformat() if entry.created_at else None,
            } for entry, notification in rows])
        finally:
            session.close()

    @blueprint.post("/dead-letters/<entry_id>/replay")
    @require_auth_fn("manage:communications")
    def dead_letter_replay_route(entry_id: str):
        session = session_factory()
        try:
            row = session.query(CommunicationOutboxEntry, CommunicationNotification).join(
                CommunicationNotification,
                CommunicationNotification.id == CommunicationOutboxEntry.notification_id,
            ).filter(
                CommunicationOutboxEntry.id == entry_id,
                CommunicationOutboxEntry.tenant_id == tenant_id(),
                CommunicationOutboxEntry.status == "dead_letter",
            ).one_or_none()
            if row is None:
                return _error("dead letter entry not found", 404, "NOT_FOUND")
            entry, notification = row
            if notification.provider_outcome == "outcome_unknown":
                return _error(
                    "provider outcome is unknown; reconcile provider evidence before replay",
                    409,
                    "OUTCOME_UNKNOWN",
                )
            replay_dead_letter(session, entry_id)
            session.commit()
            return jsonify({"status": "requeued", "entry_id": entry_id})
        except (ValueError, InvalidNotificationTransition) as exc:
            session.rollback()
            return _error(str(exc))
        finally:
            session.close()

    @blueprint.get("/provider-outcomes/unresolved")
    @require_auth_fn("manage:all_tenants")
    def unresolved_provider_outcomes_route():
        user = current_user_fn()
        platform_admin = _operator_is_platform_admin(user)
        tenant_filter = request.args.get("tenant_id", "").strip()
        if tenant_filter and not platform_admin:
            return _error("tenant filtering requires platform administrator authorization", 403, "FORBIDDEN")
        session = session_factory()
        try:
            query = session.query(CommunicationNotification).filter(
                or_(
                    CommunicationNotification.provider_outcome == "outcome_unknown",
                    CommunicationNotification.status == "dead_letter",
                )
            )
            if platform_admin:
                if tenant_filter:
                    query = query.filter(CommunicationNotification.tenant_id == tenant_filter)
            else:
                query = query.filter(CommunicationNotification.tenant_id == tenant_id())
                if _INTERNAL_EMAIL_TEMPLATE_IDS:
                    query = query.filter(or_(
                        CommunicationNotification.template_id.is_(None),
                        CommunicationNotification.template_id.notin_(_INTERNAL_EMAIL_TEMPLATE_IDS),
                    ))
            notification_type = request.args.get("notification_type", "").strip()
            if notification_type:
                query = query.filter(CommunicationNotification.template_id == notification_type)
            provider_message_id = request.args.get("provider_message_id", "").strip()
            if provider_message_id:
                query = query.filter(
                    CommunicationNotification.provider_message_id == provider_message_id
                )
            notification_id = request.args.get("notification_id", "").strip()
            if notification_id:
                query = query.filter(CommunicationNotification.id == notification_id)
            age_minutes = request.args.get("age_minutes")
            if age_minutes:
                try:
                    age = max(1, int(age_minutes))
                except ValueError:
                    return _error("age_minutes must be an integer")
                query = query.filter(
                    CommunicationNotification.created_at
                    <= datetime.now(timezone.utc) - timedelta(minutes=age)
                )
            rows = query.order_by(CommunicationNotification.created_at.asc()).limit(500).all()
            result = []
            for notification in rows:
                entry = session.query(CommunicationOutboxEntry).filter_by(
                    notification_id=notification.id,
                    tenant_id=notification.tenant_id,
                ).one_or_none()
                created_at = notification.created_at
                if created_at.tzinfo is None:
                    created_at = created_at.replace(tzinfo=timezone.utc)
                else:
                    created_at = created_at.astimezone(timezone.utc)
                result.append({
                    "notification_id": notification.id,
                    "notification_type": notification.template_id,
                    "recipient": _mask_recipient(notification.recipient),
                    "tenant_id": notification.tenant_id,
                    "created_at": notification.created_at.isoformat(),
                    "last_attempt_at": (
                        entry.available_at.isoformat() if entry and entry.available_at else None
                    ),
                    "attempt_count": entry.attempt_count if entry else 0,
                    "provider_outcome": notification.provider_outcome,
                    "provider_status": notification.status,
                    "provider_message_id": notification.provider_message_id,
                    "reconciliation_status": (
                        "unresolved"
                        if notification.provider_outcome == "outcome_unknown"
                        else "evidence_available"
                    ),
                    "age_seconds": max(
                        0,
                        int((datetime.now(timezone.utc) - created_at).total_seconds()),
                    ),
                })
            return jsonify({"items": result, "count": len(result)})
        finally:
            session.close()

    @blueprint.post("/provider-outcomes/<notification_id>/resolve")
    @require_auth_fn("manage:all_tenants")
    def resolve_provider_outcome_route(notification_id: str):
        user = current_user_fn()
        if not _operator_is_platform_admin(user):
            return _error(
                "only platform administrators may resolve provider outcomes",
                403,
                "FORBIDDEN",
            )
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return _error("resolution payload is required")
        action = str(payload.get("action") or "").strip()
        reason = _safe_reason(str(payload.get("reason") or "").strip())
        evidence_reference = str(payload.get("evidence_reference") or "").strip()
        idempotency_key = str(payload.get("idempotency_key") or "").strip()
        provider_message_id = str(payload.get("provider_message_id") or "").strip() or None
        confirm = payload.get("confirm") is True
        if action not in _RESOLUTION_ACTIONS:
            return _error("unsupported resolution action")
        if len(reason) < 10:
            return _error("reason must contain at least 10 characters")
        if not _SAFE_EVIDENCE_REFERENCE.fullmatch(evidence_reference):
            return _error(
                "evidence_reference is required and must contain only safe identifiers",
            )
        if not re.fullmatch(r"[A-Za-z0-9._:-]{8,128}", idempotency_key):
            return _error("idempotency_key must contain 8 to 128 safe characters")
        if action in {"confirm_delivered", "confirm_failed", "confirm_rejected"} and not confirm:
            return _error("explicit confirmation is required for terminal resolutions")
        if action == "confirm_delivered" and not provider_message_id:
            return _error("provider_message_id is required for delivery confirmation")

        request_hash = hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        session = session_factory()
        try:
            notification = session.query(CommunicationNotification).filter_by(
                id=notification_id
            ).with_for_update().one_or_none()
            if notification is None:
                return _error("notification not found", 404, "NOT_FOUND")
            existing = session.query(CommunicationManualResolution).filter_by(
                notification_id=notification.id,
                idempotency_key=idempotency_key,
            ).one_or_none()
            if existing is not None:
                return jsonify({
                    "status": "already_resolved",
                    "resolution_id": existing.id,
                    "notification_id": notification.id,
                    "new_provider_outcome": existing.new_provider_outcome,
                })
            previous_status = notification.status
            previous_outcome = notification.provider_outcome
            subsequent_action = "none"

            if action == "confirm_delivered":
                new_status, new_outcome = "delivered", "delivered"
                if provider_message_id:
                    notification.provider_message_id = provider_message_id
                notification.delivered_at = notification.delivered_at or datetime.now(timezone.utc)
            elif action == "confirm_failed":
                new_status, new_outcome = "failed", "failed"
            elif action == "confirm_rejected":
                new_status, new_outcome = "rejected", "submission_rejected"
            elif action == "confirm_accepted":
                new_status, new_outcome = "accepted", "accepted"
            elif action == "confirm_no_submission":
                new_status, new_outcome = "cancelled", "submission_rejected"
            elif action == "schedule_retry":
                if notification.provider_outcome == "outcome_unknown":
                    return _error(
                        "controlled retry requires evidence that no provider submission exists",
                        409,
                        "OUTCOME_UNKNOWN",
                    )
                entry = session.query(CommunicationOutboxEntry).filter_by(
                    notification_id=notification.id,
                    tenant_id=notification.tenant_id,
                ).with_for_update().one_or_none()
                if entry is None:
                    return _error("outbox entry not found", 404, "NOT_FOUND")
                entry.status = "pending"
                entry.available_at = datetime.now(timezone.utc)
                entry.attempt_count = 0
                entry.last_error = None
                entry.lease_expires_at = None
                entry.leased_by = None
                notification.status = "queued"
                new_status, new_outcome = "queued", "not_submitted"
                subsequent_action = "retry"
            elif action == "keep_unresolved":
                new_status, new_outcome = previous_status, "outcome_unknown"
                subsequent_action = "keep_unresolved"
            else:
                new_status, new_outcome = previous_status, previous_outcome
                subsequent_action = "closed"

            notification.status = new_status
            notification.provider_outcome = new_outcome
            notification.provider_outcome_at = datetime.now(timezone.utc)
            notification.updated_at = datetime.now(timezone.utc)
            notification.provider_reconciliation_due_at = None
            resolution = CommunicationManualResolution(
                id=f"comm_resolution_{uuid.uuid4().hex}",
                notification_id=notification.id,
                tenant_id=notification.tenant_id,
                notification_type=notification.template_id,
                recipient_hash=hashlib.sha256(
                    notification.recipient.strip().lower().encode("utf-8")
                ).hexdigest(),
                previous_notification_status=previous_status,
                new_notification_status=new_status,
                previous_provider_outcome=previous_outcome,
                new_provider_outcome=new_outcome,
                action=action,
                operator_id=str(getattr(user, "user_id", "") or "unknown"),
                reason=reason,
                evidence_reference=evidence_reference,
                provider_message_id=provider_message_id,
                subsequent_action=subsequent_action,
                idempotency_key=idempotency_key,
                request_hash=request_hash,
            )
            session.add(resolution)
            session.commit()
            return jsonify({
                "status": "resolved",
                "resolution_id": resolution.id,
                "notification_id": notification.id,
                "new_notification_status": new_status,
                "new_provider_outcome": new_outcome,
                "subsequent_action": subsequent_action,
            })
        except IntegrityError:
            session.rollback()
            return _error("resolution was already submitted", 409, "DUPLICATE_RESOLUTION")
        finally:
            session.close()

    @blueprint.get("/provider-outcomes/<notification_id>/history")
    @require_auth_fn("read:communications")
    def provider_resolution_history_route(notification_id: str):
        user = current_user_fn()
        session = session_factory()
        try:
            notification = session.query(CommunicationNotification).filter_by(
                id=notification_id
            ).one_or_none()
            if notification is None:
                return _error("notification not found", 404, "NOT_FOUND")
            if (
                not _operator_is_platform_admin(user)
                and notification.tenant_id != tenant_id()
            ):
                return _error("tenant access denied", 403, "FORBIDDEN")
            rows = session.query(CommunicationManualResolution).filter_by(
                notification_id=notification_id
            ).order_by(CommunicationManualResolution.created_at.desc()).all()
            return jsonify({
                "items": [{
                    "resolution_id": row.id,
                    "action": row.action,
                    "operator_id": row.operator_id,
                    "reason": row.reason,
                    "evidence_reference": row.evidence_reference,
                    "provider_message_id": row.provider_message_id,
                    "previous_status": row.previous_notification_status,
                    "new_status": row.new_notification_status,
                    "previous_provider_outcome": row.previous_provider_outcome,
                    "new_provider_outcome": row.new_provider_outcome,
                    "subsequent_action": row.subsequent_action,
                    "created_at": row.created_at.isoformat(),
                } for row in rows]
            })
        finally:
            session.close()

    @blueprint.get("/legacy-invitations")
    @require_auth_fn("manage:all_tenants")
    def legacy_invitation_report_route():
        from models import OrganizationInvitation
        session = session_factory()
        try:
            rows = session.query(OrganizationInvitation).filter(
                OrganizationInvitation.status.in_(("pending", "accepted", "revoked", "expired"))
            ).all()
            now = datetime.now(timezone.utc)
            result = []
            counts = {
                "eligible": 0,
                "expired": 0,
                "revoked": 0,
                "accepted": 0,
                "awaiting_explicit_resend": 0,
            }
            for invitation in rows:
                capability = session.query(CommunicationEmailDeliveryCapability).filter_by(
                    related_invitation_id=invitation.id,
                    tenant_id=invitation.tenant_id,
                ).one_or_none()
                expires_at = invitation.expires_at
                if expires_at is not None and expires_at.tzinfo is None:
                    expires_at = expires_at.replace(tzinfo=timezone.utc)
                category = "other"
                if invitation.status == "accepted":
                    category, counts["accepted"] = "accepted", counts["accepted"] + 1
                elif invitation.status == "revoked":
                    category, counts["revoked"] = "revoked", counts["revoked"] + 1
                elif expires_at is not None and expires_at <= now:
                    category, counts["expired"] = "expired", counts["expired"] + 1
                elif invitation.status == "pending" and capability is None:
                    category = "eligible"
                    counts["eligible"] += 1
                    counts["awaiting_explicit_resend"] += 1
                if category != "other":
                    result.append({
                        "invitation_id": invitation.id,
                        "tenant_id": invitation.tenant_id,
                        "organization_id": invitation.organization_id,
                        "recipient": _mask_recipient(invitation.email),
                        "status": invitation.status,
                        "category": category,
                        "expires_at": expires_at.isoformat() if expires_at else None,
                        "has_delivery_capability": capability is not None,
                        "resend_count": invitation.resend_count,
                    })
            return jsonify({"items": result, "counts": counts})
        finally:
            session.close()

    # --- campaign control ---------------------------------------------------------------

    @blueprint.post("/campaigns/<campaign_id>/estimate")
    @require_auth_fn("send:communications")
    def campaign_estimate_route(campaign_id: str):
        from .campaigns import estimate_campaign

        session = session_factory()
        try:
            campaign = session.query(CommunicationCampaign).filter_by(id=campaign_id, tenant_id=tenant_id()).one_or_none()
            if campaign is None:
                return _error("campaign not found", 404, "NOT_FOUND")
            return jsonify(estimate_campaign(session, campaign))
        finally:
            session.close()

    @blueprint.post("/campaigns/<campaign_id>/pause")
    @require_auth_fn("manage:communications")
    def campaign_pause_route(campaign_id: str):
        from .campaigns import pause_campaign

        return _campaign_state_action(session_factory, tenant_id(), campaign_id, pause_campaign)

    @blueprint.post("/campaigns/<campaign_id>/resume")
    @require_auth_fn("manage:communications")
    def campaign_resume_route(campaign_id: str):
        from .campaigns import resume_campaign

        return _campaign_state_action(session_factory, tenant_id(), campaign_id, resume_campaign)

    @blueprint.post("/campaigns/<campaign_id>/cancel")
    @require_auth_fn("manage:communications")
    def campaign_cancel_route(campaign_id: str):
        from .campaigns import cancel_campaign

        return _campaign_state_action(session_factory, tenant_id(), campaign_id, cancel_campaign)

    # --- flags + policy preview -----------------------------------------------------------

    @blueprint.get("/flags")
    @require_auth_fn("read:communications")
    def flags_route():
        return jsonify(flags_snapshot())

    @blueprint.post("/policy/preview")
    @require_auth_fn("read:communications")
    def policy_preview_route():
        payload = request.get_json(silent=True) or {}
        event = str(payload.get("event") or "")
        if not event:
            return _error("event is required")
        engine = NotificationPolicyEngine()
        decision = engine.decide(event, tenant_id=tenant_id(), context=payload.get("context") or {})
        return jsonify({"event": event, "decision": decision.to_dict()})

    return blueprint


def _campaign_state_action(session_factory, tenant, campaign_id, action):
    session = session_factory()
    try:
        campaign = session.query(CommunicationCampaign).filter_by(id=campaign_id, tenant_id=tenant).one_or_none()
        if campaign is None:
            return jsonify({"error": {"code": "NOT_FOUND", "message": "campaign not found"}}), 404
        action(session, campaign)
        session.commit()
        return jsonify({"id": campaign.id, "status": campaign.status})
    except ValueError as exc:
        session.rollback()
        return jsonify({"error": {"code": "INVALID_TRANSITION", "message": str(exc)}}), 409
    finally:
        session.close()


def _parse_dt(value: str) -> datetime:
    parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _message_summary(notification: CommunicationNotification) -> dict:
    return {
        "id": notification.id,
        "tenant_id": notification.tenant_id,
        "channel": notification.channel,
        "recipient": notification.recipient,
        "status": notification.status,
        "priority": notification.priority,
        "provider": notification.provider,
        "provider_message_id": notification.provider_message_id,
        "template_id": notification.template_id,
        "correlation_id": notification.correlation_id,
        "trace_id": notification.trace_id,
        "failure_code": notification.failure_code,
        "created_at": notification.created_at.isoformat() if notification.created_at else None,
        "queued_at": notification.queued_at.isoformat() if notification.queued_at else None,
        "submitted_at": notification.submitted_at.isoformat() if notification.submitted_at else None,
        "delivered_at": notification.delivered_at.isoformat() if notification.delivered_at else None,
        "failed_at": notification.failed_at.isoformat() if notification.failed_at else None,
    }


def _latencies(notification: CommunicationNotification, attempts: list) -> dict:
    def _seconds(later, earlier):
        if not later or not earlier:
            return None
        start = earlier if earlier.tzinfo else earlier.replace(tzinfo=timezone.utc)
        end = later if later.tzinfo else later.replace(tzinfo=timezone.utc)
        return round((end - start).total_seconds(), 3)

    provider_response_ms = next((a.latency_ms for a in attempts if a.latency_ms is not None), None)
    return {
        "queue_time_seconds": _seconds(notification.queued_at, notification.created_at),
        "provider_response_time_ms": provider_response_ms,
        "delivery_time_seconds": _seconds(notification.delivered_at, notification.submitted_at),
        "total_latency_seconds": _seconds(notification.delivered_at, notification.created_at),
    }


def _attempt_payload(attempt: CommunicationAttempt) -> dict:
    return {
        "id": attempt.id,
        "attempt_number": attempt.attempt_number,
        "provider": attempt.provider,
        "status": attempt.status,
        "error_code": attempt.error_code,
        "error_category": attempt.error_category,
        "error_detail": attempt.error_detail,
        "latency_ms": attempt.latency_ms,
        "cost": attempt.cost,
        "started_at": attempt.started_at.isoformat() if attempt.started_at else None,
        "completed_at": attempt.completed_at.isoformat() if attempt.completed_at else None,
    }


def _report_payload(report: CommunicationDeliveryReport) -> dict:
    return {
        "id": report.id,
        "provider": report.provider,
        "provider_event_id": report.provider_event_id,
        "status": report.status,
        "received_at": report.received_at.isoformat() if report.received_at else None,
        "delivered_at": report.delivered_at.isoformat() if report.delivered_at else None,
    }


def _timeline(notification: CommunicationNotification, attempts: list, reports: list) -> list:
    events = []
    if notification.created_at:
        events.append({"at": notification.created_at, "event": "created", "detail": None})
    if notification.queued_at:
        events.append({"at": notification.queued_at, "event": "queued", "detail": None})
    for attempt in attempts:
        if attempt.started_at:
            events.append({"at": attempt.started_at, "event": f"attempt_{attempt.attempt_number}_started", "detail": attempt.provider})
        if attempt.completed_at:
            events.append({"at": attempt.completed_at, "event": f"attempt_{attempt.attempt_number}_{attempt.status}", "detail": attempt.error_category or attempt.provider_message_id})
    for report in reports:
        events.append({"at": report.received_at, "event": f"delivery_report_{report.status}", "detail": report.provider_event_id})
    if notification.delivered_at:
        events.append({"at": notification.delivered_at, "event": "delivered", "detail": None})
    if notification.failed_at:
        events.append({"at": notification.failed_at, "event": "failed", "detail": notification.failure_code})
    ordered = sorted(events, key=lambda item: item["at"] if item["at"].tzinfo else item["at"].replace(tzinfo=timezone.utc))
    return [{"at": item["at"].isoformat(), "event": item["event"], "detail": item["detail"]} for item in ordered]
