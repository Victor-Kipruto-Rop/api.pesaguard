"""Tenant-safe dashboard search and per-user in-app notification inbox."""

from __future__ import annotations

import logging
import os
import uuid
from datetime import datetime, timezone

from flask import Blueprint, jsonify, request
from sqlalchemy import CheckConstraint, Column, DateTime, Index, JSON, String, Text, event, inspect, or_
from sqlalchemy.orm import Session

from models import (
    Base,
    Discrepancy,
    ImportJob,
    ReconciliationMatch,
    Report,
    Transaction,
    UserAccount,
    UserIdentity,
    WebhookDelivery,
)


class UserNotification(Base):
    """A durable in-app notification addressed to one user in one tenant."""

    __tablename__ = "user_notifications"
    __table_args__ = (
        CheckConstraint("tenant_id IS NOT NULL AND tenant_id <> ''", name="ck_user_notification_tenant_nonempty"),
        CheckConstraint("user_id IS NOT NULL AND user_id <> ''", name="ck_user_notification_user_nonempty"),
        Index("ix_user_notification_inbox", "tenant_id", "user_id", "created_at"),
        Index("ix_user_notification_unread", "tenant_id", "user_id", "read_at", "created_at"),
    )

    id = Column(String(64), primary_key=True, default=lambda: f"ntf_{uuid.uuid4().hex}")
    tenant_id = Column(String(128), nullable=False)
    user_id = Column(String(128), nullable=False)
    category = Column(String(48), nullable=False, default="system", server_default="system")
    title = Column(String(200), nullable=False)
    body = Column(Text, nullable=False)
    resource_type = Column(String(64), nullable=True)
    resource_id = Column(String(128), nullable=True)
    action_url = Column(String(512), nullable=True)
    metadata_json = Column("metadata", JSON, nullable=False, default=dict, server_default="{}")
    read_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc), server_default="now()")


def create_user_notification(
    session,
    *,
    tenant_id: str,
    user_id: str,
    title: str,
    body: str,
    category: str = "system",
    resource_type: str | None = None,
    resource_id: str | None = None,
    action_url: str | None = None,
    metadata: dict | None = None,
    notification_id: str | None = None,
) -> UserNotification:
    """Create an inbox item inside the caller's transaction; caller commits."""
    if not tenant_id or not user_id:
        raise ValueError("tenant_id and user_id are required")
    if not isinstance(title, str) or not title.strip() or len(title) > 200:
        raise ValueError("title must contain 1 to 200 characters")
    if not isinstance(body, str) or not body.strip() or len(body) > 4000:
        raise ValueError("body must contain 1 to 4000 characters")
    if action_url and (not action_url.startswith("/") or action_url.startswith("//")):
        raise ValueError("action_url must be a relative application path")
    item = UserNotification(
        id=notification_id or f"ntf_{uuid.uuid4().hex}",
        tenant_id=str(tenant_id),
        user_id=str(user_id),
        title=title.strip(),
        body=body.strip(),
        category=str(category or "system")[:48],
        resource_type=str(resource_type)[:64] if resource_type else None,
        resource_id=str(resource_id)[:128] if resource_id else None,
        action_url=action_url,
        metadata_json=metadata if isinstance(metadata, dict) else {},
    )
    session.add(item)
    return item


def _workflow_policy_event(record, lifecycle_event: str) -> str:
    domain = str(record.domain or "").strip().lower()
    status = str(record.status or "").strip().lower()
    if domain == "fraud_investigation":
        if status in {"confirmed", "approved"}:
            return "fraud.confirmed"
        if status in {"blocked", "rejected"}:
            return "fraud.blocked"
        return "fraud.suspected"
    if domain == "reconciliation_run" and status in {"failed", "open", "triage", "pending_review", "needs_information"}:
        return "reconciliation.exception_created"
    return f"workflow.{lifecycle_event}"


def _queue_dashboard_channel(session, *, tenant_id, item, identity, channel, policy_event, context):
    """Add a provider notification and outbox row without nested session.flush()."""
    from pesaguard_backend_pipeline.communications.core.enums import CommunicationChannel, CommunicationPriority
    from pesaguard_backend_pipeline.communications.models import (
        CommunicationNotification, CommunicationOutboxEntry, CommunicationPreference, CommunicationSmsDevice,
    )
    from pesaguard_backend_pipeline.communications.policy import NotificationPolicyEngine
    from pesaguard_backend_pipeline.communications.providers.factory import build_resend_email_provider, build_sms_provider

    recipient = identity.email if channel == "email" else identity.phone
    if not recipient:
        return {"status": "no_verified_recipient"}
    from pesaguard_backend_pipeline.communications.notification_engine import TenantNotificationSettings
    tenant_settings = session.query(TenantNotificationSettings).filter_by(tenant_id=tenant_id).one_or_none()
    preference = session.query(CommunicationPreference).filter_by(
        tenant_id=tenant_id, recipient=recipient,
    ).one_or_none()
    preferred_channels = preference.channels if preference is not None else None
    if isinstance(preferred_channels, list) and preferred_channels and channel not in preferred_channels:
        return {"status": "disabled_by_preference"}
    policy_config = {
        "quiet_hours_start": tenant_settings.quiet_hours_start if tenant_settings else None,
        "quiet_hours_end": tenant_settings.quiet_hours_end if tenant_settings else None,
        "quiet_hours_timezone": tenant_settings.timezone if tenant_settings else "Africa/Nairobi",
    } if tenant_settings else None
    decision = NotificationPolicyEngine().decide(
        policy_event, tenant_id=tenant_id, tenant_config=policy_config,
        context=context, customer_preference=preference,
    )
    enum_channel = CommunicationChannel(channel)
    if enum_channel not in decision.channels:
        return {"status": "not_selected_by_policy"}
    if tenant_settings is not None and decision.priority != CommunicationPriority.CRITICAL and (not tenant_settings.enabled or not tenant_settings.channels_enabled.get(channel, True)):
        return {"status": "disabled_by_tenant_preference"}

    try:
        provider = build_resend_email_provider() if channel == "email" else build_sms_provider()
        normalized_recipient = provider.validate_recipient(enum_channel, str(recipient))
        variables = {
            "purpose": "transactional",
            "event": policy_event,
            "policy_reasons": list(decision.reasons),
            "dashboard_notification_id": item.id,
        }
        if channel == "email":
            dashboard_base = os.getenv("PESAGUARD_DASHBOARD_URL", "https://app.pesaguard.co.ke").rstrip("/")
            variables.update({
                "subject": item.title[:200],
                "title": item.title[:200],
                "action_url": dashboard_base + (item.action_url or "/notifications"),
                "action_label": "Open notification",
                "tags": [{"name": "product", "value": "pesaguard"}, {"name": "channel", "value": "email"}],
            })
            message = item.body[:12000]
        else:
            if provider.name == "textbee":
                devices = session.query(CommunicationSmsDevice).filter_by(
                    tenant_id=tenant_id, provider="textbee", enabled=1,
                ).order_by(CommunicationSmsDevice.is_default.desc()).limit(2).all()
                selected = [device for device in devices if device.is_default] or devices
                if len(selected) != 1:
                    return {"status": "device_not_configured"}
                variables["deviceId"] = selected[0].provider_device_id
                if selected[0].sim_subscription_id is not None:
                    variables["simSubscriptionId"] = selected[0].sim_subscription_id
            message = f"PesaGuard alert: {item.title[:120]}. Sign in to your dashboard to review."

        now = datetime.now(timezone.utc)
        notification_id = f"comm_{uuid.uuid4().hex}"
        idempotency_key = f"{item.id}:{channel}:{normalized_recipient}"[:255]
        communication = CommunicationNotification(
            id=notification_id, tenant_id=tenant_id, channel=channel, recipient=normalized_recipient,
            message=message, template_id=decision.template, priority=decision.priority.value,
            status="queued", idempotency_key=idempotency_key, provider=provider.name,
            correlation_id=None, trace_id=None, metadata_json=variables,
            queued_at=now, created_at=now, updated_at=now,
        )
        outbox = CommunicationOutboxEntry(
            id=f"comm_outbox_{uuid.uuid4().hex}", notification_id=notification_id,
            tenant_id=tenant_id, status="pending", attempt_count=0, max_attempts=5,
            available_at=decision.delay_until or now, created_at=now,
        )
        session.add(communication)
        session.add(outbox)
        return {"status": "queued", "notification_id": notification_id, "provider": provider.name}
    except Exception as exc:
        logging.getLogger(__name__).warning(
            "Unable to queue %s notification for tenant %s: %s", channel, tenant_id, type(exc).__name__,
        )
        return {"status": "not_configured"}


def _enqueue_workflow_delivery_channels(session, *, item, record, lifecycle_event: str, user_id: str):
    """Fan out policy-approved email/SMS while keeping in-app delivery independent."""
    identity = session.query(UserIdentity).filter_by(
        tenant_id=str(record.tenant_id), user_id=str(user_id), status="ACTIVE",
    ).one_or_none()
    states = {"email": {"status": "not_eligible"}, "sms": {"status": "not_eligible"}}
    if identity is None:
        states = {"email": {"status": "identity_unavailable"}, "sms": {"status": "identity_unavailable"}}
        item.metadata_json = {**dict(item.metadata_json or {}), "deliveries": states}
        return
    policy_event = _workflow_policy_event(record, lifecycle_event)
    payload = record.payload if isinstance(record.payload, dict) else {}
    context = {**payload, "title": item.title, "message": item.body, "email_subject": item.title, "email_message": item.body}
    if identity.email_verified and identity.email:
        states["email"] = _queue_dashboard_channel(
            session, tenant_id=str(record.tenant_id), item=item, identity=identity,
            channel="email", policy_event=policy_event, context=context,
        )
    else:
        states["email"] = {"status": "email_not_verified"}
    if identity.phone_verified and identity.phone:
        states["sms"] = _queue_dashboard_channel(
            session, tenant_id=str(record.tenant_id), item=item, identity=identity,
            channel="sms", policy_event=policy_event, context=context,
        )
    else:
        states["sms"] = {"status": "phone_not_verified"}
    item.metadata_json = {
        **dict(item.metadata_json or {}),
        "policy_event": policy_event,
        "deliveries": states,
    }

RESOURCE_SEARCH = {
    "transactions": {
        "model": Transaction,
        "permission": ("read:transactions", "read:discrepancies"),
        "fields": ("trans_id", "external_reference", "provider_transaction_id", "status", "provider", "currency"),
        "route": "/transactions",
        "label": "Transaction",
    },
    "reconciliation": {
        "model": ReconciliationMatch,
        "permission": ("read:discrepancies", "read:analytics"),
        "fields": ("transaction_id", "status", "id"),
        "route": "/reconciliation",
        "label": "Reconciliation result",
    },
    "discrepancies": {
        "model": Discrepancy,
        "permission": ("read:discrepancies",),
        "fields": ("trans_id", "anomaly_type", "severity", "status", "id"),
        "route": "/exceptions",
        "label": "Discrepancy",
    },
    "imports": {
        "model": ImportJob,
        "permission": ("read:transactions",),
        "fields": ("filename", "file_name", "source", "status", "id"),
        "route": "/data-imports",
        "label": "Import",
    },
    "reports": {
        "model": Report,
        "permission": ("read:analytics",),
        "fields": ("report_type", "status", "id"),
        "route": "/reports",
        "label": "Report",
    },
    "webhooks": {
        "model": WebhookDelivery,
        "permission": ("manage:webhooks",),
        "fields": ("event_type", "status", "webhook_id", "id"),
        "route": "/webhooks",
        "label": "Webhook delivery",
    },
    "team_members": {
        "model": UserAccount,
        "permission": ("manage:users",),
        "fields": ("username", "email", "status", "id"),
        "route": "/team-members",
        "label": "Team member",
    },
}


# Emit durable in-app notices from persisted workflow lifecycle events. The
# notification shares the workflow transaction, so it cannot outlive a rollback.
from workflow_models import TenantWorkflowRecord


@event.listens_for(Session, "before_flush")
def _notify_workflow_lifecycle(session, _flush_context, _instances):
    for record in list(session.new):
        if isinstance(record, TenantWorkflowRecord):
            _add_workflow_notification(session, record, "created")
    for record in list(session.dirty):
        if isinstance(record, TenantWorkflowRecord):
            state = inspect(record)
            if state.attrs.status.history.has_changes():
                _add_workflow_notification(session, record, "status_changed")


def _add_workflow_notification(session, record, event_name):
    recipient_id = str(record.created_by or record.updated_by or "").strip()
    if not recipient_id:
        return
    domain_label = str(record.domain or "workspace item").replace("_", " ").title()
    status = str(record.status or "").replace("_", " ")
    if event_name == "created":
        title = f"{domain_label} created"
        body = f"{record.title or domain_label} was created with status {status}."
    else:
        title = f"{domain_label} updated"
        body = f"{record.title or domain_label} changed to {status}."
    workflow_routes = {
        "reconciliation_run": "/reconciliation-runs",
        "matching_rule": "/matching-rules",
        "data_quality_finding": "/data-quality",
        "scheduled_reconciliation": "/scheduled-reconciliation",
        "settlement_review": "/settlements",
        "refund_reversal_request": "/refunds-reversals",
        "report_definition": "/reports",
        "report_run": "/reports",
        "fraud_investigation": "/investigations",
        "privacy_request": "/retention-privacy",
        "support_case": "/support-requests",
    }
    route = workflow_routes.get(str(record.domain or ""))
    item = create_user_notification(
        session,
        tenant_id=str(record.tenant_id),
        user_id=recipient_id,
        title=title[:200],
        body=body[:4000],
        category="workflow",
        resource_type=str(record.domain or "")[:64],
        resource_id=str(record.id or "")[:128],
        action_url=f"{route}?record={record.id}" if route else None,
        metadata={"event": event_name, "status": str(record.status or "")},
    )
    _enqueue_workflow_delivery_channels(session, item=item, record=record, lifecycle_event=event_name, user_id=recipient_id)


def create_dashboard_search_notifications_blueprint(session_factory, require_auth_fn, current_user_fn):
    bp = Blueprint("dashboard_search_notifications", __name__, url_prefix="/api/v1")

    def _user_context():
        user = current_user_fn()
        tenant_id = str(getattr(user, "tenant_id", "") or "").strip()
        user_id = str(getattr(user, "user_id", "") or getattr(user, "id", "") or "").strip()
        return user, tenant_id, user_id

    def _allowed(user, permissions):
        from auth_rbac import AuthRBAC
        return any(AuthRBAC.check_permission(user, permission) for permission in permissions)

    @bp.get("/iam/identity")
    @require_auth_fn()
    def current_dashboard_identity():
        user, tenant_id, user_id = _user_context()
        if not tenant_id or not user_id:
            return jsonify({"error": "tenant_context_required"}), 403
        roles = getattr(user, "roles", []) or []
        permissions = getattr(user, "permissions", []) or []
        return jsonify({"data": {
            "tenant": {"id": tenant_id},
            "subject": {
                "type": "user",
                "id": user_id,
                "username": getattr(user, "username", None),
                "roles": [str(value) for value in roles if isinstance(value, str)],
                "permissions": [str(value) for value in permissions if isinstance(value, str)],
            },
        }})

    @bp.get("/search")
    @require_auth_fn()
    def global_search():
        query_text = (request.args.get("q") or "").strip()
        if len(query_text) < 2:
            return jsonify({"error": "invalid_query", "message": "q must contain at least 2 characters."}), 400
        if len(query_text) > 120:
            return jsonify({"error": "invalid_query", "message": "q must not exceed 120 characters."}), 400
        requested_types = [value.strip() for value in (request.args.get("types") or ",".join(RESOURCE_SEARCH)).split(",") if value.strip()]
        if not requested_types or any(value not in RESOURCE_SEARCH for value in requested_types):
            return jsonify({"error": "invalid_types", "message": "One or more resource types are unsupported."}), 400
        try:
            limit = min(max(int(request.args.get("limit", "10")), 1), 25)
        except ValueError:
            return jsonify({"error": "invalid_limit", "message": "limit must be an integer between 1 and 25."}), 400

        user, tenant_id, user_id = _user_context()
        if not tenant_id or not user_id:
            return jsonify({"error": "tenant_context_required"}), 403

        session = session_factory(read_only=True)
        try:
            items = []
            unavailable = []
            for resource_type in requested_types:
                config = RESOURCE_SEARCH[resource_type]
                if not _allowed(user, config["permission"]):
                    unavailable.append(resource_type)
                    continue
                model = config["model"]
                if not hasattr(model, "tenant_id"):
                    unavailable.append(resource_type)
                    continue
                filters = [getattr(model, field).ilike(f"%{query_text}%") for field in config["fields"] if hasattr(model, field)]
                if not filters:
                    continue
                rows = (
                    session.query(model)
                    .filter(model.tenant_id == tenant_id, or_(*filters))
                    .order_by(model.created_at.desc() if hasattr(model, "created_at") else model.id.desc())
                    .limit(limit)
                    .all()
                )
                for row in rows:
                    record_id = str(getattr(row, "id", ""))
                    title = next((str(getattr(row, field)) for field in config["fields"] if hasattr(row, field) and getattr(row, field) not in (None, "")), record_id)
                    items.append({
                        "id": record_id,
                        "type": resource_type,
                        "type_label": config["label"],
                        "title": title[:200],
                        "summary": str(getattr(row, "status", "") or config["label"])[:240],
                        "href": f"{config['route']}?record={record_id}",
                        "created_at": getattr(row, "created_at", None).isoformat() if getattr(row, "created_at", None) else None,
                    })
            items.sort(key=lambda item: item["created_at"] or "", reverse=True)
            return jsonify({
                "query": query_text,
                "items": items[:limit],
                "total_returned": min(len(items), limit),
                "searched_types": [value for value in requested_types if value not in unavailable],
                "restricted_types": unavailable,
            })
        finally:
            session.close()

    @bp.get("/notifications")
    @require_auth_fn()
    def list_notifications():
        _, tenant_id, user_id = _user_context()
        if not tenant_id or not user_id:
            return jsonify({"error": "tenant_context_required"}), 403
        try:
            limit = min(max(int(request.args.get("limit", "25")), 1), 100)
            offset = max(int(request.args.get("offset", "0")), 0)
        except ValueError:
            return jsonify({"error": "invalid_pagination"}), 400
        session = session_factory(read_only=True)
        try:
            base = session.query(UserNotification).filter_by(tenant_id=tenant_id, user_id=user_id)
            unread_count = base.filter(UserNotification.read_at.is_(None)).count()
            rows = base.order_by(UserNotification.created_at.desc(), UserNotification.id.desc()).offset(offset).limit(limit).all()
            delivery_refs = {}
            for row in rows:
                channels = (row.metadata_json or {}).get("deliveries", {})
                for channel in ("email", "sms", "webhook"):
                    notification_id = channels.get(channel, {}).get("notification_id") if isinstance(channels.get(channel), dict) else None
                    if notification_id:
                        delivery_refs.setdefault(channel, set()).add(notification_id)
            delivery_records = {}
            if any(delivery_refs.values()):
                from pesaguard_backend_pipeline.communications.models import CommunicationNotification
                ids = set().union(*delivery_refs.values())
                delivery_records = {
                    value.id: value for value in session.query(CommunicationNotification).filter(
                        CommunicationNotification.tenant_id == tenant_id, CommunicationNotification.id.in_(ids)
                    ).all()
                }
            response_items = []
            for row in rows:
                saved = (row.metadata_json or {}).get("deliveries", {})
                channel_states = {}
                for channel in ("email", "sms", "webhook"):
                    state = dict(saved.get(channel) or {"status": "not_eligible"})
                    delivery = delivery_records.get(state.get("notification_id"))
                    if delivery is not None:
                        state.update({
                            "status": delivery.status,
                            "provider": delivery.provider,
                            "submitted_at": delivery.submitted_at.isoformat() if delivery.submitted_at else None,
                            "delivered_at": delivery.delivered_at.isoformat() if delivery.delivered_at else None,
                            "failed_at": delivery.failed_at.isoformat() if delivery.failed_at else None,
                            "failure_code": delivery.failure_code,
                        })
                    channel_states[channel] = state
                response_items.append({
                    "id": row.id,
                    "category": row.category,
                    "title": row.title,
                    "body": row.body,
                    "resource_type": row.resource_type,
                    "resource_id": row.resource_id,
                    "action_url": row.action_url,
                    "read_at": row.read_at.isoformat() if row.read_at else None,
                    "created_at": row.created_at.isoformat() if row.created_at else None,
                    "deliveries": {
                        "in_app": {"status": "read" if row.read_at else "unread"},
                        **channel_states,
                    },
                })
            return jsonify({
                "items": response_items,
                "unread_count": unread_count,
                "limit": limit,
                "offset": offset,
            })
        finally:
            session.close()

    @bp.get("/notifications/unread-count")
    @require_auth_fn()
    def notification_unread_count():
        _, tenant_id, user_id = _user_context()
        if not tenant_id or not user_id:
            return jsonify({"error": "tenant_context_required"}), 403
        session = session_factory(read_only=True)
        try:
            count = session.query(UserNotification).filter_by(
                tenant_id=tenant_id, user_id=user_id
            ).filter(UserNotification.read_at.is_(None)).count()
            return jsonify({"unread_count": count})
        finally:
            session.close()

    @bp.patch("/notifications/<notification_id>/read")
    @require_auth_fn()
    def mark_notification_read(notification_id):
        _, tenant_id, user_id = _user_context()
        if not tenant_id or not user_id:
            return jsonify({"error": "tenant_context_required"}), 403
        session = session_factory()
        try:
            item = session.query(UserNotification).filter_by(
                id=notification_id, tenant_id=tenant_id, user_id=user_id
            ).one_or_none()
            if item is None:
                return jsonify({"error": "notification_not_found"}), 404
            if item.read_at is None:
                item.read_at = datetime.now(timezone.utc)
                session.commit()
            return jsonify({"id": item.id, "read_at": item.read_at.isoformat()})
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    @bp.post("/notifications/read-all")
    @require_auth_fn()
    def mark_all_notifications_read():
        _, tenant_id, user_id = _user_context()
        if not tenant_id or not user_id:
            return jsonify({"error": "tenant_context_required"}), 403
        session = session_factory()
        try:
            now = datetime.now(timezone.utc)
            changed = session.query(UserNotification).filter_by(
                tenant_id=tenant_id, user_id=user_id
            ).filter(UserNotification.read_at.is_(None)).update(
                {UserNotification.read_at: now}, synchronize_session=False
            )
            session.commit()
            return jsonify({"updated": changed, "read_at": now.isoformat()})
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()


    @bp.get("/notification-settings")
    @require_auth_fn()
    def get_notification_settings():
        user, tenant_id, user_id = _user_context()
        if not tenant_id or not user_id:
            return jsonify({"error": "tenant_context_required"}), 403
        if not _allowed(user, ("manage:settings", "view:settings", "manage:notifications")):
            return jsonify({"error": "permission_denied"}), 403
        from pesaguard_backend_pipeline.communications.notification_engine import get_or_create_settings
        session = session_factory()
        try:
            settings = get_or_create_settings(session, tenant_id)
            session.commit()
            return jsonify({"data": {
                "digest_frequency": settings.digest_frequency, "timezone": settings.timezone,
                "high_value_threshold": str(settings.high_value_threshold), "currency": settings.currency,
                "channels_enabled": settings.channels_enabled, "recipient_user_ids": settings.recipient_user_ids or [],
                "email_hourly_limit": settings.email_hourly_limit,
                "sms_hourly_limit": settings.sms_hourly_limit, "webhook_hourly_limit": settings.webhook_hourly_limit, "quiet_hours_start": settings.quiet_hours_start,
                "quiet_hours_end": settings.quiet_hours_end, "enabled": bool(settings.enabled),
            }})
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    @bp.patch("/notification-settings")
    @require_auth_fn()
    def update_notification_settings():
        user, tenant_id, user_id = _user_context()
        if not tenant_id or not user_id:
            return jsonify({"error": "tenant_context_required"}), 403
        if not _allowed(user, ("manage:settings", "manage:notifications")):
            return jsonify({"error": "permission_denied"}), 403
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"error": "invalid_payload"}), 400
        from pesaguard_backend_pipeline.communications.notification_engine import get_or_create_settings, validate_settings_patch
        try:
            patch = validate_settings_patch(payload)
        except (ValueError, TypeError, KeyError) as exc:
            return jsonify({"error": "invalid_notification_settings", "message": str(exc)}), 400
        session = session_factory()
        try:
            settings = get_or_create_settings(session, tenant_id)
            if "recipient_user_ids" in patch:
                from models import UserIdentity
                requested_ids = patch["recipient_user_ids"]
                if requested_ids:
                    identities = session.query(UserIdentity).filter(
                        UserIdentity.tenant_id == tenant_id,
                        UserIdentity.user_id.in_(requested_ids),
                        UserIdentity.status == "ACTIVE",
                    ).all()
                    verified_ids = {
                        identity.user_id for identity in identities
                        if (identity.email_verified and identity.email) or (identity.phone_verified and identity.phone)
                    }
                    if verified_ids != set(requested_ids):
                        return jsonify({"error": "invalid_notification_recipients", "message": "Every recipient must be an active user in this tenant with a verified email address or phone number."}), 400
            for key, value in patch.items():
                setattr(settings, key, int(value) if key == "enabled" else value)
            settings.updated_at = datetime.now(timezone.utc)
            session.commit()
            return jsonify({"data": {
                "digest_frequency": settings.digest_frequency, "timezone": settings.timezone,
                "high_value_threshold": str(settings.high_value_threshold), "currency": settings.currency,
                "channels_enabled": settings.channels_enabled, "recipient_user_ids": settings.recipient_user_ids or [],
                "email_hourly_limit": settings.email_hourly_limit,
                "sms_hourly_limit": settings.sms_hourly_limit, "webhook_hourly_limit": settings.webhook_hourly_limit, "quiet_hours_start": settings.quiet_hours_start,
                "quiet_hours_end": settings.quiet_hours_end, "enabled": bool(settings.enabled),
            }})
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    @bp.get("/notification-recipients")
    @require_auth_fn()
    def list_notification_recipients():
        user, tenant_id, user_id = _user_context()
        if not tenant_id or not user_id:
            return jsonify({"error": "tenant_context_required"}), 403
        if not _allowed(user, ("manage:settings", "manage:notifications")):
            return jsonify({"error": "permission_denied"}), 403
        from models import UserIdentity
        session = session_factory()
        try:
            identities = session.query(UserIdentity).filter_by(
                tenant_id=tenant_id, status="ACTIVE",
            ).order_by(UserIdentity.display_name.asc(), UserIdentity.user_id.asc()).limit(500).all()
            return jsonify({"data": [
                {
                    "user_id": identity.user_id,
                    "display_name": identity.display_name or identity.email or identity.user_id,
                    "email": identity.email if identity.email_verified else None,
                    "email_verified": bool(identity.email_verified),
                    "phone": identity.phone if identity.phone_verified else None,
                    "phone_verified": bool(identity.phone_verified),
                }
                for identity in identities
                if (identity.email_verified and identity.email) or (identity.phone_verified and identity.phone)
            ]})
        finally:
            session.close()

    @bp.get("/notification-events/dead-letters")
    @require_auth_fn()
    def list_notification_event_dead_letters():
        user, tenant_id, user_id = _user_context()
        if not tenant_id or not user_id:
            return jsonify({"error": "tenant_context_required"}), 403
        if not _allowed(user, ("manage:notifications", "manage:settings")):
            return jsonify({"error": "permission_denied"}), 403
        from pesaguard_backend_pipeline.communications.notification_engine import NotificationEventDeadLetter, TenantNotificationSettings
        session = session_factory()
        try:
            rows = session.query(NotificationEventDeadLetter).filter_by(
                tenant_id=tenant_id, status="open",
            ).order_by(NotificationEventDeadLetter.created_at.desc()).limit(100).all()
            settings = session.query(TenantNotificationSettings).filter_by(tenant_id=tenant_id).one_or_none()
            configured_recipients = list(settings.recipient_user_ids or []) if settings else []
            data = []
            for row in rows:
                stored = row.payload if isinstance(row.payload, dict) else {}
                candidates = []
                for item in stored.get("failed_deliveries", []):
                    event = item.get("event") if isinstance(item, dict) else None
                    if not isinstance(event, dict):
                        continue
                    context = event.get("context") if isinstance(event.get("context"), dict) else {}
                    candidates.append({
                        "event": event.get("event"),
                        "event_id": event.get("event_id") or row.event_id,
                        "recipient_user_id": event.get("recipient_user_id") or event.get("user_id"),
                        "context": {
                            key: context[key] for key in (
                                "title", "summary", "amount", "currency", "status",
                                "transaction_id", "risk_score", "severity",
                            ) if key in context
                        },
                    })
                if not candidates:
                    event_name = stored.get("event")
                    context = stored.get("context") if isinstance(stored.get("context"), dict) else {}
                    if not event_name and stored.get("event_type") == "transaction.received":
                        source_payload = stored.get("payload") if isinstance(stored.get("payload"), dict) else {}
                        event_name = "transaction.received"
                        context = {
                            "amount": source_payload.get("TransAmount") or source_payload.get("amount"),
                            "currency": source_payload.get("Currency") or source_payload.get("currency") or "KES",
                            "transaction_id": stored.get("aggregate_id") or source_payload.get("TransID"),
                            "status": "provider_reported",
                            "title": "M-Pesa transaction received",
                            "summary": "A provider-reported M-Pesa transaction was received and is awaiting reconciliation.",
                        }
                    if event_name:
                        existing_recipient = stored.get("recipient_user_id") or stored.get("user_id")
                        recipient_ids = [existing_recipient] if existing_recipient else configured_recipients
                        candidates = [
                            {
                                "event": event_name,
                                "event_id": stored.get("event_id") or row.event_id or f"dlq-replay:{row.id}",
                                "recipient_user_id": recipient_id,
                                "context": {
                                    key: context[key] for key in (
                                        "title", "summary", "amount", "currency", "status",
                                        "transaction_id", "risk_score", "severity",
                                    ) if key in context
                                },
                            }
                            for recipient_id in recipient_ids
                        ]
                data.append({
                    "id": row.id, "source_topic": row.source_topic,
                    "source_partition": row.source_partition, "source_offset": row.source_offset,
                    "event_id": row.event_id, "error_code": row.error_code,
                    "error_detail": row.error_detail, "status": row.status,
                    "created_at": row.created_at.isoformat() if row.created_at else None,
                    "replay_candidates": candidates,
                })
            return jsonify({"data": data})
        finally:
            session.close()

    @bp.post("/notification-events/dead-letters/<string:dead_letter_id>/replay")
    @require_auth_fn()
    def replay_notification_event_dead_letter(dead_letter_id: str):
        user, tenant_id, user_id = _user_context()
        if not tenant_id or not user_id:
            return jsonify({"error": "tenant_context_required"}), 403
        if not _allowed(user, ("manage:notifications", "manage:settings")):
            return jsonify({"error": "permission_denied"}), 403
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict) or not isinstance(payload.get("context", {}), dict):
            return jsonify({"error": "invalid_replay_payload"}), 400
        event_name = str(payload.get("event") or "").strip()
        allowed_events = {
            "transaction.received", "transaction.failed", "transaction.reversed",
            "transaction.mismatch", "reconciliation.exception_created",
            "fraud.suspected", "fraud.confirmed", "fraud.blocked",
            "security.mfa_required", "report.ready", "provider.degraded", "provider.failed",
        }
        raw_recipients = payload.get("recipient_user_ids")
        if raw_recipients is None:
            single = str(payload.get("recipient_user_id") or "").strip()
            raw_recipients = [single] if single else []
        if event_name not in allowed_events or not isinstance(raw_recipients, list) or not raw_recipients:
            return jsonify({"error": "invalid_replay_payload", "message": "A supported event and recipient_user_ids are required."}), 400
        recipient_ids = list(dict.fromkeys(str(value).strip() for value in raw_recipients if isinstance(value, str) and value.strip()))
        if not recipient_ids or len(recipient_ids) > 100 or len(recipient_ids) != len(raw_recipients):
            return jsonify({"error": "invalid_replay_recipients"}), 400
        from models import UserIdentity
        from pesaguard_backend_pipeline.communications.events import publish_notification_event
        from pesaguard_backend_pipeline.communications.notification_engine import NotificationEventDeadLetter, get_or_create_settings
        session = session_factory()
        try:
            dead_letter = session.query(NotificationEventDeadLetter).filter_by(
                id=dead_letter_id, tenant_id=tenant_id,
            ).with_for_update().one_or_none()
            if dead_letter is None:
                return jsonify({"error": "dead_letter_not_found"}), 404
            if dead_letter.status != "open":
                return jsonify({"error": "dead_letter_not_open"}), 409
            settings = get_or_create_settings(session, tenant_id)
            configured = set(settings.recipient_user_ids or [])
            if not set(recipient_ids).issubset(configured):
                return jsonify({"error": "recipient_not_configured"}), 400
            identities = session.query(UserIdentity).filter(
                UserIdentity.tenant_id == tenant_id,
                UserIdentity.user_id.in_(recipient_ids),
                UserIdentity.status == "ACTIVE",
            ).all()
            verified_ids = {
                identity.user_id for identity in identities
                if (identity.email_verified and identity.email) or (identity.phone_verified and identity.phone)
            }
            if verified_ids != set(recipient_ids):
                return jsonify({"error": "recipient_not_verified"}), 400
            stable_event_id = str(payload.get("event_id") or dead_letter.event_id or f"dlq-replay:{dead_letter.id}")
            for recipient_id in recipient_ids:
                corrected_event = {
                    **payload,
                    "tenant_id": tenant_id,
                    "recipient": recipient_id,
                    "recipient_user_id": recipient_id,
                    "event_id": stable_event_id,
                    "delivery_channel": "multi",
                }
                if not publish_notification_event(corrected_event):
                    return jsonify({"error": "notification_replay_publish_failed"}), 503
            dead_letter.status = "replayed"
            dead_letter.resolved_at = datetime.now(timezone.utc)
            session.commit()
            return jsonify({"status": "queued", "dead_letter_id": dead_letter.id, "recipient_count": len(recipient_ids)})
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()


    return bp
