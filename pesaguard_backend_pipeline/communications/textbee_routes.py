from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import uuid
from urllib.parse import quote
from datetime import datetime, timezone
from typing import Any

import requests
from flask import Blueprint, current_app, jsonify, request

from .application.notification_service import NotificationService
from .core.enums import CommunicationChannel, CommunicationPriority
from .core.interfaces import NotificationRequest
from .models import (
    CommunicationConsent,
    CommunicationConversation,
    CommunicationConversationMessage,
    CommunicationNotification,
    CommunicationPreference,
    CommunicationSmsDevice,
    CommunicationWebhookEvent,
)
from .providers.textbee import TextbeeProvider
from .core.state_machine import transition


def verify_textbee_signature(raw_body: bytes, header: str | None, secret: str, *, now: float | None = None) -> None:
    """Verify Textbee's timestamped X-Textbee-Signature v2 header."""
    if not secret or len(secret) < 20:
        raise ValueError("Textbee webhook secret is not configured")
    if not header:
        raise ValueError("Textbee signature is required")
    parts: dict[str, str] = {}
    for item in header.split(","):
        if "=" in item:
            key, value = item.strip().split("=", 1)
            parts[key.strip()] = value.strip()
    timestamp = parts.get("t", "")
    signature = parts.get("v1", "")
    try:
        timestamp_value = int(timestamp)
    except (TypeError, ValueError) as exc:
        raise ValueError("Textbee signature timestamp is invalid") from exc
    current = now if now is not None else datetime.now(timezone.utc).timestamp()
    if abs(current - timestamp_value) > 300:
        raise ValueError("Textbee webhook signature timestamp is outside the allowed window")
    expected = hmac.new(
        secret.encode("utf-8"),
        timestamp.encode("ascii") + b"." + raw_body,
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(expected, signature):
        raise ValueError("invalid Textbee webhook signature")


def _normalize_phone(value: str) -> str:
    phone = re.sub(r"[\s().-]", "", value)
    if phone.startswith("0") and len(phone) == 10:
        phone = "+254" + phone[1:]
    elif phone.startswith("254") and len(phone) == 12:
        phone = "+" + phone
    if not re.fullmatch(r"\+[1-9]\d{7,14}", phone):
        raise ValueError("sender must be a valid international phone number")
    return phone


def _verify_textbee_device(provider_device_id: str) -> None:
    api_key = os.getenv("TEXTBEE_API_KEY", "").strip()
    if not api_key:
        raise RuntimeError("Textbee API key is not configured")
    base_url = os.getenv("TEXTBEE_BASE_URL", "https://api.textbee.dev/api/v1").rstrip("/")
    try:
        response = requests.get(
            base_url + "/gateway/devices/" + quote(provider_device_id, safe=""),
            headers={"x-api-key": api_key, "Accept": "application/json"},
            timeout=10,
        )
    except requests.RequestException as exc:
        raise RuntimeError("Textbee device verification is temporarily unavailable") from exc
    if response.status_code == 404:
        raise ValueError("Textbee device was not found for the configured API key")
    if response.status_code in {401, 403}:
        raise RuntimeError("Textbee API key is invalid or does not have device access")
    if response.status_code == 429 or response.status_code >= 500:
        raise RuntimeError("Textbee device verification is temporarily unavailable")
    if response.status_code < 200 or response.status_code >= 300:
        raise ValueError("Textbee rejected the device verification request")
    try:
        body = response.json()
    except ValueError:
        body = {}
    if isinstance(body, dict) and body.get("success") is False:
        raise ValueError(str(body.get("message") or "Textbee device verification failed"))
    device = body.get("data", body) if isinstance(body, dict) else {}
    if isinstance(device, dict):
        if device.get("enabled") is False:
            raise ValueError("Textbee device is disabled; enable it before registering")
        if device.get("receiveSMSEnabled") is False:
            raise ValueError("Enable Receive SMS in the Textbee Android app before registering this device")


def _enqueue_textbee_reply(session, *, tenant_id: str, device: CommunicationSmsDevice,
                           conversation: CommunicationConversation, recipient: str,
                           message: str, idempotency_key: str) -> CommunicationNotification:
    provider = TextbeeProvider()
    request_data = NotificationRequest(
        tenant_id=tenant_id,
        recipient=recipient,
        message=message,
        channel=CommunicationChannel.SMS,
        priority=CommunicationPriority.NORMAL,
        idempotency_key=idempotency_key,
        variables={
            "purpose": "transactional",
            "deviceId": device.provider_device_id,
            "simSubscriptionId": device.sim_subscription_id,
        },
    )
    notification = NotificationService(session, provider).enqueue(request_data)
    session.add(CommunicationConversationMessage(
        id=f"conversation_message_{uuid.uuid4().hex}",
        tenant_id=tenant_id,
        conversation_id=conversation.id,
        provider="textbee",
        provider_message_id=f"notification:{notification.id}",
        direction="outbound",
        body=message,
        status="queued",
        sender_phone=device.inbox_number,
        recipient_phone=recipient,
    ))
    conversation.last_message_at = datetime.now(timezone.utc)
    conversation.updated_at = datetime.now(timezone.utc)
    return notification


def _automated_reply(session, *, tenant_id: str, device: CommunicationSmsDevice,
                     conversation: CommunicationConversation, sender: str, body: str,
                     message_id: str) -> str | None:
    command = body.strip().upper()
    # STOP and START are consent controls, not conversational automation. They
    # must continue to work after SUPPORT or an agent has paused auto-replies.
    if command in {"STOP", "START"}:
        granted = int(command == "START")
        source = "textbee_start" if granted else "textbee_stop"
        consent = session.query(CommunicationConsent).filter_by(
            tenant_id=tenant_id, recipient=sender, channel="sms"
        ).one_or_none()
        if consent is None:
            consent = CommunicationConsent(
                id=f"consent_{uuid.uuid4().hex}", tenant_id=tenant_id,
                recipient=sender, channel="sms", purpose="marketing",
                granted=granted, source=source,
            )
            session.add(consent)
        else:
            consent.granted = granted
            consent.purpose = "marketing"
            consent.source = source
            consent.updated_at = datetime.now(timezone.utc)
        preference = session.query(CommunicationPreference).filter_by(
            tenant_id=tenant_id, recipient=sender
        ).one_or_none()
        if preference is not None:
            preference.marketing_opt_in = granted
            preference.updated_at = datetime.now(timezone.utc)
        if granted:
            return "PesaGuard: You have opted in to non-essential SMS updates. Reply STOP at any time to opt out."
        return "PesaGuard: You have been opted out of marketing SMS. Essential service and security messages may still be sent."

    if not conversation.automation_enabled:
        return None
    if command == "HELP":
        return "PesaGuard Support: Reply STATUS for help with a transaction, SUPPORT to speak with the team, or STOP to opt out of marketing SMS."
    if command == "SUPPORT":
        conversation.automation_enabled = 0
        conversation.status = "open"
        return "PesaGuard: Your message has been added to the support inbox. A team member will assist you."
    if command == "STATUS":
        return "PesaGuard: For account-specific transaction information, sign in to your verified PesaGuard portal or reply SUPPORT for assistance."
    return None


def create_textbee_blueprint(session_factory, require_auth_fn, current_user_fn):
    blueprint = Blueprint("communications_textbee", __name__)

    def _tenant_id() -> str | None:
        return getattr(current_user_fn(), "tenant_id", None)

    @blueprint.post("/webhooks/textbee")
    def textbee_webhook():
        raw_body = request.get_data(cache=False)
        maximum = current_app.config.get("PESAGUARD_WEBHOOK_MAX_BODY_BYTES", 1_048_576)
        if maximum and len(raw_body) > int(maximum):
            return jsonify({"error": "payload_too_large"}), 413
        secret = os.getenv("TEXTBEE_WEBHOOK_SECRET", "")
        try:
            verify_textbee_signature(raw_body, request.headers.get("X-Textbee-Signature"), secret)
            payload = json.loads(raw_body.decode("utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("webhook payload must be a JSON object")
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            status = 503 if "not configured" in str(exc) else 401
            return jsonify({"error": "invalid_webhook", "message": str(exc)}), status

        event_type = str(payload.get("webhookEvent") or "").strip().upper()
        event_id = str(payload.get("idempotencyKey") or "").strip()
        if not event_type or not event_id:
            return jsonify({"error": "missing_event_identity"}), 400

        session = session_factory()
        try:
            existing = session.query(CommunicationWebhookEvent).filter_by(
                provider="textbee", provider_event_id=event_id, event_type=event_type
            ).one_or_none()
            if existing is not None and existing.processing_status in {"processed", "ignored"}:
                return jsonify({"status": "duplicate"}), 200

            device = None
            device_id = payload.get("deviceId")
            if isinstance(device_id, str) and device_id:
                device = session.query(CommunicationSmsDevice).filter_by(
                    provider="textbee", provider_device_id=device_id, enabled=1
                ).one_or_none()

            if existing is None:
                event = CommunicationWebhookEvent(
                    id=f"communication_webhook_{uuid.uuid4().hex}",
                    tenant_id=device.tenant_id if device else None,
                    provider="textbee",
                    provider_event_id=event_id,
                    event_type=event_type,
                    payload=payload,
                    payload_hash=hashlib.sha256(raw_body).hexdigest(),
                    status="received",
                    processing_status="pending",
                    signature_valid=1,
                    attempt_count=1,
                    received_at=datetime.now(timezone.utc),
                )
                session.add(event)
            else:
                event = existing
                event.tenant_id = device.tenant_id if device else event.tenant_id
                event.payload = payload
                event.payload_hash = hashlib.sha256(raw_body).hexdigest()
                event.signature_valid = 1
                event.attempt_count = (event.attempt_count or 0) + 1
                event.last_error = None

            if event_type == "MESSAGE_RECEIVED":
                if device is None:
                    event.status = "unmatched"
                    event.processing_status = "unprocessed"
                    event.last_error = "Textbee device is not mapped to an active PesaGuard tenant inbox"
                    session.commit()
                    # Do not acknowledge an unroutable event as delivered.
                    # Textbee will retry while the tenant/device mapping is fixed.
                    return jsonify({"status": "pending_review"}), 503

                sender_raw = payload.get("sender")
                body = payload.get("message")
                sms_id = payload.get("smsId")
                if not isinstance(sender_raw, str) or not isinstance(body, str) or not body.strip():
                    event.status = "unroutable"
                    event.processing_status = "unprocessed"
                    event.last_error = "Incoming SMS sender or message is missing"
                    session.commit()
                    return jsonify({"status": "pending_review"}), 202
                try:
                    sender = _normalize_phone(sender_raw)
                except ValueError as exc:
                    event.status = "unroutable"
                    event.processing_status = "unprocessed"
                    event.last_error = str(exc)
                    session.commit()
                    return jsonify({"status": "pending_review"}), 202
                conversation = session.query(CommunicationConversation).filter_by(
                    tenant_id=device.tenant_id, device_id=device.id, contact_phone=sender
                ).one_or_none()
                if conversation is None:
                    conversation = CommunicationConversation(
                        id=f"conversation_{uuid.uuid4().hex}",
                        tenant_id=device.tenant_id,
                        device_id=device.id,
                        contact_phone=sender,
                        status="open",
                        automation_enabled=1,
                    )
                    session.add(conversation)
                    session.flush()

                if sms_id and session.query(CommunicationConversationMessage).filter_by(
                    provider="textbee", provider_message_id=str(sms_id)
                ).one_or_none() is not None:
                    event.processing_status = "processed"
                    event.status = "duplicate_message"
                    event.processed_at = datetime.now(timezone.utc)
                    session.commit()
                    return jsonify({"status": "duplicate_message"}), 200

                now = datetime.now(timezone.utc)
                session.add(CommunicationConversationMessage(
                    id=f"conversation_message_{uuid.uuid4().hex}",
                    tenant_id=device.tenant_id,
                    conversation_id=conversation.id,
                    provider="textbee",
                    provider_message_id=str(sms_id) if sms_id else None,
                    direction="inbound",
                    body=body[:5000],
                    status="received",
                    sender_phone=sender,
                    recipient_phone=device.inbox_number,
                    created_at=now,
                ))
                conversation.last_message_at = now
                conversation.updated_at = now

                reply = _automated_reply(
                    session, tenant_id=device.tenant_id, device=device,
                    conversation=conversation, sender=sender, body=body, message_id=str(sms_id or event_id),
                )
                if reply:
                    _enqueue_textbee_reply(
                        session, tenant_id=device.tenant_id, device=device,
                        conversation=conversation, recipient=sender, message=reply,
                        idempotency_key=f"textbee-auto-reply:{event_id}",
                    )
                event.processing_status = "processed"
                event.status = "processed"
                event.processed_at = now
            elif event_type == "UNKNOWN_STATE":
                # Textbee explicitly says this state is ambiguous; retain the
                # raw event for review without regressing the message lifecycle.
                event.processing_status = "processed"
                event.status = "unknown_state"
                event.processed_at = datetime.now(timezone.utc)
            elif event_type in {"MESSAGE_SENT", "MESSAGE_DELIVERED", "MESSAGE_FAILED"}:
                batch_id = payload.get("smsBatchId")
                notification = session.query(CommunicationNotification).filter_by(
                    provider="textbee", provider_message_id=str(batch_id)
                ).one_or_none() if batch_id else None
                if notification is not None:
                    target = {
                        "MESSAGE_SENT": "sent",
                        "MESSAGE_DELIVERED": "delivered",
                        "MESSAGE_FAILED": "failed",
                    }[event_type]
                    try:
                        notification.status = transition(notification.status, target)
                    except Exception:
                        # Out-of-order provider events must not regress a terminal state.
                        pass
                    if target == "delivered" and notification.status == "delivered":
                        notification.delivered_at = datetime.now(timezone.utc)
                    if target == "failed" and notification.status == "failed":
                        notification.failed_at = datetime.now(timezone.utc)
                    conversation_message = session.query(CommunicationConversationMessage).filter_by(
                        provider="textbee",
                        provider_message_id=f"notification:{notification.id}",
                    ).one_or_none()
                    if conversation_message is not None:
                        conversation_message.status = notification.status
                    event.tenant_id = notification.tenant_id
                    event.processing_status = "processed"
                    event.status = "processed"
                    event.processed_at = datetime.now(timezone.utc)
                else:
                    event.processing_status = "unprocessed"
                    event.status = "unmatched"
                    event.last_error = "No matching Textbee notification batch was found"
                    session.commit()
                    # Ask Textbee to retry; a provider event may race the
                    # outbox worker's commit of the returned batch identifier.
                    return jsonify({"status": "retryable_unmatched_delivery"}), 503
            else:
                event.processing_status = "processed"
                event.status = "ignored"
                event.processed_at = datetime.now(timezone.utc)

            session.commit()
            return jsonify({"status": event.status}), 200
        except Exception:
            session.rollback()
            current_app.logger.exception("Textbee webhook processing failed")
            return jsonify({"error": "webhook_processing_failed"}), 500
        finally:
            session.close()

    @blueprint.post("/api/v1/communications/textbee/devices")
    @require_auth_fn("manage:communications")
    def register_textbee_device():
        payload = request.get_json(silent=True) or {}
        tenant = _tenant_id()
        provider_device_id = payload.get("provider_device_id")
        inbox_number = payload.get("inbox_number")
        if not tenant or not isinstance(provider_device_id, str) or not provider_device_id.strip() or not isinstance(inbox_number, str):
            return jsonify({"error": "provider_device_id_and_inbox_number_required"}), 400
        try:
            inbox_number = _normalize_phone(inbox_number)
            sim_id = payload.get("sim_subscription_id")
            if sim_id is not None:
                sim_id = int(sim_id)
                if sim_id < 0:
                    raise ValueError("sim_subscription_id must be non-negative")
            _verify_textbee_device(provider_device_id.strip())
        except (ValueError, TypeError) as exc:
            return jsonify({"error": str(exc)}), 400
        except RuntimeError as exc:
            return jsonify({"error": "textbee_device_verification_unavailable", "message": str(exc)}), 503
        requested_default = payload.get("is_default")
        if requested_default is not None and not isinstance(requested_default, bool):
            return jsonify({"error": "is_default_must_be_boolean"}), 400

        session = session_factory()
        try:
            existing = session.query(CommunicationSmsDevice).filter_by(
                provider="textbee", provider_device_id=provider_device_id.strip()
            ).one_or_none()
            if existing is not None and existing.tenant_id != tenant:
                return jsonify({"error": "device_already_assigned_to_another_tenant"}), 409

            if requested_default is None:
                if existing is not None:
                    make_default = bool(existing.is_default)
                else:
                    make_default = session.query(CommunicationSmsDevice).filter_by(
                        tenant_id=tenant, provider="textbee", enabled=1, is_default=1
                    ).count() == 0
            else:
                make_default = requested_default

            if make_default:
                session.query(CommunicationSmsDevice).filter_by(
                    tenant_id=tenant, provider="textbee"
                ).update({CommunicationSmsDevice.is_default: 0}, synchronize_session=False)

            if existing is None:
                existing = CommunicationSmsDevice(
                    id=f"sms_device_{uuid.uuid4().hex}", tenant_id=tenant,
                    provider="textbee", provider_device_id=provider_device_id.strip(),
                    inbox_number=inbox_number, sim_subscription_id=sim_id,
                    enabled=1, is_default=int(make_default),
                )
                session.add(existing)
            else:
                existing.inbox_number = inbox_number
                existing.sim_subscription_id = sim_id
                existing.enabled = 1
                existing.is_default = int(make_default)
            session.commit()
            return jsonify({
                "id": existing.id, "provider": existing.provider,
                "provider_device_id": existing.provider_device_id,
                "inbox_number": existing.inbox_number, "enabled": bool(existing.enabled),
                "is_default": bool(existing.is_default),
            }), 201
        except Exception:
            session.rollback()
            current_app.logger.exception("Textbee device registration failed")
            return jsonify({"error": "device_registration_failed"}), 500
        finally:
            session.close()

    @blueprint.get("/api/v1/communications/textbee/devices")
    @require_auth_fn("read:communications")
    def list_textbee_devices():
        tenant = _tenant_id()
        session = session_factory()
        try:
            rows = session.query(CommunicationSmsDevice).filter_by(
                tenant_id=tenant, provider="textbee"
            ).order_by(CommunicationSmsDevice.created_at.asc()).all()
            return jsonify([{
                "id": row.id, "provider_device_id": row.provider_device_id,
                "inbox_number": row.inbox_number, "enabled": bool(row.enabled),
                "is_default": bool(row.is_default),
                "sim_subscription_id": row.sim_subscription_id,
            } for row in rows])
        finally:
            session.close()

    @blueprint.get("/api/v1/communications/inbox")
    @require_auth_fn("read:communications")
    def list_inbox():
        tenant = _tenant_id()
        session = session_factory()
        try:
            rows = session.query(CommunicationConversation).filter_by(
                tenant_id=tenant
            ).order_by(CommunicationConversation.updated_at.desc()).limit(200).all()
            return jsonify([{
                "id": row.id, "contact_phone": row.contact_phone, "status": row.status,
                "automation_enabled": bool(row.automation_enabled),
                "assigned_agent_id": row.assigned_agent_id,
                "last_message_at": row.last_message_at.isoformat() if row.last_message_at else None,
                "updated_at": row.updated_at.isoformat() if row.updated_at else None,
            } for row in rows])
        finally:
            session.close()

    @blueprint.get("/api/v1/communications/inbox/<conversation_id>")
    @require_auth_fn("read:communications")
    def get_conversation(conversation_id: str):
        tenant = _tenant_id()
        session = session_factory()
        try:
            conversation = session.query(CommunicationConversation).filter_by(
                id=conversation_id, tenant_id=tenant
            ).one_or_none()
            if conversation is None:
                return jsonify({"error": "conversation_not_found"}), 404
            messages = session.query(CommunicationConversationMessage).filter_by(
                conversation_id=conversation.id, tenant_id=tenant
            ).order_by(CommunicationConversationMessage.created_at.asc()).all()
            return jsonify({
                "id": conversation.id, "contact_phone": conversation.contact_phone,
                "status": conversation.status, "automation_enabled": bool(conversation.automation_enabled),
                "messages": [{
                    "id": item.id, "direction": item.direction, "body": item.body,
                    "status": item.status, "created_at": item.created_at.isoformat(),
                } for item in messages],
            })
        finally:
            session.close()

    @blueprint.post("/api/v1/communications/inbox/<conversation_id>/reply")
    @require_auth_fn("send:communications")
    def reply_to_conversation(conversation_id: str):
        payload = request.get_json(silent=True) or {}
        message = payload.get("message")
        if not isinstance(message, str) or not message.strip() or len(message) > 1600:
            return jsonify({"error": "message_must_be_between_1_and_1600_characters"}), 400
        tenant = _tenant_id()
        user = current_user_fn()
        session = session_factory()
        try:
            conversation = session.query(CommunicationConversation).filter_by(
                id=conversation_id, tenant_id=tenant
            ).one_or_none()
            if conversation is None:
                return jsonify({"error": "conversation_not_found"}), 404
            device = session.query(CommunicationSmsDevice).filter_by(
                id=conversation.device_id, tenant_id=tenant, enabled=1
            ).one_or_none()
            if device is None:
                return jsonify({"error": "sms_device_unavailable"}), 409
            notification = _enqueue_textbee_reply(
                session, tenant_id=tenant, device=device, conversation=conversation,
                recipient=conversation.contact_phone, message=message.strip(),
                idempotency_key=str(payload.get("idempotency_key") or request.headers.get("Idempotency-Key") or f"agent-reply:{uuid.uuid4().hex}"),
            )
            conversation.automation_enabled = 0
            conversation.status = "assigned"
            conversation.assigned_agent_id = str(getattr(user, "user_id", ""))
            session.commit()
            return jsonify({"notification_id": notification.id, "status": notification.status}), 202
        except (ValueError, TypeError) as exc:
            session.rollback()
            return jsonify({"error": str(exc)}), 400
        except Exception:
            session.rollback()
            current_app.logger.exception("Textbee inbox reply failed")
            return jsonify({"error": "reply_submission_failed"}), 502
        finally:
            session.close()

    @blueprint.post("/api/v1/communications/inbox/<conversation_id>/resume-automation")
    @require_auth_fn("manage:communications")
    def resume_automation(conversation_id: str):
        tenant = _tenant_id()
        session = session_factory()
        try:
            conversation = session.query(CommunicationConversation).filter_by(
                id=conversation_id, tenant_id=tenant
            ).one_or_none()
            if conversation is None:
                return jsonify({"error": "conversation_not_found"}), 404
            conversation.automation_enabled = 1
            conversation.status = "open"
            conversation.assigned_agent_id = None
            conversation.updated_at = datetime.now(timezone.utc)
            session.commit()
            return jsonify({"id": conversation.id, "automation_enabled": True}), 200
        finally:
            session.close()

    return blueprint
