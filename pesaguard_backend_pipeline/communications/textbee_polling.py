from __future__ import annotations

import logging
import os
import uuid
from datetime import datetime, timedelta, timezone

import requests
from sqlalchemy.orm import Session

from .models import CommunicationConversation, CommunicationConversationMessage, CommunicationSmsDevice
from .textbee_routes import _automated_reply, _enqueue_textbee_reply, _normalize_phone

logger = logging.getLogger(__name__)


def sweep_textbee_message_history(session: Session, *, now: datetime | None = None) -> int:
    """Daily configurable overlap sweep (seven days by default) to recover inbound SMS missed by webhooks.

    Textbee may omit MESSAGE_RECEIVED webhooks for messages uploaded more than
    48 hours after receipt. The overlap window follows Textbee's documented
    polling guidance; conversation-message uniqueness deduplicates webhook and
    polling ingestion.
    """
    api_key = os.getenv("TEXTBEE_API_KEY", "").strip()
    if not api_key:
        return 0
    base_url = os.getenv("TEXTBEE_BASE_URL", "https://api.textbee.dev/api/v1").rstrip("/")
    now = now or datetime.now(timezone.utc)
    try:
        interval_hours = max(1, int(os.getenv("PESAGUARD_TEXTBEE_HISTORY_SWEEP_HOURS", "24")))
    except ValueError:
        interval_hours = 24
    try:
        lookback_days = min(30, max(2, int(os.getenv("PESAGUARD_TEXTBEE_HISTORY_SWEEP_DAYS", "7"))))
    except ValueError:
        lookback_days = 7

    devices = session.query(CommunicationSmsDevice).filter_by(
        provider="textbee", enabled=1
    ).all()
    processed = 0
    for device in devices:
        last_sweep = device.last_history_sweep_at
        if last_sweep is not None:
            if last_sweep.tzinfo is None:
                last_sweep = last_sweep.replace(tzinfo=timezone.utc)
            if now - last_sweep < timedelta(hours=interval_hours):
                continue

        params = {
            "direction": "received",
            "deviceIds": device.provider_device_id,
            "from": (now - timedelta(days=lookback_days)).isoformat(),
            "to": now.isoformat(),
            "order": "asc",
            "limit": 100,
        }
        headers = {"x-api-key": api_key, "Accept": "application/json"}
        try:
            first = requests.get(
                f"{base_url}/gateway/messages",
                headers=headers,
                params=params,
                timeout=15,
            )
        except requests.RequestException:
            logger.exception("Textbee history sweep request failed for device %s", device.id)
            continue
        if first.status_code != 200:
            logger.warning(
                "Textbee history sweep returned HTTP %s for device %s",
                first.status_code, device.id,
            )
            continue
        try:
            first_body = first.json()
        except ValueError:
            logger.warning("Textbee history sweep returned invalid JSON for device %s", device.id)
            continue
        if not isinstance(first_body, dict) or not isinstance(first_body.get("data"), list):
            logger.warning("Textbee history sweep returned an unexpected response for device %s", device.id)
            continue
        device_processed = 0
        sweep_complete = True
        cursor = None
        page_number = 0
        while page_number < 1000:
            if page_number == 0:
                body = first_body
            else:
                if not cursor:
                    sweep_complete = False
                    break
                page_params = {**params, "cursor": cursor}
                try:
                    response = requests.get(
                        f"{base_url}/gateway/messages",
                        headers=headers,
                        params=page_params,
                        timeout=15,
                    )
                except requests.RequestException:
                    logger.exception("Textbee history cursor page failed for device %s", device.id)
                    sweep_complete = False
                    break
                if response.status_code != 200:
                    logger.warning(
                        "Textbee history cursor page returned HTTP %s for device %s",
                        response.status_code, device.id,
                    )
                    sweep_complete = False
                    break
                try:
                    body = response.json()
                except ValueError:
                    logger.warning("Textbee history cursor page returned invalid JSON for device %s", device.id)
                    sweep_complete = False
                    break

            if not isinstance(body, dict) or not isinstance(body.get("data"), list):
                sweep_complete = False
                break
            page_failed = False
            for item in body["data"]:
                if not isinstance(item, dict):
                    continue
                sms_id = str(item.get("_id") or "").strip()
                sender_raw = item.get("sender")
                message_body = item.get("message")
                if not sms_id or not isinstance(sender_raw, str) or not isinstance(message_body, str) or not message_body.strip():
                    continue
                if session.query(CommunicationConversationMessage).filter_by(
                    provider="textbee", provider_message_id=sms_id
                ).one_or_none() is not None:
                    continue
                try:
                    sender = _normalize_phone(sender_raw)
                except ValueError:
                    logger.warning("Skipping non-E.164 Textbee sender for tenant %s", device.tenant_id)
                    continue

                conversation = session.query(CommunicationConversation).filter_by(
                    tenant_id=device.tenant_id,
                    device_id=device.id,
                    contact_phone=sender,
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

                received_at = item.get("receivedAt") or item.get("createdAt")
                try:
                    created_at = datetime.fromisoformat(str(received_at).replace("Z", "+00:00"))
                    if created_at.tzinfo is None:
                        created_at = created_at.replace(tzinfo=timezone.utc)
                except (TypeError, ValueError):
                    created_at = now

                session.add(CommunicationConversationMessage(
                    id=f"conversation_message_{uuid.uuid4().hex}",
                    tenant_id=device.tenant_id,
                    conversation_id=conversation.id,
                    provider="textbee",
                    provider_message_id=sms_id,
                    direction="inbound",
                    body=message_body[:5000],
                    status="received",
                    sender_phone=sender,
                    recipient_phone=device.inbox_number,
                    created_at=created_at,
                ))
                conversation.last_message_at = created_at
                conversation.updated_at = now
                try:
                    reply = _automated_reply(
                        session, tenant_id=device.tenant_id, device=device,
                        conversation=conversation, sender=sender,
                        body=message_body, message_id=sms_id,
                    )
                    if reply:
                        _enqueue_textbee_reply(
                            session, tenant_id=device.tenant_id, device=device,
                            conversation=conversation, recipient=sender,
                            message=reply,
                            idempotency_key=f"textbee-poll-auto-reply:{sms_id}",
                        )
                except Exception:
                    # Do not persist this inbound message without its required
                    # auto-reply: the next overlapping sweep must be able to retry
                    # the entire page rather than deduplicating a reply that was lost.
                    logger.exception("Textbee poll recovery could not queue auto-reply for %s", sms_id)
                    page_failed = True
                    break
                device_processed += 1
            if page_failed:
                session.rollback()
                device_processed = 0
                sweep_complete = False
                break
            session.commit()
            page_number += 1
            meta = body.get("meta", {}) if isinstance(body.get("meta"), dict) else {}
            if not meta.get("hasMore", False):
                break
            next_cursor = meta.get("nextCursor")
            if not isinstance(next_cursor, str) or not next_cursor:
                sweep_complete = False
                break
            cursor = next_cursor
        else:
            # Do not checkpoint an incomplete sweep; a later run resumes from
            # the overlapping lookback window and safely deduplicates messages.
            sweep_complete = False

        if sweep_complete:
            device.last_history_sweep_at = now
            session.commit()
        processed += device_processed
    return processed
