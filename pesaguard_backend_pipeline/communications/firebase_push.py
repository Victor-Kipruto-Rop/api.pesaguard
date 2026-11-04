"""Tenant-scoped Firebase Cloud Messaging delivery for registered Android devices.

The service-account JSON is supplied only through PESAGUARD_FIREBASE_SERVICE_ACCOUNT_JSON.
Never place Firebase Admin credentials in the Android application.
"""

from __future__ import annotations

import json
import logging
import os
from datetime import timedelta

from sqlalchemy.orm import Session

from pesaguard_backend_pipeline.data_protection import decrypt_value
from pesaguard_backend_pipeline.models import DeviceIdentity

logger = logging.getLogger(__name__)


class FirebaseDeliveryError(RuntimeError):
    """Transient provider delivery failure; safe for bounded outbox retry."""


SUPPORTED_EVENTS = {
    "transaction_received": (
        "M-Pesa activity received",
        "A new M-Pesa transaction callback was received. Open PesaGuard to review.",
    ),
    "reconciliation_completed": (
        "Reconciliation completed",
        "A reconciliation run has completed. Open PesaGuard to review the results.",
    ),
    "reconciliation_exception": (
        "Reconciliation needs attention",
        "A reconciliation exception requires review. Open PesaGuard to investigate.",
    ),
    "integration_unavailable": (
        "M-Pesa connection issue",
        "The M-Pesa integration is unavailable. Check PesaGuard for status.",
    ),
    "security_alert": (
        "Security alert",
        "A security event requires your attention. Open PesaGuard to review.",
    ),
    "report_ready": (
        "Report is ready",
        "A requested report is ready to view in PesaGuard.",
    ),
}


def _firebase_messaging():
    raw = os.getenv("PESAGUARD_FIREBASE_SERVICE_ACCOUNT_JSON")
    if not raw:
        raise RuntimeError("PESAGUARD_FIREBASE_SERVICE_ACCOUNT_JSON is not configured")
    import firebase_admin
    from firebase_admin import credentials, messaging

    try:
        app = firebase_admin.get_app("pesaguard-fcm")
    except ValueError:
        try:
            service_account = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise RuntimeError("Firebase service-account JSON is invalid") from exc
        app = firebase_admin.initialize_app(
            credentials.Certificate(service_account),
            name="pesaguard-fcm",
        )
    return app, messaging


def send_user_push(
    session: Session,
    *,
    tenant_id: str,
    user_id: str,
    event_type: str,
    event_id: str,
) -> dict[str, int]:
    """Send one data-only, tenant-scoped event to all active devices for one user.

    Call this from a durable notification/outbox worker, not before the source
    business event has committed. Payloads must not contain transaction values,
    account identifiers, customer PII, credentials, or Daraja callback content.
    """
    if event_type not in SUPPORTED_EVENTS:
        raise ValueError("Unsupported push event type")
    if not all(isinstance(value, str) and value.strip() for value in
               (tenant_id, user_id, event_id)):
        raise ValueError("tenant, user and event_id are required")
    title, body = SUPPORTED_EVENTS[event_type]
    event_id = event_id.strip()[:100]

    devices = session.query(DeviceIdentity).filter(
        DeviceIdentity.tenant_id == tenant_id,
        DeviceIdentity.user_id == user_id,
        DeviceIdentity.revoked_at.is_(None),
        DeviceIdentity.fcm_token_encrypted.is_not(None),
    ).all()
    if not devices:
        return {"attempted": 0, "sent": 0, "invalid": 0}

    app, messaging = _firebase_messaging()
    sent = 0
    invalid = 0
    failed = 0
    for device in devices:
        try:
            token = decrypt_value(device.fcm_token_encrypted)
            if not isinstance(token, str) or not token:
                device.fcm_token_encrypted = None
                device.fcm_token_updated_at = None
                invalid += 1
                continue
            message = messaging.Message(
                token=token,
                data={
                    "event_type": event_type,
                    "event_id": event_id,
                    "title": title,
                    "body": body,
                },
                android=messaging.AndroidConfig(
                    priority="high",
                    ttl=timedelta(minutes=5),
                ),
            )
            messaging.send(message, app=app)
            sent += 1
        except (messaging.UnregisteredError, messaging.SenderIdMismatchError):
            device.fcm_token_encrypted = None
            device.fcm_token_updated_at = None
            invalid += 1
        except Exception:
            failed += 1
            logger.exception(
                "FCM delivery failed for device identity %s (tenant-scoped)",
                device.id,
            )
    if invalid:
        session.commit()
    if failed:
        # Retry the outbox entry. Android deduplicates by stable event_id, so
        # devices that already received this event safely ignore a retry.
        raise FirebaseDeliveryError("One or more FCM device deliveries failed")
    return {"attempted": len(devices), "sent": sent, "invalid": invalid}
