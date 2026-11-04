"""Firebase Cloud Messaging provider adapter for the durable communications outbox."""
from __future__ import annotations

import uuid
from typing import Any

from ..core.enums import CommunicationChannel
from ..core.exceptions import CommunicationError
from ..core.interfaces import NotificationRequest, ProviderMessage


class FirebaseMessagingProvider:
    name = "firebase_fcm"
    supported_channels = frozenset({CommunicationChannel.PUSH})

    def validate_recipient(self, channel: CommunicationChannel, recipient: str) -> str:
        if channel is not CommunicationChannel.PUSH:
            raise ValueError("Firebase provider only supports push notifications")
        value = str(recipient or "").strip()
        if not value or len(value) > 255:
            raise ValueError("push recipient must be an authenticated PesaGuard user ID")
        return value

    def send(self, request: NotificationRequest) -> ProviderMessage:
        if request.channel is not CommunicationChannel.PUSH:
            raise CommunicationError("unsupported channel", code="UNSUPPORTED_CHANNEL", retryable=False)
        event_type = str(request.variables.get("event_type") or "")
        event_id = str(request.variables.get("event_id") or request.idempotency_key or "").strip()
        try:
            from pesaguard_backend_pipeline.communications.firebase_push import FirebaseDeliveryError, send_user_push
            from pesaguard_backend_pipeline.app_4_advanced_features import SessionLocal
            session = SessionLocal()
            try:
                result = send_user_push(
                    session,
                    tenant_id=request.tenant_id,
                    user_id=self.validate_recipient(request.channel, request.recipient),
                    event_type=event_type,
                    event_id=event_id,
                )
            finally:
                session.close()
        except FirebaseDeliveryError as exc:
            raise CommunicationError("Firebase delivery failed", code="FCM_DELIVERY_FAILED", retryable=True) from exc
        except ValueError as exc:
            raise CommunicationError(str(exc), code="INVALID_PUSH_EVENT", retryable=False) from exc
        except RuntimeError as exc:
            # Missing/invalid service configuration is an operator action, not a transient send failure.
            raise CommunicationError(str(exc), code="FCM_CONFIGURATION_ERROR", retryable=False) from exc
        except Exception as exc:
            raise CommunicationError("Firebase delivery failed", code="FCM_PROVIDER_UNAVAILABLE", retryable=True) from exc
        return ProviderMessage(
            provider=self.name,
            provider_message_id=f"fcm:{event_id}:{uuid.uuid4().hex[:12]}",
            status="accepted",
            raw_response={"attempted": int(result.get("attempted", 0)), "sent": int(result.get("sent", 0)),
                          "invalid": int(result.get("invalid", 0)), "failed": int(result.get("failed", 0))},
        )
