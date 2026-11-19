from __future__ import annotations

import os
import re
from typing import Any

import requests

from ..core.enums import CommunicationChannel
from ..core.exceptions import PermanentCommunicationError, TransientCommunicationError
from ..core.interfaces import NotificationRequest, ProviderMessage
from .base import ProviderAdapter


class TextbeeProvider(ProviderAdapter):
    """Textbee Android/SIM SMS adapter implementing PesaGuard's provider contract."""

    name = "textbee"
    supported_channels = frozenset({CommunicationChannel.SMS})

    def __init__(
        self,
        *,
        api_key: str | None = None,
        base_url: str | None = None,
        timeout: float = 15.0,
        http: Any = requests,
    ) -> None:
        self.api_key = (api_key or os.getenv("TEXTBEE_API_KEY", "")).strip()
        self.base_url = (base_url or os.getenv(
            "TEXTBEE_BASE_URL", "https://api.textbee.dev/api/v1"
        )).rstrip("/")
        self.timeout = timeout
        self.http = http
        if not self.api_key:
            raise PermanentCommunicationError(
                "Textbee API key is not configured", code="PROVIDER_NOT_CONFIGURED"
            )

    def validate_recipient(self, channel: CommunicationChannel, recipient: str) -> str:
        value = super().validate_recipient(channel, recipient)
        value = re.sub(r"[\s().-]", "", value)
        if value.startswith("0") and len(value) == 10:
            value = "+254" + value[1:]
        elif value.startswith("254") and len(value) == 12:
            value = "+" + value
        if not re.fullmatch(r"\+[1-9]\d{7,14}", value):
            raise PermanentCommunicationError(
                "recipient must be an international E.164 phone number",
                code="INVALID_RECIPIENT",
            )
        return value

    def _send(self, request: NotificationRequest) -> ProviderMessage:
        recipient = self.validate_recipient(request.channel, request.recipient)
        headers = {
            "x-api-key": self.api_key,
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        metadata = dict(request.variables or {})
        payload: dict[str, Any] = {
            "recipients": [recipient],
            "message": request.message,
        }
        device_id = metadata.get("deviceId")
        if device_id:
            payload["deviceId"] = str(device_id)
        sim_id = metadata.get("simSubscriptionId")
        if sim_id is not None:
            try:
                payload["simSubscriptionId"] = int(sim_id)
            except (TypeError, ValueError) as exc:
                raise PermanentCommunicationError(
                    "Textbee SIM subscription ID must be an integer",
                    code="INVALID_SIM_CONFIGURATION",
                ) from exc

        try:
            response = self.http.post(
                f"{self.base_url}/gateway/send-sms",
                headers=headers,
                json=payload,
                timeout=self.timeout,
            )
        except requests.Timeout as exc:
            # Textbee may have accepted the request before the response timed
            # out. Do not auto-retry an ambiguous send and risk duplicate SMS.
            raise PermanentCommunicationError(
                "Textbee request timed out; delivery outcome is unknown. Check Textbee message history before resubmitting.",
                code="PROVIDER_OUTCOME_UNKNOWN",
            ) from exc
        except requests.RequestException as exc:
            raise PermanentCommunicationError(
                "Textbee connection failed and delivery outcome may be unknown. Check Textbee message history before resubmitting.",
                code="PROVIDER_OUTCOME_UNKNOWN",
            ) from exc

        try:
            body = response.json()
        except (ValueError, AttributeError):
            body = {}

        if response.status_code == 429:
            raise TransientCommunicationError(
                _provider_error(body, "Textbee rate limit reached"),
                code="PROVIDER_RATE_LIMITED",
            )
        if response.status_code >= 500:
            raise PermanentCommunicationError(
                "Textbee returned a server error; delivery outcome may be unknown. Check message history before resubmitting.",
                code="PROVIDER_OUTCOME_UNKNOWN",
            )
        if response.status_code < 200 or response.status_code >= 300:
            raise PermanentCommunicationError(
                _provider_error(body, "Textbee rejected the request"),
                code="PROVIDER_REJECTED",
            )
        if isinstance(body, dict) and body.get("success") is False:
            raise PermanentCommunicationError(
                _provider_error(body, "Textbee rejected the request"),
                code="PROVIDER_REJECTED",
            )

        data = body.get("data", body) if isinstance(body, dict) else {}
        batch_id = data.get("smsBatchId") or data.get("batchId") or data.get("_id")
        return ProviderMessage(
            provider=self.name,
            provider_message_id=str(batch_id) if batch_id else None,
            status="accepted",
            raw_response=body if isinstance(body, dict) else {"response": str(body)},
        )


def _provider_error(body: Any, fallback: str) -> str:
    if isinstance(body, dict):
        value = body.get("message") or body.get("error") or body.get("detail")
        if isinstance(value, str) and value.strip():
            return value.strip()[:500]
    return fallback
