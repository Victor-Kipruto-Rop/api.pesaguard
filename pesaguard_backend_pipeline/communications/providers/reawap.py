"""Server-only Reawap WhatsApp transport and signed webhook parsing.

Contract: https://reawap.com/docs#send-text and #webhook-signatures.
This module does not enable delivery, resolve recipients, or store receipts.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
import time
from dataclasses import dataclass
from http.client import HTTPException
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, Request, build_opener

from ..core.enums import CommunicationChannel
from ..core.exceptions import PermanentCommunicationError, TransientCommunicationError
from ..core.interfaces import NotificationRequest, ProviderMessage
from .base import ProviderAdapter, UnsupportedChannelError

SEND_URL = "https://reawap.com/api/v1/messages"
_MAX_BODY_BYTES = 65_536
_PHONE = re.compile(r"\+[1-9][0-9]{7,14}")
_ID = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
_IDEMPOTENCY = re.compile(r"[A-Za-z0-9_.:-]{1,100}")
_RECEIPTS = {f"message.{s}": s for s in ("sent", "delivered", "read", "failed")}
_STOP = frozenset({"stop", "unsubscribe", "opt out", "opt-out"})


class _NoRedirect(HTTPRedirectHandler):
    """A Reawap credential must never follow a redirect to another origin."""

    def redirect_request(self, *args, **kwargs):
        return None


def _transport(request: Request, timeout: float) -> tuple[int, bytes]:
    try:
        with build_opener(_NoRedirect()).open(request, timeout=timeout) as response:
            return response.status, response.read(_MAX_BODY_BYTES + 1)
    except HTTPError as failure:
        with failure:
            return failure.code, failure.read(_MAX_BODY_BYTES + 1)


def _unique_dict(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Repeated JSON key")
        result[key] = value
    return result


def _reject_nonstandard_json(token: str):
    raise ValueError("Unexpected JSON constant")


def _json_object(raw: bytes) -> dict:
    if not isinstance(raw, bytes) or len(raw) > _MAX_BODY_BYTES:
        raise ValueError("Invalid Reawap response size")
    try:
        result = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_unique_dict,
            parse_constant=_reject_nonstandard_json,
        )
    except (ValueError, RecursionError):
        raise ValueError("Invalid Reawap JSON") from None
    if not isinstance(result, dict):
        raise ValueError("Expected Reawap object")
    return result


def _matches(pattern: re.Pattern[str], value: object) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


class ReawapWhatsAppProvider(ProviderAdapter):
    """One dedicated number-specific credential, explicitly enabled by the caller."""

    name = "reawap"
    supported_channels = frozenset({CommunicationChannel.WHATSAPP})

    def __init__(self, api_key: str, *, expected_number_id: str, http=None):
        if not isinstance(api_key, str) or not re.fullmatch(r"rw_live_[A-Za-z0-9_-]{8,200}", api_key):
            raise PermanentCommunicationError("Reawap API key is not configured", code="PROVIDER_NOT_CONFIGURED")
        if not _matches(_ID, expected_number_id):
            raise PermanentCommunicationError("Reawap number is not configured", code="PROVIDER_NOT_CONFIGURED")
        self._key = api_key
        self._number_id = expected_number_id
        self._http = http if http is not None else _transport

    def validate_recipient(self, channel: CommunicationChannel, recipient: str) -> str:
        # Do not inherit the generic email-recipient override for phone delivery.
        if channel != CommunicationChannel.WHATSAPP:
            raise UnsupportedChannelError(channel, self.name)
        if not _matches(_PHONE, recipient):
            raise PermanentCommunicationError("A verified E.164 WhatsApp number is required", code="INVALID_RECIPIENT")
        return recipient

    def _send(self, request: NotificationRequest) -> ProviderMessage:
        to = self.validate_recipient(request.channel, request.recipient)
        key = request.idempotency_key
        if not _matches(_IDEMPOTENCY, key):
            raise PermanentCommunicationError("A stable Reawap send key is required", code="INVALID_IDEMPOTENCY_KEY")
        if not isinstance(request.message, str) or not request.message.strip() or len(request.message) > 1024:
            raise PermanentCommunicationError("A short WhatsApp message is required", code="INVALID_MESSAGE")
        wire_request = Request(
            SEND_URL,
            data=json.dumps({"to": to, "text": request.message}, ensure_ascii=False).encode("utf-8"),
            method="POST",
            headers={
                "Authorization": "Bearer " + self._key,
                "Content-Type": "application/json",
                "Accept": "application/json",
                "Idempotency-Key": key,
            },
        )
        try:
            status, raw = self._http(wire_request, 8.0)
        except (OSError, HTTPException):
            raise TransientCommunicationError(
                "Reawap delivery acceptance was not confirmed",
                code="PROVIDER_TIMEOUT",
            ) from None

        try:
            data = _json_object(raw)
        except ValueError:
            data = {}

        if status == 202:
            number_id = data.get("numberId", self._number_id)
            if (
                _matches(_ID, data.get("id"))
                and data.get("status") == "queued"
                and number_id == self._number_id
            ):
                # Intentionally omit provider body, phone numbers, and text from durable diagnostics.
                return ProviderMessage(self.name, data["id"], "accepted")
            raise TransientCommunicationError(
                "Reawap returned an unconfirmed acceptance", code="PROVIDER_UNAVAILABLE",
            )

        if status in {408, 425, 429} or status >= 500 or (
            status == 409 and data.get("code") == "request_in_progress"
        ):
            raise TransientCommunicationError(
                "Reawap is not ready to confirm delivery",
                code="PROVIDER_RATE_LIMITED" if status == 429 else "PROVIDER_UNAVAILABLE",
                status_code=status,
            )

        raise PermanentCommunicationError(
            "Reawap rejected the message",
            code="PROVIDER_NOT_CONFIGURED" if status in {401, 403} else "PROVIDER_REJECTED",
            status_code=status,
        )


@dataclass(frozen=True, slots=True)
class ReawapEvent:
    event_id: str
    number_id: str
    kind: str
    message_id: str
    status: str
    recipient: str | None = None
    opt_out: bool = False


def parse_reawap_webhook(
    raw_body: bytes, signature_header: str, *, secret: str,
    expected_number_id: str, now: float | None = None,
) -> ReawapEvent | None:
    """Authenticate exact bytes and normalize supported events without retaining message text.

    The caller must persist/de-duplicate event_id, match this number and the
    provider's message ID to its delivery, and make status transitions monotonic.
    """
    if not isinstance(secret, str) or not secret.strip() or not _matches(_ID, expected_number_id):
        raise ValueError("Reawap webhook is not configured")
    if not isinstance(raw_body, bytes) or len(raw_body) > _MAX_BODY_BYTES:
        raise ValueError("Invalid Reawap webhook body")
    if not isinstance(signature_header, str) or len(signature_header) > 256:
        raise ValueError("Invalid Reawap signature header")
    fields = [part.strip().split("=", 1) for part in signature_header.split(",")]
    if len(fields) != 2 or any(len(pair) != 2 for pair in fields):
        raise ValueError("Invalid Reawap signature header")
    values = dict(fields)
    ts, digest = values.get("t", ""), values.get("v1", "")
    if not re.fullmatch(r"[0-9]{1,12}", ts, re.ASCII) or not re.fullmatch(r"[0-9a-fA-F]{64}", digest, re.ASCII):
        raise ValueError("Invalid Reawap signature header")
    now = time.time() if now is None else now
    if not math.isfinite(now) or abs(now - int(ts)) > 300:
        raise ValueError("Expired Reawap webhook")
    mac = hmac.new(secret.encode("utf-8"), ts.encode("ascii") + b"." + raw_body, hashlib.sha256)
    if not hmac.compare_digest(mac.hexdigest(), digest.lower()):
        raise ValueError("Invalid Reawap signature")

    event = _json_object(raw_body)
    if event.get("numberId") != expected_number_id or not _matches(_ID, event.get("id")):
        raise ValueError("Reawap webhook identity does not match")
    kind = event.get("type")
    if not isinstance(kind, str):
        raise ValueError("Invalid Reawap event type")
    if kind not in _RECEIPTS and kind != "message.received":
        return None
    data = event.get("data")
    if not isinstance(data, dict) or not _matches(_ID, data.get("id")):
        raise ValueError("Invalid Reawap message identity")
    is_inbound = kind == "message.received"
    if data.get("direction") != ("inbound" if is_inbound else "outbound"):
        raise ValueError("Invalid Reawap message direction")
    if "numberId" in data and data["numberId"] != expected_number_id:
        raise ValueError("Reawap message number does not match")
    status = "received" if is_inbound else _RECEIPTS[kind]
    if data.get("status") != status:
        raise ValueError("Reawap event and message status disagree")

    digits = data.get("from" if is_inbound else "to")
    recipient = "+" + digits if isinstance(digits, str) and _matches(_PHONE, "+" + digits) else None
    if is_inbound:
        keyword = data.get("text")
        if (
            recipient is None or data.get("type") != "text" or not isinstance(keyword, str)
            or " ".join(keyword.strip().casefold().split()) not in _STOP
        ):
            return None
    return ReawapEvent(
        event_id=event["id"], number_id=expected_number_id, kind=kind, message_id=data["id"],
        status=status, recipient=recipient, opt_out=is_inbound,
    )
