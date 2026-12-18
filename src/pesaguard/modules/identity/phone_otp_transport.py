"""Off-by-default Reawap delivery for phone ownership, not an auth factor."""

from __future__ import annotations

import os
import re

from pesaguard.core.config.environment import runtime_environment
from pesaguard_backend_pipeline.communications.core.enums import CommunicationChannel
from pesaguard_backend_pipeline.communications.core.exceptions import (
    PermanentCommunicationError,
    TransientCommunicationError,
)
from pesaguard_backend_pipeline.communications.core.interfaces import NotificationRequest
from pesaguard_backend_pipeline.communications.providers.reawap import ReawapWhatsAppProvider

_PHONE = re.compile(r"\+254[17][0-9]{8}", re.ASCII)
_CODE = re.compile(r"[0-9]{6}", re.ASCII)
_CHALLENGE = re.compile(r"otp_[0-9a-f]{32}", re.ASCII)


def is_supported_phone(value: str) -> bool:
    return bool(_PHONE.fullmatch(value))


def _enabled(name: str) -> bool:
    return os.getenv(name, "").strip().lower() in {"1", "true", "yes"}


def configured_phone_ownership_provider() -> ReawapWhatsAppProvider | None:
    """Only use credentials intended for the dedicated verification number."""
    if not _enabled("PESAGUARD_REAWAP_PHONE_VERIFICATION_ENABLED"):
        return None
    if (
        runtime_environment() == "production"
        and not _enabled("PESAGUARD_REAWAP_PHONE_VERIFICATION_PRODUCTION_APPROVED")
    ):
        return None
    try:
        return ReawapWhatsAppProvider(
            os.getenv("PESAGUARD_REAWAP_PHONE_API_KEY", "").strip(),
            expected_number_id=os.getenv("PESAGUARD_REAWAP_PHONE_NUMBER_ID", "").strip(),
        )
    except PermanentCommunicationError:
        return None


def submit_phone_ownership_code(
    provider: ReawapWhatsAppProvider,
    *,
    tenant_id: str,
    challenge_id: str,
    phone: str,
    code: str,
) -> str:
    """Return provider acceptance, rejection or unknown without automatic replay."""
    if not is_supported_phone(phone) or not _CODE.fullmatch(code) or not _CHALLENGE.fullmatch(challenge_id):
        raise ValueError("invalid phone ownership challenge")
    request = NotificationRequest(
        tenant_id=tenant_id,
        recipient=phone,
        channel=CommunicationChannel.WHATSAPP,
        idempotency_key=f"phone-ownership:{challenge_id}",
        message=f"PesaGuard phone verification code: {code}. It expires in 5 minutes. Do not share it.",
    )
    try:
        result = provider.send(request)
        return "accepted" if result.status == "accepted" and result.provider_message_id else "unknown"
    except PermanentCommunicationError:
        return "rejected"
    except TransientCommunicationError:
        # The provider may have accepted the request before we lost the response.
        # Do not replay it or retain the code, message body, credentials, or raw error.
        return "unknown"
