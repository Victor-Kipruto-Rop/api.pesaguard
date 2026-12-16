"""Compatibility imports for canonical notification models."""

from __future__ import annotations

from pathlib import Path
import sys

_SRC_ROOT = Path(__file__).resolve().parents[2] / "src"
if str(_SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(_SRC_ROOT))

from pesaguard.modules.notifications.models import (  # noqa: E402
    Base,
    CommunicationAttempt,
    CommunicationCampaign,
    CommunicationCampaignRecipient,
    CommunicationConsent,
    CommunicationConversation,
    CommunicationConversationMessage,
    CommunicationDeliveryReport,
    CommunicationEmailDeliveryCapability,
    CommunicationIncident,
    CommunicationManualResolution,
    CommunicationNotification,
    CommunicationOtpChallenge,
    CommunicationOutboxEntry,
    CommunicationPreference,
    CommunicationProviderRoute,
    CommunicationSavedFilter,
    CommunicationSmsDevice,
    CommunicationTemplate,
    CommunicationTenantQuota,
    CommunicationWebhookEvent,
    utc_now,
)

__all__ = [
    "Base",
    "CommunicationAttempt",
    "CommunicationCampaign",
    "CommunicationCampaignRecipient",
    "CommunicationConsent",
    "CommunicationConversation",
    "CommunicationConversationMessage",
    "CommunicationDeliveryReport",
    "CommunicationEmailDeliveryCapability",
    "CommunicationIncident",
    "CommunicationManualResolution",
    "CommunicationNotification",
    "CommunicationOtpChallenge",
    "CommunicationOutboxEntry",
    "CommunicationPreference",
    "CommunicationProviderRoute",
    "CommunicationSavedFilter",
    "CommunicationSmsDevice",
    "CommunicationTemplate",
    "CommunicationTenantQuota",
    "CommunicationWebhookEvent",
    "utc_now",
]
