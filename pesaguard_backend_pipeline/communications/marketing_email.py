"""Authoritative send boundary for first-party optional email."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import replace
from html import escape
from urllib.parse import parse_qsl, urlsplit

from sqlalchemy import func

from pesaguard_backend_pipeline.email_branding import render_branded_email, render_email_action
from pesaguard_backend_pipeline.models import UserAccount

from .core.enums import CommunicationChannel
from .domain import is_allowed_now
from .models import CommunicationCampaign, CommunicationCampaignRecipient, CommunicationConsent, CommunicationPreference, CommunicationTemplate

LIFECYCLE_MARKETING_PURPOSE = "LIFECYCLE_MARKETING"
CAMPAIGN_MARKETING_PURPOSE = "CAMPAIGN_MARKETING"
UNSUBSCRIBE_FIELD = "lifecycle_unsubscribe"  # Preserve the existing outbox field name.
UNSUBSCRIBE_LABEL = "Unsubscribe from optional PesaGuard emails"
LIFECYCLE_MARKETING_TEMPLATES = frozenset({
    "lifecycle.getting_started", "lifecycle.inactive_30", "lifecycle.inactive_60",
})
_MARKETING_PURPOSES = {"MARKETING", "PROMOTIONAL", "NEWSLETTER", LIFECYCLE_MARKETING_PURPOSE, CAMPAIGN_MARKETING_PURPOSE}


def is_marketing_email(channel, template_id, variables) -> bool:
    if channel != CommunicationChannel.EMAIL:
        return False
    metadata = variables if isinstance(variables, Mapping) else {}
    purpose = str(metadata.get("purpose") or "").strip().upper()
    template = str(template_id or "").strip().lower()
    return (
        purpose in _MARKETING_PURPOSES or UNSUBSCRIBE_FIELD in metadata
        or "campaign_id" in metadata or template in LIFECYCLE_MARKETING_TEMPLATES
        or template.startswith(("marketing.", "campaign.", "newsletter.", "promo."))
    )


def render_optional_email(title: str, copy: str, *, text: str, unsubscribe: str,
                          action_html: str = "", eyebrow: str = "Optional email") -> tuple[str, str]:
    html = render_branded_email(
        title, copy,
        f"<p>{escape(copy).replace(chr(10), '<br>')}</p>"
        + action_html
        + '<p style="margin:24px 0 8px;">You can stop optional updates at any time.</p>'
        + render_email_action(UNSUBSCRIBE_LABEL, unsubscribe),
        eyebrow=eyebrow,
    )
    return text + f"\n\n{UNSUBSCRIBE_LABEL}: {unsubscribe}", html


def marketing_headers(unsubscribe, text, markup) -> dict[str, str]:
    """Build one-click headers only for an exact, same-environment HTTPS action."""
    from .lifecycle import UNSUBSCRIBE_PATH, _trusted_origin

    if not isinstance(unsubscribe, str) or len(unsubscribe) > 480 or not isinstance(text, str) or not isinstance(markup, str):
        raise ValueError("a valid marketing unsubscribe action is required")
    origin = _trusted_origin("api")
    try:
        parts = urlsplit(unsubscribe)
        values = parse_qsl(parts.query, keep_blank_values=True, strict_parsing=True)
    except ValueError:
        raise ValueError("a valid marketing unsubscribe action is required") from None
    if (
        not origin.startswith("https://") or not unsubscribe.startswith(origin + UNSUBSCRIBE_PATH + "?")
        or parts.path != UNSUBSCRIBE_PATH or parts.fragment or any(ch.isspace() for ch in unsubscribe)
        or len(values) != 2 or {key for key, _ in values} != {"account", "token"}
    ):
        raise ValueError("a valid marketing unsubscribe action is required")
    query = dict(values)
    if (
        not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", query["account"])
        or not re.fullmatch(r"[0-9a-f]{64}", query["token"])
        or f"{UNSUBSCRIBE_LABEL}: {unsubscribe}" not in text.splitlines()
        or render_email_action(UNSUBSCRIBE_LABEL, unsubscribe) not in markup
    ):
        raise ValueError("a valid marketing unsubscribe action is required")
    return {"List-Unsubscribe": f"<{unsubscribe}>", "List-Unsubscribe-Post": "List-Unsubscribe=One-Click"}


def validate_marketing_wire(headers, text, markup) -> None:
    if not isinstance(headers, dict):
        raise ValueError("marketing one-click headers are required")
    value = headers.get("List-Unsubscribe")
    if not isinstance(value, str) or not value.startswith("<") or not value.endswith(">"):
        raise ValueError("marketing one-click headers are required")
    for key, expected in marketing_headers(value[1:-1], text, markup).items():
        duplicates = [name for name in headers if isinstance(name, str) and name.lower() == key.lower()]
        if len(duplicates) != 1 or headers.get(key) != expected:
            raise ValueError("marketing one-click headers are invalid")


def _current_account(session, tenant_id: str, recipient: str):
    from .lifecycle import _active_membership, _marketing_suppressed, subscribed

    if not isinstance(recipient, str) or not recipient.strip():
        return None
    rows = session.query(UserAccount).filter(
        UserAccount.tenant_id == tenant_id,
        func.lower(func.trim(UserAccount.email)) == recipient.strip().lower(),
    ).with_for_update().populate_existing().limit(2).all()
    if len(rows) != 1:
        return None
    account = rows[0]
    if (
        account.status != "active" or not subscribed(account)
        or _marketing_suppressed(session, account) or not _active_membership(session, account)
    ):
        return None
    return account


def _current_campaign(session, tenant_id, campaign_id, template_id, recipient, *, queued: bool):
    if not isinstance(campaign_id, str) or not campaign_id:
        return False
    campaign = session.query(CommunicationCampaign).filter_by(
        id=campaign_id, tenant_id=tenant_id, template_id=template_id, channel="email",
    ).with_for_update().populate_existing().one_or_none()
    if campaign is None or campaign.status not in ({"running", "completed"} if queued else {"running"}):
        return False
    template = session.query(CommunicationTemplate.id).filter_by(
        id=template_id, tenant_id=tenant_id, channel="email", status="approved",
    ).first()
    audience = session.query(CommunicationCampaignRecipient.id).filter_by(
        campaign_id=campaign_id, recipient=recipient, status="queued" if queued else "pending",
    ).first()
    consents = session.query(CommunicationConsent).filter(
        CommunicationConsent.tenant_id == tenant_id,
        func.lower(func.trim(CommunicationConsent.recipient)) == recipient,
        CommunicationConsent.channel == "email",
    ).with_for_update().populate_existing().limit(2).all()
    consent = bool(len(consents) == 1 and consents[0].purpose == "marketing" and consents[0].granted == 1)
    preference = session.query(CommunicationPreference).filter_by(
        tenant_id=tenant_id, recipient=recipient,
    ).one_or_none()
    return bool(template and audience and consent and is_allowed_now(preference))


def prepare_marketing_request(session, request):
    """Build server-owned campaign content; preserve verified lifecycle envelopes."""
    from .lifecycle import unsubscribe_url

    metadata = dict(request.variables or {})
    recipient = request.recipient.strip().lower() if isinstance(request.recipient, str) else ""
    if request.template_id in LIFECYCLE_MARKETING_TEMPLATES:
        if metadata.get("purpose") != LIFECYCLE_MARKETING_PURPOSE or "campaign_id" in metadata:
            raise ValueError("unrecognized marketing email")
    elif not _current_campaign(
        session, request.tenant_id, metadata.get("campaign_id"), request.template_id, recipient, queued=False,
    ):
        raise ValueError("campaign audience is not eligible for marketing email")

    account = _current_account(session, request.tenant_id, recipient)
    if account is None:
        raise ValueError("verified marketing consent is required for this recipient")
    unsubscribe = unsubscribe_url(account)
    if request.template_id in LIFECYCLE_MARKETING_TEMPLATES:
        if request.correlation_id != account.id or metadata.get(UNSUBSCRIBE_FIELD) != unsubscribe:
            raise ValueError("a valid marketing unsubscribe action is required")
        text, markup = metadata.get("text"), metadata.get("html")
    else:
        # No free-form HTML, links, headers or sender overrides from a campaign audience.
        if not isinstance(request.message, str) or not request.message.strip() or len(request.message) > 12000:
            raise ValueError("campaign text must contain between 1 and 12000 characters")
        subject = "PesaGuard | Product update"
        text, markup = render_optional_email(subject, request.message, text=request.message, unsubscribe=unsubscribe)
        metadata = {"campaign_id": metadata["campaign_id"], "purpose": CAMPAIGN_MARKETING_PURPOSE,
                    "subject": subject, "text": text, "html": markup, UNSUBSCRIBE_FIELD: unsubscribe}
    marketing_headers(unsubscribe, text, markup)
    return replace(request, recipient=recipient, variables=metadata, message=text, correlation_id=account.id)


def marketing_is_current(session, notification) -> bool:
    """Revalidate the same tenant, account, approved campaign and consent at dispatch."""
    from .lifecycle import unsubscribe_url

    metadata = notification.metadata_json or {}
    if notification.template_id in LIFECYCLE_MARKETING_TEMPLATES:
        if metadata.get("purpose") != LIFECYCLE_MARKETING_PURPOSE or "campaign_id" in metadata:
            return False
    elif metadata.get("purpose") != CAMPAIGN_MARKETING_PURPOSE or not _current_campaign(
        session, notification.tenant_id, metadata.get("campaign_id"),
        notification.template_id, notification.recipient, queued=True,
    ):
        return False
    account = _current_account(session, notification.tenant_id, notification.recipient)
    if account is None or notification.correlation_id != account.id:
        return False
    unsubscribe = unsubscribe_url(account)
    if not unsubscribe or metadata.get(UNSUBSCRIBE_FIELD) != unsubscribe:
        return False
    try:
        marketing_headers(unsubscribe, metadata.get("text"), metadata.get("html"))
    except ValueError:
        return False
    return metadata["text"] == notification.message
