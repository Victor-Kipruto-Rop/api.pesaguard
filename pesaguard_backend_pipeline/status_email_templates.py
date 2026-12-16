"""Accessible, responsive PesaGuard Status transactional email templates.

All user-controlled content is HTML-escaped and every template includes a
plain-text alternative. These are operational messages, not marketing emails.
"""
from __future__ import annotations

from typing import Any
from urllib.parse import urlencode, urlsplit
from email_branding import escape_email_value, render_branded_email, render_email_action

from email_cta import email_origin

_STATUS_SECTIONS = {"incidents": "incident-history", "maintenance": "maintenance-list"}
_STATUS_ACTIONS = {"confirm", "manage", "unsubscribe"}


def status_email_url(*, section: str | None = None, action: str | None = None, token: str | None = None) -> str:
    base = email_origin("status").rstrip("/") + "/"
    if section is not None:
        return base + "#" + _STATUS_SECTIONS[section]
    if action is not None:
        if action not in _STATUS_ACTIONS or not token:
            raise ValueError("Invalid status email action.")
        return base + "#" + urlencode({action: token})
    return base


def _status_action_url(value: Any) -> str:
    """Only allow links to this environment's fixed public Status entry point."""
    default = status_email_url()
    if not isinstance(value, str):
        return default
    try:
        parsed = urlsplit(value)
        expected = urlsplit(default)
        if (parsed.scheme, parsed.netloc, parsed.path) == (expected.scheme, expected.netloc, expected.path) and not parsed.query:
            return value
    except ValueError:
        pass
    return default


def render_status_email(event_type: str, payload: dict[str, Any]) -> tuple[str, str, str]:
    """Return subject, plain text and branded HTML for one status event."""
    labels = {
        "subscription_confirmation": ("Confirm your PesaGuard status updates", "Confirm your email to receive operational updates.", "Confirm your subscription"),
        "service_status_change": ("PesaGuard service status update", "A monitored PesaGuard service has changed state.", "Service status update"),
        "incident_opened": ("PesaGuard incident reported", "A new service incident is being investigated.", "Incident reported"),
        "incident_update": ("PesaGuard incident update", "There is a new update on a monitored service incident.", "Incident update"),
        "incident_resolved": ("PesaGuard incident resolved", "A previously reported incident has been resolved.", "Incident resolved"),
        "maintenance_scheduled": ("PesaGuard maintenance scheduled", "A maintenance window has been scheduled.", "Maintenance scheduled"),
        "maintenance_update": ("PesaGuard maintenance update", "There is a new update to a maintenance window.", "Maintenance update"),
        "maintenance_started": ("PesaGuard maintenance is underway", "A scheduled maintenance window has started.", "Maintenance in progress"),
        "maintenance_completed": ("PesaGuard maintenance completed", "A scheduled maintenance window has completed.", "Maintenance completed"),
        "maintenance_cancelled": ("PesaGuard maintenance cancelled", "A previously scheduled maintenance window has been cancelled.", "Maintenance cancelled"),
        "subscription_preferences": ("PesaGuard notification preferences updated", "Your status notification preferences have been saved.", "Preferences updated"),
        "subscription_unsubscribed": ("PesaGuard status emails stopped", "Your email address has been removed from status updates.", "Subscription removed"),
    }
    subject, preheader, title = labels.get(event_type, labels["service_status_change"])
    detail = payload.get("message") or payload.get("description") or payload.get("summary") or ""
    details = payload.get("details") if isinstance(payload.get("details"), dict) else {}
    rows = []
    for key, value in details.items():
        if value is not None and str(value).strip():
            rows.append(
                '<tr><td style="padding:10px 0;color:#68776e;font-size:13px;border-bottom:1px solid #dce8dd;">'
                + escape_email_value(key.replace("_", " ").title())
                + '</td><td align="right" style="padding:10px 0;color:#1d2d24;font-size:13px;font-weight:700;border-bottom:1px solid #dce8dd;">'
                + escape_email_value(value)
                + "</td></tr>"
            )
    action_url = _status_action_url(payload.get("action_url"))
    action_label = payload.get("action_label") or "View PesaGuard status"
    button = render_email_action(action_label, action_url)
    content = (
        f'<p style="margin:0 0 16px;color:#506158;font-size:15px;line-height:1.7;">{escape_email_value(detail)}</p>'
        + (f'<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" bgcolor="#f6fbf7" style="width:100%;table-layout:fixed;margin:0 0 22px;word-wrap:break-word;overflow-wrap:anywhere;background-color:#f6fbf7;border:1px solid #dce8dd;border-radius:12px;padding:8px 16px;">{"".join(rows)}</table>' if rows else "")
        + button
    )
    html = render_branded_email(title, preheader, content, "en", eyebrow="PESAGUARD SYSTEM STATUS")
    text_lines = [title, "", str(detail), ""]
    text_lines.extend(f"{key.replace('_', ' ').title()}: {value}" for key, value in details.items() if value is not None)
    text_lines.extend(["", f"{action_label}: {action_url}"])
    return subject, "\n".join(text_lines), html
