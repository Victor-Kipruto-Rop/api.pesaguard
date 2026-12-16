"""Accessible, responsive PesaGuard Status transactional email templates.

All user-controlled content is HTML-escaped and every template includes a
plain-text alternative. These are operational messages, not marketing emails.
"""
from __future__ import annotations

from typing import Any
from email_branding import escape_email_value, render_branded_email
from communications.urls import is_url_for, status_url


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
                '<tr><td style="padding:10px 0;color:#68776e;font-size:13px;border-bottom:1px solid #e8ede9;">'
                + escape_email_value(key.replace("_", " ").title())
                + '</td><td align="right" style="padding:10px 0;color:#1d2d24;font-size:13px;font-weight:700;border-bottom:1px solid #e8ede9;">'
                + escape_email_value(value)
                + "</td></tr>"
            )
    action_url = payload.get("action_url") or status_url("/")
    if not is_url_for("status", action_url):
        raise ValueError("Status email action URL must use the configured status origin.")
    action_label = payload.get("action_label") or "View PesaGuard status"
    button = (
        '<table role="presentation" cellspacing="0" cellpadding="0" border="0" style="margin-top:22px;"><tr><td bgcolor="#176b45" style="border-radius:9px;">'
        f'<a href="{escape_email_value(action_url)}" style="display:inline-block;padding:12px 18px;color:#ffffff;text-decoration:none;font-size:14px;font-weight:700;">{escape_email_value(action_label)}</a>'
        "</td></tr></table>"
    )
    content = (
        f'<p style="margin:0 0 16px;color:#506158;font-size:15px;line-height:1.7;">{escape_email_value(detail)}</p>'
        + (f'<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="border:1px solid #e4ebe6;border-radius:12px;padding:8px 16px;">{"".join(rows)}</table>' if rows else "")
        + button
    )
    html = render_branded_email(title, preheader, content, "en", eyebrow="PESAGUARD SYSTEM STATUS")
    text_lines = [title, "", str(detail), ""]
    text_lines.extend(f"{key.replace('_', ' ').title()}: {value}" for key, value in details.items() if value is not None)
    text_lines.extend(["", f"{action_label}: {action_url}"])
    return subject, "\n".join(text_lines), html
