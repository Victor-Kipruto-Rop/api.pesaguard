"""Fixed, environment-aware landing pages for operational email actions.

No sender-provided URLs, record IDs, tenant IDs, or provider payloads are used
as link components. Dashboard access still requires the recipient's session.
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType

from email_branding import render_email_action
from email_cta import EmailCTAConfigurationError, email_origin

APP_ACTIONS = MappingProxyType({
    "mpesa_source": ("/data-sources?setup=mpesa", "Review your M-Pesa source", "Kagua chanzo chako cha M-Pesa"),
    "reconciliation_digest": ("/reconciliation", "Review reconciliation", "Kagua upatanishi"),
    "exceptions": ("/exceptions", "Review exceptions", "Kagua miamala yenye hitilafu"),
    "webhook_failure": ("/webhooks", "Review webhooks", "Kagua webhook"),
    "report": ("/reconciliation", "View reconciliation report", "Tazama ripoti ya upatanishi"),
    "daily_summary": ("/dashboard", "Open dashboard", "Fungua dashibodi"),
})


@dataclass(frozen=True)
class OperationalEmailAction:
    label: str
    url: str

    @property
    def html(self) -> str:
        return render_email_action(self.label, self.url)

    @property
    def text(self) -> str:
        return f"{self.label}: {self.url}"


def operational_email_action(key: str, locale: str = "en") -> OperationalEmailAction:
    if key == "billing_support":
        return OperationalEmailAction("Contact billing support", "mailto:support@pesaguard.co.ke")
    path, english, swahili = APP_ACTIONS[key]
    return OperationalEmailAction(swahili if locale == "sw" else english, email_origin("app") + path)


__all__ = ["APP_ACTIONS", "EmailCTAConfigurationError", "OperationalEmailAction", "operational_email_action"]
