"""Safe, delivery-free previews of the registered email catalog."""

from __future__ import annotations

import re
from collections import Counter
from datetime import UTC, datetime
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urlsplit

from .email_catalog import EMAIL_CATALOG, render_catalog_email
from .email_catalog_design import email_visual_design
from .email_catalog_spec import EMAIL_CONTENT_SPECS, SPEC_VERSION
from .urls import is_trusted_email_url


_PREVIEW_TIME = datetime(2026, 12, 4, 9, 0, tzinfo=UTC)
_SUBJECT_VARIABLE = re.compile(r"\{\{([a-z][a-z0-9_]*)\}\}")
_UNRESOLVED_PLACEHOLDER = re.compile(
    r"\{\{[^{}]*\}\}|<%[^%]*%>|\$\{[^}]*\}"
)
_SENSITIVE_FIELD_PARTS = (
    "password",
    "passcode",
    "token",
    "secret",
    "credential",
    "otp",
    "verification_code",
    "invitation_code",
)
_CORE_SUBJECT_VARIABLES = {
    "company_name",
    "current_year",
    "dashboard_url",
    "event_id",
    "help_center_url",
    "recipient_email",
    "support_url",
}
_CATEGORY_LABELS = {
    "account": "Account and Authentication",
    "onboarding": "Invitations and Onboarding",
    "integration": "M-Pesa Integration",
    "data": "Data Ingestion",
    "reconciliation": "Reconciliation",
    "digest": "Reporting and Exports",
    "risk": "Risk Investigation",
    "reporting": "Reporting and Exports",
    "billing": "Billing",
    "support": "Support",
    "operations": "Platform Operations",
}
_ALLOWED_LINK_HOSTS = {
    "example.invalid",
    "pesaguard.co.ke",
    "www.pesaguard.co.ke",
    "app.pesaguard.co.ke",
    "admin.pesaguard.co.ke",
    "status.pesaguard.co.ke",
}


class _EmailLinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[dict[str, str]] = []
        self._active_link: dict[str, str] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag != "a":
            return
        href = next((value for name, value in attrs if name == "href"), None)
        if href:
            self._active_link = {"url": href, "label": ""}
            self.links.append(self._active_link)

    def handle_data(self, data: str) -> None:
        if self._active_link is not None:
            self._active_link["label"] += data

    def handle_endtag(self, tag: str) -> None:
        if tag == "a":
            self._active_link = None


def _category_label(key: str, category: str) -> str:
    if key == "organization_status_changed":
        return "Organization Management"
    if key.startswith("mpesa_"):
        return "M-Pesa Integration"
    if key.startswith(("data_upload_", "data_import_")) or key == "data_pipeline_failure":
        return "Data Ingestion"
    if key.startswith(("data_validation_", "data_quality_", "data_source_", "data_retention_")):
        return "Data Quality"
    if key in {"reconciliation_worker_failure", "reconciliation_backlog_alert"}:
        return "Maintenance and Incidents"
    if key.startswith(("scheduled_maintenance_", "service_incident_", "email_delivery_failure")):
        return "Maintenance and Incidents"
    if key in {"daily_platform_operations_digest", "platform_security_alert"}:
        return "Platform Operations"
    return _CATEGORY_LABELS.get(category, category.replace("_", " ").title())


def _preview_value(field_key: str, label: str, template_key: str) -> str:
    normalized = field_key.lower()
    exact_values = {
        "recipient_name": "Victor Kipruto",
        "requester_name": "Victor Kipruto",
        "recipient_email": "victor@example.test",
        "email": "victor@example.test",
        "organization_name": "Demo SACCO",
        "organization_id": "DEMO-ORG-2026-001",
        "transaction_reference": "DEMO-TXN-2026-001",
        "reconciliation_reference": "DEMO-REC-2026-001",
        "case_reference": "DEMO-CASE-2026-001",
        "support_reference": "DEMO-SUPPORT-2026-001",
        "phone_number": "+254700000000",
        "currency": "KES",
        "filename": "demo-transactions-2026-001.csv",
        "week_range": "30 November–4 December 2026",
        "date": "4 December 2026",
        "maintenance_date": "12 December 2026",
    }
    if normalized in exact_values:
        return exact_values[normalized]
    if any(part in normalized for part in _SENSITIVE_FIELD_PARTS):
        return "DEMO-PLACEHOLDER-NOT-A-VALID-CREDENTIAL"
    if "url" in normalized or "link" in normalized:
        return f"https://example.invalid/email-preview/{template_key}/{normalized}"
    if "timestamp" in normalized or normalized.endswith("_time"):
        return _PREVIEW_TIME.isoformat()
    if "amount" in normalized or "total" in normalized or "fee" in normalized:
        return "KES 1,250.00 (synthetic)"
    if "count" in normalized or "number" in normalized or "duration" in normalized:
        return "12 (synthetic)"
    if "status" in normalized:
        return "Completed (synthetic)"
    if "reference" in normalized or normalized.endswith("_id"):
        return f"DEMO-{normalized.upper().replace('_', '-')}-2026-001"
    if "name" in normalized or "organization" in normalized or "company" in normalized:
        return "Demo SACCO"
    if "email" in normalized:
        return "victor@example.test"
    if "phone" in normalized:
        return "+254700000000"
    if "reason" in normalized or "issue" in normalized or "failure" in normalized:
        return f"Synthetic preview: {label.rstrip('.').lower()} requires review."
    if "severity" in normalized or "priority" in normalized:
        return "Medium (synthetic)"
    return f"Synthetic preview value for {label.rstrip('.').lower()} ({template_key})."


def _subject_sample_values(key: str) -> dict[str, object]:
    spec = EMAIL_CONTENT_SPECS[key]
    values: dict[str, object] = {
        "event_timestamp": _PREVIEW_TIME,
        "event_timezone": "Africa/Nairobi",
    }
    for variable in sorted(set(_SUBJECT_VARIABLE.findall(spec.subject))):
        if variable not in _CORE_SUBJECT_VARIABLES:
            values[variable] = _preview_value(variable, variable.replace("_", " "), key)
    return values


def _safe_link(url: str) -> bool:
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError:
        return False
    if parsed.scheme == "mailto":
        return bool(parsed.path) and not parsed.netloc and not parsed.query and not parsed.fragment
    return (
        (
            parsed.scheme == "https"
            and parsed.hostname in _ALLOWED_LINK_HOSTS
            and parsed.username is None
            and parsed.password is None
            and port in (None, 443)
        )
        or is_trusted_email_url(url)
    )


def _required_variables(key: str) -> list[dict[str, str]]:
    spec = EMAIL_CONTENT_SPECS[key]
    variables = [
        {"key": field_key, "label": label, "source": "email content"}
        for field_key, label in spec.required_fields
    ]
    variables.extend(
        {
            "key": variable,
            "label": variable.replace("_", " ").capitalize(),
            "source": "subject",
        }
        for variable in sorted(set(_SUBJECT_VARIABLE.findall(spec.subject)))
    )
    return variables


def render_email_template_preview(key: str) -> dict[str, Any]:
    """Render one catalog email using synthetic data and non-routable action links."""
    template = EMAIL_CATALOG.get(key)
    if template is None:
        raise ValueError("Unknown PesaGuard email catalog template.")

    spec = EMAIL_CONTENT_SPECS[key]
    details = {
        field_key: _preview_value(field_key, label, key)
        for field_key, label in (*spec.required_fields, *spec.optional_fields)
    }
    variables = _subject_sample_values(key)
    action_url = f"https://example.invalid/email-preview/{key}"
    event_reference = f"DEMO-EMAIL-{key.upper()}"
    recipient_name = "Victor Kipruto"
    recipient_email = "victor@example.test"

    rendered = render_catalog_email(
        key,
        event_reference=event_reference,
        details=details,
        template_variables=variables,
        recipient_name=recipient_name,
        recipient_email=recipient_email,
        test_mode=True,
        preview_only=True,
    )

    link_parser = _EmailLinkParser()
    link_parser.feed(rendered.html)
    links = [
        {
            **link,
            "label": link["label"].strip(),
            "safe": _safe_link(link["url"]),
        }
        for link in link_parser.links
    ]
    unresolved = sorted(
        set(
            _UNRESOLVED_PLACEHOLDER.findall(
                "\n".join((rendered.subject, rendered.html, rendered.text))
            )
        )
    )
    missing_variables = [
        item["key"]
        for item in _required_variables(key)
        if item["key"] not in details and item["key"] not in variables
        and item["key"] not in {
            "company_name",
            "current_year",
            "dashboard_url",
            "event_id",
            "help_center_url",
            "recipient_email",
            "recipient_name",
            "support_url",
        }
    ]
    validation_errors = []
    if not rendered.subject.strip():
        validation_errors.append("Rendered subject is empty.")
    if "<!doctype html>" not in rendered.html.lower():
        validation_errors.append("Rendered HTML is not a complete document.")
    if 'data-pesaguard-email-shell="1"' not in rendered.html:
        validation_errors.append("Rendered HTML is missing the production email shell.")
    if not rendered.text.strip():
        validation_errors.append("Rendered plain text is empty.")
    if unresolved:
        validation_errors.append("Rendered content contains unresolved placeholders.")
    if missing_variables:
        validation_errors.append("Required sample values are missing.")
    if any(not link["safe"] for link in links):
        validation_errors.append("Rendered content contains an unsafe link.")
    if "<script" in rendered.html.lower():
        validation_errors.append("Rendered HTML contains executable script markup.")

    sample_values = {
        "recipient_name": recipient_name,
        "recipient_email": recipient_email,
        "event_reference": event_reference,
        "action_url": action_url,
        "details": details,
        "template_variables": {
            key: value.isoformat() if isinstance(value, datetime) else value
            for key, value in variables.items()
        },
    }
    design = email_visual_design(key).as_dict()
    return {
        "metadata": {
            "key": key,
            "title": template.title,
            "category": template.category,
            "category_label": _category_label(key, template.category),
            "audience": template.audience,
            "schedule": template.schedule,
            "sender_event": template.sender_event,
            "subject_template": spec.subject,
            "cta": spec.cta,
            "secure_flow": template.secure_existing_flow,
            "feature_gate": template.feature_gate,
            "feature_status": (
                f"Conditional: {template.feature_gate}; preview-only"
                if template.feature_gate
                else "Preview-only; delivery disabled"
            ),
            "requires_opt_in": template.requires_opt_in,
            "required_variables": _required_variables(key),
            "optional_variables": [
                {"key": field_key, "label": label, "source": "email content"}
                for field_key, label in spec.optional_fields
            ],
            "security_requirements": list(spec.security_requirements),
            "important_notes": list(spec.important_notes),
            "design": design,
            "preview_url": f"/communications/email-templates/preview/{key}",
        },
        "subject": rendered.subject,
        "html": rendered.html,
        "text": rendered.text,
        "sample_values": sample_values,
        "links": links,
        "validation": {
            "passed": not validation_errors,
            "subject_status": "passed" if rendered.subject.strip() else "failed",
            "html_status": "passed" if rendered.html.strip() else "failed",
            "text_status": "passed" if rendered.text.strip() else "failed",
            "missing_variables": missing_variables,
            "unresolved_placeholders": unresolved,
            "unsafe_links": [link["url"] for link in links if not link["safe"]],
            "errors": validation_errors,
        },
        "catalog_version": SPEC_VERSION,
    }


def email_template_preview_catalog() -> dict[str, Any]:
    """Return all registered templates and their actual preview-render results."""
    templates: list[dict[str, Any]] = []
    for key, template in EMAIL_CATALOG.items():
        try:
            preview = render_email_template_preview(key)
            validation = preview["validation"]
            status = "passed" if validation["passed"] else "failed"
            error = "; ".join(validation["errors"]) if validation["errors"] else None
            templates.append(
                {
                    **preview["metadata"],
                    "subject": preview["subject"],
                    "html_status": validation["html_status"],
                    "text_status": validation["text_status"],
                    "preview_status": status,
                    "validation_status": status,
                    "render_error": error,
                }
            )
        except ValueError as exc:
            spec = EMAIL_CONTENT_SPECS[key]
            templates.append(
                {
                    "key": key,
                    "title": template.title,
                    "category": template.category,
                    "category_label": _category_label(key, template.category),
                    "audience": template.audience,
                    "schedule": template.schedule,
                    "sender_event": template.sender_event,
                    "subject": spec.subject,
                    "subject_template": spec.subject,
                    "secure_flow": template.secure_existing_flow,
                    "feature_gate": template.feature_gate,
                    "feature_status": (
                        f"Conditional: {template.feature_gate}; preview-only"
                        if template.feature_gate
                        else "Preview-only; delivery disabled"
                    ),
                    "requires_opt_in": template.requires_opt_in,
                    "required_variables": _required_variables(key),
                    "optional_variables": [
                        {"key": field_key, "label": label, "source": "email content"}
                        for field_key, label in spec.optional_fields
                    ],
                    "design": email_visual_design(key).as_dict(),
                    "preview_url": f"/communications/email-templates/preview/{key}",
                    "html_status": "failed",
                    "text_status": "failed",
                    "preview_status": "failed",
                    "validation_status": "failed",
                    "render_error": str(exc),
                }
            )

    category_counts = Counter(template["category_label"] for template in templates)
    rendered_count = sum(template["preview_status"] == "passed" for template in templates)
    return {
        "version": SPEC_VERSION,
        "total_registered": len(EMAIL_CATALOG),
        "total_successfully_rendered": rendered_count,
        "total_rendering_errors": len(templates) - rendered_count,
        "category_breakdown": dict(sorted(category_counts.items())),
        "templates": templates,
    }
