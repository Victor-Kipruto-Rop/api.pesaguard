
from __future__ import annotations

from dataclasses import dataclass
from html import escape
import re
from typing import Sequence

try:
    from ..email_branding import render_branded_email
    from .email_design_tokens import EMAIL_DESIGN_TOKENS
    from .urls import public_url
except ImportError:
    from email_branding import render_branded_email
    from communications.email_design_tokens import EMAIL_DESIGN_TOKENS
    from communications.urls import public_url


# ---------------------------------------------------------------------------
# Shared design constants
# ---------------------------------------------------------------------------

_INK = "#1B2A1F"
_MUTED = "#52665D"
_BORDER = "#DCE8DD"
_SURFACE = "#FFFFFF"
_BACKGROUND = "#F6FAF5"
_SOFT = "#EDF3EC"
_FOREST = "#0B5D3B"
_PRIMARY = "#2CB34A"
_AMBER = "#9A5B0A"
_AMBER_WASH = "#FFF5E6"
_RED = "#9F3E45"
_RED_WASH = "#FBEFEF"
_BLUE = "#315B72"
_BLUE_WASH = "#EEF4F7"


# ---------------------------------------------------------------------------
# Explicit onboarding content
# ---------------------------------------------------------------------------

_ONBOARDING_STORIES = {
    "assisted_onboarding_request_received": {
        "layout": "request-intake",
        "accent": _FOREST,
        "wash": "#EDF6F0",
        "badge": "Request received",
        "lead": (
            "A PesaGuard onboarding request has been recorded. "
            "Our operations team can now review the organization's needs."
        ),
        "groups": (
            ("Request", (
                "request reference",
                "organization name",
                "requester",
                "submission date",
            )),
            ("Contact details", (
                "email",
                "phone",
                "country",
                "organization type",
                "preferred contact",
                "description",
            )),
        ),
        "next": (
            "Our team will review the request and contact the requester "
            "using the supplied details. This confirmation does not mean "
            "the organization has been approved."
        ),
        "next_title": "What happens next",
    },
    "assisted_onboarding_confirmation": {
        "layout": "request-confirmation",
        "accent": _FOREST,
        "wash": "#EDF6F0",
        "badge": "Request received",
        "lead": (
            "Your request is safely on file. The PesaGuard team will review "
            "the information and contact you about the next step."
        ),
        "groups": (
            ("Your request", (
                "request reference",
                "organization name",
                "submission date",
            )),
        ),
        "next": (
            "Keep the reference for your records. Your organization has not "
            "yet been approved, and workspace provisioning has not started."
        ),
        "next_title": "While you wait",
    },
    "organization_application_submitted": {
        "layout": "application-receipt",
        "accent": _FOREST,
        "wash": "#EDF6F0",
        "badge": "Application submitted",
        "lead": (
            "Your organization application has been submitted and is now "
            "in PesaGuard's review queue."
        ),
        "groups": (
            ("Application", (
                "organization name",
                "application reference",
                "submission method",
                "submission date",
            )),
            ("Submission summary", (
                "documents",
                "document",
                "M-Pesa",
                "integration",
                "verification",
            )),
        ),
        "next": (
            "A reviewer will assess your application and supporting evidence. "
            "If more information is needed, we will contact you. "
            "Saving a draft or uploading a document alone does not submit "
            "an application."
        ),
        "next_title": "What happens next",
    },
    "organization_application_under_review": {
        "layout": "review-progress",
        "accent": _BLUE,
        "wash": _BLUE_WASH,
        "badge": "Review in progress",
        "lead": (
            "A PesaGuard reviewer has started assessing your organization "
            "application. The application remains under review until a "
            "formal decision is recorded."
        ),
        "groups": (
            ("Application", (
                "organization name",
                "application reference",
                "review commencement",
                "status",
            )),
        ),
        "next": (
            "We may approve the application, request specific information, "
            "or send a decision. You do not need to resubmit unless asked."
        ),
        "next_title": "What to expect",
    },
    "document_uploaded_confirmation": {
        "layout": "evidence-receipt",
        "accent": _BLUE,
        "wash": _BLUE_WASH,
        "badge": "Document received",
        "lead": (
            "Your document has been stored with the organization application "
            "and is ready for review. The file is not attached to this email."
        ),
        "groups": (
            ("Document received", (
                "organization name",
                "application reference",
                "document category",
                "document display name",
                "document name",
                "upload timestamp",
            )),
        ),
        "next": (
            "A reviewer will check the document. View it through your "
            "authenticated application. Email links do not provide direct "
            "file access."
        ),
        "next_title": "Next step",
    },
    "document_rejected": {
        "layout": "evidence-correction",
        "accent": _AMBER,
        "wash": _AMBER_WASH,
        "badge": "Replacement needed",
        "lead": (
            "A reviewer could not accept this document. The application "
            "itself has not been rejected. Review the reason and submit "
            "a corrected version if requested."
        ),
        "groups": (
            ("Document to update", (
                "organization name",
                "application reference",
                "document category",
                "document name",
            )),
            ("Required correction", (
                "approved rejection reason",
                "rejection reason",
                "required correction",
                "replacement upload",
                "resubmission deadline",
            )),
        ),
        "next": (
            "Upload a replacement through the secure application workflow. "
            "The replacement is recorded as a new version and reviewed "
            "separately."
        ),
        "next_title": "How to continue",
    },
    "additional_information_required": {
        "layout": "information-request",
        "accent": _AMBER,
        "wash": _AMBER_WASH,
        "badge": "Your action is needed",
        "lead": (
            "A reviewer needs additional information before your application "
            "can move forward. The requested items are listed below."
        ),
        "groups": (
            ("Application", (
                "organization name",
                "application reference",
                "request reference",
            )),
            ("Information requested", (
                "specific missing",
                "required document",
                "document categories",
                "instructions",
                "deadline",
            )),
        ),
        "next": (
            "Sign in and provide the requested items through the application "
            "workflow. If a request is unclear, contact support and quote "
            "the request reference."
        ),
        "next_title": "How to respond",
    },
    "organization_application_approved": {
        "layout": "approval-decision",
        "accent": _FOREST,
        "wash": "#EAF6EF",
        "badge": "Application approved",
        "lead": (
            "A PesaGuard administrator has approved your organization "
            "application. Workspace access becomes available after "
            "provisioning and activation are complete."
        ),
        "groups": (
            ("Approval", (
                "organization name",
                "application reference",
                "approval timestamp",
                "approved organization status",
            )),
        ),
        "next": (
            "Approval is separate from workspace activation. It does not "
            "confirm that M-Pesa is connected or provisioning is complete. "
            "We will notify you when setup finishes."
        ),
        "next_title": "What happens now",
    },
    "organization_application_rejected": {
        "layout": "application-decision",
        "accent": _RED,
        "wash": _RED_WASH,
        "badge": "Application decision",
        "lead": (
            "A PesaGuard administrator has recorded a decision on this "
            "organization application. The reason and available options "
            "are listed below."
        ),
        "groups": (
            ("Decision", (
                "organization name",
                "application reference",
                "decision status",
                "decision timestamp",
            )),
            ("Reason and options", (
                "permitted rejection reason",
                "resubmission",
                "reapplication",
                "appeal",
                "support",
            )),
        ),
        "next": (
            "Review the decision and any stated reapplication or appeal "
            "conditions. Contact support if you need clarification. "
            "Private reviewer notes are not included."
        ),
        "next_title": "Your options",
    },
    "organization_application_withdrawn": {
        "layout": "application-withdrawal",
        "accent": _FOREST,
        "wash": "#EDF6F0",
        "badge": "Application canceled",
        "lead": (
            "Your previous PesaGuard application was canceled at your request. A new "
            "application draft is ready for you to continue. Review has stopped."
        ),
        "groups": (
            ("Canceled application", (
                "organization name",
                "application reference",
                "withdrawal timestamp",
            )),
            ("New application", (
                "new application reference",
            )),
        ),
        "next": (
            "Continue the new application from the PesaGuard onboarding "
            "page. Your previous application remains in the application history. "
            "Your PesaGuard user account remains active; only this application was withdrawn."
        ),
        "next_title": "Continue onboarding",
    },
    "organization_provisioning_started": {
        "layout": "provisioning-progress",
        "accent": _BLUE,
        "wash": _BLUE_WASH,
        "badge": "Workspace setup started",
        "lead": (
            "Your approved application has entered workspace provisioning. "
            "The workspace is being prepared and is not ready for sign-in yet."
        ),
        "groups": (
            ("Workspace setup", (
                "organization name",
                "organization id",
                "application reference",
                "provisioning reference",
                "start timestamp",
                "current stage",
            )),
        ),
        "next": (
            "The system is configuring your organization workspace, owner "
            "membership, and tenant defaults. Check your application status "
            "for the latest persisted progress."
        ),
        "next_title": "Current work",
    },
    "organization_provisioned_successfully": {
        "layout": "workspace-activation",
        "accent": _FOREST,
        "wash": "#EAF6EF",
        "badge": "Workspace ready",
        "lead": (
            "Your organization is active and its owner membership is in "
            "place. Sign in with your verified account to open PesaGuard."
        ),
        "groups": (
            ("Active workspace", (
                "organization name",
                "organization id",
                "activation timestamp",
                "primary organization administrator",
                "integration configuration status",
                "M-Pesa",
            )),
        ),
        "next": (
            "Review organization settings, invite authorized teammates, "
            "and connect M-Pesa when you are ready. Skipping integration "
            "setup does not disable your active workspace."
        ),
        "next_title": "Recommended next steps",
    },
    "organization_provisioning_failed": {
        "layout": "operations-incident",
        "accent": _AMBER,
        "wash": _AMBER_WASH,
        "badge": "Operations action needed",
        "lead": (
            "A workspace setup step could not complete. The application "
            "decision is preserved, and activation has not been confirmed."
        ),
        "groups": (
            ("Affected organization", (
                "organization name",
                "organization id",
                "application id",
            )),
            ("Failure details", (
                "failed provisioning stage",
                "failure timestamp",
                "safe error category",
                "retry status",
                "correlation id",
            )),
            ("Ownership", (
                "assigned operational owner",
                "admin diagnostic link",
            )),
        ),
        "next": (
            "Correct the listed prerequisite, inspect the provisioning "
            "status, and queue a new retry through Operations. Do not mark "
            "the tenant active until activation succeeds."
        ),
        "next_title": "Operator action",
    },
    "organization_status_changed": {
        "layout": "lifecycle-change",
        "accent": _BLUE,
        "wash": _BLUE_WASH,
        "badge": "Organization status updated",
        "lead": (
            "An authorized administrator recorded a material change to "
            "your organization's status. The effective state is shown below."
        ),
        "groups": (
            ("Status change", (
                "organization name",
                "organization id",
                "previous status",
                "current status",
                "effective timestamp",
                "status change reason",
            )),
        ),
        "next": (
            "Use the workspace link to review the current state. If access "
            "is affected or the change looks unexpected, contact support."
        ),
        "next_title": "What this means",
    },
}

ONBOARDING_TEMPLATE_KEYS = frozenset(_ONBOARDING_STORIES)


# ---------------------------------------------------------------------------
# Design models
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class EmailVisualDesign:
    code: str
    layout_id: str
    layout_label: str
    motif_id: str
    motif_label: str
    palette_id: str
    palette_label: str
    accent: str
    accent_soft: str
    ink: str
    muted: str
    line: str

    @property
    def label(self) -> str:
        return f"{self.layout_label} / {self.motif_label}"

    def as_dict(self) -> dict[str, str]:
        return {
            "code": self.code,
            "layout": self.layout_id,
            "layout_label": self.layout_label,
            "motif": self.motif_id,
            "motif_label": self.motif_label,
            "palette": self.palette_id,
            "palette_label": self.palette_label,
            "accent": self.accent,
            "accent_soft": self.accent_soft,
            "ink": self.ink,
            "muted": self.muted,
            "line": self.line,
            "label": self.label,
        }


@dataclass(frozen=True)
class EmailDesignSpec:
    key: str
    composition: str
    label: str
    accent: str
    wash: str
    groups: tuple[tuple[str, tuple[str, ...]], ...]
    footer: str
    lead: str
    next_step: str

    @property
    def design_code(self) -> str:
        return f"PG-E{self.label[:2]}"


# ---------------------------------------------------------------------------
# Palette and composition registries
# ---------------------------------------------------------------------------

_CATEGORY_PALETTES = {
    "account": (_FOREST, "#EAF2EE", "forest", "Forest green"),
    "onboarding": (_FOREST, "#F2F7F4", "forest", "Forest green"),
    "integration": (_FOREST, "#F2F7F4", "forest", "Forest green"),
    "data": (_FOREST, "#F2F7F4", "forest", "Forest green"),
    "reconciliation": (_FOREST, "#EAF2EE", "forest", "Forest green"),
    "risk": (_RED, _RED_WASH, "risk", "Risk red"),
    "reporting": (_FOREST, "#F2F7F4", "forest", "Forest green"),
    "billing": (_AMBER, _AMBER_WASH, "amber", "Amber"),
    "support": (_FOREST, "#F2F7F4", "forest", "Forest green"),
    "operations": (_FOREST, "#F2F7F4", "forest", "Forest green"),
    "digest": (_FOREST, "#EAF2EE", "forest", "Forest green"),
}

_COMPOSITION_LABELS = {
    "security_confirmation": "Security confirmation",
    "security_alert": "Security alert",
    "access_state": "Access state",
    "invitation_acceptance": "Invitation acceptance",
    "request_intake": "Request intake",
    "request_confirmation": "Request confirmation",
    "application_receipt": "Application receipt",
    "review_progress": "Review progress",
    "evidence_receipt": "Evidence receipt",
    "evidence_correction": "Evidence correction",
    "applicant_action": "Applicant action",
    "approval_milestone": "Approval milestone",
    "decision_notice": "Decision notice",
    "application_withdrawal": "Application withdrawal",
    "provisioning_progress": "Provisioning progress",
    "workspace_activation": "Workspace activation",
    "lifecycle_update": "Lifecycle update",
    "integration_setup": "Integration setup",
    "integration_health": "Integration health",
    "integration_incident": "Integration incident",
    "data_receipt": "Data receipt",
    "data_validation": "Validation summary",
    "data_quality_alert": "Data quality alert",
    "data_lifecycle": "Data lifecycle notice",
    "reconciliation_run": "Reconciliation run",
    "financial_summary": "Financial operations summary",
    "exception_investigation": "Exception investigation",
    "risk_alert": "Risk alert",
    "case_assignment": "Case assignment",
    "case_progress": "Case progress",
    "risk_rule_update": "Risk rule update",
    "report_ready": "Report delivery",
    "export_lifecycle": "Export lifecycle",
    "invoice_notice": "Invoice notice",
    "payment_receipt": "Payment receipt",
    "payment_action": "Payment action",
    "subscription_state": "Subscription state",
    "support_case": "Support case",
    "service_announcement": "Service announcement",
    "service_incident": "Service incident",
    "review_queue": "Review queue",
    "operations_incident": "Operations incident",
    "delivery_diagnostic": "Delivery diagnostic",
    "operations_digest": "Operations digest",
}

_ONBOARDING_COMPOSITIONS = {
    "assisted_onboarding_request_received": "request_intake",
    "assisted_onboarding_confirmation": "request_confirmation",
    "organization_application_submitted": "application_receipt",
    "organization_application_under_review": "review_progress",
    "document_uploaded_confirmation": "evidence_receipt",
    "document_rejected": "evidence_correction",
    "additional_information_required": "applicant_action",
    "organization_application_approved": "approval_milestone",
    "organization_application_rejected": "decision_notice",
    "organization_application_withdrawn": "application_withdrawal",
    "organization_provisioning_started": "provisioning_progress",
    "organization_provisioned_successfully": "workspace_activation",
    "organization_provisioning_failed": "operations_incident",
    "organization_status_changed": "lifecycle_update",
}

_INVITATION_TEMPLATE_KEYS = frozenset({
    "invitation_received",
    "invitation_accepted",
    "invitation_expiring",
    "invitation_expired",
})

_RENDERED_COMPOSITIONS = frozenset(_COMPOSITION_LABELS)

_RENDERER_COMPOSITIONS = frozenset({
    "security_confirmation",
    "security_alert",
    "access_state",
    "invitation_acceptance",
    "request_intake",
    "request_confirmation",
    "application_receipt",
    "review_progress",
    "evidence_receipt",
    "evidence_correction",
    "applicant_action",
    "approval_milestone",
    "decision_notice",
    "application_withdrawal",
    "provisioning_progress",
    "workspace_activation",
    "lifecycle_update",
    "integration_setup",
    "integration_health",
    "integration_incident",
    "data_receipt",
    "data_validation",
    "data_quality_alert",
    "data_lifecycle",
    "reconciliation_run",
    "financial_summary",
    "exception_investigation",
    "risk_alert",
    "risk_rule_update",
    "case_assignment",
    "case_progress",
    "report_ready",
    "export_lifecycle",
    "invoice_notice",
    "payment_receipt",
    "payment_action",
    "subscription_state",
    "support_case",
    "service_announcement",
    "service_incident",
    "review_queue",
    "operations_incident",
    "delivery_diagnostic",
    "operations_digest",
})

_VALID_FOOTERS = frozenset({
    "operations",
    "security",
    "support",
    "compact",
})

_VALID_CATEGORIES = frozenset(_CATEGORY_PALETTES)


# ---------------------------------------------------------------------------
# Composition resolution
# ---------------------------------------------------------------------------

def _composition_for(key: str, category: str) -> str:
    if key in _ONBOARDING_COMPOSITIONS:
        return _ONBOARDING_COMPOSITIONS[key]

    if category == "account":
        if any(term in key for term in ("suspicious", "device", "suspended")):
            return "security_alert"
        if any(term in key for term in ("restored", "changed", "enabled", "disabled")):
            return (
                "security_confirmation"
                if "mfa" in key or "password" in key
                else "access_state"
            )
        return "security_confirmation"

    if category == "onboarding":
        if key in _INVITATION_TEMPLATE_KEYS:
            return "invitation_acceptance"
        raise ValueError(
            f"No onboarding email composition is defined for template {key!r}."
        )

    if category == "integration":
        if any(term in key for term in (
            "failure", "degraded", "backlog", "expiry", "authentication"
        )):
            return "integration_incident"
        if any(term in key for term in ("established", "recovered")):
            return "integration_health"
        return "integration_setup"

    if category == "data":
        if any(term in key for term in ("failed", "rejected", "stale", "breached")):
            return (
                "data_quality_alert"
                if any(term in key for term in ("quality", "stale", "threshold"))
                else "data_lifecycle"
            )
        if "validation" in key:
            return "data_validation"
        if "retention" in key:
            return "data_lifecycle"
        return "data_receipt"

    if category == "reconciliation":
        if any(term in key for term in ("exception", "unresolved")):
            return "exception_investigation"
        if "completed" in key:
            return "financial_summary"
        return "reconciliation_run"

    if category == "digest":
        return (
            "financial_summary"
            if "reconciliation" in key
            else "operations_digest"
        )

    if category == "risk":
        if key == "risk_rule_changed":
            return "risk_rule_update"
        if "alert" in key or "rule" in key:
            return "risk_alert"
        if "assigned" in key:
            return "case_assignment"
        return "case_progress"

    if category == "reporting":
        if "expired" in key or "failed" in key:
            return "export_lifecycle"
        return "report_ready"

    if category == "billing":
        if "invoice" in key:
            return "invoice_notice"
        if "receipt" in key:
            return "payment_receipt"
        if "failed" in key or "limit" in key:
            return "payment_action"
        return "subscription_state"

    if category == "support":
        if "maintenance" in key:
            return "service_announcement"
        if "incident" in key:
            return "service_incident"
        return "support_case"

    if category == "operations":
        if any(term in key for term in (
            "review", "awaiting", "submission", "documents"
        )):
            return "review_queue"
        if "email_delivery" in key:
            return "delivery_diagnostic"
        if "digest" in key:
            return "operations_digest"
        return "operations_incident"

    raise ValueError(
        f"No email composition is defined for category {category!r} "
        f"(template {key!r})."
    )


# ---------------------------------------------------------------------------
# Content grouping and copy
# ---------------------------------------------------------------------------

def _grouping_for(
    key: str,
    category: str,
) -> tuple[tuple[str, tuple[str, ...]], ...]:
    if category == "billing":
        return (
            ("Billing details", (
                "customer", "organization", "plan", "invoice", "subscription"
            )),
            ("Amount and status", (
                "amount", "currency", "payment", "status", "due", "period"
            )),
        )

    if category in {"reconciliation", "digest"}:
        return (
            ("Reconciliation period", (
                "period", "run", "date", "timestamp", "organization"
            )),
            ("Results", (
                "total", "matched", "unmatched", "exception", "amount", "rate"
            )),
        )

    if category == "risk":
        return (
            ("Case", ("case", "transaction", "reference", "organization")),
            ("Assessment", (
                "severity", "priority", "reason", "detected", "owner", "status"
            )),
        )

    if category == "operations":
        return (
            ("Affected service", (
                "organization", "tenant", "component", "queue", "worker", "provider"
            )),
            ("Incident details", (
                "failure", "severity", "status", "retry", "attempt",
                "correlation", "reference", "timestamp", "owner"
            )),
        )

    if category == "data":
        return (
            ("Source", ("file", "source", "upload", "import", "reference")),
            ("Processing result", (
                "record", "accepted", "rejected", "quality", "status",
                "timestamp", "issue"
            )),
        )

    if category == "integration":
        return (
            ("Connection", (
                "integration", "source", "environment", "account", "status"
            )),
            ("Connection health", (
                "callback", "failure", "backlog", "last",
                "credential", "retry", "timestamp"
            )),
        )

    if category == "reporting":
        return (
            ("Report", (
                "report", "export", "file", "period", "format", "reference"
            )),
            ("Availability", (
                "status", "expiry", "timestamp", "access", "download"
            )),
        )

    if category == "support":
        return (
            ("Support request", (
                "request", "case", "incident", "reference", "component"
            )),
            ("Latest update", (
                "status", "owner", "impact", "window",
                "timestamp", "next", "resolution"
            )),
        )

    if category == "account":
        return (
            ("Security event", (
                "account", "device", "browser", "location", "timestamp", "status"
            )),
            ("Security guidance", (
                "action", "recovery", "support", "expiry", "change"
            )),
        )

    return (
        ("Application", (
            "organization", "application", "reference", "request", "timestamp"
        )),
        ("Next step", (
            "status", "document", "verification", "reason",
            "correction", "support", "next"
        )),
    )


_LEADS = {
    "security_confirmation": (
        "This message confirms a change to your PesaGuard security settings."
    ),
    "security_alert": (
        "Review this account security event and take action if you do not "
        "recognize it."
    ),
    "access_state": (
        "Your PesaGuard access state has changed. Review the update below."
    ),
    "invitation_acceptance": (
        "Your organization membership has changed. Review your role and access."
    ),
    "integration_setup": (
        "Your M-Pesa connection settings have been updated."
    ),
    "integration_health": (
        "The connection state has been verified. Review its current status."
    ),
    "integration_incident": (
        "An integration condition requires attention."
    ),
    "data_receipt": (
        "Your data submission has been recorded. Follow its processing status "
        "in the workspace."
    ),
    "data_validation": (
        "Validation has finished. Review the outcome and correct any reported "
        "rows in the workspace."
    ),
    "data_quality_alert": (
        "A configured data quality or freshness condition needs review."
    ),
    "data_lifecycle": (
        "A data lifecycle event affects this upload or source."
    ),
    "reconciliation_run": (
        "A reconciliation run changed state. Review the run in PesaGuard."
    ),
    "financial_summary": (
        "This summary reflects the recorded reconciliation period."
    ),
    "exception_investigation": (
        "Unresolved reconciliation exceptions need investigation."
    ),
    "risk_alert": (
        "A risk signal requires authorized review. Review the evidence "
        "in PesaGuard."
    ),
    "risk_rule_update": (
        "An authorized risk rule configuration has changed."
    ),
    "case_assignment": (
        "An investigation case is assigned to you."
    ),
    "case_progress": (
        "An investigation case has changed state."
    ),
    "report_ready": (
        "Your requested report is ready in the authenticated workspace."
    ),
    "export_lifecycle": (
        "The availability of an export has changed."
    ),
    "invoice_notice": (
        "A billing document is available for review."
    ),
    "payment_receipt": (
        "This receipt confirms the payment event recorded by PesaGuard."
    ),
    "payment_action": (
        "A billing limit or payment state needs attention."
    ),
    "subscription_state": (
        "Your subscription state has changed."
    ),
    "support_case": (
        "There is an update to your support request."
    ),
    "service_announcement": (
        "This service notice describes a scheduled change and its expected impact."
    ),
    "service_incident": (
        "This service incident has a new status."
    ),
    "review_queue": (
        "A new onboarding item is ready for authorized operations review."
    ),
    "operations_incident": (
        "An operational event needs investigation."
    ),
    "delivery_diagnostic": (
        "A transactional email delivery attempt needs review."
    ),
    "operations_digest": (
        "This digest summarizes persisted platform events for the reporting window."
    ),
}

_NEXT_STEPS = {
    "security_confirmation": (
        "If you did not make this change, secure your account and contact support."
    ),
    "security_alert": (
        "If you do not recognize the event, secure your account and review "
        "your active sessions."
    ),
    "access_state": (
        "Contact support if the access change is unexpected."
    ),
    "invitation_acceptance": (
        "Open your organization workspace to review your access and responsibilities."
    ),
    "integration_setup": (
        "Review Integration settings. Never send credentials by email."
    ),
    "integration_health": (
        "Use Integration settings to review callbacks and connection status."
    ),
    "integration_incident": (
        "Investigate the connection state and retry only through authorized operations."
    ),
    "data_receipt": (
        "Monitor the import status. A receipt does not mean every row was accepted."
    ),
    "data_validation": (
        "Open the validation results to inspect errors before submitting corrections."
    ),
    "data_quality_alert": (
        "Review the configured rule and source data before making changes."
    ),
    "data_lifecycle": (
        "Open the source or import record to review its current state."
    ),
    "reconciliation_run": (
        "Open the run to review processing details and exceptions."
    ),
    "financial_summary": (
        "Open the report for complete transaction-level reconciliation evidence."
    ),
    "exception_investigation": (
        "Prioritize unresolved items in the authenticated exception queue."
    ),
    "risk_alert": (
        "Open the case in PesaGuard. Sensitive evidence is available only "
        "to authorized users."
    ),
    "risk_rule_update": (
        "Review the change in authorized risk settings."
    ),
    "case_assignment": (
        "Open the case to review evidence, ownership, and the required disposition."
    ),
    "case_progress": (
        "Open the case for its audit history and current next action."
    ),
    "report_ready": (
        "Access the report through PesaGuard. Do not forward secure file links."
    ),
    "export_lifecycle": (
        "Generate a new export from the authenticated workspace if access has expired."
    ),
    "invoice_notice": (
        "Review the invoice in Billing. This email does not initiate or confirm payment."
    ),
    "payment_receipt": (
        "Keep this receipt with your organization's financial records."
    ),
    "payment_action": (
        "Use the Billing page to review supported payment options and account impact."
    ),
    "subscription_state": (
        "Review the subscription page for current entitlements and status."
    ),
    "support_case": (
        "Continue through the authenticated support case."
    ),
    "service_announcement": (
        "Review the status page for confirmed maintenance updates."
    ),
    "service_incident": (
        "Follow the status page for verified service updates."
    ),
    "review_queue": (
        "Open the operations queue and act only with the required permissions."
    ),
    "operations_incident": (
        "Review the admin destination and record recovery actions in the incident workflow."
    ),
    "delivery_diagnostic": (
        "Check the outbox and provider webhook state before replaying a notification."
    ),
    "operations_digest": (
        "Open the operations dashboard for the live state and audit trail."
    ),
}

_EVENT_NEXT_STEPS = {
    "new_organization_submission": (
        "Required action: review the request and verify the applicant and "
        "organization details. Available actions: request additional "
        "information, approve, or reject. Approval must continue through the "
        "existing invitation process; this email does not grant workspace access."
    ),
    "data_import_completed": (
        "A successful import does not mean records have been reconciled. "
        "Open the import results to review the processing outcome."
    ),
    "high_priority_risk_alert": (
        "A risk signal is not automatically confirmed fraud. Open the case "
        "in PesaGuard and review evidence available to your role."
    ),
}


def _copy_for(
    key: str,
    category: str,
    composition: str,
) -> tuple[str, str]:
    story = _ONBOARDING_STORIES.get(key)
    if story:
        return story["lead"], story["next"]

    return (
        _LEADS.get(composition, "A PesaGuard event has been recorded."),
        _EVENT_NEXT_STEPS.get(
            key,
            _NEXT_STEPS.get(
                composition,
                "Open PesaGuard to review the current status.",
            ),
        ),
    )


# ---------------------------------------------------------------------------
# Catalog resolution and validation
# ---------------------------------------------------------------------------

def _catalog_imports():
    if __package__:
        from .email_catalog import EMAIL_CATALOG
        from .email_catalog_spec import EMAIL_CONTENT_SPECS
    else:
        from communications.email_catalog import EMAIL_CATALOG
        from communications.email_catalog_spec import EMAIL_CONTENT_SPECS

    return EMAIL_CATALOG, EMAIL_CONTENT_SPECS


def _design_spec(template_key: str) -> EmailDesignSpec:
    EMAIL_CATALOG, EMAIL_CONTENT_SPECS = _catalog_imports()

    if template_key not in EMAIL_CATALOG:
        raise ValueError(
            f"Unknown PesaGuard email template: {template_key!r}."
        )

    if template_key not in EMAIL_CONTENT_SPECS:
        raise ValueError(
            f"Email template {template_key!r} has no content specification."
        )

    template = EMAIL_CATALOG[template_key]
    category = template.category

    if category not in _VALID_CATEGORIES:
        raise ValueError(
            f"Email template {template_key!r} has unsupported category "
            f"{category!r}."
        )

    composition = _composition_for(template_key, category)

    if composition not in _RENDERED_COMPOSITIONS:
        raise ValueError(
            f"Email template {template_key!r} uses unsupported composition "
            f"{composition!r}."
        )

    accent, wash, _, _ = _CATEGORY_PALETTES[category]

    story = _ONBOARDING_STORIES.get(template_key)
    if story:
        accent = story["accent"]
        wash = story["wash"]

    lead, next_step = _copy_for(template_key, category, composition)

    # Billing is conditional. Never present a preview as a real billing event.
    if category == "billing" and template.feature_gate == "billing":
        lead = (
            "This is a design preview for a conditional billing email. "
            "Billing event delivery is not enabled in the application."
        )
        next_step = (
            "Do not use this preview as an invoice, payment receipt, "
            "payment request, or account instruction."
        )

    groups = (
        tuple(
            (heading, tuple(needles))
            for heading, needles in story["groups"]
        )
        if story
        else _grouping_for(template_key, category)
    )

    number = EMAIL_CONTENT_SPECS[template_key].number
    subject = EMAIL_CONTENT_SPECS[template_key].subject

    footer = (
        "operations"
        if category == "operations"
        or template_key == "assisted_onboarding_request_received"
        else "security"
        if category == "account"
        else "support"
        if category in {"onboarding", "support"}
        else "compact"
    )

    return EmailDesignSpec(
        key=template_key,
        composition=composition,
        label=f"{number:02d} · {subject}",
        accent=accent,
        wash=wash,
        groups=groups,
        footer=footer,
        lead=lead,
        next_step=next_step,
    )


def validate_email_design_catalog() -> dict[str, str]:
    """Validate catalog, content, and renderer coverage."""
    EMAIL_CATALOG, EMAIL_CONTENT_SPECS = _catalog_imports()

    missing_content = set(EMAIL_CATALOG) - set(EMAIL_CONTENT_SPECS)
    orphan_content = set(EMAIL_CONTENT_SPECS) - set(EMAIL_CATALOG)

    if missing_content or orphan_content:
        raise ValueError(
            "Email catalog/spec mismatch: "
            f"missing content={sorted(missing_content)}, "
            f"orphan content={sorted(orphan_content)}."
        )

    if set(_ONBOARDING_STORIES) != set(_ONBOARDING_COMPOSITIONS):
        raise ValueError(
            "Every onboarding story must have exactly one explicit "
            "composition mapping."
        )

    if _RENDERED_COMPOSITIONS != _RENDERER_COMPOSITIONS:
        raise ValueError(
            "Email composition registry and renderer coverage differ: "
            f"missing={sorted(_RENDERED_COMPOSITIONS - _RENDERER_COMPOSITIONS)}, "
            f"orphan={sorted(_RENDERER_COMPOSITIONS - _RENDERED_COMPOSITIONS)}."
        )

    resolved: dict[str, str] = {}

    for key, template in EMAIL_CATALOG.items():
        spec = _design_spec(key)

        if spec.footer not in _VALID_FOOTERS:
            raise ValueError(
                f"Email template {key!r} has invalid footer type "
                f"{spec.footer!r}."
            )

        if spec.composition not in _RENDERER_COMPOSITIONS:
            raise ValueError(
                f"Email template {key!r} maps to an unimplemented renderer "
                f"{spec.composition!r}."
            )

        if not spec.label.strip() or not spec.lead.strip() or not spec.next_step.strip():
            raise ValueError(
                f"Email template {key!r} is missing required design copy."
            )

        if template.category not in _CATEGORY_PALETTES:
            raise ValueError(
                f"Email template {key!r} has no palette for "
                f"{template.category!r}."
            )

        resolved[key] = spec.composition

    return resolved


def email_design_spec(template_key: str) -> EmailDesignSpec:
    return _design_spec(template_key)


def email_visual_design(
    template_key: str | None = None,
) -> EmailVisualDesign:
    if not template_key:
        return EmailVisualDesign(
            "PG-CORE-1",
            "brand-core",
            "PesaGuard brand",
            "ledger-mark",
            "Ledger mark",
            "forest",
            "Forest green",
            _FOREST,
            "#EAF2EE",
            _INK,
            _MUTED,
            _BORDER,
        )

    spec = _design_spec(template_key)
    EMAIL_CATALOG, EMAIL_CONTENT_SPECS = _catalog_imports()

    category = EMAIL_CATALOG[template_key].category
    _, _, palette_id, palette_label = _CATEGORY_PALETTES[category]
    layout_label = _COMPOSITION_LABELS.get(
        spec.composition,
        spec.composition.replace("_", " ").title(),
    )

    return EmailVisualDesign(
        f"PG-E{EMAIL_CONTENT_SPECS[template_key].number:02d}",
        spec.composition,
        layout_label,
        "none",
        "No decorative motif",
        palette_id,
        palette_label,
        spec.accent,
        spec.wash,
        _INK,
        _MUTED,
        _BORDER,
    )


# ---------------------------------------------------------------------------
# Field utilities
# ---------------------------------------------------------------------------

def _esc(value: object) -> str:
    return escape(str(value), quote=True)


def _normalise_words(value: str) -> list[str]:
    return re.findall(r"[\w]+", value.casefold())


def _label_matches(label: str, needle: str) -> bool:
    label_words = _normalise_words(label)
    needle_words = _normalise_words(needle)

    if not needle_words or len(needle_words) > len(label_words):
        return False

    width = len(needle_words)

    return any(
        label_words[index:index + width] == needle_words
        for index in range(len(label_words) - width + 1)
    )


def _field_groups(
    spec: EmailDesignSpec,
    fields: Sequence[tuple[str, str]],
) -> list[tuple[str, list[tuple[str, str]]]]:
    pending = list(fields)
    result: list[tuple[str, list[tuple[str, str]]]] = []

    for heading, needles in spec.groups:
        selected = [
            item
            for item in pending
            if any(_label_matches(item[0], needle) for needle in needles)
        ]

        if selected:
            result.append((heading, selected))
            selected_ids = {id(item) for item in selected}
            pending = [
                item for item in pending
                if id(item) not in selected_ids
            ]

    if pending:
        result.append(("Additional information", pending))

    return result


def _mpesa_configuration_was_skipped(
    template_key: str,
    fields: Sequence[tuple[str, str]],
) -> bool:
    if template_key != "organization_application_submitted":
        return False

    for label, value in fields:
        if not (
            _label_matches(label, "M-Pesa configuration status")
            or _label_matches(label, "M-Pesa integration status")
        ):
            continue

        normalized_value = " ".join(_normalise_words(value))

        return normalized_value in {
            "skipped",
            "not configured",
            "not configured skipped",
        }

    return False


def _compact_fields(
    entries: Sequence[tuple[str, str]],
) -> list[tuple[str, str]]:
    """Remove blank values without changing the supplied field values."""
    return [
        (str(label).strip(), str(value).strip())
        for label, value in entries
        if str(label).strip() and str(value).strip()
    ]


# ---------------------------------------------------------------------------
# Plain-text rendering
# ---------------------------------------------------------------------------

def _render_plain_content(
    *,
    template_key: str,
    subject: str,
    recipient_name: str,
    fields: Sequence[tuple[str, str]],
    cta_label: str,
    action_url: str,
    event_reference: str | None,
    test_mode: bool,
    footer_links: Sequence[tuple[str, str]] = (),
    onboarding_submission_confirmation: bool = False,
) -> str:
    spec = _design_spec(template_key)
    clean_fields = _compact_fields(fields)
    is_access_request = template_key == "organization_application_submitted" and any(
        _label_matches(label, "request type") and value.strip().casefold() == "access application"
        for label, value in clean_fields
    )

    output = [subject, ""]

    if test_mode:
        output.extend((
            "PREVIEW EMAIL — SYNTHETIC DATA",
            "Synthetic data only. This is not a real account event.",
            "",
        ))

    output.extend((
        f"Hi {(recipient_name or 'there').strip().split(' ', 1)[0]},"
        if is_access_request
        else "Hello Super Admin,"
        if template_key == "new_organization_submission"
        else f"Hello {recipient_name or 'there'},",
        "",
        (
            f"We've received your application to set up {dict(clean_fields).get('Organization name', 'your organization')} on PesaGuard."
            if is_access_request
            else "Your organization’s onboarding has been successfully completed, "
            "and your application has been submitted to PesaGuard."
            if onboarding_submission_confirmation
            else spec.lead
        ),
        "",
    ))

    if is_access_request:
        first_name = (recipient_name or "there").strip().split(" ", 1)[0]
        fields_by_label = {label: value for label, value in clean_fields}
        certificate_note = fields_by_label.get("Document submission status", "")
        if not certificate_note.startswith("Registration certificate received;"):
            certificate_note = ""
        output.extend((
            "Your organization application has been successfully submitted and is under review by PesaGuard.",
            "", "Request details",
            f"Request reference: {fields_by_label.get('Request reference', fields_by_label.get('Application reference', event_reference or ''))}",
            f"Organization: {fields_by_label.get('Organization name', '')}",
            f"Requested role: {fields_by_label.get('Requested role', 'Owner')}",
            f"Submission date: {fields_by_label.get('Submission date', fields_by_label.get('Submission Date', ''))}",
            "Status: Under review", "", "What happens next?",
            "PesaGuard's onboarding team will review your organization details. "
            f"{certificate_note + ' ' if certificate_note else ''}"
            "You will receive an email when a decision is made or if additional information is required.",
            "", "Submitting an application does not activate a workspace. Access will be available after approval and completion of the owner invitation process.",
            "", "You can use your request reference when contacting PesaGuard support about this submission.",
            "", f"{cta_label}: {action_url}",
            "", "Regards,", "PesaGuard Team", "https://www.pesaguard.co.ke",
            "Need help? support@pesaguard.co.ke", "",
        ))
    field_groups = (
        []
        if is_access_request
        else
        [("Application Details", clean_fields)]
        if onboarding_submission_confirmation
        else _field_groups(spec, clean_fields)
    )
    for heading, entries in field_groups:
        output.append(heading)
        output.extend(
            f"{label}: {value}"
            for label, value in entries
        )
        output.append("")

    if _mpesa_configuration_was_skipped(template_key, clean_fields):
        output.extend((
            "M-Pesa integration: Not configured.",
            "",
        ))

    if is_access_request:
        pass
    elif onboarding_submission_confirmation:
        output.extend((
            "Sign in to the Application Portal to see the latest decision or any information we need.",
            "",
            "You can track your application progress through your PesaGuard Application Portal.",
            "",
            "Workspace access requires approval and successful setup.",
            "",
            "Thank you for choosing PesaGuard.",
            "",
            f"{cta_label}: {action_url}",
            "",
            "PesaGuard Team",
            "",
            "support@pesaguard.co.ke",
            public_url("/"),
        ))
    else:
        if template_key == "new_organization_submission":
            output.extend((
                "Required action",
                spec.next_step,
                "",
                f"Review request: {action_url}",
                "",
                "This is an automated notification from PesaGuard. No organization membership or workspace access has been granted at this stage.",
                "",
                "Regards,",
                "PesaGuard System Notifications",
                "PesaGuard Administration",
            ))
        else:
            output.extend((
                spec.next_step and "Next step",
                spec.next_step,
                "",
                f"{cta_label}: {action_url}",
            ))

    if event_reference and not onboarding_submission_confirmation and not is_access_request:
        output.append(f"Reference: {event_reference}")

    if footer_links:
        output.extend((
            "",
            *[
                f"{label}: {url}"
                for label, url in footer_links
            ],
        ))

    if not onboarding_submission_confirmation and not is_access_request and spec.footer == "security":
        output.extend((
            "",
            "PesaGuard will never ask for your password or verification "
            "code by email.",
        ))
    elif not onboarding_submission_confirmation and not is_access_request and spec.footer == "operations":
        output.extend((
            "",
            "Internal PesaGuard operations notice. Handle according to "
            "access policy.",
        ))
    elif not onboarding_submission_confirmation and not is_access_request:
        output.extend((
            "",
            "Need help? support@pesaguard.co.ke",
        ))

    return "\n".join(output)


def render_email_catalog_text(
    *,
    template_key: str,
    subject: str,
    recipient_name: str,
    fields: Sequence[tuple[str, str]],
    cta_label: str,
    action_url: str,
    event_reference: str | None,
    test_mode: bool,
    footer_links: Sequence[tuple[str, str]] = (),
    onboarding_submission_confirmation: bool = False,
) -> str:
    return _render_plain_content(
        template_key=template_key,
        subject=subject,
        recipient_name=recipient_name,
        fields=fields,
        cta_label=cta_label,
        action_url=action_url,
        event_reference=event_reference,
        test_mode=test_mode,
        footer_links=footer_links,
        onboarding_submission_confirmation=onboarding_submission_confirmation,
    )


# ---------------------------------------------------------------------------
# HTML building blocks
# ---------------------------------------------------------------------------

def _render_rows(
    entries: Sequence[tuple[str, str]],
) -> str:
    return "".join(
        (
            '<div style="padding:9px 0;border-bottom:1px solid #E6ECE8;">'
            f'<div style="color:{_MUTED};font-size:12px;line-height:1.4;">'
            f'{_esc(label)}</div>'
            f'<p style="margin:3px 0 0;color:{_INK};font-size:14px;'
            f'line-height:1.55;overflow-wrap:anywhere;">{_esc(value)}</p>'
            '</div>'
        )
        for label, value in entries
    )


def _render_group(
    title: str,
    entries: Sequence[tuple[str, str]],
    accent: str,
    *,
    style: str = "plain",
) -> str:
    if not entries:
        return ""

    if style == "quote":
        content = "".join(
            (
                f'<p style="margin:0 0 10px;color:{_INK};font-size:14px;'
                f'line-height:1.65;">'
                f'<span style="display:block;margin-bottom:3px;'
                f'color:{_MUTED};font-size:12px;">{_esc(label)}</span>'
                f'{_esc(value)}</p>'
            )
            for label, value in entries
        )

        return (
            f'<div style="margin:18px 0;padding:16px 18px;'
            f'background:{_SOFT};border-left:3px solid {accent};">'
            f'<h2 style="margin:0 0 10px;color:{_INK};font-size:15px;">'
            f'{_esc(title)}</h2>{content}</div>'
        )

    if style == "card":
        return (
            f'<div style="margin:15px 0;padding:13px 16px;'
            f'background:#F7F9F8;border:1px solid #E1E8E3;border-radius:8px;">'
            f'<h2 style="margin:0 0 8px;color:{accent};font-size:14px;'
            f'line-height:1.4;">{_esc(title)}</h2>'
            f'{_render_rows(entries)}</div>'
        )

    return (
        '<div style="margin:16px 0 0;">'
        f'<h2 style="margin:0 0 4px;color:{accent};font-size:14px;'
        f'line-height:1.4;">{_esc(title)}</h2>'
        f'{_render_rows(entries)}</div>'
    )


def _find_field(
    groups: Sequence[tuple[str, Sequence[tuple[str, str]]]],
    *needles: str,
) -> tuple[str, str] | None:
    for _heading, entries in groups:
        for label, value in entries:
            if any(_label_matches(label, needle) for needle in needles):
                return label, value

    return None


def _render_hero(
    *,
    eyebrow: str,
    heading: str,
    description: str,
    accent: str,
    wash: str,
) -> str:
    return (
        f'<div style="padding:19px 20px;background:{wash};'
        f'border-left:4px solid {accent};">'
        f'<div style="color:{accent};font-size:12px;font-weight:700;">'
        f'{_esc(eyebrow)}</div>'
        f'<h2 style="margin:7px 0 0;color:{_INK};font-size:21px;'
        f'line-height:1.35;">{_esc(heading)}</h2>'
        f'<p style="margin:9px 0 0;color:{_MUTED};font-size:14px;'
        f'line-height:1.65;">{_esc(description)}</p>'
        '</div>'
    )


# ---------------------------------------------------------------------------
# Composition rendering
# ---------------------------------------------------------------------------

def _render_composition(
    spec: EmailDesignSpec,
    fields: Sequence[tuple[str, str]],
    *,
    title: str,
    subject_label: str | None = None,
    recipient_name: str,
    cta_label: str,
    action_url: str,
    event_reference: str | None,
    test_mode: bool,
    onboarding_submission_confirmation: bool = False,
) -> str:
    clean_fields = _compact_fields(fields)
    groups = _field_groups(spec, clean_fields)
    composition = spec.composition

    group_style = "plain"

    if composition in {"request_intake", "request_confirmation"}:
        reference = _find_field(groups, "request reference")
        heading = reference[1] if reference else title

        body = _render_hero(
            eyebrow="Request received",
            heading=heading,
            description=spec.lead,
            accent=spec.accent,
            wash=spec.wash,
        )
        body += "".join(
            _render_group(name, entries, spec.accent)
            for name, entries in groups
        )

    elif composition == "application_receipt":
        if onboarding_submission_confirmation:
            body = (
                '<p style="margin:0 0 17px;color:#40584B;font-size:14px;'
                'line-height:1.65;">Your organization’s onboarding has been '
                'successfully completed, and your application has been submitted '
                'to PesaGuard.</p>'
                + _render_group("Application Details", clean_fields, spec.accent)
            )
        elif spec.key == "organization_application_submitted" and any(
            _label_matches(label, "request type") and value.strip().casefold() == "access application"
            for label, value in clean_fields
        ):
            fields_by_label = {label: value for label, value in clean_fields}
            certificate_note = fields_by_label.get("Document submission status", "")
            if not certificate_note.startswith("Registration certificate received;"):
                certificate_note = ""
            first_name = (recipient_name or "there").strip().split(" ", 1)[0]
            organization_name = fields_by_label.get("Organization name", "")
            request_ref = fields_by_label.get("Request reference", fields_by_label.get("Application reference", event_reference or ""))
            submission_date = fields_by_label.get("Submission date", fields_by_label.get("Submission Date", ""))
            body = (
                f'<p style="margin:0 0 14px;color:{_INK};">Hi {_esc(first_name)},</p>'
                f'<p style="margin:0 0 14px;color:{_INK};">We\'ve received your application to set up <strong>{_esc(organization_name)}</strong> on PesaGuard.</p>'
                '<p style="margin:0 0 18px;color:#40584B;line-height:1.6;">Your organization application has been successfully submitted and is under review by PesaGuard.</p>'
                f'{_render_group("Request details", [("Request reference", request_ref), ("Organization", organization_name), ("Requested role", fields_by_label.get("Requested role", "Owner")), ("Submission date", submission_date), ("Status", "Under review")], spec.accent)}'
                '<h3 style="color:#0B2E24;">What happens next?</h3>'
                '<p style="color:#40584B;line-height:1.6;">PesaGuard\'s onboarding team will review your organization details. '
                f'{_esc(certificate_note) + " " if certificate_note else ""}'
                'You will receive an email when a decision is made or if additional information is required.</p>'
                '<p style="color:#40584B;line-height:1.6;">Submitting an application does not activate a workspace. Access will be available after approval and completion of the owner invitation process.</p>'
                '<p style="color:#40584B;line-height:1.6;">You can use your request reference when contacting PesaGuard support about this submission.</p>'
                f'<p style="color:#40584B;">Regards,<br><strong>PesaGuard Team</strong><br><a href="{_esc(public_url("/"))}">www.pesaguard.co.ke</a></p>'
            )
        else:
            reference = _find_field(
                groups,
                "application reference",
                "application id",
            )

            body = _render_hero(
                eyebrow="Application submitted",
                heading=reference[1] if reference else title,
                description=spec.lead,
                accent=spec.accent,
                wash=spec.wash,
            )

            if _mpesa_configuration_was_skipped(spec.key, clean_fields):
                body += (
                    '<p style="margin:12px 0 0;padding:11px 13px;'
                    'background:#F2F7F4;color:#40584B;font-size:13px;'
                    'line-height:1.55;">'
                    '<strong>M-Pesa integration:</strong> Not configured.'
                    '</p>'
                )

            body += "".join(
                _render_group(name, entries, spec.accent)
                for name, entries in groups
            )

    elif composition == "review_progress":
        body = _render_hero(
            eyebrow="Application status",
            heading="Under review",
            description=spec.lead,
            accent=spec.accent,
            wash=spec.wash,
        )
        body += "".join(
            _render_group(name, entries, spec.accent)
            for name, entries in groups
        )

    elif composition == "evidence_receipt":
        document = _find_field(
            groups,
            "document display name",
            "document name",
            "filename",
        )

        body = _render_hero(
            eyebrow="Document received for review",
            heading=document[1] if document else title,
            description=(
                "The document is stored with your application. "
                "It is not attached to this email."
            ),
            accent=spec.accent,
            wash=spec.wash,
        )
        body += "".join(
            _render_group(name, entries, spec.accent)
            for name, entries in groups
        )

    elif composition == "evidence_correction":
        reason = _find_field(
            groups,
            "approved rejection reason",
            "rejection reason",
            "required correction",
        )

        body = _render_hero(
            eyebrow="Document requires a replacement",
            heading=title,
            description=reason[1] if reason else spec.lead,
            accent=spec.accent,
            wash=spec.wash,
        )
        body += "".join(
            _render_group(name, entries, spec.accent, style="card")
            for name, entries in groups
        )

    elif composition == "applicant_action":
        body = _render_hero(
            eyebrow="Your action is needed",
            heading="Additional information requested",
            description=spec.lead,
            accent=spec.accent,
            wash=spec.wash,
        )
        body += "".join(
            _render_group(name, entries, spec.accent, style="card")
            for name, entries in groups
        )

    elif composition == "approval_milestone":
        body = _render_hero(
            eyebrow="Application decision",
            heading="Application approved",
            description=spec.lead,
            accent=spec.accent,
            wash="#EAF5EF",
        )
        body += "".join(
            _render_group(name, entries, spec.accent)
            for name, entries in groups
        )

    elif composition == "decision_notice":
        body = _render_hero(
            eyebrow="Formal application decision",
            heading=title,
            description=spec.lead,
            accent=spec.accent,
            wash=spec.wash,
        )
        body += "".join(
            _render_group(name, entries, spec.accent, style="card")
            for name, entries in groups
        )

    elif composition == "application_withdrawal":
        body = _render_hero(
            eyebrow="Application update",
            heading="Application cancellation confirmed",
            description=spec.lead,
            accent=spec.accent,
            wash=spec.wash,
        )
        body += "".join(
            _render_group(name, entries, spec.accent, style="card")
            for name, entries in groups
        )

    elif composition == "provisioning_progress":
        body = _render_hero(
            eyebrow="Workspace provisioning",
            heading="Setup is in progress",
            description=spec.lead,
            accent=spec.accent,
            wash=spec.wash,
        )
        body += "".join(
            _render_group(name, entries, spec.accent)
            for name, entries in groups
        )

    elif composition == "workspace_activation":
        body = _render_hero(
            eyebrow="Workspace status",
            heading="Your workspace is active",
            description=spec.lead,
            accent=spec.accent,
            wash="#EAF5EF",
        )
        body += "".join(
            _render_group(name, entries, spec.accent, style="card")
            for name, entries in groups
        )

    elif composition == "lifecycle_update":
        states = [
            (label, value)
            for _heading, entries in groups
            for label, value in entries
            if _label_matches(label, "status")
        ]

        state_panel = "".join(
            (
                f'<div style="display:inline-block;min-width:39%;'
                f'padding:12px 4%;background:{spec.wash};">'
                f'<span style="font-size:12px;color:{_MUTED};">'
                f'{_esc(label)}</span>'
                f'<div style="font-size:16px;color:{spec.accent};'
                f'font-weight:700;">{_esc(value)}</div></div>'
            )
            for label, value in states[:2]
        )

        body = (
            '<div style="padding:17px 0;">'
            f'<h2 style="margin:0;color:{_INK};font-size:20px;">'
            'Organization status changed</h2>'
            f'<div style="margin-top:13px;">{state_panel}</div>'
            f'<p style="color:{_MUTED};font-size:14px;line-height:1.65;">'
            f'{_esc(spec.lead)}</p></div>'
        )
        body += "".join(
            _render_group(name, entries, spec.accent)
            for name, entries in groups
        )

    elif composition == "invitation_acceptance":
        body = (
            f'<p style="margin:0;color:{_INK};font-size:15px;'
            f'line-height:1.65;">{_esc(spec.lead)}</p>'
        )
        body += "".join(
            _render_group(name, entries, spec.accent)
            for name, entries in groups
        )

    elif composition in {
        "security_confirmation",
        "security_alert",
        "access_state",
        "integration_setup",
        "integration_health",
        "reconciliation_run",
        "payment_action",
        "subscription_state",
    }:
        headings = {
            "security_confirmation": "Security update",
            "security_alert": "Account security alert",
            "access_state": "Account access update",
            "integration_setup": "Integration settings",
            "integration_health": "Connection status",
            "reconciliation_run": "Reconciliation run",
            "payment_action": "Billing action",
            "subscription_state": "Subscription update",
        }

        body = _render_hero(
            eyebrow=headings[composition],
            heading=title,
            description=spec.lead,
            accent=spec.accent,
            wash=spec.wash,
        )
        body += "".join(
            _render_group(name, entries, spec.accent)
            for name, entries in groups
        )

    elif composition == "financial_summary":
        summary_needles = (
            "total",
            "matched",
            "unmatched",
            "exception",
            "amount",
            "record",
        )

        summary_entries = [
            (label, value)
            for _heading, entries in groups
            for label, value in entries
            if any(
                _label_matches(label, needle)
                for needle in summary_needles
            )
        ]

        summary = (
            '<div style="padding:16px 18px;background:#EAF2EE;'
            'border-left:3px solid #2CB34A;">'
            f'<p style="margin:0;color:{_MUTED};font-size:12px;">'
            f'{_esc(title)}</p>'
        )

        summary += "".join(
            (
                '<div style="display:inline-block;min-width:42%;'
                'padding:10px 12px 0 0;">'
                f'<span style="color:{_MUTED};font-size:11px;">'
                f'{_esc(label)}</span><br>'
                f'<strong style="color:{_FOREST};font-size:17px;'
                f'line-height:1.45;">{_esc(value)}</strong></div>'
            )
            for label, value in summary_entries
        )
        summary += "</div>"

        body = summary + "".join(
            _render_group(name, entries, spec.accent, style="card")
            for name, entries in groups
        )

    elif composition in {
        "operations_incident",
        "integration_incident",
        "delivery_diagnostic",
        "data_quality_alert",
    }:
        severity = (
            "Processing failure"
            if "failed" in title.casefold()
            else "Review required"
        )

        body = _render_hero(
            eyebrow=severity,
            heading=title,
            description=spec.lead,
            accent=spec.accent,
            wash=spec.wash,
        )
        body += "".join(
            _render_group(name, entries, spec.accent, style="card")
            for name, entries in groups
        )

    elif composition in {
        "case_assignment",
        "case_progress",
        "risk_alert",
        "exception_investigation",
    }:
        body = _render_hero(
            eyebrow="Investigation update",
            heading=title,
            description=spec.lead,
            accent=spec.accent,
            wash=spec.wash,
        )
        body += "".join(
            _render_group(
                name,
                entries,
                spec.accent,
                style="quote" if "assessment" in name.casefold() else "plain",
            )
            for name, entries in groups
        )

    elif composition == "risk_rule_update":
        body = _render_hero(
            eyebrow="Risk configuration update",
            heading=title,
            description=spec.lead,
            accent=spec.accent,
            wash=spec.wash,
        )
        body += "".join(
            _render_group(name, entries, spec.accent)
            for name, entries in groups
        )

    elif composition in {"invoice_notice", "payment_receipt"}:
        reference = _find_field(
            groups,
            "invoice",
            "receipt",
            "reference",
        )

        body = _render_hero(
            eyebrow=title,
            heading=reference[1] if reference else "Payment record",
            description=spec.lead,
            accent=spec.accent,
            wash=spec.wash,
        )
        body += "".join(
            _render_group(name, entries, spec.accent)
            for name, entries in groups
        )

    elif composition in {"report_ready", "export_lifecycle"}:
        body = _render_hero(
            eyebrow=subject_label or spec.label,
            heading=title,
            description=spec.lead,
            accent=spec.accent,
            wash=spec.wash,
        )
        body += "".join(
            _render_group(name, entries, spec.accent)
            for name, entries in groups
        )

    elif composition in {
        "support_case",
        "service_announcement",
        "service_incident",
    }:
        body = (
            f'<p style="margin:0;color:{_INK};font-size:15px;'
            f'line-height:1.75;">{_esc(spec.lead)}</p>'
        )
        body += "".join(
            _render_group(
                name,
                entries,
                spec.accent,
                style=(
                    "quote"
                    if "update" in name.casefold()
                    or "impact" in name.casefold()
                    else "plain"
                ),
            )
            for name, entries in groups
        )

    elif composition in {
        "data_receipt",
        "data_validation",
        "data_lifecycle",
    }:
        identity = _find_field(
            groups,
            "file",
            "import",
            "source",
            "upload",
        )

        body = _render_hero(
            eyebrow=subject_label or spec.label,
            heading=identity[1] if identity else title,
            description=spec.lead,
            accent=spec.accent,
            wash=spec.wash,
        )
        body += "".join(
            _render_group(name, entries, spec.accent, style="card")
            for name, entries in groups
        )

    elif composition == "review_queue":
        body = _render_hero(
            eyebrow="Operations review",
            heading=title,
            description=spec.lead,
            accent=spec.accent,
            wash=spec.wash,
        )
        body += "".join(
            _render_group(name, entries, spec.accent, style="card")
            for name, entries in groups
        )

    elif composition == "operations_digest":
        body = _render_hero(
            eyebrow="Operations digest",
            heading=title,
            description=spec.lead,
            accent=spec.accent,
            wash=spec.wash,
        )
        body += "".join(
            _render_group(name, entries, spec.accent, style="card")
            for name, entries in groups
        )

    else:
        raise ValueError(
            f"No email renderer is implemented for composition "
            f"{composition!r}."
        )

    preview = ""

    if test_mode:
        preview = (
            '<div style="margin:0 0 18px;padding:11px 14px;'
            'background:#F4F0E3;border-left:4px solid #9A6B16;'
            'color:#604714;font-size:12px;line-height:1.55;">'
            '<strong>Design preview.</strong> Synthetic data only. '
            'No real account event.</div>'
        )

    greeting_text = (
        "Hello Super Admin"
        if spec.key == "new_organization_submission"
        else f"Hello {recipient_name or 'there'}"
    )
    greeting = (
        f'<p style="margin:0 0 16px;color:{_INK};font-size:14px;'
        f'font-weight:600;">{_esc(greeting_text)},</p>'
    )

    next_panel = (
        '<div style="margin:19px 0 0;color:#40584B;font-size:14px;'
        'line-height:1.65;">'
        '<p>Sign in to the Application Portal to see the latest decision or any '
        'information we need.</p>'
        '<p>You can track your application progress through your PesaGuard '
        'Application Portal.</p>'
        '<p>Workspace access requires approval and successful setup.</p>'
        '<p>Thank you for choosing PesaGuard.</p></div>'
        if onboarding_submission_confirmation
        else (
            f'<div style="margin:19px 0 0;padding:14px 16px;'
            f'background:{_SOFT};">'
            f'<strong style="color:{_FOREST};font-size:14px;">'
            f'{"Required action" if spec.key == "new_organization_submission" else "Next step"}</strong>'
            f'<p style="margin:6px 0 0;color:#40584B;font-size:14px;'
            f'line-height:1.65;">{_esc(spec.next_step)}</p></div>'
        )
    )

    reference = (
        f'<p style="margin:13px 0 0;color:{_MUTED};font-size:12px;">'
        f'Reference: <strong>{_esc(event_reference)}</strong></p>'
        if event_reference and not onboarding_submission_confirmation
        else ""
    )

    cta = (
        f'<div style="margin:21px 0 0;">'
        f'<a href="{_esc(action_url)}" '
        f'style="display:inline-block;padding:12px 18px;'
        f'background:{_FOREST};border-radius:6px;color:#FFFFFF;'
        f'font-size:14px;font-weight:700;line-height:1.25;'
        f'text-decoration:none;">{_esc(cta_label)}</a></div>'
    )

    submission_signoff = (
        '<p style="margin:18px 0 0;color:#40584B;font-size:14px;'
        'line-height:1.65;">PesaGuard Team</p>'
        '<p style="margin:8px 0 0;color:#40584B;font-size:13px;'
        'line-height:1.6;"><a href="mailto:support@pesaguard.co.ke" '
        'style="color:#176B45;">support@pesaguard.co.ke</a><br>'
        f'<a href="{_esc(public_url("/"))}" style="color:#176B45;">'
        f'{_esc(public_url("/"))}</a></p>'
        if onboarding_submission_confirmation
        else ""
    )
    operations_signoff = (
        '<p style="margin:18px 0 0;color:#40584B;font-size:14px;line-height:1.6;">'
        'Regards,<br><strong>PesaGuard System Notifications</strong><br>'
        'PesaGuard Administration</p>'
        if spec.key == "new_organization_submission"
        else ""
    )

    return (
        f'<div data-pesaguard-email-design="{_esc(spec.design_code)}" '
        f'data-pesaguard-email-template="{_esc(spec.key)}" '
        f'data-pesaguard-email-layout="{_esc(spec.composition)}">'
        f'{preview}{greeting}{body}{next_panel}{cta}{submission_signoff}{operations_signoff}{reference}'
        '</div>'
    )


# ---------------------------------------------------------------------------
# Public document renderer
# ---------------------------------------------------------------------------

def render_email_catalog_document(
    *,
    preheader: str,
    template_key: str,
    title: str,
    subject_label: str | None = None,
    category_label: str,
    recipient_name: str,
    fields: Sequence[tuple[str, str]],
    cta_label: str,
    action_url: str,
    event_reference: str | None,
    test_mode: bool,
    footer_links: Sequence[tuple[str, str]] = (),
    onboarding_submission_confirmation: bool = False,
) -> str:
    spec = _design_spec(template_key)

    content = _render_composition(
        spec,
        fields,
        title=title,
        subject_label=subject_label,
        recipient_name=recipient_name,
        cta_label=cta_label,
        action_url=action_url,
        event_reference=event_reference,
        test_mode=test_mode,
        onboarding_submission_confirmation=onboarding_submission_confirmation,
    )

    eyebrow = (
        "Operations notification"
        if spec.footer == "operations"
        else "Account security"
        if spec.footer == "security"
        else category_label
    )

    return render_branded_email(
        title=title,
        preheader=preheader,
        content=content,
        eyebrow=eyebrow,
        footer_links=tuple(footer_links),
    )
