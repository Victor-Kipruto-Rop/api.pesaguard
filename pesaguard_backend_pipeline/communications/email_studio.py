from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any

from .email_catalog import EMAIL_CATALOG, render_catalog_email
from .urls import app_url
from .email_catalog_design import email_visual_design
from .email_catalog_spec import EMAIL_CONTENT_SPECS, SPEC_VERSION
from pesaguard_backend_pipeline.models import UserIdentity


_SUBJECT_VARIABLE = re.compile(r"\{\{([a-z][a-z0-9_]*)\}\}")


_ONBOARDING_SAMPLES = {
    "assisted_onboarding_request_received": {
        "request_id": "AOR-TEST-2026-014", "organization_name": "Example Umoja SACCO",
        "contact_person_s_name": "Grace Wanjiru", "contact_email": "grace@example.invalid",
        "organization_category": "SACCO", "request_description": "Reconcile monthly M-Pesa collections against bank settlements.",
        "requested_assistance": "Application and verification guidance", "current_request_status": "Received",
        "link_to_the_admin_request_details": "https://example.invalid/test-request",
    },
    "assisted_onboarding_confirmation": {
        "requester_s_name": "Grace Wanjiru", "organization_name": "Example Umoja SACCO",
        "request_reference": "AOR-TEST-2026-014", "summary_of_requested_assistance": "Application and verification guidance",
        "confirmation_that_the_request_was_received": "Your request was received and recorded.",
        "explanation_of_the_next_review_step": "The onboarding team will review the request and contact you.",
    },
    "organization_application_submitted": {
        "application_id": "PG-TEST-APP-018", "application_owner": "Grace Wanjiru",
        "organization_profile_summary": "Kenyan SACCO preparing to reconcile member collections.",
        "document_submission_status": "Two sample documents received; verification pending",
        "m_pesa_configuration_status": "Not configured; optional during onboarding",
        "current_application_status": "Submitted", "next_steps": "A reviewer will assess the application.",
        "secure_application_tracking_link": "https://example.invalid/test-status",
    },
    "organization_application_under_review": {
        "application_reference": "PG-TEST-APP-019", "review_status": "Under review",
        "verification_stage": "Evidence review", "next_steps": "We will request any missing information securely.",
    },
    "document_uploaded_confirmation": {
        "application_reference": "PG-TEST-APP-020", "document_category": "Certificate of incorporation",
        "document_display_name": "sample-incorporation-certificate.pdf",
    },
    "document_rejected": {
        "application_id": "PG-TEST-APP-021", "document_category": "Certificate of incorporation",
        "document_filename": "sample-incorporation-certificate.pdf",
        "rejection_reason": "Synthetic preview: the sample image is not legible.",
        "required_correction": "Upload a clear, complete copy of the certificate.",
        "replacement_instructions": "Sign in and replace the document in the application workflow.",
    },
    "additional_information_required": {
        "application_id": "PG-TEST-APP-022", "request_reference": "INFO-TEST-022",
        "reviewer_request_summary": "Please confirm the organization’s primary settlement account contact.",
        "missing_information_checklist": "Primary settlement account contact and role",
        "document_categories_involved": "Authorized signatory evidence",
        "instructions_for_submitting_corrections": "Sign in and provide the requested information securely.",
        "application_tracking_link": "https://example.invalid/test-status",
    },
    "organization_application_approved": {
        "organization_id": "SAMPLE-ORG-023", "application_reference": "PG-TEST-APP-023",
        "approval_confirmation": "Approved in this synthetic email preview only.",
        "approved_organization_status": "Approved; provisioning pending",
        "workspace_provisioning_status": "Queued for provisioning",
        "next_steps": "Wait for the separate workspace-ready notification.",
        "information_about_account_access": "Workspace access begins after activation.",
    },
    "organization_application_rejected": {
        "application_id": "PG-TEST-APP-024", "decision_status": "Sample decision; no real application decision",
        "permitted_rejection_reason": "Synthetic preview reason: required organization evidence was incomplete.",
        "whether_resubmission_is_possible": "Resubmission may be requested after correction.",
        "appeal_support_information": "Contact support for guidance on the documented decision.",
    },
    "organization_provisioning_started": {
        "organization_id": "SAMPLE-ORG-025", "application_reference": "PG-TEST-APP-025",
        "provisioning_status": "In progress", "services_resources_being_configured": "Workspace, owner membership, and tenant defaults",
        "next_steps": "Check application status for persisted progress.",
    },
    "organization_provisioned_successfully": {
        "organization_id": "SAMPLE-ORG-026", "workspace_activation_status": "Active in this synthetic preview only",
        "primary_organization_administrator": "Grace Wanjiru",
        "sign_in_url": "https://example.invalid/test-workspace",
        "initial_setup_instructions": "Review workspace settings after sign-in.",
        "user_member_management_guidance": "Invite only authorized team members.",
        "integration_configuration_status": "M-Pesa not configured; optional",
        "documentation_link": "https://example.invalid/test-documentation",
    },
    "organization_provisioning_failed": {
        "organization_id": "SAMPLE-ORG-027", "application_id": "PG-TEST-APP-027",
        "failed_provisioning_stage": "Workspace validation (sample)",
        "safe_error_category": "Synthetic preview: activation prerequisites need review.",
        "retry_status": "A new retry cycle can be queued after the prerequisite is corrected.",
        "correlation_id": "TEST-CORRELATION-027",
        "relevant_admin_diagnostic_link": "https://example.invalid/test-diagnostics",
        "assigned_operational_owner": "PesaGuard operations (sample)",
    },
    "organization_status_changed": {
        "organization_id": "SAMPLE-ORG-028", "previous_status": "Active",
        "new_status": "Suspended for this synthetic preview only",
        "permitted_reason": "Sample status change; no real organization was changed.",
        "impact_on_workspace_access_or_operations": "Access may be limited while an authorized review is completed.",
    },
}


def _sample_value(field_key: str, label: str, *, action_path: str, template_key: str) -> str:
    sample = _ONBOARDING_SAMPLES.get(template_key, {})
    if field_key in sample:
        return sample[field_key]
    normalized = field_key.lower()
    if "timestamp" in normalized or normalized.endswith("_time"):
        return "2026-12-03T12:00:00+03:00"
    if "amount" in normalized or "total" in normalized or "fee" in normalized:
        return "KES 1,250.00 (synthetic)"
    if "currency" in normalized:
        return "KES"
    if "count" in normalized or "number" in normalized or "duration" in normalized:
        return "12 (synthetic)"
    if "status" in normalized:
        return "Completed"
    if "reference" in normalized or normalized.endswith("_id"):
        return f"PREVIEW-{field_key.upper()[:24]}"
    if "url" in normalized or "link" in normalized:
        return app_url(action_path, query={"preview": "1"})
    if "date" in normalized:
        return "3 December 2026"
    if "name" in normalized or "organization" in normalized or "company" in normalized:
        return "Example Umoja SACCO (preview)"
    if "email" in normalized:
        return "owner@example.invalid"
    if "phone" in normalized:
        return "+254700000000"
    if "reason" in normalized or "issue" in normalized or "failure" in normalized:
        return f"Synthetic preview: {label.rstrip('.').lower()} requires review."
    if "severity" in normalized or "priority" in normalized:
        return "Medium (preview)"
    return f"Synthetic preview value for {label.rstrip('.').lower()}."


def email_studio_catalog() -> dict[str, Any]:
    templates = []
    for key, template in EMAIL_CATALOG.items():
        spec = EMAIL_CONTENT_SPECS[key]
        design = email_visual_design(key)
        templates.append(
            {
                "key": key,
                "title": template.title,
                "category": template.category,
                "design": design.as_dict(),
                "audience": template.audience,
                "schedule": template.schedule,
                "action_path": template.action_path,
                "secure_existing_flow": template.secure_existing_flow,
                "requires_opt_in": template.requires_opt_in,
                "feature_gate": template.feature_gate,
                "can_preview": not template.secure_existing_flow,
                "can_test_send": (not template.secure_existing_flow and template.feature_gate is None),
                "subject": spec.subject,
                "cta": spec.cta,
                "required_fields": [{"key": field_key, "label": label} for field_key, label in spec.required_fields],
                "optional_fields": [{"key": field_key, "label": label} for field_key, label in spec.optional_fields],
                "security_requirements": list(spec.security_requirements),
                "important_notes": list(spec.important_notes),
            }
        )
    return {"version": SPEC_VERSION, "templates": templates}


def email_studio_recipient_verified(session, *, tenant_id: str, user_id: str) -> bool:
    identity = (
        session.query(UserIdentity)
        .filter_by(
            tenant_id=tenant_id,
            user_id=user_id,
        )
        .one_or_none()
    )
    return bool(
        identity is not None
        and identity.email_verified is True
        and isinstance(identity.email, str)
        and identity.email.strip()
        and identity.status not in {"DELETED", "DEACTIVATED", "SUSPENDED", "LOCKED"}
    )


def email_studio_sample_content(key: str) -> tuple[dict[str, str], dict[str, object]]:
    template = EMAIL_CATALOG.get(key)
    if template is None:
        raise ValueError("Unknown PesaGuard email catalog template.")
    if template.secure_existing_flow:
        raise ValueError("This email requires its existing secret-safe authentication or invitation flow.")
    spec = EMAIL_CONTENT_SPECS[key]
    details = {
        field_key: _sample_value(field_key, label, action_path=template.action_path, template_key=key)
        for field_key, label in (*spec.required_fields, *spec.optional_fields)
    }
    subject_variables = {
        variable: _sample_value(
            variable, variable.replace("_", " "),
            action_path=template.action_path, template_key=key,
        )
        for variable in set(_SUBJECT_VARIABLE.findall(spec.subject))
        if variable
        not in {
            "company_name",
            "current_year",
            "dashboard_url",
            "event_id",
            "help_center_url",
            "recipient_email",
            "recipient_name",
            "support_url",
        }
    }
    subject_variables["event_timestamp"] = datetime.now(UTC)
    subject_variables["event_timezone"] = "Africa/Nairobi"
    return details, subject_variables


def render_email_studio_preview(
    key: str,
    *,
    recipient_name: str = "PesaGuard user",
    recipient_email: str = "preview@example.invalid",
) -> dict[str, str]:
    template = EMAIL_CATALOG.get(key)
    if template is None:
        raise ValueError("Unknown PesaGuard email catalog template.")
    if template.secure_existing_flow:
        raise ValueError("This email requires its existing secret-safe authentication or invitation flow.")

    details, subject_variables = email_studio_sample_content(key)
    rendered = render_catalog_email(
        key,
        event_reference="email-studio-preview",
        details=details,
        template_variables=subject_variables,
        recipient_name=recipient_name,
        recipient_email=recipient_email,
        test_mode=True,
    )
    return {
        "subject": rendered.subject,
        "text": rendered.text,
        "html": rendered.html,
        "sender_event": rendered.sender_event,
    }


def email_studio_test_event_id(tenant_id: str, user_id: str, idempotency_key: str) -> str:
    import hashlib

    digest = hashlib.sha256(
        f"{tenant_id.strip()}:{user_id.strip()}:{idempotency_key.strip()}".encode("utf-8")
    ).hexdigest()[:32]
    return f"email-studio-test-{digest}"
