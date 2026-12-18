import html
import re
from types import SimpleNamespace
from datetime import UTC, datetime

import pytest

import communications.mailer as mailer


_TOKEN = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"
_INJECTION = '<img src=x onerror="alert(1)">'


@pytest.fixture(autouse=True)
def _production_email_urls(monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")


def _catalog_render_inputs(key):
    from communications.email_catalog_spec import EMAIL_CONTENT_SPECS

    spec = EMAIL_CONTENT_SPECS[key]
    details = {
        field_key: (
            datetime(2026, 12, 3, 12, tzinfo=UTC)
            if field_key == "timestamp" or field_key.endswith("_timestamp")
            else f"Example {field_key.replace('_', ' ')}"
        )
        for field_key, _label in spec.required_fields
    }
    variable_names = set(re.findall(r"\{\{([a-z][a-z0-9_]*)\}\}", spec.subject))
    variables = {
        name: (
            "Example Organization"
            if name == "organization_name"
            else "2026-12-03"
            if name in {"date", "maintenance_date"}
            else "2026-12-01 to 2026-12-03"
            if name == "week_range"
            else f"example-{name}"
        )
        for name in variable_names
    }
    variables["event_timestamp"] = datetime(2026, 12, 3, 12, tzinfo=UTC)
    variables["event_timezone"] = "UTC"
    return details, variables


def _payloads():
    return [
        {
            "template": "verification_code",
            "to": "person@example.com",
            "code": "001234",
            "expires_in_minutes": 5,
            "user_id": "user-1",
            "otp_window_id": "otp-1",
        },
        {
            "template": "welcome",
            "to": "person@example.com",
            "user_id": "user-1",
            "display_name": _INJECTION,
            "dashboard_url": "https://app.pesaguard.co.ke/onboarding",
        },
        {
            "template": "password_reset",
            "method": "link",
            "to": "person@example.com",
            "reset_url": f"https://app.pesaguard.co.ke/reset-password?token={_TOKEN}",
            "user_id": "user-1",
            "reset_id": "reset-1",
            "expires_in_minutes": 15,
        },
        {
            "template": "password_reset",
            "method": "code",
            "to": "person@example.com",
            "code": "987654",
            "user_id": "user-1",
            "otp_window_id": "otp-2",
            "expires_in_minutes": 5,
        },
        {"template": "password_changed", "to": "person@example.com", "user_id": "user-1", "event_id": "event-1"},
        {
            "template": "security_alert",
            "to": "person@example.com",
            "user_id": "user-1",
            "event_id": "event-2",
            "alert_type": "new_sign_in",
        },
        {
            "template": "onboarding_saved_reminder",
            "to": "person@example.com",
            "user_id": "user-1",
            "event_id": "event-3",
            "workspace_name": _INJECTION,
            "dashboard_url": "https://app.pesaguard.co.ke/onboarding",
        },
        {
            "template": "verification_status",
            "to": "person@example.com",
            "organization_id": "org-1",
            "event_id": "event-4",
            "organization_name": _INJECTION,
            "status": "NEEDS_ATTENTION",
            "dashboard_url": "https://app.pesaguard.co.ke/onboarding",
        },
        {
            "template": "workspace_activated",
            "to": "person@example.com",
            "user_id": "user-1",
            "event_id": "event-5",
            "workspace_name": _INJECTION,
            "dashboard_url": "https://app.pesaguard.co.ke/dashboard",
        },
        {
            "template": "team_invite",
            "to": "person@example.com",
            "invitation_id": "invite-1",
            "organization_id": "org-1",
            "workspace_name": _INJECTION,
            "invited_by": "Workspace admin",
            "role": "finance",
            "invite_url": f"https://app.pesaguard.co.ke/accept-invite?token={_TOKEN}",
            "expires_in_days": 7,
        },
        {
            "template": "access_updated",
            "to": "person@example.com",
            "organization_id": "org-1",
            "event_id": "event-6",
            "user_id": "user-2",
            "workspace_name": _INJECTION,
            "change": "role_changed",
            "previous_role": "finance",
            "new_role": "analyst",
        },
        {
            "template": "mpesa_source_alert",
            "to": "person@example.com",
            "tenant_id": "tenant-1",
            "event_id": "event-7",
            "workspace_name": _INJECTION,
            "source_type": "Paybill",
            "issue": "credentials",
            "dashboard_url": "https://app.pesaguard.co.ke/dashboard",
        },
        {
            "template": "reconciliation_digest",
            "to": "person@example.com",
            "tenant_id": "tenant-1",
            "event_id": "event-8",
            "workspace_name": _INJECTION,
            "period_label": "2026-07-12",
            "matched_count": 8,
            "unmatched_count": 2,
            "exception_count": 1,
            "dashboard_url": "https://app.pesaguard.co.ke/dashboard",
        },
    ]


@pytest.mark.parametrize("payload", _payloads())
def test_catalog_templates_render_light_html_plain_text_and_support_reply_to(monkeypatch, payload):
    sent = []
    monkeypatch.setenv("RESEND_API_KEY", "catalog-test-key")
    monkeypatch.delenv("PESAGUARD_EMAIL_DIAGNOSTIC_PROVIDER", raising=False)
    monkeypatch.setattr(
        mailer,
        "build_resend_email_provider",
        lambda **_kwargs: SimpleNamespace(
            send=lambda request: sent.append(request) or SimpleNamespace(provider_message_id="catalog-message"),
        ),
    )
    monkeypatch.setattr(
        mailer,
        "build_smtp_email_provider",
        lambda: pytest.fail("SMTP must not be used after primary provider acceptance."),
    )

    result = mailer.dispatch_email_template(payload)

    assert result.ok is True
    request = sent[0]
    markup = request.variables["html"]
    text = request.message
    assert request.variables["reply_to"] == "support@pesaguard.co.ke"
    assert "<!doctype html>" in markup
    assert 'data-pesaguard-email-shell="1"' in markup
    assert 'src="https://app.pesaguard.co.ke/pesaguard-brand-mark-email.png"' in markup
    assert ">P</td>" not in markup
    assert "M-Pesa Reconciliation and Data Intelligence Infrastructure" in markup
    assert "PesaGuard" in markup
    assert any(
        phrase in markup
        for phrase in (
            "automated PesaGuard notification",
            "security message",
            "Operations notification",
            "Contact support",
        )
    )
    assert "https://www.pesaguard.co.ke/support" in markup
    assert "https://www.pesaguard.co.ke" in markup
    assert "support@pesaguard.co.ke" in markup
    assert "support@pesaguard.co.ke" in text
    assert re.search(r"© \d{4} PesaGuard\. All rights reserved\.", text)
    assert "PesaGuard" in text
    assert "\u2014" not in text + markup
    assert "background-color:#12372b" not in markup.lower()
    assert "#0b0f14" not in markup.lower()
    assert "#121212" not in markup.lower()
    for banned in ("TextBee", "SMS", "CORS", "stack trace", "api.pesaguard.co.ke"):
        assert banned.lower() not in markup.lower()
        assert banned.lower() not in text.lower()
    if _INJECTION in str(payload.values()):
        assert _INJECTION not in markup
        assert "&lt;img src=x onerror=&quot;alert(1)&quot;&gt;" in markup


def test_verification_template_contains_code_and_five_minute_security_copy(monkeypatch):
    requests = []
    monkeypatch.setenv("RESEND_API_KEY", "catalog-test-key")
    monkeypatch.delenv("PESAGUARD_EMAIL_DIAGNOSTIC_PROVIDER", raising=False)
    monkeypatch.setattr(
        mailer,
        "build_resend_email_provider",
        lambda **_kwargs: SimpleNamespace(
            send=lambda request: (
                requests.append(request) or SimpleNamespace(provider_message_id="verification-message")
            ),
        ),
    )

    result = mailer.dispatch_email_template(_payloads()[0])

    assert result.ok is True
    markup = requests[0].variables["html"]
    text = requests[0].message
    assert "001234" in markup and "001234" in text
    assert "expires in 5 minutes" in markup and "expires in 5 minutes" in text
    assert "If you did not request this code" in markup
    assert "If you did not request this code" in text
    assert "never share your verification code" in markup
    assert "never share your verification code" in text


def test_registry_rejects_missing_or_unexpected_fields_without_sending():
    with pytest.raises(ValueError, match="missing required fields"):
        mailer.dispatch_email_template({"template": "verification_code", "to": "person@example.com"})  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="unsupported fields"):
        mailer.dispatch_email_template(
            {
                "template": "password_changed",
                "to": "person@example.com",
                "user_id": "user-1",
                "event_id": "event-1",
                "password": "do-not-accept",
            }
        )  # type: ignore[arg-type]


def test_sensitive_provider_errors_are_redacted_from_logs(monkeypatch, caplog):
    monkeypatch.setenv("RESEND_API_KEY", "catalog-test-key")
    monkeypatch.setenv("PESAGUARD_EMAIL_DIAGNOSTIC_PROVIDER", "resend")
    monkeypatch.setattr(
        mailer,
        "build_resend_email_provider",
        lambda **_kwargs: SimpleNamespace(
            send=lambda _request: (_ for _ in ()).throw(
                RuntimeError("OTP 654321 token=secret-token password=secret-password")
            ),
        ),
    )

    result = mailer.dispatch_email_template(_payloads()[0])

    assert result.ok is False
    assert "654321" not in caplog.text
    assert "secret-token" not in caplog.text
    assert "secret-password" not in caplog.text


def test_resend_failure_uses_smtp_once_with_same_request_and_reply_to(monkeypatch):
    calls = []
    monkeypatch.setenv("RESEND_API_KEY", "catalog-test-key")
    monkeypatch.delenv("PESAGUARD_EMAIL_DIAGNOSTIC_PROVIDER", raising=False)
    monkeypatch.setattr(
        mailer,
        "build_resend_email_provider",
        lambda **_kwargs: SimpleNamespace(
            send=lambda request: (
                calls.append(("resend", request)) or (_ for _ in ()).throw(RuntimeError("Resend unavailable"))
            ),
        ),
    )
    monkeypatch.setattr(
        mailer,
        "build_smtp_email_provider",
        lambda: SimpleNamespace(
            send=lambda request: calls.append(("smtp", request)) or SimpleNamespace(provider_message_id="smtp-message"),
        ),
    )

    result = mailer.dispatch_email_template(_payloads()[0])

    assert result.ok is True
    assert result.provider == "smtp"
    assert result.fallback_used is True
    assert [provider for provider, _request in calls] == ["resend", "smtp"]
    assert calls[0][1] is calls[1][1]
    assert calls[0][1].variables["reply_to"] == "support@pesaguard.co.ke"


def test_notification_catalog_uses_per_template_design_for_all_events():
    from communications.email_catalog import EMAIL_CATALOG, render_catalog_email
    from communications.email_catalog_spec import EMAIL_CONTENT_SPECS
    from communications.email_catalog_design import email_design_spec, validate_email_design_catalog
    from communications.urls import is_trusted_email_url

    assert len(EMAIL_CATALOG) == 94
    mappings = validate_email_design_catalog()
    assert set(mappings) == set(EMAIL_CATALOG)
    for key, definition in EMAIL_CATALOG.items():
        spec = EMAIL_CONTENT_SPECS[key]
        design = email_design_spec(key)
        assert spec.key == key
        assert spec.number > 0
        assert spec.subject
        assert spec.cta
        assert spec.required_fields
        if definition.secure_existing_flow:
            with pytest.raises(ValueError, match="existing secret-safe"):
                render_catalog_email(key)
            continue
        details, variables = _catalog_render_inputs(key)
        if key == "organization_application_submitted":
            details["m_pesa_configuration_status"] = "Skipped"
        rendered = render_catalog_email(
            key,
            event_reference="evt_email_test_1",
            details=details,
            template_variables=variables,
            recipient_name="Alex Test",
            recipient_email="alex@example.test",
        )
        assert rendered.subject == re.sub(
            r"\{\{([a-z][a-z0-9_]*)\}\}",
            lambda match: variables[match.group(1)],
            spec.subject,
        )
        assert "<!doctype html>" in rendered.html
        assert f'data-pesaguard-email-design="{design.design_code}"' in rendered.html
        assert f'data-pesaguard-email-template="{key}"' in rendered.html
        assert f'data-pesaguard-email-layout="{design.composition}"' in rendered.html
        assert rendered.html.count('data-pesaguard-email-shell="1"') == 1
        assert rendered.html.count('mso-hide:all') == 1
        destinations = re.findall(r'href="([^"]*)"', rendered.html)
        assert destinations
        for destination in destinations:
            if destination.startswith(("http://", "https://")):
                assert is_trusted_email_url(destination)
                assert "localhost" not in destination
                assert "127.0.0.1" not in destination
            else:
                assert destination.startswith("mailto:")
        assert rendered.html.count('data-pesaguard-email-cta="1"') == 1
        assert '\u2014' not in rendered.subject + rendered.text + rendered.html
        assert spec.cta in rendered.text
        expected_greeting = (
            "Hello Super Admin"
            if key == "new_organization_submission"
            else "Hello Alex Test"
        )
        assert expected_greeting in rendered.text
        expected_action_heading = (
            "Required action"
            if key == "new_organization_submission"
            else "Next step"
        )
        assert expected_action_heading in rendered.text
        assert "evt_email_test_1" in rendered.text
        assert "Event details" not in rendered.html
        assert not re.search(r"<[a-z][^>]*>", rendered.text, re.IGNORECASE)
        if key == "organization_application_submitted":
            assert "<strong>M-Pesa integration:</strong> Not configured." in rendered.html
            assert "M-Pesa integration: Not configured." in rendered.text
        private_fields = {
            "account_email",
            "account_email_address",
            "account_owner_s_name",
            "event_id",
            "recipient_s_name",
            "requester_name",
            "requester_s_name",
        }
        if key in {"new_assisted_onboarding_request", "support_request_assigned"}:
            private_fields.remove("requester_name")
        for field_key in private_fields & details.keys():
            assert details[field_key] not in rendered.text
        for _field_key, label in spec.required_fields:
            assert html.escape(label) in rendered.html
            assert label in rendered.text
        for note in spec.important_notes:
            if key == "high_priority_risk_alert":
                assert note in rendered.html
                assert note in rendered.text
            else:
                assert note not in rendered.html
                assert note not in rendered.text


def test_catalog_action_uses_local_application_origin_in_development(monkeypatch):
    from communications.email_catalog import render_catalog_email

    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "development")
    details, variables = _catalog_render_inputs("password_changed")
    rendered = render_catalog_email(
        "password_changed",
        event_reference="evt_local_action_test",
        details=details,
        template_variables=variables,
        recipient_name="Local Test",
        recipient_email="local@example.test",
    )

    assert 'href="http://127.0.0.1:5173/dashboard"' in rendered.html
    assert "https://app.pesaguard.co.ke" not in rendered.html


def test_completed_onboarding_email_uses_application_portal_receipt_copy():
    from communications.email_catalog import render_catalog_email

    reference = "PG-APP-2026-ABCDEF1234"
    rendered = render_catalog_email(
        "organization_application_submitted",
        event_reference=reference,
        action_url="https://app.pesaguard.co.ke/applications/submitted",
        onboarding_submission_confirmation=True,
        details={
            "organization_name": "Example Umoja SACCO",
            "application_id": reference,
            "submission_date": "January 15, 2026",
            "current_application_status": "Submission received",
        },
        recipient_name="Amina",
        recipient_email="amina@example.test",
    )

    assert "Hello Amina," in rendered.text
    assert "Your organization’s onboarding has been successfully completed" in rendered.text
    assert "Application Details" in rendered.text
    assert "Organization: Example Umoja SACCO" in rendered.text
    assert f"Reference: {reference}" in rendered.text
    assert "Submission Date: January 15, 2026" in rendered.text
    assert "Status: Submission received" in rendered.text
    assert "Pending Review" not in rendered.text
    assert "Pending Review" not in rendered.html
    assert "see the latest decision" in rendered.text
    assert "You can track your application progress through your PesaGuard Application Portal." in rendered.text
    assert "https://app.pesaguard.co.ke/applications/submitted" in rendered.text
    assert "PesaGuard Team" in rendered.text
    assert "https://www.pesaguard.co.ke/" in rendered.text
    assert 'href="mailto:support@pesaguard.co.ke"' in rendered.html
    assert 'href="https://www.pesaguard.co.ke/"' in rendered.html
    assert "Next step" not in rendered.text


def test_public_access_receipt_has_one_tracking_cta_and_no_application_summary(monkeypatch):
    from communications.email_catalog import render_catalog_email

    monkeypatch.delenv("NEXT_PUBLIC_SITE_URL", raising=False)
    monkeypatch.delenv("PESAGUARD_PUBLIC_SITE_URL", raising=False)
    reference = "PG-ASSIST-2026-ABCDEF1234"
    tracking_url = (
        "https://www.pesaguard.co.ke/assisted-onboarding/track"
        f"?reference={reference}#token={'a' * 64}"
    )
    details, variables = _catalog_render_inputs("organization_application_submitted")
    details.update(
        request_type="Access application",
        request_reference=reference,
        requested_role="Owner",
        access_request_reason="Private application details",
        m_pesa_configuration_status="Not configured",
    )
    rendered = render_catalog_email(
        "organization_application_submitted",
        event_reference="evt_public_receipt",
        action_url=tracking_url,
        details=details,
        template_variables=variables,
        recipient_name="Amina Test",
        recipient_email="amina@example.test",
    )

    assert rendered.subject == "We received your PesaGuard access request"
    assert "Access request received" in rendered.html
    assert rendered.html.count('data-pesaguard-email-cta="1"') == 1
    assert rendered.html.count(f'href="{tracking_url}"') == 1
    assert ">Track application</a>" in rendered.html
    assert f"Track application: {tracking_url}" in rendered.text
    for content in (rendered.text, rendered.html):
        assert content.count("Hi Amina,") == 1
        assert content.count(f"Request reference: {reference}") == 1
        assert "email you if we need more information or once" in content
        assert "Requested role" not in content
        assert "Private application details" not in content
        assert "M-Pesa integration" not in content
        assert "evt_public_receipt" not in content


@pytest.mark.parametrize(
    "key",
    ("assisted_onboarding_confirmation", "organization_application_submitted"),
)
def test_assisted_tracking_action_urls_are_validated_and_rendered(key, monkeypatch):
    from communications.email_catalog import render_catalog_email

    monkeypatch.delenv("NEXT_PUBLIC_SITE_URL", raising=False)
    monkeypatch.delenv("PESAGUARD_PUBLIC_SITE_URL", raising=False)
    details, variables = _catalog_render_inputs(key)
    reference = "PG-ASSIST-2026-ABCDEF1234"
    token = "a" * 64
    tracking_url = (
        "https://www.pesaguard.co.ke/assisted-onboarding/track"
        f"?reference={reference}#token={token}"
    )
    rendered = render_catalog_email(
        key,
        event_reference="evt_assisted_tracking_test",
        action_url=tracking_url,
        details=details,
        template_variables=variables,
        recipient_name="Alex Test",
        recipient_email="alex@example.test",
    )

    assert f'href="{tracking_url}"' in rendered.html
    assert tracking_url in rendered.text

    with pytest.raises(ValueError, match="trusted PesaGuard HTTPS URL"):
        render_catalog_email(
            key,
            event_reference="evt_assisted_tracking_test",
            action_url=tracking_url.replace(
                "https://www.pesaguard.co.ke",
                "https://attacker.example",
            ),
            details=details,
            template_variables=variables,
            recipient_name="Alex Test",
            recipient_email="alex@example.test",
        )
    with pytest.raises(ValueError, match="trusted PesaGuard HTTPS URL"):
        render_catalog_email(
            key,
            event_reference="evt_assisted_tracking_test",
            action_url=tracking_url.replace(token, "not-a-token"),
            details=details,
            template_variables=variables,
            recipient_name="Alex Test",
            recipient_email="alex@example.test",
        )


def test_onboarding_layouts_are_explicit_and_supported():
    from communications.email_catalog_design import (
        ONBOARDING_TEMPLATE_KEYS,
        _ONBOARDING_COMPOSITIONS,
        _RENDERED_COMPOSITIONS,
        validate_email_design_catalog,
    )

    assert set(_ONBOARDING_COMPOSITIONS) == set(ONBOARDING_TEMPLATE_KEYS)
    assert set(_ONBOARDING_COMPOSITIONS.values()) <= _RENDERED_COMPOSITIONS
    assert _ONBOARDING_COMPOSITIONS["additional_information_required"] == "applicant_action"
    assert _ONBOARDING_COMPOSITIONS["organization_application_approved"] == "approval_milestone"
    assert _ONBOARDING_COMPOSITIONS["organization_application_rejected"] == "decision_notice"
    assert _ONBOARDING_COMPOSITIONS["organization_status_changed"] == "lifecycle_update"
    assert len(validate_email_design_catalog()) == 94


def test_application_withdrawal_email_confirms_cancellation_and_links_to_restart():
    from communications.email_catalog import render_catalog_email

    rendered = render_catalog_email(
        "organization_application_withdrawn",
        event_reference="submission-withdrawal-test",
        action_url="https://app.pesaguard.co.ke/onboarding",
        template_variables={"event_timestamp": "2026-12-09T10:00:00Z"},
        details={
            "organization_name": "Example Organization",
            "application_reference": "PG-20261209-ORIGINAL",
            "withdrawal_timestamp": "2026-12-09T10:00:00Z",
            "new_application_reference": "PG-20261209-RESTART",
        },
        recipient_name="Alex Test",
        recipient_email="alex@example.test",
    )

    assert rendered.subject == "Your PesaGuard application was canceled"
    assert "canceled at your request" in rendered.text
    assert "PG-20261209-ORIGINAL" in rendered.text
    assert "PG-20261209-RESTART" in rendered.text
    assert 'href="https://app.pesaguard.co.ke/onboarding"' in rendered.html
    assert "review has stopped" in rendered.text.lower()
    assert "user account remains active" in rendered.text.lower()


def test_application_withdrawal_admin_notice_uses_the_environment_aware_admin_route():
    from communications.email_catalog import catalog_admin_action_url, render_catalog_email

    reference = "PG-20261205-ABCD1234EF56"
    action_url = catalog_admin_action_url(
        "application_withdrawal_admin_notice",
        reference=reference,
    )
    rendered = render_catalog_email(
        "application_withdrawal_admin_notice",
        event_reference="admin-withdrawal-test",
        action_url=action_url,
        template_variables={
            "organization_name": "Example Organization",
            "event_timestamp": datetime(2026, 12, 5, 12, tzinfo=UTC),
        },
        details={
            "organization_name": "Example Organization",
            "application_reference": reference,
            "previous_status": "UNDER_REVIEW",
            "withdrawal_timestamp": datetime(2026, 12, 5, 12, tzinfo=UTC),
            "reason": "No longer required.",
        },
        recipient_name="Super Admin",
        recipient_email="admin@example.test",
    )

    assert rendered.subject == "Application withdrawn: Example Organization"
    assert f"https://admin.pesaguard.co.ke/onboarding?reference={reference}" in rendered.text
    assert "UNDER_REVIEW" in rendered.text
    assert "No longer required." in rendered.text


def test_field_group_matching_uses_whole_words_and_preserves_fields():
    from communications.email_catalog_design import EmailDesignSpec, _field_groups

    spec = EmailDesignSpec(
        key="test", composition="operations_incident", label="Test", accent="#0B2E24",
        wash="#F2F7F4", groups=(("Incident", ("case", "status")),),
        footer="operations", lead="Lead", next_step="Next",
    )
    fields = [("Case reference", "A-1"), ("Status", "Open"), ("Showcase name", "Example")]
    groups = _field_groups(spec, fields)
    flattened = [entry for _heading, entries in groups for entry in entries]

    assert flattened == fields
    assert len(flattened) == len(set(flattened))
    assert [heading for heading, _entries in groups] == [
        "Incident",
        "Additional information",
    ]


def test_catalog_renderer_escapes_dynamic_fields_and_rejects_untrusted_urls():
    from communications.email_catalog import render_catalog_email

    details, variables = _catalog_render_inputs("report_generation_completed")
    details["report_title"] = _INJECTION
    rendered = render_catalog_email(
        "report_generation_completed",
        event_reference="report:2026-12-03",
        details=details,
        template_variables=variables,
        recipient_name="Alex Test",
        recipient_email="alex@example.test",
    )
    assert _INJECTION not in rendered.html
    assert "&lt;img src=x onerror=&quot;alert(1)&quot;&gt;" in rendered.html
    assert "https://app.pesaguard.co.ke/dashboard" in rendered.html
    assert "report:2026-12-03" in rendered.text

    with pytest.raises(ValueError, match="opaque reference"):
        render_catalog_email(
            "report_generation_completed",
            event_reference='<img src=x onerror="alert(1)">',
            details=details,
            template_variables=variables,
            recipient_name="Alex Test",
            recipient_email="alex@example.test",
        )
    with pytest.raises(ValueError, match="trusted PesaGuard HTTPS URL"):
        render_catalog_email(
            "report_generation_completed",
            event_reference="report:2026-12-03",
            action_url="https://attacker.example/reset",
            details=details,
            template_variables=variables,
            recipient_name="Alex Test",
            recipient_email="alex@example.test",
        )
    with pytest.raises(ValueError, match="Missing required email details"):
        render_catalog_email(
            "report_generation_completed",
            event_reference="report:2026-12-03",
            details={},
            template_variables={
                key: value
                for key, value in variables.items()
                if key != "event_timestamp"
            },
            recipient_name="Alex Test",
            recipient_email="alex@example.test",
        )
    with pytest.raises(ValueError, match="plain text"):
        render_catalog_email(
            "report_generation_completed",
            event_reference="report:2026-12-03",
            details={**details, "report_id": 1.25},
            template_variables=variables,
            recipient_name="Alex Test",
            recipient_email="alex@example.test",
        )


def test_public_status_catalog_links_are_clickable_and_host_restricted():
    from communications.email_catalog import render_catalog_email

    details, variables = _catalog_render_inputs("service_incident_opened")
    links = (
        ("Manage notification preferences", "https://status.pesaguard.co.ke/#manage=abc.def"),
        ("Unsubscribe", "https://status.pesaguard.co.ke/#unsubscribe=abc.def"),
    )
    rendered = render_catalog_email(
        "service_incident_opened",
        event_reference="incident:abc",
        action_url="https://status.pesaguard.co.ke/incidents.html",
        details=details,
        template_variables=variables,
        recipient_name="Status subscriber",
        recipient_email="status@example.com",
        footer_links=links,
    )
    assert "href=\"https://status.pesaguard.co.ke/#manage=abc.def\"" in rendered.html
    assert "href=\"https://status.pesaguard.co.ke/#unsubscribe=abc.def\"" in rendered.html
    assert "Manage notification preferences: https://status.pesaguard.co.ke/#manage=abc.def" in rendered.text

    with pytest.raises(ValueError, match="trusted status origin"):
        render_catalog_email(
            "service_incident_opened",
            event_reference="incident:abc",
            action_url="https://status.pesaguard.co.ke/incidents.html",
            details=details,
            template_variables=variables,
            recipient_name="Status subscriber",
            recipient_email="status@example.com",
            footer_links=(
                ("Manage notification preferences", "https://attacker.example/#manage=abc"),
                ("Unsubscribe", "https://status.pesaguard.co.ke/#unsubscribe=abc.def"),
            ),
        )


def test_centralized_email_provider_forwards_catalog_unsubscribe_headers():
    from communications.core.enums import CommunicationChannel
    from communications.core.interfaces import NotificationRequest
    from communications.providers.email import CentralizedTransactionalEmailProvider

    captured = {}
    headers = {
        "List-Unsubscribe": "<https://api.pesaguard.co.ke/public/status/subscriptions/unsubscribe?token=abc.def>",
        "List-Unsubscribe-Post": "List-Unsubscribe=One-Click",
    }

    def send_email(**kwargs):
        captured.update(kwargs)
        return SimpleNamespace(
            ok=True,
            message_id="provider-message-1",
            provider="resend",
            fallback_used=False,
            retryable=False,
            error_code=None,
        )

    request = NotificationRequest(
        tenant_id="public-status",
        recipient="status@example.com",
        message="Status update",
        channel=CommunicationChannel.EMAIL,
        idempotency_key="public-status:test",
        template_id="email.catalog.service_incident_opened",
        variables={
            "purpose": "SYSTEM_ALERT",
            "subject": "Status update",
            "text": "Status update",
            "html": "<p>Status update</p>",
            "headers": headers,
        },
    )
    result = CentralizedTransactionalEmailProvider(send_email=send_email).send(request)

    assert result.status == "accepted"
    assert captured["headers"] == headers


def test_email_studio_catalog_and_safe_previews_cover_supported_templates():
    from communications.email_studio import email_studio_catalog, render_email_studio_preview

    catalog = email_studio_catalog()
    assert len(catalog["templates"]) == 94
    by_key = {template["key"]: template for template in catalog["templates"]}
    design_codes = {template["design"]["code"] for template in catalog["templates"]}
    design_compositions = {
        (template["design"]["layout"], template["design"]["motif"]) for template in catalog["templates"]
    }
    assert len(design_codes) == len(catalog["templates"])
    assert all(layout and motif == "none" for layout, motif in design_compositions)
    assert len(design_compositions) < len(catalog["templates"])
    assert sum(template["can_preview"] for template in catalog["templates"]) == 88
    assert sum(template["can_test_send"] for template in catalog["templates"]) == 80
    assert by_key["email_verification"]["can_preview"] is False
    assert by_key["email_verification"]["can_test_send"] is False
    assert by_key["invoice_issued"]["can_preview"] is True
    assert by_key["invoice_issued"]["can_test_send"] is False

    for template in catalog["templates"]:
        if not template["can_preview"]:
            continue
        preview = render_email_studio_preview(template["key"])
        assert preview["subject"]
        assert "<!doctype html>" in preview["html"]
        expected_greeting = (
            "Hello Super Admin,"
            if template["key"] == "new_organization_submission"
            else "Hello PesaGuard user,"
        )
        assert expected_greeting in preview["text"]
        assert "PREVIEW EMAIL" in preview["text"]
        assert "Design preview" in preview["html"]
        assert "<script" not in preview["html"].lower()


def test_all_catalog_templates_validate_and_render_one_canonical_shell():
    from communications.email_catalog import EMAIL_CATALOG
    from communications.email_catalog_design import (
        email_visual_design,
        validate_email_design_catalog,
    )
    from communications.email_catalog_spec import EMAIL_CONTENT_SPECS

    mappings = validate_email_design_catalog()

    assert len(EMAIL_CATALOG) == len(EMAIL_CONTENT_SPECS) == 94
    assert set(mappings) == set(EMAIL_CATALOG)
    for key in EMAIL_CATALOG:
        visual = email_visual_design(key)
        assert visual.palette_id in {"forest", "risk", "amber"}
        assert mappings[key]

    from communications.email_catalog import render_catalog_email

    key = "password_changed"
    details, variables = _catalog_render_inputs(key)
    rendered = render_catalog_email(
        key,
        event_reference="evt_email_catalog_1",
        details=details,
        template_variables=variables,
        recipient_name="Alex <script>Test</script>",
        recipient_email="alex@example.test",
        test_mode=True,
    )
    assert rendered.html.count('data-pesaguard-email-shell="1"') == 1
    assert "<script>" not in rendered.html
    assert "&lt;script&gt;" in rendered.html
    assert "PesaGuard" in rendered.text
    assert "PREVIEW EMAIL" in rendered.text


def test_email_studio_preview_rejects_secure_flow_and_unknown_templates():
    from communications.email_studio import render_email_studio_preview

    with pytest.raises(ValueError, match="secret-safe"):
        render_email_studio_preview("password_reset")
    with pytest.raises(ValueError, match="Unknown"):
        render_email_studio_preview("not-a-template")


def test_catalog_test_sends_have_visible_test_markers():
    from communications.email_catalog import render_catalog_email

    details, variables = _catalog_render_inputs("password_changed")

    rendered = render_catalog_email(
        "password_changed",
        event_reference="email-studio-test-1",
        details=details,
        template_variables=variables,
        recipient_name="Alex Test",
        recipient_email="alex@example.test",
        test_mode=True,
    )
    assert rendered.subject.startswith("[TEST] ")
    assert "PREVIEW EMAIL: SYNTHETIC DATA" in rendered.text
    assert "<strong>Design preview.</strong>" in rendered.html
