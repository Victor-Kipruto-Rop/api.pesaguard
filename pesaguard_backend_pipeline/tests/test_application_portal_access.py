import pytest

from pesaguard.modules.identity.auth_rbac import (
    _application_portal_access_allowed,
    _pre_onboarding_access_allowed,
)


@pytest.mark.parametrize(
    ("path", "method"),
    [
        ("/auth/onboarding", "GET"),
        ("/api/v1/auth/onboarding/access-resolution", "GET"),
        ("/auth/onboarding/mpesa-status", "GET"),
        ("/auth/onboarding/progress", "POST"),
        ("/auth/onboarding/complete", "POST"),
        ("/auth/onboarding/submissions", "POST"),
        ("/auth/onboarding/submission/PG-APP-001", "GET"),
        ("/auth/onboarding/information-requests/request-1/response", "POST"),
        ("/auth/onboarding/verification-documents/document-1/download", "GET"),
        ("/auth/onboarding/applications/PG-APP-001/verification/submit", "POST"),
        ("/auth/onboarding/notifications/unread-count", "GET"),
        ("/api/v1/support-cases", "POST"),
        ("/api/v1/auth/password/change", "POST"),
        ("/auth/sessions/session-1/revoke", "POST"),
        ("/auth/google/link", "POST"),
        ("/auth/mfa/factors", "GET"),
    ],
)
def test_pending_application_portal_allows_only_supported_applicant_routes(path, method):
    assert _application_portal_access_allowed(path, method) is True


@pytest.mark.parametrize(
    ("path", "method"),
    [
        ("/auth/api-keys", "GET"),
        ("/api/v1/auth/users", "GET"),
        ("/auth/onboarding/team", "GET"),
        ("/auth/onboarding/team/invitations", "POST"),
        ("/auth/onboarding/admin/applications", "GET"),
        ("/auth/onboarding/assisted-case", "GET"),
        ("/auth/mfa/policy", "GET"),
        ("/api/v1/dashboard/overview", "GET"),
        ("/api/v1/dashboard/setup-status", "GET"),
        ("/api/v1/transactions", "GET"),
        ("/api/v1/mpesa/configuration", "PUT"),
        ("/api/v1/mpesa/configuration/test", "POST"),
        ("/api/v1/integrations/mpesa/validate", "POST"),
        ("/api/v1/integrations/mpesa/connect", "POST"),
        ("/api/v1/integrations/mpesa/detect", "POST"),
        ("/auth/onboarding/access-resolution", "POST"),
        ("/auth/onboarding/notifications/read-all", "GET"),
        ("/auth/mfa/policy", "GET"),
        ("/auth/security/global-revoke", "POST"),
    ],
)
def test_pending_application_portal_rejects_tenant_and_unlisted_routes(path, method):
    assert _application_portal_access_allowed(path, method) is False


@pytest.mark.parametrize(
    ("path", "method"),
    [
        ("/auth/onboarding", "GET"),
        ("/api/v1/auth/onboarding/progress", "POST"),
        ("/auth/onboarding/complete", "POST"),
        ("/auth/onboarding/review/organization-1", "GET"),
        ("/auth/onboarding/submissions", "POST"),
        ("/auth/invitations/accept", "POST"),
        ("/auth/onboarding/verification-documents", "POST"),
        ("/auth/logout", "POST"),
        ("/auth/sessions/session-1/revoke", "POST"),
    ],
)
def test_unfinished_onboarding_can_only_use_required_setup_routes(path, method):
    assert _pre_onboarding_access_allowed(path, method) is True


def test_unfinished_onboarding_allows_owner_scoped_mpesa_configuration():
    assert _pre_onboarding_access_allowed("/api/v1/integrations/mpesa/connect", "POST") is True


@pytest.mark.parametrize(
    ("path", "method"),
    [
        ("/auth/api-keys", "GET"),
        ("/auth/users", "GET"),
        ("/auth/onboarding/team", "GET"),
        ("/auth/onboarding/admin/applications", "GET"),
        ("/api/v1/mpesa/operations", "POST"),
    ],
)
def test_unfinished_onboarding_rejects_unrelated_tenant_routes(path, method):
    assert _pre_onboarding_access_allowed(path, method) is False
