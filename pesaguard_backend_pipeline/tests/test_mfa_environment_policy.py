"""Configured MFA policy must not crash login or accept invalid JSON constants."""
import pytest

from pesaguard_backend_pipeline import app_4_advanced_features as auth


def test_configured_mfa_policy_is_parsed(monkeypatch):
    monkeypatch.setenv("PESAGUARD_MFA_POLICY", '{"attempt_limit": 7}')
    policy = auth._mfa_policy_for_tenant(None)
    assert policy["attempt_limit"] == 7
    assert {"owner", "super-admin"} <= set(policy["required_for_roles"])


@pytest.mark.parametrize("value", ["NaN", "Infinity", "-Infinity", "true"])
def test_non_object_or_nonstandard_mfa_policy_uses_safe_defaults(monkeypatch, value):
    monkeypatch.setenv("PESAGUARD_MFA_POLICY", value if value == "true" else '{"attempt_limit":' + value + '}')
    policy = auth._mfa_policy_for_tenant(None)
    assert policy["attempt_limit"] == 5
    assert policy["email_otp_for_login"] is False
    assert {"owner", "super-admin"} <= set(policy["required_for_roles"])
