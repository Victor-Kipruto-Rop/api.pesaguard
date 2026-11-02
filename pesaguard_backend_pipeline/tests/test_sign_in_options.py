"""Sign-in capability discovery and usernameless passkey login contracts.

These tests pin the anti-enumeration properties of the pre-authentication
surface: the options endpoints must answer without any account input, and
every passkey verification failure before a valid signature must return one
generic error so probing cannot reveal which accounts or passkeys exist.
"""

import pytest

import app_4_advanced_features as advanced_features
import rate_limiter as rate_limiter_module
from app_4_advanced_features import app, SessionLocal
from models import MFAChallenge, OIDCProvider


class _PermissiveDistributedLimiter:
    """Stand-in for Redis so fail-closed routes can execute in tests.

    The `fail_closed=True` contract demands a distributed limiter in every
    runtime; limiter behavior itself is covered by
    tests/test_login_attempt_protection.py, so these contract tests substitute
    an always-allow backend instead of weakening the route configuration.
    """

    def is_allowed(self, client_id, endpoint, max_requests_per_minute, tokens_per_request=1):
        return True, {
            "limit": max_requests_per_minute,
            "remaining": max_requests_per_minute - tokens_per_request,
            "reset_in": 60,
        }


@pytest.fixture(autouse=True)
def distributed_rate_limiter(monkeypatch):
    monkeypatch.setattr(rate_limiter_module, "ENABLE_REDIS_RATE_LIMITING", True)
    monkeypatch.setattr(rate_limiter_module, "get_redis_limiter", lambda: _PermissiveDistributedLimiter())


@pytest.fixture
def client():
    app.config["TESTING"] = True
    with app.test_client() as test_client:
        yield test_client


def _remove_provider(provider_id: str) -> None:
    with SessionLocal() as session:
        session.query(OIDCProvider).filter_by(id=provider_id).delete(synchronize_session=False)
        session.commit()


def test_sign_in_options_reports_capability_flags_without_provider_secrets(client):
    response = client.get("/auth/sign-in/options")
    assert response.status_code == 200, response.get_data(as_text=True)
    payload = response.get_json()
    assert payload["status"] == "success"
    data = payload["data"]
    assert data["password_enabled"] is True
    policy = advanced_features._mfa_policy_for_tenant("default")
    assert data["passkeys_enabled"] == ("webauthn" in policy["allowed_factors"])
    # The OIDC exchange endpoints stay deliberately gated in this build, and
    # the sign-in page must not promise a round trip the service cannot do.
    assert data["sso_exchange_available"] is False
    assert isinstance(data["sso_providers"], list)
    body_text = response.get_data(as_text=True)
    assert "client_secret" not in body_text
    assert "authorization_endpoint" not in body_text
    assert "token_endpoint" not in body_text


def test_sign_in_options_lists_enabled_provider_with_github_hint(client):
    provider_id = "oidc_test_signin_opts"
    _remove_provider(provider_id)
    with SessionLocal() as session:
        session.add(OIDCProvider(
            id=provider_id,
            tenant_id="default",
            provider_name="GitHub Enterprise",
            issuer="https://github.com",
            enabled=True,
        ))
        session.commit()
    try:
        response = client.get("/auth/sign-in/options")
        assert response.status_code == 200, response.get_data(as_text=True)
        providers = response.get_json()["data"]["sso_providers"]
        match = next((row for row in providers if row["id"] == provider_id), None)
        assert match is not None, providers
        assert match["name"] == "GitHub Enterprise"
        assert match["hint"] == "github"
        assert match["issuer_host"] == "github.com"
        assert "client_id" not in match
    finally:
        _remove_provider(provider_id)


def test_sign_in_options_excludes_disabled_provider(client):
    provider_id = "oidc_test_signin_disabled"
    _remove_provider(provider_id)
    with SessionLocal() as session:
        session.add(OIDCProvider(
            id=provider_id,
            tenant_id="default",
            provider_name="Retired OIDC",
            issuer="https://idp.example.com",
            enabled=False,
        ))
        session.commit()
    try:
        response = client.get("/auth/sign-in/options")
        assert response.status_code == 200, response.get_data(as_text=True)
        providers = response.get_json()["data"]["sso_providers"]
        assert all(row["id"] != provider_id for row in providers)
    finally:
        _remove_provider(provider_id)


def test_passkey_options_issues_unbound_challenge_without_any_identity_input(client):
    first = client.post("/auth/passkey/login/options", json={})
    assert first.status_code == 200, first.get_data(as_text=True)
    first_data = first.get_json()["data"]
    assert first_data["challenge_id"]
    assert first_data["options"]["rpId"]
    # Usernameless flow: no credential list is scoped to any account.
    assert first_data["options"].get("allowCredentials", []) == []
    assert first_data["expires_in"] > 0

    # A second probe with different non-standard input still succeeds with the
    # identical response shape and never consults an account store.
    second = client.post("/auth/passkey/login/options", json={"probe": "unrelated"})
    assert second.status_code == 200, second.get_data(as_text=True)
    second_data = second.get_json()["data"]
    assert set(second_data.keys()) == set(first_data.keys())
    assert second_data["challenge_id"] != first_data["challenge_id"]

    with SessionLocal() as session:
        challenge = session.query(MFAChallenge).filter_by(
            id=first_data["challenge_id"],
            challenge_type="passkey_login",
        ).first()
        assert challenge is not None
        # Unbound: no account is attached until an assertion verifies.
        assert challenge.user_id == ""
        assert challenge.status == "pending"
        assert (challenge.challenge_data or {}).get("unbound") is True


def test_passkey_options_rejected_when_policy_disables_webauthn(client, monkeypatch):
    monkeypatch.setenv("PESAGUARD_MFA_POLICY", '{"allowed_factors": ["totp"]}')
    response = client.post("/auth/passkey/login/options", json={})
    assert response.status_code == 403, response.get_data(as_text=True)
    assert response.get_json()["error"]["code"] == "passkeys_disabled"


def test_passkey_verify_requires_challenge_and_credential(client):
    response = client.post("/auth/passkey/login/verify", json={})
    assert response.status_code == 400, response.get_data(as_text=True)
    assert response.get_json()["error"]["code"] == "invalid_request"


def test_passkey_verify_rejects_unknown_challenge_with_generic_message(client):
    credential = {"type": "public-key", "id": "AAAA", "rawId": "AAAA"}
    response = client.post(
        "/auth/passkey/login/verify",
        json={"challenge_id": "mfa_challenge_does_not_exist", "credential": credential},
    )
    assert response.status_code == 401, response.get_data(as_text=True)
    error = response.get_json()["error"]
    assert error["code"] == "invalid_mfa_challenge"
    assert error["message"] == "The passkey sign-in challenge is invalid or expired."


def test_passkey_verify_rejects_unregistered_credential_with_generic_message(client):
    options = client.post("/auth/passkey/login/options", json={})
    assert options.status_code == 200, options.get_data(as_text=True)
    challenge_id = options.get_json()["data"]["challenge_id"]

    # Shape-valid credential (type/id/rawId agree) that is not registered to
    # any account fails with the one generic credential error - the same
    # response any wrong assertion receives - so the endpoint cannot be used
    # to probe registration status.
    credential = {"type": "public-key", "id": "bm90LXJlZ2lzdGVyZWQ", "rawId": "bm90LXJlZ2lzdGVyZWQ"}
    response = client.post(
        "/auth/passkey/login/verify",
        json={"challenge_id": challenge_id, "credential": credential},
    )
    assert response.status_code == 401, response.get_data(as_text=True)
    error = response.get_json()["error"]
    assert error["code"] == "invalid_webauthn_credential"
    assert error["message"] == "The passkey could not be verified."

    with SessionLocal() as session:
        challenge = session.query(MFAChallenge).filter_by(id=challenge_id).first()
        assert challenge is not None
        assert challenge.attempts == 1


def test_passkey_verify_rejects_malformed_credential_id_mismatch(client):
    options = client.post("/auth/passkey/login/options", json={})
    challenge_id = options.get_json()["data"]["challenge_id"]
    # id and rawId disagree: rejected before any account lookup, same generic
    # credential error as every other pre-signature failure.
    credential = {"type": "public-key", "id": "AAAA", "rawId": "BBBB"}
    response = client.post(
        "/auth/passkey/login/verify",
        json={"challenge_id": challenge_id, "credential": credential},
    )
    assert response.status_code == 401, response.get_data(as_text=True)
    error = response.get_json()["error"]
    assert error["code"] == "invalid_webauthn_credential"
    assert error["message"] == "The passkey could not be verified."


def test_passkey_login_routes_registered_for_the_asgi_mount(client):
    """The ASGI control plane mounts /api/v1/auth onto these Flask rules."""
    rules = {rule.rule for rule in app.url_map.iter_rules()}
    assert "/auth/sign-in/options" in rules
    assert "/auth/passkey/login/options" in rules
    assert "/auth/passkey/login/verify" in rules
