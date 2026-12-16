from types import SimpleNamespace

import pytest
import requests

from pesaguard.modules.identity.google_oauth_client import (
    GOOGLE_TOKEN_ENDPOINT,
    exchange_code_for_id_token,
)
from pesaguard.modules.identity.google_oidc import GoogleOIDCError


def test_google_oauth_client_exchanges_code_without_redirects():
    captured = {}

    def post(url, **kwargs):
        captured["url"] = url
        captured["kwargs"] = kwargs
        return SimpleNamespace(
            status_code=200,
            json=lambda: {"id_token": "signed-id-token"},
        )

    result = exchange_code_for_id_token(
        "authorization-code",
        client_id="client-id",
        client_secret="client-secret",
        redirect_uri="https://api.pesaguard.co.ke/auth/google/callback",
        code_verifier="private-pkce-verifier",
        post=post,
    )

    assert result == "signed-id-token"
    assert captured == {
        "url": GOOGLE_TOKEN_ENDPOINT,
        "kwargs": {
            "data": {
                "code": "authorization-code",
                "client_id": "client-id",
                "client_secret": "client-secret",
                "redirect_uri": "https://api.pesaguard.co.ke/auth/google/callback",
                "grant_type": "authorization_code",
                "code_verifier": "private-pkce-verifier",
            },
            "headers": {"Accept": "application/json"},
            "timeout": (3, 8),
            "allow_redirects": False,
        },
    }


@pytest.mark.parametrize(
    "response",
    [
        SimpleNamespace(status_code=401, json=lambda: {"error": "invalid_grant"}),
        SimpleNamespace(status_code=200, json=lambda: ["malformed-shape"]),
        SimpleNamespace(status_code=200, json=lambda: {"access_token": "not-an-id-token"}),
        SimpleNamespace(status_code=200, json=lambda: (_ for _ in ()).throw(ValueError())),
    ],
)
def test_google_oauth_client_rejects_provider_errors_and_malformed_payloads(response):
    with pytest.raises(GoogleOIDCError, match="OAUTH_PROVIDER_UNAVAILABLE"):
        exchange_code_for_id_token(
            "authorization-code",
            client_id="client-id",
            client_secret="client-secret",
            redirect_uri="https://api.pesaguard.co.ke/auth/google/callback",
            post=lambda *_args, **_kwargs: response,
        )


def test_google_oauth_client_sanitizes_transport_failures():
    def post(*_args, **_kwargs):
        raise requests.ConnectionError("provider detail must not escape")

    with pytest.raises(GoogleOIDCError, match="OAUTH_PROVIDER_UNAVAILABLE") as raised:
        exchange_code_for_id_token(
            "authorization-code",
            client_id="client-id",
            client_secret="client-secret",
            redirect_uri="https://api.pesaguard.co.ke/auth/google/callback",
            post=post,
        )

    assert str(raised.value) == "OAUTH_PROVIDER_UNAVAILABLE"
    assert "provider detail" not in str(raised.value)
