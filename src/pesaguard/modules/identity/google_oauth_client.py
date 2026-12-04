"""Google authorization-code exchange over the provider's HTTPS endpoint."""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any

import requests

from pesaguard.modules.identity.google_oidc import GoogleOIDCError

logger = logging.getLogger("pesaguard.identity.google_oauth_client")

GOOGLE_TOKEN_ENDPOINT = "https://oauth2.googleapis.com/token"


def exchange_code_for_id_token(
    code: str,
    *,
    client_id: str,
    client_secret: str,
    redirect_uri: str,
    code_verifier: str | None = None,
    post: Callable[..., Any] = requests.post,
) -> str:
    """Exchange an authorization code and return its ID token or a safe error."""
    try:
        token_request = {
            "code": code,
            "client_id": client_id,
            "client_secret": client_secret,
            "redirect_uri": redirect_uri,
            "grant_type": "authorization_code",
        }
        if code_verifier:
            token_request["code_verifier"] = code_verifier
        response = post(
            GOOGLE_TOKEN_ENDPOINT,
            data=token_request,
            headers={"Accept": "application/json"},
            timeout=(3, 8),
            allow_redirects=False,
        )
    except requests.RequestException as exc:
        logger.warning("Google OAuth token endpoint could not be reached.")
        raise GoogleOIDCError("OAUTH_PROVIDER_UNAVAILABLE", 502) from exc

    if response.status_code != 200:
        logger.warning(
            "Google OAuth token endpoint rejected a code (status=%s).",
            response.status_code,
        )
        if response.status_code == 400:
            raise GoogleOIDCError("OAUTH_TOKEN_INVALID", 401)
        raise GoogleOIDCError("OAUTH_PROVIDER_UNAVAILABLE", 502)
    try:
        token_payload = response.json()
    except ValueError as exc:
        raise GoogleOIDCError("OAUTH_PROVIDER_UNAVAILABLE", 502) from exc
    if not isinstance(token_payload, dict):
        raise GoogleOIDCError("OAUTH_PROVIDER_UNAVAILABLE", 502)

    id_token = token_payload.get("id_token") or token_payload.get("oidcJwt")
    if not isinstance(id_token, str) or not id_token:
        raise GoogleOIDCError("OAUTH_PROVIDER_UNAVAILABLE", 502)
    return id_token
