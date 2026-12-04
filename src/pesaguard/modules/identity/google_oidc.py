from __future__ import annotations

from collections.abc import Callable
import hmac
from typing import Any

import jwt
import requests


class GoogleOIDCError(Exception):
    def __init__(self, code: str, status_code: int) -> None:
        super().__init__(code)
        self.code = code
        self.status_code = status_code


def verify_google_id_token(
    token: str,
    client_id: str,
    jwks_client_factory: Callable[[], Any],
) -> dict[str, Any]:
    try:
        header = jwt.get_unverified_header(token)
        if header.get("alg") != "RS256" or not isinstance(header.get("kid"), str):
            raise GoogleOIDCError("OAUTH_TOKEN_INVALID", 401)
        signing_key = jwks_client_factory().get_signing_key_from_jwt(token)
        claims = jwt.decode(
            token,
            signing_key.key,
            algorithms=["RS256"],
            audience=client_id,
            issuer=["https://accounts.google.com", "accounts.google.com"],
            options={
                "require": [
                    "iss",
                    "aud",
                    "exp",
                    "iat",
                    "sub",
                    "nonce",
                    "email",
                    "email_verified",
                ],
                "verify_signature": True,
                "verify_exp": True,
                "verify_iat": True,
                "verify_aud": True,
                "verify_iss": True,
            },
        )
    except GoogleOIDCError:
        raise
    except jwt.ExpiredSignatureError as exc:
        raise GoogleOIDCError("OAUTH_TOKEN_EXPIRED", 401) from exc
    except (jwt.PyJWTError, ValueError, requests.RequestException) as exc:
        raise GoogleOIDCError("OAUTH_TOKEN_INVALID", 401) from exc

    if not isinstance(claims.get("aud"), str) or not hmac.compare_digest(
        claims["aud"], client_id
    ):
        raise GoogleOIDCError("OAUTH_TOKEN_INVALID", 401)
    if claims.get("email_verified") is not True:
        raise GoogleOIDCError("GOOGLE_EMAIL_UNVERIFIED", 403)
    if not isinstance(claims.get("sub"), str) or not claims["sub"].strip():
        raise GoogleOIDCError("OAUTH_TOKEN_INVALID", 401)
    if not isinstance(claims.get("email"), str) or not claims["email"].strip():
        raise GoogleOIDCError("OAUTH_TOKEN_INVALID", 401)
    return claims
