"""Fail-closed KRA PIN Checker configuration."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any, Dict, Optional
from urllib.parse import urlsplit


@dataclass(frozen=True)
class KraConfig:
    """Configuration for the KRA PIN Checker integration.

    The integration is disabled by default and intentionally separate between sandbox and
    production so that live access is never enabled without explicit deployment approval.
    """

    enabled: bool = False
    environment: str = "sandbox"
    production_approved: bool = False
    base_url: str = "https://sbx.kra.go.ke"
    token_url: Optional[str] = None
    pin_check_url: Optional[str] = None
    client_id: Optional[str] = None
    client_secret: Optional[str] = None
    connection_timeout_seconds: float = 5.0
    read_timeout_seconds: float = 10.0

    @classmethod
    def from_env(cls) -> "KraConfig":
        enabled = _as_bool(os.getenv("PESAGUARD_KRA_ENABLED", "0"))
        environment = str(os.getenv("PESAGUARD_KRA_ENVIRONMENT", "sandbox")).strip().lower() or "sandbox"
        if environment not in {"sandbox", "production"}:
            raise ValueError("PESAGUARD_KRA_ENVIRONMENT must be sandbox or production.")
        configured_base_url = (os.getenv("PESAGUARD_KRA_BASE_URL") or "").strip()
        base_url = configured_base_url or (
            "https://sbx.kra.go.ke" if environment == "sandbox" else ""
        )
        base_url = _canonical_base_url(base_url, environment)
        token_url = os.getenv("PESAGUARD_KRA_TOKEN_URL") or (
            f"{base_url}/v1/token/generate?grant_type=client_credentials"
            if base_url else None
        )
        pin_check_url = os.getenv("PESAGUARD_KRA_PIN_CHECK_URL") or (
            f"{base_url}/checker/v1/pinbypin" if base_url else None
        )

        client_id = (
            os.getenv("PESAGUARD_KRA_CONSUMER_KEY")
            or os.getenv("PESAGUARD_KRA_CLIENT_ID")
        )
        client_secret = (
            os.getenv("PESAGUARD_KRA_CONSUMER_SECRET")
            or os.getenv("PESAGUARD_KRA_CLIENT_SECRET")
        )
        production_approved = _as_bool(os.getenv("PESAGUARD_KRA_PRODUCTION_APPROVED", "0"))

        timeout = _coerce_float(os.getenv("PESAGUARD_KRA_CONNECTION_TIMEOUT_SECONDS"), 5.0)
        read_timeout = _coerce_float(os.getenv("PESAGUARD_KRA_READ_TIMEOUT_SECONDS"), 10.0)
        return cls(
            enabled=enabled,
            environment=environment,
            production_approved=production_approved,
            base_url=_canonical_base_url(base_url, environment),
            token_url=token_url,
            pin_check_url=pin_check_url,
            client_id=client_id,
            client_secret=client_secret,
            connection_timeout_seconds=timeout,
            read_timeout_seconds=read_timeout,
        )

    @property
    def token_request_auth(self) -> Optional[tuple[str, str]]:
        if not self.client_id or not self.client_secret:
            return None
        return (self.client_id, self.client_secret)

    def is_ready(self) -> bool:
        return bool(
            self.enabled
            and self.client_id
            and self.client_secret
            and self.base_url
            and self.token_url
            and self.pin_check_url
            and _is_secure_endpoint(self.base_url, self.base_url, require_origin=True)
            and _is_secure_endpoint(self.token_url, self.base_url)
            and _is_secure_endpoint(self.pin_check_url, self.base_url)
            and (
                self.environment != "sandbox"
                or urlsplit(self.base_url).hostname == "sbx.kra.go.ke"
            )
            and (self.environment != "production" or self.production_approved)
        )

    def as_redacted_dict(self) -> Dict[str, Any]:
        return {
            "enabled": self.enabled,
            "environment": self.environment,
            "production_approved": self.production_approved,
            "base_url": self.base_url,
            "token_url": self.token_url,
            "pin_check_url": self.pin_check_url,
            "client_id": "***" if self.client_id else None,
            "client_secret": "***" if self.client_secret else None,
            "connection_timeout_seconds": self.connection_timeout_seconds,
            "read_timeout_seconds": self.read_timeout_seconds,
        }


def _as_bool(value: str) -> bool:
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def _canonical_base_url(base_url: str, environment: str) -> str:
    canonical = str(base_url).strip()
    if not canonical:
        return "https://sbx.kra.go.ke" if environment == "sandbox" else ""
    if not _is_secure_endpoint(canonical, canonical, require_origin=True):
        raise ValueError("KRA base_url must be an HTTPS origin without credentials or a custom port.")
    if environment == "sandbox" and urlsplit(canonical).hostname != "sbx.kra.go.ke":
        raise ValueError("KRA sandbox base_url must use the approved sandbox host.")
    return canonical.rstrip("/")


def _is_secure_endpoint(url: str, base_url: str, require_origin: bool = False) -> bool:
    try:
        parsed = urlsplit(url)
        base = urlsplit(base_url)
        return bool(
            parsed.scheme == "https"
            and parsed.hostname
            and parsed.hostname == base.hostname
            and parsed.username is None
            and parsed.password is None
            and parsed.port in (None, 443)
            and not parsed.fragment
            and (not require_origin or (parsed.path in ("", "/") and not parsed.query))
        )
    except ValueError:
        return False


def _coerce_float(value: Optional[str], fallback: float) -> float:
    if value is None or str(value).strip() == "":
        return fallback
    try:
        result = float(value)
    except (TypeError, ValueError):
        return fallback
    return result
