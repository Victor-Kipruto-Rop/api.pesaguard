"""Browser-facing origins for PesaGuard email actions.

Never reuse an internal service URL, the current request's Host, or a recipient's
input for an action. Keep local links, staging tokens and production traffic separate.
"""
from __future__ import annotations

import os
from urllib.parse import urlsplit

try:
    from .environment import runtime_environment
except ImportError:  # Allows worker entrypoints that import top-level modules.
    from environment import runtime_environment


class EmailCTAConfigurationError(ValueError):
    """The email cannot safely link to the configured destination."""


_SURFACES = {
    "app": ("app", 5173),
    "api": ("api", 5001),
    "public": ("www", 3000),
    "admin": ("admin", 4174),
    "docs": ("docs", 4173),
    "status": ("status", 4175),
}
_LOOPBACK = {"localhost", "127.0.0.1", "::1"}


def _stage() -> str:
    try:
        return runtime_environment()
    except RuntimeError:
        raise EmailCTAConfigurationError("Invalid deployment environment for email CTAs.") from None


def default_email_origin(surface: str) -> str:
    """The documented origin for a participating surface, without overrides."""
    try:
        name, port = _SURFACES[surface]
    except KeyError:
        raise EmailCTAConfigurationError("Unknown email CTA surface.") from None
    stage = _stage()
    if stage in {"development", "test"}:
        return f"http://localhost:{port}"
    scope = ".staging" if stage == "staging" else ""
    return f"https://{name}{scope}.pesaguard.co.ke"


def _split_origin(value: str):
    if not isinstance(value, str) or any(ord(char) <= 32 or ord(char) == 127 for char in value):
        raise ValueError
    parts = urlsplit(value)
    if (
        "\\" in value or "?" in value or "#" in value or not parts.hostname
        or parts.username is not None or parts.password is not None
        or parts.path not in {"", "/"} or parts.query or parts.fragment
    ):
        raise ValueError
    return parts


def email_origin(surface: str, *, configured_value: str | None = None) -> str:
    """Resolve a browser origin using a dedicated override or its environment default.

    A caller may explicitly validate legacy configuration. Only the App's old
    browser-facing variable is read implicitly. For the API, PESAGUARD_API_URL
    may be an internal Docker address and is intentionally not used.
    """
    default = default_email_origin(surface)
    configured = configured_value
    if configured is None:
        configured = os.getenv(f"PESAGUARD_EMAIL_{surface.upper()}_ORIGIN", "").strip() or None
        if configured is None and surface == "app":
            configured = os.getenv("PESAGUARD_APP_URL", "").strip() or None
    if configured is None:
        return default
    try:
        candidate = _split_origin(configured.strip())
        port = candidate.port
        stage = _stage()
        if stage in {"development", "test"}:
            if candidate.scheme not in {"http", "https"} or candidate.hostname not in _LOOPBACK or not port:
                raise ValueError
            host = "[::1]" if candidate.hostname == "::1" else candidate.hostname
            return f"{candidate.scheme}://{host}:{port}"
        if candidate.scheme != "https" or port not in (None, 443):
            raise ValueError
        expected = urlsplit(default).hostname
        allowed = {expected}
        if surface == "public" and stage == "production":
            allowed.add("pesaguard.co.ke")
        if candidate.hostname not in allowed:
            raise ValueError
        return default
    except (AttributeError, TypeError, ValueError):
        raise EmailCTAConfigurationError(
            f"Invalid {surface} email CTA origin for the current environment."
        ) from None
