"""Environment-aware PesaGuard application and public URLs used by emails."""

from __future__ import annotations

import os
import re
from collections.abc import Mapping, Sequence
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit


_URLS = {
    "app": {
        "env": "PESAGUARD_APP_URL",
        "development": "http://127.0.0.1:5173",
        "staging": "https://staging-app.pesaguard.co.ke",
        "production": "https://app.pesaguard.co.ke",
    },
    "public": {
        "env": "PESAGUARD_PUBLIC_SITE_URL",
        "alias": "NEXT_PUBLIC_SITE_URL",
        "development": "http://127.0.0.1:3000",
        "staging": "https://staging.pesaguard.co.ke",
        "production": "https://www.pesaguard.co.ke",
    },
    "admin": {
        "env": "PESAGUARD_ADMIN_APP_URL",
        "development": "http://127.0.0.1:5174",
        "staging": "https://staging-admin.pesaguard.co.ke",
        "production": "https://admin.pesaguard.co.ke",
    },
    "docs": {
        "env": "PESAGUARD_DOCS_URL",
        "development": "http://127.0.0.1:4173",
        "staging": "https://docs.pesaguard.co.ke",
        "production": "https://docs.pesaguard.co.ke",
    },
    "status": {
        "env": "PESAGUARD_STATUS_URL",
        "development": "http://127.0.0.1:4174",
        "staging": "https://status.pesaguard.co.ke",
        "production": "https://status.pesaguard.co.ke",
    },
    "api": {
        "env": "PESAGUARD_PUBLIC_API_BASE_URL",
        "alias": "PESAGUARD_API_URL",
        "development": "http://127.0.0.1:5001",
        "staging": "https://api.staging.pesaguard.co.ke",
        "production": "https://api.pesaguard.co.ke",
    },
}

_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


def deployment_environment() -> str:
    value = (
        os.getenv("PESAGUARD_ENVIRONMENT")
        or os.getenv("PESAGUARD_ENV")
        or os.getenv("APP_ENV")
        or os.getenv("NODE_ENV")
        or "development"
    ).strip().lower()
    if value in {"prod", "production"}:
        return "production"
    if value in {"stage", "staging"}:
        return "staging"
    if value in {"test", "testing"}:
        return "test"
    return "development"


def _validated_origin(target: str) -> str:
    try:
        settings = _URLS[target]
    except KeyError:
        raise ValueError(f"Unknown PesaGuard URL target: {target}.") from None
    environment = deployment_environment()
    configured = os.getenv(settings["env"], "").strip()
    if not configured and settings.get("alias"):
        configured = os.getenv(settings["alias"], "").strip()
    fallback_environment = "development" if environment == "test" else environment
    origin = configured or settings[fallback_environment]
    try:
        parsed = urlsplit(origin)
        port = parsed.port
    except ValueError:
        raise ValueError(f"{settings['env']} must be a valid URL origin.") from None
    is_local = parsed.hostname is not None and parsed.hostname.casefold() in _LOCAL_HOSTS
    if (
        parsed.scheme not in ({"http", "https"} if environment in {"development", "test"} else {"https"})
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
        or (parsed.scheme == "http" and not is_local)
        or (environment in {"production", "staging"} and is_local)
        or (port is not None and not 1 <= port <= 65535)
    ):
        raise ValueError(f"{settings['env']} must be a trusted {'local' if environment in {'development', 'test'} else 'HTTPS'} origin.")
    return urlunsplit((parsed.scheme, parsed.netloc, "", "", ""))


def url_for(
    target: str,
    path: str = "/",
    *,
    query: Mapping[str, str | int | Sequence[str | int]] | None = None,
    fragment: Mapping[str, str | int | Sequence[str | int]] | None = None,
) -> str:
    if not isinstance(path, str) or not path.startswith("/") or path.startswith("//"):
        raise ValueError("PesaGuard URL paths must be absolute application paths.")
    if re.search(r"[\r\n]", path):
        raise ValueError("PesaGuard URL paths cannot contain control characters.")
    origin = _validated_origin(target)
    query_string = urlencode(query or {}, doseq=True)
    fragment_string = urlencode(fragment or {}, doseq=True)
    parsed_origin = urlsplit(origin)
    return urlunsplit((parsed_origin.scheme, parsed_origin.netloc, path, query_string, fragment_string))


def url_from_path(target: str, value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("PesaGuard redirect destination must be a relative URL.")
    try:
        parsed = urlsplit(value)
        query_pairs = parse_qsl(parsed.query, keep_blank_values=True, strict_parsing=bool(parsed.query))
    except ValueError:
        raise ValueError("PesaGuard redirect destination must be a relative URL.") from None
    if (
        parsed.scheme
        or parsed.netloc
        or not parsed.path.startswith("/")
        or parsed.path.startswith("//")
        or parsed.fragment
        or len({key for key, _value in query_pairs}) != len(query_pairs)
    ):
        raise ValueError("PesaGuard redirect destination must be a relative URL.")
    return url_for(target, parsed.path, query=dict(query_pairs))


def is_url_for(target: str, value: str, *, allow_query: bool = True, allow_fragment: bool = True) -> bool:
    if not isinstance(value, str):
        return False
    try:
        parsed = urlsplit(value.strip())
        expected = urlsplit(_validated_origin(target))
        parsed_port = parsed.port
        expected_port = expected.port
    except ValueError:
        return False
    return (
        parsed.scheme == expected.scheme
        and parsed.hostname is not None
        and parsed.hostname.casefold() == (expected.hostname or "").casefold()
        and parsed_port == expected_port
        and parsed.username is None
        and parsed.password is None
        and (allow_query or not parsed.query)
        and (allow_fragment or not parsed.fragment)
    )


def app_url(path: str = "/", **kwargs) -> str:
    return url_for("app", path, **kwargs)


def app_redirect_url(value: str) -> str:
    return url_from_path("app", value)


def public_url(path: str = "/", **kwargs) -> str:
    return url_for("public", path, **kwargs)


def admin_url(path: str = "/", **kwargs) -> str:
    return url_for("admin", path, **kwargs)


def _admin_recovery_url(path: str, **kwargs) -> str:
    """Use only the exact Admin recovery origin for the active deployment."""
    environment = deployment_environment()
    origin = _validated_origin("admin")
    if environment in {"production", "staging"} and origin != _URLS["admin"][environment]:
        raise ValueError("The Admin password reset origin does not match the deployment.")
    if environment in {"development", "test"} and urlsplit(origin).hostname not in _LOCAL_HOSTS:
        raise ValueError("A local Admin password reset origin is required for local recovery.")
    return admin_url(path, **kwargs)


def admin_password_reset_url(token: str) -> str:
    return _admin_recovery_url("/reset-password", query={"token": token})


def admin_forgot_password_url() -> str:
    return _admin_recovery_url("/forgot-password")


def admin_account_entry_url() -> str:
    """Use the exact Admin origin, where unauthenticated users see Admin sign-in."""
    return _admin_recovery_url("/")


def docs_url(path: str = "/", **kwargs) -> str:
    return url_for("docs", path, **kwargs)


def status_url(path: str = "/", **kwargs) -> str:
    return url_for("status", path, **kwargs)


def api_url(path: str = "/", **kwargs) -> str:
    return url_for("api", path, **kwargs)


def is_trusted_email_url(value: str) -> bool:
    return any(is_url_for(target, value) for target in _URLS)
