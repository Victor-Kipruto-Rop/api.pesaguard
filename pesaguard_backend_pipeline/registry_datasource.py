"""Server-side client for the PesaGuard organization registry datasource."""

from __future__ import annotations

import json
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from environment import runtime_environment

MAX_RESPONSE_BYTES = 256 * 1024
REQUEST_TIMEOUT_SECONDS = 4
_REGISTRY_PATH = "/api/v1/registry/lookup"
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "registry-api", "host.docker.internal"}


class RegistryDatasourceError(RuntimeError):
    """A safe-to-log reason that a registry lookup could not be completed."""

    def __init__(self, reason: str):
        self.reason = reason
        super().__init__(reason)


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        return None


def _optional_string(value: Any, max_length: int = 200) -> str | None:
    if not isinstance(value, str):
        return None
    value = value.strip()
    return value[:max_length] if value else None


def _configured_endpoint() -> tuple[str, str]:
    import os

    base_url = os.getenv("PESAGUARD_REGISTRY_DATASOURCE_URL", "").strip()
    api_key = os.getenv("PESAGUARD_REGISTRY_DATASOURCE_API_KEY", "").strip()
    if not base_url or len(api_key) < 32:
        raise RegistryDatasourceError("configuration_missing")

    try:
        parsed = urlsplit(base_url)
        hostname = (parsed.hostname or "").lower()
        parsed.port
    except ValueError as exc:
        raise RegistryDatasourceError("configuration_invalid") from exc
    if (
        parsed.scheme not in {"http", "https"}
        or not hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise RegistryDatasourceError("configuration_invalid")
    if runtime_environment() not in {"development", "test"} and parsed.scheme != "https":
        raise RegistryDatasourceError("https_required")
    if parsed.scheme == "http" and hostname not in _LOCAL_HOSTS:
        raise RegistryDatasourceError("https_required")

    return base_url.rstrip("/") + _REGISTRY_PATH, api_key


def lookup_registration(registration_number: str) -> dict[str, Any]:
    """Look up a saved registration number and return only non-sensitive review evidence."""
    registration_number = registration_number.strip()
    if not registration_number or len(registration_number) > 100:
        raise RegistryDatasourceError("registration_number_invalid")
    endpoint, api_key = _configured_endpoint()
    url = f"{endpoint}?{urlencode({'reg_no': registration_number})}"
    request = Request(
        url,
        headers={"Accept": "application/json", "X-API-Key": api_key},
        method="GET",
    )

    try:
        with build_opener(_NoRedirectHandler()).open(
            request,
            timeout=REQUEST_TIMEOUT_SECONDS,
        ) as response:
            content_type = response.headers.get("Content-Type", "")
            body = response.read(MAX_RESPONSE_BYTES + 1)
    except HTTPError as exc:
        raise RegistryDatasourceError("upstream_http_error") from exc
    except (URLError, TimeoutError, OSError) as exc:
        raise RegistryDatasourceError("upstream_unavailable") from exc

    if len(body) > MAX_RESPONSE_BYTES or "application/json" not in content_type.lower():
        raise RegistryDatasourceError("upstream_response_invalid")
    try:
        payload = json.loads(body)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RegistryDatasourceError("upstream_response_invalid") from exc
    if not isinstance(payload, dict) or type(payload.get("found")) is not bool:
        raise RegistryDatasourceError("upstream_response_invalid")

    found = payload["found"]
    organization = payload.get("organization")
    if found and not isinstance(organization, dict):
        raise RegistryDatasourceError("upstream_response_invalid")
    if not found and organization is not None:
        raise RegistryDatasourceError("upstream_response_invalid")

    safe_organization = None
    if found:
        safe_organization = {
            "legal_name": _optional_string(organization.get("legal_name")),
            "registration_number": _optional_string(organization.get("registration_number"), 100),
            "registry_record_status": _optional_string(organization.get("status"), 100),
            "data_quality_status": _optional_string(organization.get("data_quality_status"), 100),
        }

    return {
        "found": found,
        "organization": safe_organization,
        "last_imported_at": _optional_string(payload.get("last_imported_at"), 50),
    }
