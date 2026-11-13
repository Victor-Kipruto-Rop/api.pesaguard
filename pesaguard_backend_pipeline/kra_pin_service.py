"""Server-side KRA PIN verification using the KRA OAuth and PIN checker APIs.

Only an explicitly active PIN is reported as verified. Unknown response shapes
remain pending review so a provider response can never be mistaken for success.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from urllib.parse import urlparse

import requests


PIN_PATTERN = re.compile(r"^[AP]\d{9}[A-Z]$", re.IGNORECASE)
DEFAULT_BASE_URL = "https://sbx.kra.go.ke"


class KraServiceUnavailable(RuntimeError):
    """KRA cannot be reached or the server-side integration is misconfigured."""


@dataclass(frozen=True)
class KraPinResult:
    status: str
    message: str


def _base_url() -> str:
    value = os.getenv("KRA_API_BASE_URL", DEFAULT_BASE_URL).strip().rstrip("/")
    parsed = urlparse(value)
    if parsed.scheme != "https" or not parsed.hostname:
        raise KraServiceUnavailable("KRA API base URL must use HTTPS.")
    host = parsed.hostname.lower()
    if host != "kra.go.ke" and not host.endswith(".kra.go.ke"):
        raise KraServiceUnavailable("KRA API base URL must be an approved KRA host.")
    return value


def _credentials() -> tuple[str, str]:
    client_id = os.getenv("KRA_CONSUMER_KEY", "").strip()
    client_secret = os.getenv("KRA_CONSUMER_SECRET", "").strip()
    if not client_id or not client_secret:
        raise KraServiceUnavailable("KRA API credentials are not configured.")
    return client_id, client_secret


def _interpret_pin_response(payload: object) -> KraPinResult:
    if not isinstance(payload, dict):
        return KraPinResult("pending_review", "KRA returned an unrecognised response. Manual review is required.")

    pin_data = payload.get("PINDATA")
    if not isinstance(pin_data, dict):
        pin_data = payload.get("data") if isinstance(payload.get("data"), dict) else {}

    raw_status = (
        pin_data.get("StatusOfPIN")
        or pin_data.get("status_of_pin")
        or payload.get("StatusOfPIN")
        or payload.get("pin_status")
    )
    normalized_status = str(raw_status or "").strip().casefold()

    if normalized_status == "active":
        return KraPinResult("verified", "KRA confirmed that this PIN is active.")

    if normalized_status:
        return KraPinResult("invalid", "KRA found this PIN, but its status is not Active. Check the PIN with KRA.")

    # Do not infer validity from HTTP 200 or a generic 'OK' response. The exact
    # status field is required before onboarding can accept the PIN.
    return KraPinResult("pending_review", "KRA responded, but did not provide a recognised PIN status. Manual review is required.")


def verify_kra_pin(tax_identifier: str) -> KraPinResult:
    pin = str(tax_identifier or "").strip().upper()
    if not PIN_PATTERN.fullmatch(pin):
        return KraPinResult("invalid", "Enter a valid KRA PIN: A or P, nine digits, and a final letter.")

    base_url = _base_url()
    client_id, client_secret = _credentials()

    try:
        token_response = requests.get(
            f"{base_url}/v1/token/generate",
            params={"grant_type": "client_credentials"},
            auth=(client_id, client_secret),
            headers={"Accept": "application/json"},
            timeout=(5, 15),
        )
        if token_response.status_code != 200:
            raise KraServiceUnavailable("KRA token service rejected the configured credentials.")
        token_payload = token_response.json()
        access_token = token_payload.get("access_token") if isinstance(token_payload, dict) else None
        if not isinstance(access_token, str) or not access_token.strip():
            raise KraServiceUnavailable("KRA token service returned an invalid response.")

        pin_response = requests.post(
            f"{base_url}/checker/v1/pinbypin",
            json={"KRAPIN": pin},
            headers={
                "Authorization": f"Bearer {access_token.strip()}",
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
            timeout=(5, 20),
        )
        if pin_response.status_code in {401, 403, 429} or pin_response.status_code >= 500:
            raise KraServiceUnavailable("KRA PIN checker is temporarily unavailable.")
        if pin_response.status_code != 200:
            # A non-200 response is not enough evidence that the PIN is invalid.
            raise KraServiceUnavailable("KRA could not complete the PIN check.")
        return _interpret_pin_response(pin_response.json())
    except KraServiceUnavailable:
        raise
    except (requests.RequestException, ValueError, TypeError) as exc:
        raise KraServiceUnavailable("KRA PIN verification could not be completed.") from exc
