"""HTTP transport layer for the KRA PIN Checker API."""

from __future__ import annotations

import logging
import re
from typing import Any, Dict, Optional

import requests

from .config import KraConfig
from string_matching import levenshtein_similarity

logger = logging.getLogger("pesaguard.integrations.kra")


class KraPinCheckerProvider:
    """Thin HTTP client around the KRA PIN Checker sandbox/production API.

    The provider intentionally fails closed: it never assumes a provider result without a
    documented, normalized schema. If the upstream response is missing or ambiguous, the
    service reports a conservative `pending_review` result instead of claiming validity.
    """

    def __init__(self, config: Optional[KraConfig] = None):
        self.config = config or KraConfig.from_env()

    def _is_enabled(self) -> bool:
        return self.config.is_ready()

    def get_access_token(self) -> str:
        if not self._is_enabled():
            raise RuntimeError("KRA integration is disabled or missing credentials.")

        return self._request_access_token()

    def generate_access_token(self) -> str:
        return self.get_access_token()

    def request_access_token(self) -> str:
        return self._request_access_token()

    def _request_access_token(self) -> str:
        if not self._is_enabled():
            raise RuntimeError("KRA integration is disabled or missing credentials.")

        try:
            response = requests.get(
                self.config.token_url or self.config.base_url,
                auth=self.config.token_request_auth,
                timeout=(self.config.connection_timeout_seconds, self.config.read_timeout_seconds),
                verify=True,
                allow_redirects=False,
            )
        except requests.RequestException as exc:
            logger.warning("KRA token request failed: %s", exc)
            raise RuntimeError("KRA token request failed") from exc

        if not 200 <= response.status_code < 300:
            if response.status_code in {401, 403}:
                raise RuntimeError("KRA token authentication failed")
            raise RuntimeError("KRA token service unavailable")

        try:
            payload = response.json()
        except ValueError as exc:
            raise RuntimeError("KRA token response was not valid JSON") from exc

        token = payload.get("access_token") if isinstance(payload, dict) else None
        if not isinstance(token, str) or not token.strip():
            raise RuntimeError("KRA access_token missing from token response")
        return token.strip()

    def verify_pin(self, pin: str, declared_legal_name: Optional[str] = None) -> Dict[str, Any]:
        normalized_pin = (pin or "").strip().upper()
        if not normalized_pin:
            return {"status": "invalid", "reason": "missing_pin", "provider": "kra"}
        if not re.fullmatch(r"[AP][0-9]{9}[A-Z0-9]", normalized_pin):
            return {"status": "invalid", "reason": "invalid_pin_format", "provider": "kra"}

        if not self._is_enabled():
            return {
                "status": "service_unavailable",
                "provider": "kra",
                "reason": "integration_disabled",
                "config": self.config.as_redacted_dict(),
            }

        try:
            token = self.get_access_token()
        except RuntimeError as exc:
            logger.warning("KRA access token generation failed: %s", exc)
            return {
                "status": "service_unavailable",
                "provider": "kra",
                "reason": "token_unavailable",
            }

        try:
            response = requests.post(
                self.config.pin_check_url or self.config.base_url,
                json={"KRAPIN": normalized_pin},
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json",
                },
                timeout=(self.config.connection_timeout_seconds, self.config.read_timeout_seconds),
                verify=True,
                allow_redirects=False,
            )
        except requests.RequestException as exc:
            logger.warning("KRA PIN verification request errored: %s", exc)
            return {"status": "service_unavailable", "provider": "kra", "reason": "request_failed"}

        if not 200 <= response.status_code < 300:
            reason = (
                "authentication_failed"
                if response.status_code in {401, 403}
                else "rate_limited"
                if response.status_code == 429
                else "provider_unavailable"
            )
            return {"status": "service_unavailable", "provider": "kra", "reason": reason}

        try:
            payload = response.json()
        except ValueError:
            return {
                "status": "pending_review",
                "provider": "kra",
                "reason": "malformed_response",
                "http_status": response.status_code,
            }

        normalized = self._normalize_pin_response(
            payload,
            normalized_pin,
            declared_legal_name=declared_legal_name,
        )
        normalized["provider"] = "kra"
        normalized["http_status"] = response.status_code
        return normalized

    def _normalize_pin_response(
        self,
        payload: Any,
        requested_pin: Optional[str] = None,
        declared_legal_name: Optional[str] = None,
    ) -> Dict[str, Any]:
        if not isinstance(payload, dict):
            return {"status": "pending_review", "reason": "malformed_response"}

        response_code = str(payload.get("ResponseCode") or "")
        response_status = payload.get("Status")
        message = payload.get("Message")
        error_code = str(payload.get("ErrorCode") or "")
        error_message = payload.get("ErrorMessage")
        if (
            error_code == "19005"
            and isinstance(error_message, str)
            and error_message.strip().casefold() == "invalid pin"
        ):
            return {"status": "invalid", "reason": "invalid_pin"}

        if response_code == "19005" and response_status == "NOK" and message == "Invalid PIN":
            return {"status": "invalid", "reason": "invalid_pin"}

        pin_data = payload.get("PINDATA")
        if (
            response_code != "23000"
            or response_status != "OK"
            or message != "Valid PIN"
            or not isinstance(pin_data, dict)
        ):
            return {"status": "pending_review", "reason": "unrecognized_response"}

        returned_pin = pin_data.get("KRAPIN")
        taxpayer_type = pin_data.get("TypeOfTaxpayer")
        taxpayer_name = pin_data.get("Name")
        pin_status = pin_data.get("StatusOfPIN")
        if (
            not isinstance(requested_pin, str)
            or not isinstance(returned_pin, str)
            or returned_pin.strip().upper() != requested_pin
            or not isinstance(taxpayer_type, str)
            or taxpayer_type not in {"Individual", "Non Individual"}
            or not isinstance(taxpayer_name, str)
            or not taxpayer_name.strip()
            or not isinstance(pin_status, str)
            or pin_status not in {"Active", "Suspended", "Cancelled", "Stopped"}
        ):
            return {"status": "pending_review", "reason": "incomplete_or_mismatched_response"}

        if pin_status != "Active":
            return {"status": "invalid", "reason": "inactive_pin"}
        if not isinstance(declared_legal_name, str) or not declared_legal_name.strip():
            return {
                "status": "pending_review",
                "reason": "declared_name_missing",
                "pin_active": True,
            }
        if len(declared_legal_name) > 512 or len(taxpayer_name) > 512:
            return {
                "status": "pending_review",
                "reason": "name_comparison_unavailable",
                "pin_active": True,
            }

        normalize_name = lambda value: re.sub(r"[^a-z0-9]+", "", value.casefold())
        expected_name = normalize_name(declared_legal_name)
        registry_name = normalize_name(taxpayer_name)
        if not expected_name or not registry_name:
            return {
                "status": "pending_review",
                "reason": "name_comparison_unavailable",
                "pin_active": True,
            }

        name_matches = levenshtein_similarity(expected_name, registry_name) >= 0.85
        if not name_matches:
            return {
                "status": "pending_review",
                "reason": "taxpayer_name_mismatch",
                "name_matches": False,
                "pin_active": True,
            }
        return {
            "status": "verified",
            "reason": "active_pin",
            "name_matches": True,
            "pin_active": True,
        }
