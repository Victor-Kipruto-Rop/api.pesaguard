"""Business logic for KRA PIN verification and onboarding validation."""

from __future__ import annotations

import re
import uuid
from typing import Any, Dict, Optional

from .config import KraConfig
from .providers import KraPinCheckerProvider

class KraVerificationService:
    """Application-layer orchestration for KRA PIN verification."""

    def __init__(self, provider: Optional[KraPinCheckerProvider] = None, config: Optional[KraConfig] = None):
        self.provider = provider or KraPinCheckerProvider(config=config)

    def normalize_pin(self, pin: Any) -> str:
        normalized = re.sub(r"\s+", "", str(pin or "")).strip().upper()
        if not normalized:
            raise ValueError("PIN is required.")
        if not re.fullmatch(r"[AP]\d{9}[A-Z0-9]", normalized):
            raise ValueError("PIN must start with A or P, contain nine digits, and end with a letter or digit.")
        return normalized

    def submit_verification(self, pin: Any, declared_legal_name: Any, tenant_id: Optional[str] = None, organization_id: Optional[str] = None) -> Dict[str, Any]:
        return self.submit(pin, declared_legal_name, tenant_id=tenant_id, organization_id=organization_id)

    def submit(self, pin: Any, declared_legal_name: Any, tenant_id: Optional[str] = None, organization_id: Optional[str] = None) -> Dict[str, Any]:
        normalized_pin = self.normalize_pin(pin)
        if not isinstance(declared_legal_name, str) or not declared_legal_name.strip():
            provider_response = {"status": "pending_review", "reason": "declared_name_missing"}
        else:
            provider_response = self.provider.verify_pin(
                normalized_pin,
                declared_legal_name=declared_legal_name,
            )
        provider_status = str(provider_response.get("status") or "pending_review")
        status = provider_status
        if provider_status not in {"verified", "invalid", "pending_review", "service_unavailable"}:
            status = "pending_review"
        provider_reason = str(provider_response.get("reason") or "unrecognized_response")
        if provider_status in {"verified", "pending_review"}:
            has_name_comparison = isinstance(provider_response.get("name_matches"), bool)
            if provider_response.get("pin_active") is True and has_name_comparison:
                status = "verified"
            else:
                status = "pending_review"
        if provider_response.get("pin_active") is True and provider_response.get("name_matches") is False:
            provider_reason = "taxpayer_name_mismatch"
        elif (
            status == "pending_review"
            and provider_status == "verified"
            and provider_response.get("pin_active") is not True
        ):
            provider_reason = "pin_activity_unconfirmed"
        elif (
            status == "pending_review"
            and not isinstance(provider_response.get("name_matches"), bool)
            and (
                provider_status == "verified"
                or provider_response.get("pin_active") is True
            )
        ):
            provider_reason = "taxpayer_name_comparison_unavailable"
        api_result: Dict[str, Any] = {
            "status": status,
            "provider_status": provider_status,
            "tenant_id": tenant_id,
            "organization_id": organization_id,
            "correlation_id": uuid.uuid4().hex,
            "provider": "kra",
            "reason": provider_reason,
        }
        if isinstance(provider_response.get("pin_active"), bool):
            api_result["pin_active"] = provider_response["pin_active"]
        if isinstance(provider_response.get("name_matches"), bool):
            api_result["name_matches"] = provider_response["name_matches"]

        return api_result
