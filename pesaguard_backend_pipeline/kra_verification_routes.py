"""KRA PIN verification routes."""

from __future__ import annotations

from typing import Optional

from flask import Blueprint, jsonify, request

from auth_rbac import get_current_user, require_auth
from integrations.kra.service import KraVerificationService


def create_kra_verification_blueprint(service: Optional[KraVerificationService] = None):
    """Create a tenant-scoped KRA verification blueprint."""
    blueprint = Blueprint("kra_verification", __name__)
    verification_service = service or KraVerificationService()

    @blueprint.route("/api/v1/kra/verification", methods=["POST"])
    @require_auth()
    def submit_verification():
        payload = request.get_json(silent=True) or {}
        if not isinstance(payload, dict):
            return jsonify({"error": "invalid_request", "message": "A JSON object is required."}), 400

        pin = payload.get("pin") or payload.get("KRAPIN")
        legal_name = (
            payload.get("legal_name")
            or payload.get("declared_legal_name")
            or payload.get("organization_name")
            or payload.get("legalRegisteredName")
        )
        if pin is None or str(pin).strip() == "":
            return jsonify({"error": "invalid_request", "message": "KRA PIN is required."}), 400
        if legal_name is None or str(legal_name).strip() == "":
            return jsonify({"error": "invalid_request", "message": "Declared legal name is required."}), 400

        principal = get_current_user()
        tenant_id = getattr(principal, "tenant_id", None)
        organization_id = getattr(principal, "organization_id", None)
        if not principal or not tenant_id:
            return jsonify({"error": "authentication_required", "message": "Authentication is required."}), 401
        if (
            (payload.get("tenant_id") is not None and payload["tenant_id"] != tenant_id)
            or (
                payload.get("organization_id") is not None
                and payload["organization_id"] != organization_id
            )
        ):
            return jsonify({"error": "access_denied", "message": "The requested organization is not available."}), 403
        if not organization_id:
            return jsonify({
                "error": "workspace_required",
                "message": "Complete workspace setup before submitting organization verification.",
            }), 409

        try:
            result = verification_service.submit_verification(
                pin=pin,
                declared_legal_name=legal_name,
                tenant_id=tenant_id,
                organization_id=organization_id,
            )
        except ValueError as exc:
            return jsonify({"error": "invalid_request", "message": str(exc)}), 400
        return jsonify(result), 200

    @blueprint.route("/api/v1/kra/provider-status", methods=["GET"])
    @require_auth()
    def provider_status():
        provider_config = verification_service.provider.config
        config = provider_config.as_redacted_dict()
        ready = provider_config.is_ready()
        return jsonify({
            "provider": "kra",
            "enabled": config["enabled"],
            "environment": config["environment"],
            "ready": ready,
            "status": (
                "available"
                if ready
                else "not_ready"
                if config["enabled"]
                else "disabled"
            ),
        }), 200

    return blueprint
