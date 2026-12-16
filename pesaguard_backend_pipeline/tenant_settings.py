"""
Flask REST API Blueprint for PesaGuard Tenant Settings & Alert Testing.

Exposes management routes for retrieving tenant configuration parameters, patching
notification thresholds and data residency preferences, and dispatching test alerts.
"""

from __future__ import annotations

import logging
from typing import Any, Dict

from flask import Blueprint, jsonify, request, g

from pesaguard_backend_pipeline.alerting_service import AlertingService
from pesaguard.modules.identity.auth_rbac import AuthRBAC, AuthenticationUnavailable
from pesaguard_backend_pipeline.rbac import PERM_MANAGE_SETTINGS, PERM_VIEW_SETTINGS
from pesaguard_backend_pipeline.security_helpers import is_payload_within_limit, sanitize_error_message
from pesaguard_backend_pipeline.tenant_settings_store import TenantSettingsStore

logger = logging.getLogger("pesaguard.settings_api")

settings_bp = Blueprint("settings_api", __name__, url_prefix="/api/v1/settings")
settings_store = TenantSettingsStore()


def _get_current_context(required_permission: str):
    """Return authenticated tenant context after checking canonical RBAC."""
    user = getattr(g, "user", None)
    if user is None:
        return None, (jsonify({"error": "unauthorized", "message": "Authentication is required."}), 401)
    tenant_id = getattr(user, "tenant_id", None)
    if not isinstance(tenant_id, str) or not tenant_id.strip():
        return None, (jsonify({"error": "unauthorized", "message": "Authenticated tenant context is required."}), 401)
    try:
        if not AuthRBAC.check_permission(user, required_permission):
            return None, (jsonify({"error": "forbidden", "message": "Insufficient permissions for this action."}), 403)
    except AuthenticationUnavailable:
        return None, (jsonify({"error": "authorization_unavailable", "message": "Authorization is temporarily unavailable."}), 503)
    return (tenant_id, user), None


@settings_bp.route("", methods=["GET"])
def get_tenant_settings():
    """Retrieve full merged settings configuration for the active tenant."""
    context, error = _get_current_context(PERM_VIEW_SETTINGS)
    if error:
        return error
    tenant_id, _user = context

    try:
        cfg = settings_store.get(tenant_id)
        residency = settings_store.get_residency_context(tenant_id)
        
        return jsonify({
            "status": "success",
            "tenant_id": tenant_id,
            "settings": cfg,
            "residency_compliance": residency,
        }), 200
    except Exception as exc:
        logger.exception("Error retrieving settings for tenant_id=%s: %s", tenant_id, exc)
        return jsonify({"error": "internal_error", "message": sanitize_error_message(exc)}), 500


@settings_bp.route("", methods=["PATCH"])
def update_tenant_settings():
    """Update settings parameters for the active tenant."""
    if not is_payload_within_limit(request):
        return jsonify({"error": "payload_too_large", "message": "Request payload exceeds size limit."}), 413

    context, error = _get_current_context(PERM_MANAGE_SETTINGS)
    if error:
        return error
    tenant_id, user = context
    role = ",".join(getattr(user, "roles", []) or [])

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "invalid_json", "message": "Request body must be a valid JSON object."}), 400

    try:
        updated_cfg = settings_store.update(tenant_id, payload)
        logger.info("Successfully updated settings for tenant_id=%s by role=%s", tenant_id, role)
        
        return jsonify({
            "status": "success",
            "message": "Tenant settings updated successfully.",
            "tenant_id": tenant_id,
            "settings": updated_cfg,
        }), 200
    except Exception as exc:
        logger.exception("Error updating settings for tenant_id=%s: %s", tenant_id, exc)
        return jsonify({"error": "update_failed", "message": sanitize_error_message(exc)}), 500


@settings_bp.route("/test-alert", methods=["POST"])
def trigger_test_alert():
    """Send a test verification notification to tenant's configured alert channels."""
    context, error = _get_current_context(PERM_MANAGE_SETTINGS)
    if error:
        return error
    tenant_id, _user = context

    payload = request.get_json(silent=True) or {}
    target_channel = payload.get("channel")  # Optional override: 'slack', 'sms', 'email'

    try:
        tenant_cfg = settings_store.get(tenant_id)
        alert_service = AlertingService(tenant_settings=tenant_cfg)

        test_evaluation: Dict[str, Any] = {
            "trans_id": "TEST-PING-001",
            "tenant_id": tenant_id,
            "status": "needs_review",
            "severity": "warning",
            "anomalies": ["test_alert_verification"],
            "match": {"match_type": "none", "reason": "System verification test ping"},
        }

        dispatch_result = alert_service.handle_discrepancy(test_evaluation, override_channel=target_channel)

        return jsonify({
            "status": "success",
            "message": "Test alert successfully dispatched.",
            "tenant_id": tenant_id,
            "result": dispatch_result,
        }), 200

    except Exception as exc:
        logger.exception("Failed to dispatch test alert for tenant_id=%s: %s", tenant_id, exc)
        return jsonify({"error": "alert_dispatch_failed", "message": sanitize_error_message(exc)}), 500
