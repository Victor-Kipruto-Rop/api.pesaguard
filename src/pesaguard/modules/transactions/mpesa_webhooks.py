"""Daraja callback routes for organization-correlated M-Pesa operations."""

from __future__ import annotations

import logging
from typing import Any

from flask import Blueprint, jsonify, request
from metrics import record_security_event
from sqlalchemy.exc import SQLAlchemyError

from pesaguard.integrations.mpesa.configuration import MpesaConfigurationError

logger = logging.getLogger("pesaguard.mpesa.operation_callbacks")


def create_mpesa_operation_webhook_blueprint(operation_service: Any) -> Blueprint:
    blueprint = Blueprint("mpesa_operation_webhooks", __name__)

    @blueprint.post(
        "/webhook/mpesa/<environment>/<service_code>/<callback_type>",
        endpoint="mpesa_operation_callback",
    )
    def mpesa_operation_callback(environment: str, service_code: str, callback_type: str):
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict) or not payload:
            record_security_event()
            return jsonify({"ResultCode": 1, "ResultDesc": "Invalid callback"}), 400
        try:
            result, status_code = operation_service.ingest_callback(
                environment,
                service_code.upper(),
                callback_type,
                request.args.get("token"),
                payload,
            )
        except SQLAlchemyError as error:
            logger.error(
                "M-Pesa operation callback persistence failed (error_type=%s).",
                type(error).__name__,
            )
            return jsonify({"ResultCode": 1, "ResultDesc": "Temporary processing error"}), 500
        except MpesaConfigurationError:
            logger.error("M-Pesa operation callback verification is not configured.")
            return jsonify({"ResultCode": 1, "ResultDesc": "Callback verification unavailable"}), 503
        if status_code in {400, 403, 404, 409}:
            record_security_event()
            logger.warning(
                "M-Pesa operation callback rejected",
                extra={
                    "environment": environment,
                    "service_code": service_code.upper(),
                    "callback_type": callback_type,
                    "response_code": result.get("ResultCode"),
                },
            )
        return jsonify(result), status_code

    return blueprint
