from __future__ import annotations

from flask import Blueprint, current_app, jsonify, request

from .application.email_service import EmailService
from .application.notification_service import NotificationService
from .core.enums import CommunicationChannel, CommunicationPriority
from .core.interfaces import NotificationRequest
from .providers.factory import build_sms_provider, build_default_provider_for_channel
from .mailer import reply_to_address, sender_address


def create_webhook_blueprint(
    session_factory,
    provider_factory=build_sms_provider,
    require_auth_fn=None,
    current_user_fn=None,
    email_provider_factory=None,
):
    if require_auth_fn is None or current_user_fn is None:
        from auth_rbac import get_current_user as current_user_fn, require_auth as require_auth_fn

    blueprint = Blueprint("communications_webhooks", __name__)

    @blueprint.post("/api/v1/webhooks/reawap")
    def reawap_webhook():
        import hashlib
        import os

        from .whatsapp_alerts import process_verified_event, receipt_scope

        scope = receipt_scope()
        secret = os.getenv("PESAGUARD_REAWAP_WEBHOOK_SECRET", "").strip()
        if not scope or not secret:
            return "", 404
        request.max_content_length = min(request.max_content_length or 65536, 65536)
        body = request.get_data(cache=False)
        if len(body) > 65536:
            return "", 413
        from .providers.reawap import parse_reawap_webhook

        try:
            event = parse_reawap_webhook(
                body, request.headers.get("Reawap-Signature", ""),
                secret=secret, expected_number_id=scope[2],
            )
        except ValueError:
            return "", 401
        if event is None:
            return "", 204
        try:
            with session_factory() as session:
                process_verified_event(session, event, payload_hash=hashlib.sha256(body).hexdigest())
                session.commit()
        except Exception:
            # Acknowledgement follows commit; delivery events can safely retry.
            current_app.logger.warning("Reawap receipt persistence did not complete")
            return "", 503
        return "", 204

    @blueprint.post("/api/v1/communications/sms")
    @require_auth_fn("send:communications")
    def send_sms():
        return jsonify({
            "error": {
                "code": "SMS_NOT_SUPPORTED",
                "message": "SMS notifications are not supported.",
            }
        }), 410

    @blueprint.post("/api/v1/communications/email")
    @require_auth_fn("send:communications")
    def send_email():
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"error": {"code": "INVALID_REQUEST", "message": "A JSON object is required."}}), 400
        user = current_user_fn()
        tenant_id = getattr(user, "tenant_id", None)
        recipient = payload.get("recipient")
        message = payload.get("message")
        idempotency_key = payload.get("idempotency_key") or request.headers.get("Idempotency-Key")
        if (
            not tenant_id
            or not isinstance(recipient, str)
            or len(recipient) > 254
            or not isinstance(message, str)
            or not message.strip()
            or len(message) > 12000
            or not isinstance(idempotency_key, str)
            or not idempotency_key.strip()
            or len(idempotency_key) > 255
        ):
            return jsonify({"error": {"code": "INVALID_REQUEST", "message": "recipient, message (1-12000 characters), and a valid idempotency_key are required."}}), 400

        session = session_factory()
        try:
            priority = CommunicationPriority(str(payload.get("priority", "normal")).lower())
            provider = (
                email_provider_factory()
                if email_provider_factory is not None
                else build_default_provider_for_channel(CommunicationChannel.EMAIL)
            )
            if getattr(provider, "name", None) not in {"resend", "smtp"}:
                raise RuntimeError("Application email delivery requires the configured SMTP or Resend provider.")
            variables = payload.get("variables") or {}
            if not isinstance(variables, dict):
                return jsonify({"error": {"code": "INVALID_REQUEST", "message": "variables must be an object."}}), 400
            # Sender identity and provider are deployment-controlled.
            variables = {
                key: value
                for key, value in variables.items()
                if key not in {"html", "from", "from_email", "reply_to", "headers", "action_url"}
            }
            subject = payload.get("subject") or variables.get("subject") or "PesaGuard account notification"
            if not isinstance(subject, str) or not subject.strip() or len(subject) > 200:
                return jsonify({"error": {"code": "INVALID_REQUEST", "message": "subject must contain 1 to 200 characters."}}), 400
            sender = sender_address("application_email")
            variables.update({
                "subject": subject.strip(),
                "from_email": sender,
                "reply_to": reply_to_address(),
                "purpose": "application_email",
                "tags": [
                    {"name": "product", "value": "pesaguard"},
                    {"name": "channel", "value": "communications"},
                ],
            })
            email_service = EmailService(session, provider=provider)
            notification = email_service.enqueue(
                NotificationRequest(
                    tenant_id=tenant_id,
                    recipient=recipient,
                    message=message,
                    channel=CommunicationChannel.EMAIL,
                    priority=priority,
                    idempotency_key=idempotency_key,
                    template_id=payload.get("template_id"),
                    variables=variables,
                    correlation_id=request.headers.get("X-Correlation-ID"),
                    trace_id=request.headers.get("X-Trace-ID"),
                )
            )
            session.commit()
            return jsonify({"id": notification.id, "status": notification.status, "tenant_id": tenant_id}), 202
        except (TypeError, ValueError) as exc:
            session.rollback()
            return jsonify({"error": {"code": "INVALID_REQUEST", "message": str(exc)}}), 400
        except Exception:
            session.rollback()
            current_app.logger.exception("Email communication send failed")
            return jsonify({"error": {"code": "COMMUNICATION_SEND_FAILED", "message": "Communication could not be submitted."}}), 502
        finally:
            session.close()

    return blueprint
