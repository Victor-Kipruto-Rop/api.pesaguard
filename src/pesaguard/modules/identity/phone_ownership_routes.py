"""Signed-in WhatsApp phone ownership proof for notifications, not authentication."""

from __future__ import annotations

import hashlib
import hmac
import re
from datetime import datetime, timedelta, timezone

from flask import Blueprint, jsonify, request
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from pesaguard.core.config.environment import runtime_environment

from pesaguard.modules.identity.otp import OtpRateLimited, _otp_pepper, issue_otp, verify_otp
from pesaguard.modules.identity.phone_otp_transport import (
    configured_phone_ownership_provider,
    is_supported_phone,
    submit_phone_ownership_code,
)
from pesaguard.modules.notifications.models import CommunicationOtpChallenge
from pesaguard_backend_pipeline.action_audit import ActionAuditEntry
from pesaguard_backend_pipeline.auth_rbac import get_current_user, require_auth
from pesaguard_backend_pipeline.models import UserAccount, UserIdentity
from pesaguard_backend_pipeline.rate_limiter import rate_limit
from pesaguard_backend_pipeline.security_helpers import get_client_ip

_PURPOSE = "notification_phone_ownership"


def _error(error: str, status: int, *, retry_after: int | None = None):
    response = jsonify({"error": error})
    response.headers["Cache-Control"] = "no-store"
    if retry_after:
        response.headers["Retry-After"] = str(retry_after)
    return response, status


def _active_identity(session, principal, *, lock: bool = True):
    """Acquire locks in the same order as the account profile update route."""
    users = session.query(UserAccount).filter_by(
        id=principal.user_id, tenant_id=principal.tenant_id, status="active"
    )
    user = (users.with_for_update() if lock else users).one_or_none()
    if user is None or (user.attributes or {}).get("email_verified") is not True:
        return None
    identities = session.query(UserIdentity).filter_by(
        user_id=user.id, tenant_id=user.tenant_id, status="ACTIVE", email_verified=True
    )
    return (identities.with_for_update() if lock else identities).one_or_none()


def _private_key(scope: str, value: str) -> bytes:
    material = f"{_PURPOSE}:{scope}:{value}".encode("utf-8")
    return hmac.new(_otp_pepper().encode("utf-8"), material, hashlib.sha256).digest()


def _recipient_key(phone: str) -> str:
    # Correlate requests to the same phone for abuse limits across tenant boundaries,
    # without keeping the raw number or a reversible identifier in the OTP ledger.
    return "notification-phone:" + _private_key("recipient", phone).hex()


def _reserve_abuse_window(session, *, recipient: str, ip: str, now: datetime) -> int | None:
    """Return a conservative Retry-After; serialize paid sends across tenants."""
    dialect = session.get_bind().dialect.name
    if dialect == "postgresql":
        for scope, value in (("deployment-lock", "core"), ("recipient-lock", recipient), ("network-lock", ip)):
            lock_key = int.from_bytes(_private_key(scope, value)[:8], "big", signed=True)
            if not session.scalar(text("SELECT pg_try_advisory_xact_lock(:key)"), {"key": lock_key}):
                return 60
    elif runtime_environment() != "test":
        return 60

    recent = session.query(CommunicationOtpChallenge).filter(
        CommunicationOtpChallenge.purpose == _PURPOSE,
        CommunicationOtpChallenge.created_at >= now - timedelta(hours=1),
    )
    recipient_activity = recent.filter(CommunicationOtpChallenge.recipient == recipient)
    if recipient_activity.filter(CommunicationOtpChallenge.created_at > now - timedelta(seconds=60)).first():
        return 60
    if (
        recipient_activity.limit(5).count() >= 5
        or recent.filter(CommunicationOtpChallenge.ip_address == ip).limit(12).count() >= 12
        or recent.limit(30).count() >= 30
    ):
        return 3600
    return None


def _version(identity: UserIdentity) -> str:
    modified = identity.updated_at or identity.created_at
    if modified.tzinfo is None:
        modified = modified.replace(tzinfo=timezone.utc)
    return modified.astimezone(timezone.utc).isoformat()


def create_phone_ownership_blueprint(session_factory):
    bp = Blueprint("notification_phone_ownership", __name__)

    @bp.get("/auth/account/phone-verification")
    @require_auth()
    def status():
        try:
            with session_factory() as session:
                identity = _active_identity(session, get_current_user(), lock=False)
                if identity is None:
                    return _error("account_unavailable", 403)
                phone_verified = bool(identity.phone_verified and identity.phone_verified_at)
                enabled = configured_phone_ownership_provider() is not None
                response = jsonify({
                    "enabled": enabled,
                    "phone_verified": phone_verified,
                    "can_verify": enabled and not phone_verified and is_supported_phone(identity.phone or ""),
                })
                response.headers["Cache-Control"] = "no-store"
                return response, 200
        except SQLAlchemyError:
            return _error("phone_verification_unavailable", 503)

    @bp.post("/auth/account/phone-verification/start")
    @rate_limit(max_requests_per_minute=3, tokens_per_request=1, endpoint_name="phone_ownership_start", fail_closed=True)
    @require_auth()
    def start():
        provider = configured_phone_ownership_provider()
        if provider is None:
            return _error("phone_verification_unavailable", 503)
        # Start never takes a recipient as input. Use the caller's persisted profile.
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict) or set(payload) != {"consent"} or payload["consent"] is not True:
            return _error("whatsapp_verification_consent_required", 400)
        principal = get_current_user()
        ip = get_client_ip(request)
        if not ip:
            return _error("phone_verification_unavailable", 503)
        now = datetime.now(timezone.utc)
        try:
            with session_factory() as session:
                identity = _active_identity(session, principal)
                if identity is None:
                    return _error("account_unavailable", 403)
                phone = identity.phone or ""
                if not is_supported_phone(phone):
                    return _error("phone_verification_requires_kenyan_number", 409)
                if identity.phone_verified and identity.phone_verified_at:
                    return _error("phone_already_verified", 409)
                # Independently cap requests per account, even if the profile phone changes.
                count = session.query(CommunicationOtpChallenge).filter(
                    CommunicationOtpChallenge.tenant_id == identity.tenant_id,
                    CommunicationOtpChallenge.purpose == _PURPOSE,
                    CommunicationOtpChallenge.context_json["user_id"].as_string() == identity.user_id,
                    CommunicationOtpChallenge.created_at >= now - timedelta(hours=1),
                ).count()
                if count >= 3:
                    return _error("phone_verification_rate_limited", 429, retry_after=3600)
                recipient = _recipient_key(phone)
                retry_after = _reserve_abuse_window(session, recipient=recipient, ip=ip, now=now)
                if retry_after is not None:
                    return _error("phone_verification_rate_limited", 429, retry_after=retry_after)
                challenge, code = issue_otp(
                    session,
                    tenant_id=identity.tenant_id,
                    recipient=recipient,
                    purpose=_PURPOSE,
                    ip_address=ip,
                    context={
                        "user_id": identity.user_id,
                        "phone_profile_version": _version(identity),
                        "whatsapp_verification_requested_at": now.isoformat(),
                    },
                    now=now,
                )
                challenge_id = challenge.id
                expires_at = challenge.expires_at.isoformat()
                session.commit()
        except OtpRateLimited as exc:
            return _error("phone_verification_rate_limited", 429, retry_after=exc.retry_after_seconds)
        except SQLAlchemyError:
            return _error("phone_verification_unavailable", 503)

        outcome = submit_phone_ownership_code(
            provider, tenant_id=principal.tenant_id, challenge_id=challenge_id, phone=phone, code=code,
        )
        if outcome == "rejected":
            # A failed delivery still consumes issuance quota. Never auto-retry.
            return _error("phone_verification_unavailable", 503)
        response = jsonify({
            "challenge_id": challenge_id,
            "expires_at": expires_at,
            "delivery_state": outcome,
        })
        response.headers["Cache-Control"] = "no-store"
        return response, 202

    @bp.post("/auth/account/phone-verification/confirm")
    @rate_limit(max_requests_per_minute=8, tokens_per_request=1, endpoint_name="phone_ownership_confirm", fail_closed=True)
    @require_auth()
    def confirm():
        if configured_phone_ownership_provider() is None:
            return _error("phone_verification_unavailable", 503)
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict) or set(payload) != {"challenge_id", "code"}:
            return _error("invalid_request", 400)
        challenge_id, code = payload["challenge_id"], payload["code"]
        if (
            not isinstance(challenge_id, str) or not re.fullmatch(r"otp_[0-9a-f]{32}", challenge_id)
            or not isinstance(code, str) or not re.fullmatch(r"[0-9]{6}", code)
        ):
            return _error("invalid_request", 400)
        principal = get_current_user()
        try:
            with session_factory() as session:
                identity = _active_identity(session, principal)
                if identity is None:
                    return _error("account_unavailable", 403)
                phone = identity.phone or ""
                if not is_supported_phone(phone):
                    return _error("invalid_phone_verification_code", 400)
                challenge = session.query(CommunicationOtpChallenge).filter_by(
                    id=challenge_id,
                    tenant_id=identity.tenant_id,
                    recipient=_recipient_key(phone),
                    purpose=_PURPOSE,
                ).with_for_update().one_or_none()
                context = (challenge.context_json or {}) if challenge else {}
                if (
                    challenge is None
                    or context.get("user_id") != identity.user_id
                    or context.get("phone_profile_version") != _version(identity)
                ):
                    return _error("invalid_phone_verification_code", 400)
                if not verify_otp(session, challenge, code):
                    session.commit()  # Preserve the shared attempt counter.
                    return _error("invalid_phone_verification_code", 400)
                now = datetime.now(timezone.utc)
                identity.phone_verified = True
                identity.phone_verified_at = now
                session.add(ActionAuditEntry(
                    tenant_id=identity.tenant_id,
                    actor=identity.user_id,
                    actor_id=identity.user_id,
                    actor_type="user",
                    action="account.notification_phone.verified",
                    category="configuration",
                    outcome="success",
                    resource_type="user_identity",
                    resource_id=identity.user_id,
                    details={"purpose": "notification_contact"},
                    idempotency_key=f"phone-ownership:{challenge_id}",
                ))
                session.commit()
        except SQLAlchemyError:
            return _error("phone_verification_unavailable", 503)
        response = jsonify({"phone_verified": True})
        response.headers["Cache-Control"] = "no-store"
        return response, 200

    return bp
