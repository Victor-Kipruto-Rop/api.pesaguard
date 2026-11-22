from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

from environment import runtime_environment
from sqlalchemy import update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .core.enums import CommunicationChannel
from .models import CommunicationConsent, CommunicationOtpChallenge, CommunicationPreference, CommunicationTemplate


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def create_template(session: Session, *, tenant_id: str, slug: str, channel: CommunicationChannel, body: str, variables: list[str]) -> CommunicationTemplate:
    latest = session.query(CommunicationTemplate).filter_by(tenant_id=tenant_id, slug=slug).order_by(CommunicationTemplate.version.desc()).first()
    template = CommunicationTemplate(
        id=f"template_{uuid.uuid4().hex}", tenant_id=tenant_id, slug=slug,
        version=(latest.version + 1 if latest else 1), channel=channel.value,
        body=body, variables=variables, status="draft",
    )
    session.add(template)
    session.flush()
    return template


def approve_template(session: Session, template: CommunicationTemplate, approver: str) -> CommunicationTemplate:
    template.status = "approved"
    template.approved_by = approver
    template.approved_at = utc_now()
    session.flush()
    return template


def render_template(template: CommunicationTemplate, values: dict[str, object]) -> str:
    missing = [name for name in (template.variables or []) if name not in values]
    if missing:
        raise ValueError(f"missing template variables: {', '.join(missing)}")
    return template.body.format_map(values)


def set_consent(session: Session, *, tenant_id: str, recipient: str, channel: CommunicationChannel, purpose: str, granted: bool, source: str = "api") -> CommunicationConsent:
    consent = session.query(CommunicationConsent).filter_by(tenant_id=tenant_id, recipient=recipient, channel=channel.value).one_or_none()
    if consent is None:
        consent = CommunicationConsent(id=f"consent_{uuid.uuid4().hex}", tenant_id=tenant_id, recipient=recipient, channel=channel.value, purpose=purpose)
        session.add(consent)
    consent.purpose, consent.granted, consent.source, consent.updated_at = purpose, int(granted), source, utc_now()
    session.flush()
    return consent


def is_allowed_now(preference: CommunicationPreference | None, *, now: datetime | None = None) -> bool:
    if preference is None or not preference.quiet_hours_start or not preference.quiet_hours_end:
        return True
    current = (now or utc_now()).astimezone(ZoneInfo(preference.timezone)).strftime("%H:%M")
    start, end = preference.quiet_hours_start, preference.quiet_hours_end
    return not (start <= current < end if start < end else current >= start or current < end)


def _otp_pepper() -> str:
    pepper = os.getenv("OTP_HMAC_SECRET", "").strip() or os.getenv("PESAGUARD_OTP_HASH_PEPPER", "").strip()
    if not pepper:
        if runtime_environment() in {"production", "staging"}:
            raise RuntimeError("OTP_HMAC_SECRET is required in production and staging.")
        pepper = "pesaguard-dev-otp-pepper"
    return pepper


def _hash_otp(code: str, *, purpose: str, user_id: str, salt: str) -> str:
    message = f"{purpose}:{user_id}:{salt}:{code}".encode("utf-8")
    return hmac.new(_otp_pepper().encode("utf-8"), message, hashlib.sha256).hexdigest()


def _env_int(name: str, default: int) -> int:
    try:
        return max(1, int(os.getenv(name, str(default))))
    except ValueError:
        return default


class OtpRateLimited(ValueError):
    """Raised when OTP issuance exceeds configured abuse thresholds."""

    def __init__(self, message: str, *, reason: str, retry_after_seconds: int = 60):
        super().__init__(message)
        self.reason = reason
        self.retry_after_seconds = retry_after_seconds


def issue_otp(
    session: Session,
    *,
    tenant_id: str,
    recipient: str,
    purpose: str,
    ttl_seconds: int | None = None,
    ip_address: str | None = None,
    context: dict | None = None,
    risk_level: str = "normal",
    allow_immediate_retry: bool = False,
    now: datetime | None = None,
) -> tuple[CommunicationOtpChallenge, str]:
    """Issue a hardened six-digit OTP with a fixed expiry, cooldown, and attempt limit."""
    now = now or utc_now()
    cooldown = 60
    recipient_hourly = _env_int("PESAGUARD_OTP_RECIPIENT_HOURLY_LIMIT", 5)
    ip_hourly = _env_int("PESAGUARD_OTP_IP_HOURLY_LIMIT", 20)
    ttl_seconds = 300
    max_attempts = 5

    window_start = now - timedelta(hours=1)

    last = (
        session.query(CommunicationOtpChallenge)
        .filter_by(tenant_id=tenant_id, recipient=recipient, purpose=purpose)
        .order_by(CommunicationOtpChallenge.created_at.desc())
        .first()
    )
    last_sent_at = (
        getattr(last, "last_sent_at", None) or getattr(last, "created_at", None)
        if last is not None else None
    )
    if last is not None and last_sent_at and not allow_immediate_retry:
        last_sent_at = last_sent_at if last_sent_at.tzinfo else last_sent_at.replace(tzinfo=timezone.utc)
        elapsed = (now - last_sent_at).total_seconds()
        if elapsed < cooldown:
            raise OtpRateLimited(
                "otp resend cooldown is active for this recipient",
                reason="resend_cooldown",
                retry_after_seconds=int(cooldown - elapsed) + 1,
            )

    recipient_count = (
        session.query(CommunicationOtpChallenge)
        .filter(
            CommunicationOtpChallenge.tenant_id == tenant_id,
            CommunicationOtpChallenge.recipient == recipient,
            CommunicationOtpChallenge.created_at >= window_start,
        )
        .count()
    )
    if recipient_count >= recipient_hourly:
        raise OtpRateLimited(
            "otp request limit reached for this recipient",
            reason="recipient_rate_limited",
            retry_after_seconds=3600,
        )

    if ip_address:
        ip_count = (
            session.query(CommunicationOtpChallenge)
            .filter(
                CommunicationOtpChallenge.tenant_id == tenant_id,
                CommunicationOtpChallenge.ip_address == ip_address,
                CommunicationOtpChallenge.created_at >= window_start,
            )
            .count()
        )
        if ip_count >= ip_hourly:
            raise OtpRateLimited(
                "otp request limit reached for this network",
                reason="ip_rate_limited",
                retry_after_seconds=3600,
            )

    code = f"{secrets.randbelow(900_000) + 100_000:06d}"
    context_values = dict(context or {})
    user_id = str(context_values.get("user_id") or recipient)
    session.query(CommunicationOtpChallenge).filter(
        CommunicationOtpChallenge.tenant_id == tenant_id,
        CommunicationOtpChallenge.recipient == recipient,
        CommunicationOtpChallenge.purpose == purpose,
        CommunicationOtpChallenge.consumed_at.is_(None),
    ).update({CommunicationOtpChallenge.consumed_at: now}, synchronize_session="fetch")
    challenge_id = f"otp_{uuid.uuid4().hex}"
    challenge = CommunicationOtpChallenge(
        id=challenge_id,
        tenant_id=tenant_id,
        recipient=recipient,
        purpose=purpose,
        code_hash=_hash_otp(code, purpose=purpose, user_id=user_id, salt=challenge_id),
        max_attempts=max_attempts,
        ip_address=ip_address,
        context_json=context_values,
        expires_at=now + timedelta(seconds=ttl_seconds),
        last_sent_at=now,
        created_at=now,
    )
    session.add(challenge)
    try:
        session.flush()
    except IntegrityError as exc:
        raise OtpRateLimited(
            "concurrent otp issuance is in progress",
            reason="concurrent_resend",
            retry_after_seconds=60,
        ) from exc
    return challenge, code


def verify_otp(session: Session, challenge: CommunicationOtpChallenge, code: str, *, now: datetime | None = None) -> bool:
    now = now or utc_now()
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    else:
        now = now.astimezone(timezone.utc)
    for _ in range(challenge.max_attempts + 1):
        session.refresh(challenge)
        expires_at = challenge.expires_at
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
        if challenge.consumed_at or expires_at <= now or challenge.attempts >= challenge.max_attempts:
            return False

        attempts = challenge.attempts
        next_attempts = attempts + 1
        user_id = str((challenge.context_json or {}).get("user_id") or challenge.recipient)
        valid = hmac.compare_digest(
            challenge.code_hash,
            _hash_otp(code, purpose=challenge.purpose, user_id=user_id, salt=challenge.id),
        )
        values = {CommunicationOtpChallenge.attempts: next_attempts}
        conditions = [
            CommunicationOtpChallenge.id == challenge.id,
            CommunicationOtpChallenge.attempts == attempts,
            CommunicationOtpChallenge.consumed_at.is_(None),
            CommunicationOtpChallenge.expires_at > now,
        ]
        if valid:
            values[CommunicationOtpChallenge.consumed_at] = now
        elif next_attempts >= challenge.max_attempts:
            values[CommunicationOtpChallenge.code_hash] = ""
            values[CommunicationOtpChallenge.consumed_at] = now
            conditions.append(CommunicationOtpChallenge.code_hash == challenge.code_hash)

        result = session.execute(
            update(CommunicationOtpChallenge)
            .where(*conditions)
            .values(values)
            .execution_options(synchronize_session=False)
        )
        if result.rowcount == 1:
            session.refresh(challenge)
            if not valid:
                try:
                    from metrics import record_security_event
                    record_security_event()
                except Exception:
                    pass
            return valid

    session.refresh(challenge)
    return False