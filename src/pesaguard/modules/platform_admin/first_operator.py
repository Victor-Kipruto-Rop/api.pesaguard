"""Opt-in, operator-issued first Super Admin enrollment. No public issuance."""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import os
import re
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Callable

from sqlalchemy import func, or_, text

from pesaguard.core.config.environment import runtime_environment
from pesaguard.modules.identity.auth_rbac import FIRST_PLATFORM_OPERATOR_TENANT
from pesaguard_backend_pipeline.models import (
    AuditEvent, FirstPlatformOperatorSetup, MFAFactor, UserAccount, UserIdentity,
)

PATH = "/platform-setup"
TENANT = FIRST_PLATFORM_OPERATOR_TENANT
LIFETIME = timedelta(minutes=20)
ATTEMPTS = 5
_HOSTS = {
    "production": ("https://api.pesaguard.co.ke", "https://admin.pesaguard.co.ke"),
    "staging": ("https://api.staging.pesaguard.co.ke", "https://staging-admin.pesaguard.co.ke"),
}
_TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
_CODE = re.compile(r"[0-9a-f]{16}")
_EMAIL = re.compile(r"[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+")
_REFERENCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:@/-]{1,127}")


class SetupUnavailable(RuntimeError):
    pass


@dataclass(frozen=True)
class Config:
    environment: str
    origin: str
    admin_origin: str
    email: str


@dataclass(frozen=True)
class Invitation:
    attempt_id: str
    link: str = field(repr=False)
    code: str = field(repr=False)


def config() -> Config:
    if os.getenv("PESAGUARD_FIRST_OPERATOR_ENABLED") != "1":
        raise SetupUnavailable("First-operator setup is disabled")
    environment = runtime_environment()
    origins = _HOSTS.get(environment)
    if not origins:
        raise SetupUnavailable("First-operator setup requires staging or production")
    api, admin = origins
    if (os.getenv("PESAGUARD_PUBLIC_API_BASE_URL") or "").rstrip("/") != api or (
        os.getenv("PESAGUARD_ADMIN_APP_URL") or ""
    ).rstrip("/") != admin:
        raise SetupUnavailable("The configured public API and Admin origins do not match this environment")
    if (os.getenv("PESAGUARD_DEV_AUTH_BYPASS") or "").strip().lower() in {"1", "true", "yes", "on"}:
        raise SetupUnavailable("Development authentication bypass must be disabled")
    email = (os.getenv("PESAGUARD_FIRST_OPERATOR_EMAIL") or "").strip().lower()
    if not _EMAIL.fullmatch(email) or len(email) > 254:
        raise SetupUnavailable("Set one approved operator mailbox")
    return Config(environment, api, admin, email)


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _mail_digest(token: str, code: str) -> str:
    return _digest(f"platform-setup-mail:{token}:{code}")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _slot(db):
    if db.get_bind().dialect.name != "postgresql":
        raise SetupUnavailable("Setup requires the PostgreSQL primary")
    db.execute(text("SET LOCAL lock_timeout = '3s'"))
    return db.query(FirstPlatformOperatorSetup).filter_by(id=1).with_for_update().one()


def _lock_identity_writes(db) -> None:
    # Also serialize against other writers that do not know about the setup latch.
    # Reads remain available; fail promptly rather than block the account table.
    db.execute(text("SET LOCAL lock_timeout = '3s'"))
    db.execute(text("LOCK TABLE user_accounts, iam_user_identities IN SHARE ROW EXCLUSIVE MODE"))


def _inventory(db, email: str) -> None:
    admin_exists = db.execute(text("""
        SELECT EXISTS (
            SELECT 1 FROM user_accounts AS u
            CROSS JOIN LATERAL jsonb_array_elements_text(
                CASE WHEN jsonb_typeof(u.roles::jsonb) = 'array'
                     THEN u.roles::jsonb ELSE '[]'::jsonb END
            ) AS role(name)
            WHERE regexp_replace(lower(btrim(role.name)), '[ _/]', '-', 'g')
                  IN ('super-admin', 'platform-admin', 'superadmin')
        )
    """)).scalar_one()
    if admin_exists:
        raise SetupUnavailable("A Super Admin already exists")
    # Admin's global email login intentionally rejects ambiguous accounts.
    if db.query(UserAccount.id).filter(or_(
        func.lower(func.trim(UserAccount.email)) == email,
        UserAccount.canonical_email == email,
    )).first() or db.query(UserIdentity.user_id).filter(
        func.lower(func.trim(UserIdentity.email)) == email,
    ).first():
        raise SetupUnavailable("That mailbox is already used by a Core account; choose an unused mailbox")


def _audit(db, row, event: str, *, user_id: str | None = None) -> None:
    db.add(AuditEvent(
        id=secrets.token_hex(16), tenant_id=TENANT,
        event_key=f"first-platform-operator:{row.attempt_id}:{event}",
        event_type=f"platform.first_operator.{event}", aggregate_type="platform_operator_setup",
        aggregate_id=row.attempt_id, actor=row.authorizer,
        payload_hash=_digest(f"{row.attempt_id}:{row.environment}:{row.authorizer}:{row.change_ref}:{event}"),
        details={
            "environment": row.environment, "change_ref": row.change_ref,
            "recipient_sha256": _digest(row.recipient),
            **({"user_id": user_id, "role": "super-admin", "factor": "totp"} if user_id else {}),
        },
    ))


def _clear(row) -> None:
    row.link_hash = row.mail_code_hash = row.browser_hash = row.totp_encrypted = None


def _live(row, settings: Config) -> bool:
    return bool(
        not row.completed_at and row.environment == settings.environment
        and row.recipient == settings.email and row.expires_at and row.expires_at > _now()
        and row.failures < ATTEMPTS
    )


def issue(session, settings: Config, authorizer: str, change_ref: str) -> Invitation:
    """Reserve one attempt; never create an account or persist the raw credentials."""
    if not _REFERENCE.fullmatch(authorizer) or not _REFERENCE.fullmatch(change_ref):
        raise SetupUnavailable("Use a named authorizer and a traceable change reference")
    token, code = secrets.token_urlsafe(32), secrets.token_hex(8)
    with session.begin() as db:
        row = _slot(db)
        if row.completed_at or _live(row, settings):
            raise SetupUnavailable("Setup is already active or has completed")
        # A live attempt for a previous config must be explicitly revoked or expire.
        if row.expires_at and row.expires_at > _now() and (row.link_hash or row.browser_hash):
            raise SetupUnavailable("A prior attempt is still active")
        _lock_identity_writes(db)
        _inventory(db, settings.email)
        row.attempt_id = secrets.token_hex(16)
        row.recipient, row.environment = settings.email, settings.environment
        row.authorizer, row.change_ref = authorizer, change_ref
        row.expires_at, row.failures = _now() + LIFETIME, 0
        _clear(row)
        row.link_hash, row.mail_code_hash = _digest(token), _mail_digest(token, code)
        _audit(db, row, "authorized")
        attempt = row.attempt_id
    return Invitation(attempt, f"{settings.origin}{PATH}#{token}", code)


def revoke(session, settings: Config, *, attempt_id: str | None = None) -> bool:
    with session.begin() as db:
        row = _slot(db)
        if row.completed_at or row.environment != settings.environment or (
            attempt_id and row.attempt_id != attempt_id
        ) or not (row.link_hash or row.browser_hash):
            return False
        _clear(row)
        row.expires_at = _now()
        _audit(db, row, "revoked")
        return True


def _failure(db, row) -> None:
    row.failures += 1
    if row.failures >= ATTEMPTS:
        _clear(row)
        _audit(db, row, "attempt_limit")


def claim(session, settings: Config, token: str, code: str, encrypt: Callable[[str], str]):
    if not _TOKEN.fullmatch(token) or not _CODE.fullmatch(code):
        return None
    with session.begin() as db:
        row = _slot(db)
        if not _live(row, settings) or not row.link_hash or not hmac.compare_digest(row.link_hash, _digest(token)):
            return None
        if not row.mail_code_hash or not hmac.compare_digest(row.mail_code_hash, _mail_digest(token, code)):
            _failure(db, row)
            return None
        _inventory(db, settings.email)
        secret = base64.b32encode(secrets.token_bytes(20)).decode("ascii")
        browser = secrets.token_urlsafe(32)
        row.link_hash = row.mail_code_hash = None
        row.browser_hash = _digest(browser)
        row.totp_encrypted = encrypt(secret)
        row.failures = 0
        _audit(db, row, "mailbox_confirmed")
        return browser, secret


def finish(session, settings: Config, browser: str, password: str, code: str):
    from pesaguard_backend_pipeline import app_4_advanced_features as auth

    if not _TOKEN.fullmatch(browser) or not re.fullmatch(r"[0-9]{6}", code):
        return None, None
    # Validate a known browser before running breach screening or Argon2.
    with session.begin() as db:
        row = _slot(db)
        if not _valid_browser(row, settings, browser):
            return None, None
        secret = auth.decrypt_value(row.totp_encrypted)
        if auth._matching_totp_counter(secret, code) is None:
            _failure(db, row)
            return None, "That authenticator code did not match. Try a fresh code."
    if problem := auth._password_policy_error(password):
        return None, problem
    encoded = auth._argon2_hash_password(password)
    with session.begin() as db:
        row = _slot(db)
        if not _valid_browser(row, settings, browser):
            return None, None
        _lock_identity_writes(db)
        _inventory(db, settings.email)
        now = _now()
        if not _live(row, settings):
            return None, None
        match = auth._matching_totp_counter(auth.decrypt_value(row.totp_encrypted), code)
        if match is None:
            return None, "That code expired. Enter the next code from your authenticator."
        policy = auth._mfa_policy_for_tenant(TENANT, session=db)
        if "totp" not in policy["allowed_factors"] or not policy["recovery_code_count"]:
            raise SetupUnavailable("The configured platform MFA policy cannot complete this enrollment")
        user_id = "platform-operator-" + secrets.token_hex(16)
        name = "PesaGuard Platform Operator"
        account = UserAccount(
            id=user_id, tenant_id=TENANT, username=name, email=settings.email,
            roles=["super-admin"], status="active", mfa_enabled=True,
            # Platform login setup is complete; no organization is created or approved.
            attributes={"email_verified": True, "onboarding_completed": True, "platform_operator": True},
        )
        db.add(account)
        db.flush()
        db.add(UserIdentity(
            user_id=user_id, tenant_id=TENANT, external_id=user_id, email=settings.email,
            email_verified=True, email_verified_at=now, display_name=name, status="ACTIVE",
        ))
        auth._store_password_credential_hash(db, account, encoded, "first_platform_operator")
        db.add(MFAFactor(
            tenant_id=TENANT, user_id=user_id, factor_type="totp", factor_kind="totp",
            status="active", secret_encrypted=row.totp_encrypted, confirmed_at=now,
            last_used_counter=match, last_used_at=now,
        ))
        codes, hashes = auth._new_recovery_codes(policy["recovery_code_count"])
        auth._store_mfa_recovery_codes(db, TENANT, user_id, hashes)
        _clear(row)
        row.completed_at = now
        _audit(db, row, "completed", user_id=user_id)
        return codes, None


def _valid_browser(row, settings: Config, browser: str) -> bool:
    return bool(_live(row, settings) and row.browser_hash and row.totp_encrypted
                and hmac.compare_digest(row.browser_hash, _digest(browser)))


def _resend(invitation: Invitation, settings: Config) -> None:
    """Send only the one recipient; no tracking markup or persisted email outbox."""
    import requests

    key = os.getenv("RESEND_API_KEY", "")
    if not key.startswith("re_"):
        raise SetupUnavailable("Resend is not configured")
    subject = f"PesaGuard {settings.environment} Super Admin setup"
    body = (
        f"Open this one-time PesaGuard setup link within 20 minutes:\n{invitation.link}\n\n"
        f"On that page, enter this setup code: {invitation.code}\n"
        "Choose a new password and enroll your authenticator. Do not share either credential.\n"
        "If you did not request this setup, do not open the link."
    )
    response = requests.post(
        "https://api.resend.com/emails",
        timeout=(3, 12), allow_redirects=False,
        headers={"Authorization": f"Bearer {key}", "Idempotency-Key": f"first-operator-{invitation.attempt_id}"},
        json={"from": "PesaGuard Security <security@pesaguard.co.ke>", "to": [settings.email],
              "subject": subject, "text": body, "reply_to": "support@pesaguard.co.ke"},
    )
    if not 200 <= response.status_code < 300 or not response.json().get("id"):
        raise SetupUnavailable("Resend did not confirm acceptance")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check", "send-approved", "revoke"))
    parser.add_argument("--environment", choices=tuple(_HOSTS), required=True)
    parser.add_argument("--email", required=True)
    parser.add_argument("--authorized-by")
    parser.add_argument("--change-ref")
    args = parser.parse_args()
    try:
        settings = config()
        if settings.environment != args.environment or settings.email != args.email.strip().lower():
            raise SetupUnavailable("Configured environment or mailbox does not match the explicit target")
        from pesaguard_backend_pipeline.app_4_advanced_features import (
            SessionLocal, _mfa_policy_for_tenant, encrypt_value,
        )

        if args.action in {"check", "send-approved"}:
            if not os.getenv("RESEND_API_KEY", "").startswith("re_"):
                raise SetupUnavailable("Resend is not configured")
            encrypt_value("first-platform-operator-preflight")
            policy = _mfa_policy_for_tenant(TENANT)
            if "totp" not in policy["allowed_factors"] or not policy["recovery_code_count"]:
                raise SetupUnavailable("The configured platform MFA policy cannot complete this enrollment")

        if args.action == "check":
            with SessionLocal.begin() as db:
                row = _slot(db)
                if row.completed_at:
                    raise SetupUnavailable("First-operator enrollment has already completed")
                _inventory(db, settings.email)
                if row.expires_at and row.expires_at > _now() and (row.link_hash or row.browser_hash):
                    raise SetupUnavailable("A setup attempt is already active")
            print("Preflight passed: no Super Admin, mailbox unused, and no live enrollment. No email sent.")
        elif args.action == "revoke":
            print("Pending setup revoked." if revoke(SessionLocal, settings) else "No revocable setup in this environment.")
        else:
            invitation = issue(SessionLocal, settings, args.authorized_by or "", args.change_ref or "")
            try:
                _resend(invitation, settings)
            except Exception:
                revoke(SessionLocal, settings, attempt_id=invitation.attempt_id)
                raise SetupUnavailable("Email acceptance unconfirmed. The setup link was revoked.") from None
            print("Resend accepted one setup email. No account created; inbox delivery is not yet verified.")
        return 0
    except SetupUnavailable as error:
        print(f"Stopped: {error}.")
        return 1
    except Exception as error:
        print(f"Setup failed ({type(error).__name__}); no credentials displayed.")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
