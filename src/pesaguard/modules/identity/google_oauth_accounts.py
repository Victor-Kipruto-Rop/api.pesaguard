"""Google OIDC account linking and authenticated session creation."""

from __future__ import annotations

import hmac
import hashlib
import logging
import secrets
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from threading import RLock
from typing import Any

from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from pesaguard.modules.identity.account_projection import upsert_user_identity
from pesaguard.modules.identity.auth_rbac import AuthRBAC
from pesaguard.modules.identity.google_oidc import GoogleOIDCError
from pesaguard.modules.identity.session_records import add_user_session
from pesaguard_backend_pipeline.models import UserAccount, UserIdentity

logger = logging.getLogger("pesaguard.identity.google_oauth_accounts")
_GOOGLE_IDENTITY_LOCKS = tuple(RLock() for _ in range(64))


@dataclass(frozen=True)
class GoogleSignIn:
    account: UserAccount
    session_id: str
    device_id: str
    user_agent: str | None
    ip_address: str | None
    welcome_required: bool
    mfa_required: bool
    access_token: str = ""
    refresh_token: str = ""


def _link_google_account_transaction(
    session_factory: Callable[[], Session],
    claims: Mapping[str, Any],
    *,
    now: datetime,
    user_agent: str | None,
    ip_address: str | None,
    location_info: Mapping[str, Any],
    mfa_required_for_account: Callable[[UserAccount, Session], bool] | None = None,
    intent: str = "login",
    link_user_id: str | None = None,
    link_tenant_id: str | None = None,
    correlation_id: str = "unavailable",
) -> GoogleSignIn:
    if claims.get("email_verified") is not True:
        raise GoogleOIDCError("GOOGLE_EMAIL_UNVERIFIED", 403)
    email = str(claims["email"]).strip().lower()
    issuer = str(claims.get("iss") or "https://accounts.google.com").strip().rstrip("/")
    if issuer == "accounts.google.com":
        issuer = "https://accounts.google.com"
    if issuer != "https://accounts.google.com":
        raise GoogleOIDCError("OAUTH_TOKEN_INVALID", 401)
    subject = str(claims["sub"]).strip()
    session = session_factory()
    try:
        subject_match = (
            session.query(UserAccount)
            .filter_by(google_issuer=issuer, google_sub=subject)
            .with_for_update()
            .first()
        )
        email_matches = (
            session.query(UserAccount)
            .filter(UserAccount.canonical_email == email)
            .with_for_update()
            .all()
        )
        if len(email_matches) > 1:
            raise GoogleOIDCError("AUTH_DATABASE_ERROR", 503)
        email_match = email_matches[0] if email_matches else None
        if (
            subject_match is not None
            and email_match is not None
            and subject_match.id != email_match.id
        ):
            raise GoogleOIDCError("IDENTITY_ALREADY_LINKED", 409)
        if intent not in {"login", "register", "link"}:
            raise GoogleOIDCError("OAUTH_STATE_INVALID", 400)
        if intent == "link":
            if not link_user_id or not link_tenant_id:
                raise GoogleOIDCError("OAUTH_STATE_INVALID", 400)
            account = (
                session.query(UserAccount)
                .filter_by(id=link_user_id, tenant_id=link_tenant_id)
                .with_for_update()
                .first()
            )
            if account is None:
                raise GoogleOIDCError("ACCOUNT_NOT_FOUND", 404)
            if email_match is not None and email_match.id != account.id:
                raise GoogleOIDCError("IDENTITY_ALREADY_LINKED", 409)
            if subject_match is not None and subject_match.id != account.id:
                raise GoogleOIDCError("IDENTITY_ALREADY_LINKED", 409)
            if account.google_sub and account.google_sub != subject:
                raise GoogleOIDCError("IDENTITY_ALREADY_LINKED", 409)
            welcome_required = False
        else:
            account = subject_match
            if account is None and email_match is not None:
                if email_match.google_sub and email_match.google_sub != subject:
                    raise GoogleOIDCError("IDENTITY_ALREADY_LINKED", 409)
                if intent == "register":
                    raise GoogleOIDCError("ACCOUNT_ALREADY_EXISTS", 409)
                raise GoogleOIDCError("ACCOUNT_NOT_FOUND", 404)
            if account is None and intent == "login":
                raise GoogleOIDCError("ACCOUNT_NOT_FOUND", 404)
        if account is None:
            tenant_id = "default"
            username = email.split("@", 1)[0][:64] or f"google-{uuid.uuid4().hex[:12]}"
            account = UserAccount(
                id=f"user_{uuid.uuid4().hex}",
                tenant_id=tenant_id,
                username=username,
                email=email,
                google_issuer=issuer,
                google_sub=subject,
                roles=["read-only"],
                permissions=AuthRBAC._get_permissions_for_roles(["read-only"]),
                attributes={
                    "email_verified": True,
                    "email_verified_at": now.isoformat(),
                    "onboarding_completed": False,
                    "failed_login_count": 0,
                },
                mfa_enabled=False,
                status="active",
            )
            session.add(account)
            session.flush()
            given_name = claims.get("given_name")
            family_name = claims.get("family_name")
            display_name = claims.get("name")
            upsert_user_identity(
                session,
                account,
                now=now,
                email_verified=True,
                email_verified_at=now,
                first_name=(
                    given_name.strip()
                    if isinstance(given_name, str) and given_name.strip()
                    else None
                ),
                last_name=(
                    family_name.strip()
                    if isinstance(family_name, str) and family_name.strip()
                    else None
                ),
                display_name=(
                    display_name.strip()
                    if isinstance(display_name, str) and display_name.strip()
                    else None
                ),
            )
            welcome_required = True
        else:
            status = str(account.status or "").lower()
            if status in {"suspended", "deactivated"}:
                raise GoogleOIDCError("ACCOUNT_SUSPENDED", 403)
            if status == "locked":
                raise GoogleOIDCError("ACCOUNT_LOCKED", 423)
            if status in {"disabled", "deleted", "inactive"}:
                raise GoogleOIDCError("ACCOUNT_DISABLED", 403)
            if status != "active":
                raise GoogleOIDCError("ACCOUNT_ALREADY_EXISTS", 409)
            attributes = dict(account.attributes or {})
            was_unverified = False
            account.google_sub = subject
            account.google_issuer = issuer
            identity = upsert_user_identity(
                session,
                account,
                now=now,
                email_verified=True,
                email_verified_at=now,
            )
            welcome_required = was_unverified

        if mfa_required_for_account is not None and mfa_required_for_account(account, session):
            if not account.mfa_enabled:
                raise GoogleOIDCError("mfa_enrollment_required", 403)

        device_id = uuid.uuid4().hex
        mfa_required = bool(account.mfa_enabled)
        session_id = ""
        if not mfa_required:
            session_id = f"sess_{secrets.token_urlsafe(32)}"
            add_user_session(
                session,
                account,
                now=now,
                session_id=session_id,
                device_id=device_id,
                user_agent=user_agent,
                ip_address=ip_address,
                location_info=location_info,
                authentication_method="google_oidc",
                session_source="google-oidc",
            )
        session.commit()
        account = session.get(UserAccount, account.id)
        if account is None:
            raise SQLAlchemyError("Google OIDC account disappeared after commit")
        logger.info(
            "auth.google.identity_resolved event=%s user_id=%s correlation_id=%s",
            "registration_created" if welcome_required and intent == "register" else (
                "identity_linked" if intent == "link" else "login_succeeded"
            ),
            account.id,
            correlation_id,
        )
        return GoogleSignIn(
            account=account,
            session_id=session_id,
            device_id=device_id,
            user_agent=user_agent,
            ip_address=ip_address,
            welcome_required=welcome_required,
            mfa_required=mfa_required,
        )
    except GoogleOIDCError:
        session.rollback()
        raise
    except IntegrityError as exc:
        session.rollback()
        conflict_session = session_factory()
        try:
            identity_owner = (
                conflict_session.query(UserAccount)
                .filter_by(google_issuer=issuer, google_sub=subject)
                .first()
            )
            email_owner = (
                conflict_session.query(UserAccount)
                .filter(UserAccount.canonical_email == email)
                .first()
            )
            if identity_owner is not None:
                retry_intent = "link" if intent == "link" else "login"
                retry_user_id = link_user_id if retry_intent == "link" else None
                retry_tenant_id = link_tenant_id if retry_intent == "link" else None
            else:
                identity_owner = None
                if email_owner is not None:
                    raise GoogleOIDCError("ACCOUNT_ALREADY_EXISTS", 409) from exc
                raise GoogleOIDCError("AUTH_DATABASE_ERROR", 503) from exc
        finally:
            conflict_session.close()
        return link_google_account(
            session_factory,
            claims,
            now=now,
            user_agent=user_agent,
            ip_address=ip_address,
            location_info=location_info,
            mfa_required_for_account=mfa_required_for_account,
            intent=retry_intent,
            link_user_id=retry_user_id,
            link_tenant_id=retry_tenant_id,
            correlation_id=correlation_id,
        )
    except SQLAlchemyError as exc:
        session.rollback()
        probe = session_factory()
        try:
            identity_owner = probe.query(UserAccount).filter_by(
                google_issuer=issuer,
                google_sub=subject,
            ).first()
            email_owner = probe.query(UserAccount).filter(
                UserAccount.canonical_email == email
            ).first()
        except SQLAlchemyError:
            identity_owner = None
            email_owner = None
        finally:
            probe.close()
        if identity_owner is not None and intent != "link":
            return link_google_account(
                session_factory,
                claims,
                now=now,
                user_agent=user_agent,
                ip_address=ip_address,
                location_info=location_info,
                mfa_required_for_account=mfa_required_for_account,
                intent="login",
                correlation_id=correlation_id,
            )
        if email_owner is not None and intent == "register":
            if email_owner.google_sub and email_owner.google_sub != subject:
                raise GoogleOIDCError("IDENTITY_ALREADY_LINKED", 409) from exc
            raise GoogleOIDCError("ACCOUNT_ALREADY_EXISTS", 409) from exc
        logger.error("auth.google.database_error intent=%s error_type=%s", intent, type(exc).__name__)
        raise GoogleOIDCError("AUTH_DATABASE_ERROR", 503) from exc
    except (ValueError, RuntimeError) as exc:
        session.rollback()
        logger.error("auth.google.session_creation_failed intent=%s", intent)
        raise GoogleOIDCError("AUTH_SESSION_CREATION_FAILED", 503) from exc
    finally:
        session.close()


def link_google_account(
    session_factory: Callable[[], Session],
    claims: Mapping[str, Any],
    *,
    now: datetime,
    user_agent: str | None,
    ip_address: str | None,
    location_info: Mapping[str, Any],
    mfa_required_for_account: Callable[[UserAccount, Session], bool] | None = None,
    intent: str = "login",
    link_user_id: str | None = None,
    link_tenant_id: str | None = None,
    correlation_id: str = "unavailable",
) -> GoogleSignIn:
    """Serialize same-process resolution; database constraints protect other workers."""
    normalized_email = str(claims.get("email") or "").strip().lower()
    lock_index = hashlib.sha256(normalized_email.encode("utf-8")).digest()[0] % len(
        _GOOGLE_IDENTITY_LOCKS
    )
    with _GOOGLE_IDENTITY_LOCKS[lock_index]:
        return _link_google_account_transaction(
            session_factory,
            claims,
            now=now,
            user_agent=user_agent,
            ip_address=ip_address,
            location_info=location_info,
            mfa_required_for_account=mfa_required_for_account,
            intent=intent,
            link_user_id=link_user_id,
            link_tenant_id=link_tenant_id,
            correlation_id=correlation_id,
        )
