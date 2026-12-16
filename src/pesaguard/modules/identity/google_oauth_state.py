"""Persistence for one-use Google OAuth state and nonce records."""

from __future__ import annotations

import hashlib
import hmac
import logging
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.exc import SQLAlchemyError

from pesaguard_backend_pipeline.models import GoogleOAuthState
from pesaguard_backend_pipeline.data_protection import decrypt_value, encrypt_value
from pesaguard.modules.identity.google_oidc import GoogleOIDCError

logger = logging.getLogger("pesaguard.identity.google_oauth_state")


@dataclass(frozen=True)
class GoogleOAuthContext:
    next_path: str
    intent: str
    code_verifier: str
    link_user_id: str | None = None
    link_tenant_id: str | None = None
    invitation_token_digest: str | None = None


def create_oauth_state(
    session_factory: Callable[[], Any],
    *,
    state: str,
    nonce: str,
    next_path: str,
    now: datetime,
    ttl: timedelta,
    code_verifier: str = "",
    intent: str = "login",
    link_user_id: str | None = None,
    link_tenant_id: str | None = None,
    invitation_token_digest: str | None = None,
) -> None:
    """Persist hashed state and nonce values and prune a bounded expired batch."""
    if invitation_token_digest is not None and not re.fullmatch(r"[a-f0-9]{64}", invitation_token_digest):
        raise ValueError("invitation_token_digest must be a SHA-256 hex digest")
    session = session_factory()
    try:
        expired = (
            session.query(GoogleOAuthState)
            .filter(GoogleOAuthState.expires_at < now - timedelta(days=1))
            .order_by(GoogleOAuthState.expires_at.asc())
            .limit(100)
            .all()
        )
        for record in expired:
            session.delete(record)
        session.add(
            GoogleOAuthState(
                id=hashlib.sha256(state.encode("utf-8")).hexdigest(),
                nonce_hash=hashlib.sha256(nonce.encode("utf-8")).hexdigest(),
                pkce_verifier=encrypt_value(code_verifier),
                intent=intent,
                link_user_id=link_user_id,
                link_tenant_id=link_tenant_id,
                invitation_token_digest=invitation_token_digest,
                next_path=next_path,
                expires_at=now + ttl,
            )
        )
        session.commit()
    except SQLAlchemyError:
        session.rollback()
        raise
    finally:
        session.close()


def consume_oauth_state(
    session_factory: Callable[[], Any],
    *,
    state: str,
    nonce: str,
    now: datetime,
    validate_next_path: Callable[[str | None], str | None],
) -> GoogleOAuthContext | None:
    """Atomically validate and consume one unexpired, matching OAuth state."""
    session = session_factory()
    try:
        record = (
            session.query(GoogleOAuthState)
            .filter_by(id=hashlib.sha256(state.encode("utf-8")).hexdigest())
            .with_for_update()
            .first()
        )
        if record is None or record.consumed_at is not None:
            session.rollback()
            return None
        expires_at = record.expires_at
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
        expected_nonce_hash = hashlib.sha256(nonce.encode("utf-8")).hexdigest()
        if expires_at <= now or not hmac.compare_digest(
            record.nonce_hash,
            expected_nonce_hash,
        ):
            session.rollback()
            return None
        record.consumed_at = now
        result = GoogleOAuthContext(
            next_path=validate_next_path(record.next_path) or "/dashboard",
            intent=record.intent,
            code_verifier=str(decrypt_value(record.pkce_verifier)),
            link_user_id=record.link_user_id,
            link_tenant_id=record.link_tenant_id,
            invitation_token_digest=record.invitation_token_digest,
        )
        session.commit()
        return result
    except SQLAlchemyError:
        session.rollback()
        logger.error("auth.google.database_error event=state_consume")
        raise GoogleOIDCError("AUTH_DATABASE_ERROR", 503)
    finally:
        session.close()
