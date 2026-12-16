"""Synchronize credential accounts with their canonical identity projection."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy.orm import Session

from pesaguard_backend_pipeline.models import UserAccount, UserIdentity


def identity_status(account_status: str, email_verified: bool) -> str:
    if account_status == "pending_verification" or not email_verified:
        return "PENDING_VERIFICATION"
    if account_status == "locked":
        return "LOCKED"
    if account_status in {
        "suspended",
        "disabled",
        "deactivated",
        "deletion_pending",
        "deleted",
    }:
        return account_status.upper()
    return "ACTIVE"


def upsert_user_identity(
    session: Session,
    account: UserAccount,
    *,
    now: datetime,
    email_verified: Optional[bool] = None,
    email_verified_at: Optional[datetime] = None,
    first_name: Optional[str] = None,
    last_name: Optional[str] = None,
    display_name: Optional[str] = None,
    phone: Optional[str] = None,
    phone_verified: Optional[bool] = None,
) -> UserIdentity:
    """Synchronize the identity projection from the credential account."""
    attrs = dict(account.attributes or {})
    verified = (
        bool(attrs.get("email_verified", False))
        if email_verified is None
        else email_verified
    )
    identity = session.get(UserIdentity, account.id)
    if identity is None:
        identity = (
            session.query(UserIdentity)
            .filter_by(tenant_id=account.tenant_id, email=account.email)
            .first()
        )
    if identity is None:
        identity = UserIdentity(
            user_id=account.id,
            tenant_id=account.tenant_id,
            external_id=f"ext_{uuid.uuid4().hex}",
            email=account.email,
            email_verified=verified,
            email_verified_at=email_verified_at if verified else None,
            phone=phone,
            phone_verified=bool(phone_verified) if phone_verified is not None else False,
            first_name=first_name,
            last_name=last_name,
            display_name=display_name or account.username,
            status=identity_status(account.status, verified),
        )
        session.add(identity)
    else:
        identity.email = account.email
        identity.email_verified = verified
        if verified and email_verified_at is not None:
            identity.email_verified_at = email_verified_at
        if first_name is not None:
            identity.first_name = first_name
        if last_name is not None:
            identity.last_name = last_name
        if display_name is not None:
            identity.display_name = display_name
        if phone is not None:
            identity.phone = phone
        if phone_verified is not None:
            identity.phone_verified = phone_verified
        identity.status = identity_status(account.status, verified)
    identity.updated_at = now
    return identity
