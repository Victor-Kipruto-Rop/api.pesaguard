"""Persistence shape for authenticated user sessions."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy.orm import Session

from pesaguard.modules.identity.auth_rbac import AuthRBAC, session_policy_for_roles
from pesaguard_backend_pipeline.models import UserAccount, UserSession


def add_user_session(
    session: Session,
    account: UserAccount,
    *,
    now: datetime,
    session_id: str,
    device_id: str | None,
    user_agent: str | None,
    ip_address: str | None,
    authentication_method: str,
    organization_id: str | None = None,
    mfa_verified: bool = False,
    location_info: Mapping[str, Any] | None = None,
    risk_result: Mapping[str, Any] | None = None,
    trusted_device: bool = False,
    session_source: str | None = None,
) -> UserSession:
    attributes = dict(account.attributes or {})
    roles = AuthRBAC._normalize_roles_for_token(
        list(account.roles or []) or ["operator"]
    )
    session_policy = session_policy_for_roles(roles, trusted_device=trusted_device)
    absolute_expires_at = now + timedelta(
        seconds=session_policy["absolute_lifetime_seconds"]
    )
    resolved_organization_id = (
        organization_id
        or str(attributes.get("organization_id") or "").strip()
        or None
    )
    session_metadata: dict[str, Any] = {
        "source": session_source or authentication_method,
        "device_id": device_id,
        "email_verified": bool(attributes.get("email_verified", False)),
        "onboarding_completed": bool(attributes.get("onboarding_completed", False)),
        "roles": roles,
        "permissions": AuthRBAC._get_permissions_for_roles(roles),
        "session_policy": session_policy,
    }
    if risk_result is not None:
        session_metadata["risk"] = {
            "score": risk_result.get("risk_score", 0),
            "level": risk_result.get("risk_level", "low"),
            "signals": risk_result.get("signals", {}),
        }

    record = UserSession(
        id=session_id,
        tenant_id=account.tenant_id,
        user_id=account.id,
        organization_id=resolved_organization_id,
        device_id=device_id,
        user_agent=user_agent,
        ip_address=ip_address,
        location_info=dict(location_info or {}),
        state="ACTIVE",
        active=True,
        issued_at=now,
        last_activity_at=now,
        expires_at=min(
            now + timedelta(seconds=session_policy["idle_timeout_seconds"]),
            absolute_expires_at,
        ),
        absolute_expires_at=absolute_expires_at,
        authentication_method=authentication_method,
        mfa_verified=mfa_verified,
        session_metadata=session_metadata,
    )
    session.add(record)
    return record
