"""Device profile persistence for identity sessions."""

from __future__ import annotations

import hashlib
from datetime import datetime
from collections.abc import Mapping
from typing import Any

from sqlalchemy.dialects.postgresql import insert as postgresql_insert
from sqlalchemy.orm import Session

from pesaguard_backend_pipeline.models import DeviceIdentity, UserAccount


def browser_and_os(user_agent: str | None) -> tuple[str, str]:
    agent = str(user_agent or "")[:2048]
    browser = "Unknown browser"
    for marker, label in (
        ("Edg/", "Edge"),
        ("OPR/", "Opera"),
        ("Firefox/", "Firefox"),
        ("Chrome/", "Chrome"),
        ("Safari/", "Safari"),
    ):
        if marker in agent:
            browser = label
            break
    operating_system = "Unknown OS"
    for marker, label in (
        ("Windows", "Windows"),
        ("Android", "Android"),
        ("iPhone", "iOS"),
        ("iPad", "iPadOS"),
        ("Mac OS", "macOS"),
        ("Linux", "Linux"),
    ):
        if marker in agent:
            operating_system = label
            break
    return browser, operating_system


def upsert_device_identity(
    session: Session,
    user_record: UserAccount,
    device_id: str,
    user_agent: str | None,
    ip_address: str | None,
    now: datetime,
    risk_result: Mapping[str, Any] | None,
) -> DeviceIdentity:
    """Create or update a user-owned device row while preventing revoked reuse."""
    browser, operating_system = browser_and_os(user_agent)
    risk = risk_result or {}
    risk_metadata = {
        "last_risk_score": risk.get("risk_score", 0),
        "last_risk_level": risk.get("risk_level", "low"),
        "last_risk_signals": risk.get("signals", {}),
    }
    device_key = (
        f"dev_{hashlib.sha256(f'{user_record.tenant_id}:{user_record.id}:{device_id}'.encode('utf-8')).hexdigest()[:32]}"
    )
    normalized_user_agent = str(user_agent or "")[:2048] or None
    if session.bind is not None and session.bind.dialect.name == "postgresql":
        statement = postgresql_insert(DeviceIdentity).values(
            id=device_key,
            tenant_id=user_record.tenant_id,
            user_id=user_record.id,
            device_id=device_id,
            device_name=f"{browser} on {operating_system}",
            browser=browser,
            operating_system=operating_system,
            user_agent=normalized_user_agent,
            first_seen_at=now,
            last_seen_at=now,
            last_ip_address=ip_address,
            session_count=1,
            trusted=False,
            revoked_at=None,
            risk_metadata=risk_metadata,
        ).on_conflict_do_update(
            index_elements=["tenant_id", "user_id", "device_id"],
            set_={
                "browser": browser,
                "operating_system": operating_system,
                "user_agent": normalized_user_agent or DeviceIdentity.user_agent,
                "last_seen_at": now,
                "last_ip_address": ip_address,
                "session_count": DeviceIdentity.session_count + 1,
                "risk_metadata": risk_metadata,
            },
            where=DeviceIdentity.revoked_at.is_(None),
        ).returning(DeviceIdentity)
        device = session.execute(statement).scalar_one_or_none()
        if device is None:
            raise ValueError("revoked device cannot create a new session")
        return device

    device = (
        session.query(DeviceIdentity)
        .filter_by(
            tenant_id=user_record.tenant_id,
            user_id=user_record.id,
            device_id=device_id,
        )
        .with_for_update()
        .one_or_none()
    )
    if device is None:
        device = DeviceIdentity(
            id=device_key,
            tenant_id=user_record.tenant_id,
            user_id=user_record.id,
            device_id=device_id,
            device_name=f"{browser} on {operating_system}",
            browser=browser,
            operating_system=operating_system,
            user_agent=normalized_user_agent,
            first_seen_at=now,
            last_seen_at=now,
            last_ip_address=ip_address,
            session_count=0,
            trusted=False,
            risk_metadata={},
        )
        session.add(device)
        session.flush()
    elif device.revoked_at is not None:
        raise ValueError("revoked device cannot create a new session")
    else:
        device.browser = browser
        device.operating_system = operating_system
        device.user_agent = normalized_user_agent or device.user_agent
        device.last_seen_at = now
        device.last_ip_address = ip_address

    device.session_count = int(device.session_count or 0) + 1
    device.last_seen_at = now
    device.last_ip_address = ip_address
    device.risk_metadata = risk_metadata
    return device
