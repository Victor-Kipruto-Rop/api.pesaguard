"""Trusted tenant allocation for first party account creation."""

from __future__ import annotations

import hashlib
import secrets

from flask import current_app, has_app_context
from pesaguard.core.config.environment import runtime_environment

from sqlalchemy import text

_TENANT_ID_ALLOCATION_LOCK_KEY = int.from_bytes(
    hashlib.sha256(b"pesaguard:tenant-id-allocation").digest()[:8],
    byteorder="big",
    signed=True,
)
_TENANT_ID_ALLOCATION_ATTEMPTS = 32


def allow_legacy_registration_in_test_context() -> bool:
    """Keep old lifecycle fixtures usable without reopening deployed registration."""
    environment = runtime_environment()
    return environment == "test" or (
        environment == "development"
        and has_app_context()
        and current_app.config.get("TESTING") is True
    )


def lock_registration_email(session, normalized_email: str) -> None:
    """Serialize first-party account creation for the same normalized email."""
    bind = session.get_bind()
    if bind is not None and bind.dialect.name == "postgresql":
        lock_key = int.from_bytes(
            hashlib.sha256(normalized_email.encode("utf-8")).digest()[:8],
            byteorder="big",
            signed=True,
        )
        session.execute(
            text("SELECT pg_advisory_xact_lock(:lock_key)"),
            {"lock_key": lock_key},
        )


def new_account_tenant_id(session) -> str:
    """Allocate an unused tenant identifier; callers never accept one from a request."""
    bind = session.get_bind()
    if bind is not None and bind.dialect.name == "postgresql":
        session.execute(
            text("SELECT pg_advisory_xact_lock(:lock_key)"),
            {"lock_key": _TENANT_ID_ALLOCATION_LOCK_KEY},
        )

    for _ in range(_TENANT_ID_ALLOCATION_ATTEMPTS):
        tenant_id = f"TD{secrets.randbelow(1_000_000):06d}"
        existing = session.execute(
            text(
                """
                SELECT tenant_id FROM user_accounts WHERE tenant_id = :tenant_id
                UNION ALL
                SELECT tenant_id FROM iam_tenants WHERE tenant_id = :tenant_id
                UNION ALL
                SELECT tenant_id FROM organizations WHERE tenant_id = :tenant_id
                LIMIT 1
                """
            ),
            {"tenant_id": tenant_id},
        ).first()
        if existing is None:
            return tenant_id

    raise RuntimeError("Unable to allocate a unique tenant ID after 32 attempts.")
