"""SQLAlchemy models for persisted authentication token state.

This module intentionally contains no JWT runtime configuration so Alembic can
load the token tables without requiring application signing credentials.
"""

from datetime import datetime, timezone

from sqlalchemy import Boolean, Column, DateTime, String, Text
from sqlalchemy.orm import declarative_base


_RevocationBase = declarative_base()


class RevokedToken(_RevocationBase):
    __tablename__ = "revoked_tokens"

    jti = Column(String, primary_key=True)
    revoked_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    reason = Column(Text, nullable=True)


class RefreshTokenRecord(_RevocationBase):
    """Persisted refresh-token state used for rotation and reuse detection."""

    __tablename__ = "refresh_token_records"

    jti = Column(String, primary_key=True)
    token_hash = Column(String, nullable=False, unique=True, index=True)
    family_id = Column(String, nullable=False, index=True)
    user_id = Column(String, nullable=False)
    username = Column(String, nullable=False)
    tenant_id = Column(String, nullable=False)
    session_id = Column(String, nullable=True)
    device_id = Column(String, nullable=True)
    user_agent = Column(String, nullable=True)
    ip_address = Column(String, nullable=True)
    issued_at = Column(DateTime(timezone=True), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    used_at = Column(DateTime(timezone=True), nullable=True)
    revoked_at = Column(DateTime(timezone=True), nullable=True)
    family_revoked = Column(Boolean, nullable=False, default=False)
