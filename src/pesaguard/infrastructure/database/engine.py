"""SQLAlchemy engine construction shared by API and worker processes."""

from __future__ import annotations

import os

from sqlalchemy import create_engine
from sqlalchemy.pool import NullPool, StaticPool


def create_database_engine(database_url: str, *, pool_size: int = 10, max_overflow: int = 20):
    """Create a process-owned engine while preserving SQLite test behavior."""
    if database_url.startswith("sqlite"):
        kwargs = {"connect_args": {"check_same_thread": False}}
        if database_url in {"sqlite://", "sqlite:///:memory:"}:
            kwargs["poolclass"] = StaticPool
        else:
            kwargs["poolclass"] = NullPool
        return create_engine(database_url, **kwargs)
    return create_engine(
        database_url,
        pool_pre_ping=True,
        pool_size=int(os.getenv("DB_POOL_SIZE", str(pool_size))),
        max_overflow=int(os.getenv("DB_MAX_OVERFLOW", str(max_overflow))),
        connect_args={"connect_timeout": 5} if "postgresql" in database_url else {},
    )
