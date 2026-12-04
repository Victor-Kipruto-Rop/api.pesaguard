"""SQLAlchemy engine construction shared by API and worker processes."""

from __future__ import annotations

import os
from typing import Literal

from sqlalchemy import create_engine
from sqlalchemy.pool import NullPool, StaticPool


def create_database_engine(
    database_url: str,
    *,
    pool_size: int | None = None,
    max_overflow: int | None = None,
    pool_pre_ping: bool | None = None,
    connect_timeout: int | None = 5,
    isolation_level: str | None = None,
    sqlite_pool_mode: Literal[
        "isolated",
        "sqlalchemy_default",
        "static",
        "static_memory",
    ] = "isolated",
):
    """Create a process-owned engine with explicit SQLite pooling semantics."""
    if database_url.startswith("sqlite"):
        kwargs = {"connect_args": {"check_same_thread": False}}
        if pool_pre_ping is not None:
            kwargs["pool_pre_ping"] = pool_pre_ping
        if sqlite_pool_mode == "isolated":
            if database_url in {"sqlite://", "sqlite:///:memory:"}:
                kwargs["poolclass"] = StaticPool
            else:
                kwargs["poolclass"] = NullPool
        elif sqlite_pool_mode != "sqlalchemy_default":
            if sqlite_pool_mode == "static":
                kwargs["poolclass"] = StaticPool
            elif sqlite_pool_mode == "static_memory":
                if database_url in {"sqlite://", "sqlite:///:memory:"}:
                    kwargs["poolclass"] = StaticPool
            else:
                raise ValueError(f"unsupported SQLite pool mode: {sqlite_pool_mode}")
        elif database_url not in {"sqlite://", "sqlite:///:memory:"}:
            if pool_size is not None:
                kwargs["pool_size"] = pool_size
            if max_overflow is not None:
                kwargs["max_overflow"] = max_overflow
        if isolation_level is not None:
            kwargs["isolation_level"] = isolation_level
        return create_engine(database_url, **kwargs)
    kwargs = {
        "pool_pre_ping": True if pool_pre_ping is None else pool_pre_ping,
        "pool_size": int(
            os.getenv("DB_POOL_SIZE", "10") if pool_size is None else pool_size
        ),
        "max_overflow": int(
            os.getenv("DB_MAX_OVERFLOW", "20") if max_overflow is None else max_overflow
        ),
    }
    if "postgresql" in database_url and connect_timeout is not None:
        kwargs["connect_args"] = {"connect_timeout": connect_timeout}
    if isolation_level is not None:
        kwargs["isolation_level"] = isolation_level
    return create_engine(database_url, **kwargs)
