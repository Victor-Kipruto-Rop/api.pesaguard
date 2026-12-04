"""Process-owned database engine and session lifecycle."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from pesaguard.infrastructure.database.engine import create_database_engine
from pesaguard.infrastructure.database.session import create_session_factory


class DatabaseLifecycle:
    """Own an engine and its session factory for one application process."""

    def __init__(
        self,
        database_url: str,
        *,
        pool_size: int | None = None,
        max_overflow: int | None = None,
        connect_timeout: int | None = 5,
        isolation_level: str | None = None,
        sqlite_pool_mode: str = "isolated",
        expire_on_commit: bool = False,
    ) -> None:
        if not isinstance(database_url, str) or not database_url.strip():
            raise ValueError("database_url is required")
        self.engine = create_database_engine(
            database_url.strip(),
            pool_size=pool_size,
            max_overflow=max_overflow,
            connect_timeout=connect_timeout,
            isolation_level=isolation_level,
            sqlite_pool_mode=sqlite_pool_mode,
        )
        self.session_factory: Callable[..., Any] = create_session_factory(
            self.engine,
            expire_on_commit=expire_on_commit,
        )

    def session(self) -> Any:
        return self.session_factory()

    def dispose(self) -> None:
        self.engine.dispose()
