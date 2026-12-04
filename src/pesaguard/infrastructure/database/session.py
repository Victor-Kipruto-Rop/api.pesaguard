"""SQLAlchemy session-factory construction."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from sqlalchemy.orm import sessionmaker


def create_session_factory(
    engine: Any,
    *,
    expire_on_commit: bool = False,
) -> Callable[..., Any]:
    """Create a session factory with the repository's default commit semantics."""
    return sessionmaker(bind=engine, expire_on_commit=expire_on_commit)
