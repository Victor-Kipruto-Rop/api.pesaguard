"""SQLAlchemy session-factory construction."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from sqlalchemy.orm import sessionmaker


def create_session_factory(engine: Any) -> Callable[..., Any]:
    """Create a session factory with the repository's default commit semantics."""
    return sessionmaker(bind=engine, expire_on_commit=False)
