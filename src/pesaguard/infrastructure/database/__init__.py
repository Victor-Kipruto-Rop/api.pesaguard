"""Canonical SQLAlchemy engine and session lifecycle."""

from pesaguard.infrastructure.database.base import Base
from pesaguard.infrastructure.database.engine import create_database_engine
from pesaguard.infrastructure.database.session import create_session_factory
from pesaguard.infrastructure.database.lifecycle import DatabaseLifecycle


def __getattr__(name: str):
    if name in {"CommunicationBase", "WorkflowBase"}:
        from pesaguard.infrastructure.database import metadata

        return getattr(metadata, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

__all__ = [
    "DatabaseLifecycle",
    "create_database_engine",
    "create_session_factory",
    "Base",
    "CommunicationBase",
    "WorkflowBase",
]
