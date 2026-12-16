"""Canonical SQLAlchemy metadata and model aggregate exports."""

from __future__ import annotations

from sqlalchemy import MetaData

from pesaguard.infrastructure.database.base import Base


def __getattr__(name: str):
    if name == "CommunicationBase":
        return Base
    if name == "WorkflowBase":
        from pesaguard_backend_pipeline.workflow_models import Base as WorkflowBase

        return WorkflowBase
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def build_migration_metadata() -> MetaData:
    """Combine the registered model metadata used by Alembic autogeneration."""
    from pesaguard_backend_pipeline import action_audit
    from pesaguard_backend_pipeline.auth_models import _RevocationBase
    from pesaguard_backend_pipeline import models
    from pesaguard_backend_pipeline import workflow_models
    from pesaguard.modules.support import models as support_models  # noqa: F401
    from pesaguard_backend_pipeline.communications import fcm_outbox  # noqa: F401
    from pesaguard.modules.notifications import models as communications_models

    combined = MetaData()
    sources = (
        models.Base.metadata,
        action_audit.Base.metadata,
        _RevocationBase.metadata,
        workflow_models.Base.metadata,
        communications_models.Base.metadata,
    )
    seen_sources: set[int] = set()
    for source in sources:
        if id(source) in seen_sources:
            continue
        seen_sources.add(id(source))
        for table in source.tables.values():
            if table.name not in combined.tables:
                table.to_metadata(combined)
    return combined


__all__ = [
    "Base",
    "CommunicationBase",
    "WorkflowBase",
    "build_migration_metadata",
]
