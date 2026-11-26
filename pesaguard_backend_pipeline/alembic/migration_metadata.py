"""Combined SQLAlchemy metadata for migration autogeneration."""

from __future__ import annotations

from sqlalchemy import MetaData


def build_migration_metadata() -> MetaData:
    combined = MetaData()

    from pesaguard_backend_pipeline import action_audit
    from pesaguard_backend_pipeline.auth_models import _RevocationBase
    from pesaguard_backend_pipeline import models
    from pesaguard_backend_pipeline import workflow_models
    from pesaguard_backend_pipeline.communications import fcm_outbox  # noqa: F401
    from pesaguard_backend_pipeline.communications import models as communications_models

    sources = (
        models.Base.metadata,
        action_audit.Base.metadata,
        _RevocationBase.metadata,
        workflow_models.Base.metadata,
        communications_models.Base.metadata,
    )
    for source in sources:
        for table in source.tables.values():
            if table.name not in combined.tables:
                table.to_metadata(combined)
    return combined
