"""Compatibility namespace for pipeline object-storage implementations."""

from pesaguard_backend_pipeline.partitioning import *  # noqa: F401,F403
from pesaguard.infrastructure.storage.r2 import (
    R2ConfigurationError,
    R2ObjectStore,
    R2StorageError,
    document_object_key,
)

__all__ = [
    "R2ConfigurationError",
    "R2ObjectStore",
    "R2StorageError",
    "document_object_key",
]

