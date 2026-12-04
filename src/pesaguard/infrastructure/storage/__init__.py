"""Shared object-storage adapters."""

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
