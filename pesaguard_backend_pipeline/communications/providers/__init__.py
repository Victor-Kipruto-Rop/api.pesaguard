"""Provider adapters for the communications platform."""

from .email import (
    EmailProviderAnalytics,
    EmailProviderConfig,
    EmailProviderFactory,
    EmailProviderHealth,
    EmailProviderRegistry,
    EmailRouter,
)
from .smtp import SMTPEmailProvider

__all__ = [
    "EmailProviderAnalytics",
    "EmailProviderConfig",
    "EmailProviderFactory",
    "EmailProviderHealth",
    "EmailProviderRegistry",
    "EmailRouter",
    "SMTPEmailProvider",
]
