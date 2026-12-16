"""Compatibility import for canonical proxy configuration."""

from pesaguard.core.config.proxy_config import (
    ProxyConfigurationError,
    TrustedProxyConfig,
    load_trusted_proxy_config,
)

__all__ = [
    "ProxyConfigurationError",
    "TrustedProxyConfig",
    "load_trusted_proxy_config",
]
