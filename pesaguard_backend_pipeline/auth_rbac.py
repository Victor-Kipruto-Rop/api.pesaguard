"""Compatibility imports for identity authentication and authorization."""

from pesaguard.modules.identity import auth_rbac as _identity


def __getattr__(name):
    return getattr(_identity, name)
