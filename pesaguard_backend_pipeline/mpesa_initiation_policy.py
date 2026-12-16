"""PesaGuard's release boundary for outgoing M-Pesa requests."""

from __future__ import annotations

import os

from environment import runtime_environment
from mpesa_configuration import MpesaConfigurationError


def mpesa_initiation_policy(daraja_environment: str | None) -> str:
    """Describe the rollout gate, not the user's permissions or provider readiness."""
    if daraja_environment != "sandbox":
        return "disabled"
    if os.getenv("PESAGUARD_ENABLE_SANDBOX_MPESA_INITIATION") != "true":
        return "disabled"
    try:
        runtime = runtime_environment(require_explicit=True)
    except RuntimeError:
        return "disabled"
    return "sandbox_only" if runtime in {"development", "test"} else "disabled"


def require_mpesa_initiation(daraja_environment: str | None = "sandbox") -> None:
    """Check the runtime gate, then recheck with the saved integration environment."""
    if mpesa_initiation_policy(daraja_environment) != "sandbox_only":
        raise MpesaConfigurationError(
            "mpesa_initiation_disabled",
            "PesaGuard is not enabled to initiate this M-Pesa request.",
            403,
        )
