"""Compatibility import for transaction-owned M-Pesa operations."""

from pesaguard.modules.transactions.application.mpesa_operations import (
    MpesaOperationService,
)

__all__ = ["MpesaOperationService"]
