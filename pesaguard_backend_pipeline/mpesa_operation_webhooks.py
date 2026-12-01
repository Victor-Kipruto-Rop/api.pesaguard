"""Compatibility import for transaction-owned M-Pesa callback routes."""

from pesaguard.modules.transactions.mpesa_webhooks import (
    create_mpesa_operation_webhook_blueprint,
)

__all__ = ["create_mpesa_operation_webhook_blueprint"]
