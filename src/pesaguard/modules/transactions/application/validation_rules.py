"""Shared validation-rule contract and canonical value evaluator."""

from __future__ import annotations

import re
from datetime import datetime
from decimal import Decimal, InvalidOperation
from typing import Any

VALIDATION_RULE_CONDITIONS = {
    "provider_transaction_id": {"required"},
    "amount": {"required", "positive_decimal"},
    "currency": {"required", "iso_currency_code"},
    "transaction_time": {"required", "iso8601_timestamp"},
}
VALIDATION_RULE_SEVERITIES = {"blocking", "review", "warning"}


def validate_validation_rule_payload(value: Any) -> dict[str, str]:
    if not isinstance(value, dict) or set(value) != {"source", "field", "condition", "severity"}:
        raise ValueError("validation rule payload is invalid")
    source = value.get("source")
    field = value.get("field")
    condition = value.get("condition")
    severity = value.get("severity")
    if not isinstance(source, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._ -]{0,63}", source.strip()):
        raise ValueError("validation rule source is invalid")
    if not isinstance(field, str) or field not in VALIDATION_RULE_CONDITIONS:
        raise ValueError("validation rule field is invalid")
    if not isinstance(condition, str) or condition not in VALIDATION_RULE_CONDITIONS[field]:
        raise ValueError("validation rule condition is invalid")
    if not isinstance(severity, str) or severity not in VALIDATION_RULE_SEVERITIES:
        raise ValueError("validation rule severity is invalid")
    return {
        "source": source.strip(),
        "field": field,
        "condition": condition,
        "severity": severity,
    }


def validation_rule_matches(condition: str, value: str) -> bool:
    candidate = value.strip()
    if condition == "required":
        return bool(candidate)
    if condition == "positive_decimal":
        try:
            amount = Decimal(candidate)
        except (InvalidOperation, ValueError):
            return False
        return amount.is_finite() and amount > 0
    if condition == "iso_currency_code":
        return bool(re.fullmatch(r"[A-Z]{3}", candidate))
    if condition == "iso8601_timestamp":
        try:
            timestamp = datetime.fromisoformat(candidate.replace("Z", "+00:00"))
        except (ValueError, OverflowError):
            return False
        return timestamp.tzinfo is not None and timestamp.utcoffset() is not None
    return False
