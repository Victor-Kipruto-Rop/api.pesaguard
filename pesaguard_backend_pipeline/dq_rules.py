"""Phase 9 data-quality rule implementations.

Each rule returns (passed, failure_or_none). A None failure means the
rule passed. The rule contract is shared between the orchestrator and any
validator wrappers used by tests or processors.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from typing import Any, Dict, Optional, Tuple
from zoneinfo import ZoneInfo

from data_quality import DataQualityFailure, DataQualityRule


def _pick_string(payload: Dict[str, Any], *keys: str) -> Optional[str]:
    for key in keys:
        if key in payload:
            candidate = payload[key]
            if isinstance(candidate, str):
                return candidate.strip()
            if isinstance(candidate, (int, float)):
                return str(candidate)
    return None


def _try_amount(payload: Dict[str, Any], *keys: str) -> Optional[Decimal]:
    """Parse a monetary value without binary floating-point conversion.

    Non-finite values (NaN and +/-Infinity), booleans, missing values and
    malformed strings are rejected. Decimal(str(value)) preserves the
    caller's decimal representation when values arrive as JSON numbers or
    strings; financial API boundaries should still prefer strings.
    """
    for key in keys:
        if key not in payload:
            continue
        raw_value = payload[key]
        if raw_value is None or isinstance(raw_value, bool):
            return None
        try:
            amount = Decimal(str(raw_value).strip())
        except (InvalidOperation, TypeError, ValueError):
            return None
        return amount if amount.is_finite() else None
    return None


def _parse_timestamp(value: str) -> Optional[datetime]:
    normalized = value.strip().replace(" ", "T", 1)
    try:
        parsed = datetime.fromisoformat(normalized.replace("Z", "+00:00"))
        if parsed.time() == datetime.min.time():
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=ZoneInfo("Africa/Nairobi"))
        return parsed.astimezone(timezone.utc)
    except ValueError:
        pass
    for fmt in ("%Y%m%d%H%M%S", "%Y%m%dT%H%M%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%d %H:%M:%S"):
        try:
            dt = datetime.strptime(normalized.replace("+0000", "+00:00"), fmt)
            if dt.tzinfo is None:
                return dt.replace(tzinfo=ZoneInfo("Africa/Nairobi")).astimezone(timezone.utc)
            return dt.astimezone(timezone.utc)
        except ValueError:
            continue
    return None


def _rule_transaction_id_not_null(raw: Dict[str, Any], normalized: Optional[Dict[str, Any]]) -> Tuple[bool, Optional[DataQualityFailure]]:
    value = _pick_string(raw, "TransactionID", "TransID", "transaction_id", "trans_id")
    if value and value.strip():
        return True, None
    return False, DataQualityFailure(
        rule=DataQualityRule("transaction_id_not_null", "completeness", "Transaction identifier must be present", "transaction_id IS NOT NULL"),
        value=value,
        reason="transaction identifier is missing or empty",
    )


def _rule_amount_positive(raw: Dict[str, Any], normalized: Optional[Dict[str, Any]]) -> Tuple[bool, Optional[DataQualityFailure]]:
    value = _try_amount(raw, "TransAmount", "amount", "TransTotal")
    if value is None:
        return False, DataQualityFailure(
            rule=DataQualityRule("amount_positive", "validity", "Transaction amount must be a finite number greater than zero", "is_finite(amount) AND amount > 0"),
            value=None,
            reason="amount is missing, malformed, boolean, NaN, or infinite",
        )
    if value > 0 and max(0, -value.as_tuple().exponent) <= 2:
        return True, None
    return False, DataQualityFailure(
        rule=DataQualityRule("amount_positive", "validity", "Transaction amount must be positive and have at most two fractional digits", "amount > 0 AND scale(amount) <= 2"),
        value=value,
        reason=f"amount must be positive with no more than two decimal places, got {value}",
    )


def _rule_amount_consistent(raw: Dict[str, Any], normalized: Optional[Dict[str, Any]]) -> Tuple[bool, Optional[DataQualityFailure]]:
    aliases = [raw[key] for key in ("TransAmount", "amount") if key in raw and raw[key] is not None]
    try:
        amounts = [Decimal(str(value).strip()) for value in aliases if not isinstance(value, bool)]
    except (InvalidOperation, TypeError, ValueError):
        amounts = []
    if len(aliases) <= 1 or (len(amounts) == len(aliases) and all(value.is_finite() for value in amounts) and len(set(amounts)) == 1):
        return True, None
    return False, DataQualityFailure(
        rule=DataQualityRule("transaction_amount_consistent", "consistency", "Equivalent amount fields must agree", "TransAmount = amount when both are present"),
        value="conflicting_amount_fields",
        reason="transaction amount aliases are malformed or disagree",
    )


def _rule_currency_valid(raw: Dict[str, Any], normalized: Optional[Dict[str, Any]]) -> Tuple[bool, Optional[DataQualityFailure]]:
    value = _pick_string(raw, "Currency", "CurrencyCode", "currency", "currency_code")
    if value and value.strip().upper() in {"KES", "USD"}:
        return True, None
    return False, DataQualityFailure(
        rule=DataQualityRule("currency_valid", "validity", "Currency must be a supported value", "currency in KES, USD"),
        value=value,
        reason=f"unsupported currency: {value!r}",
    )


def _rule_provider_valid(raw: Dict[str, Any], normalized: Optional[Dict[str, Any]]) -> Tuple[bool, Optional[DataQualityFailure]]:
    value = _pick_string(raw, "Provider", "provider", "source", "provider_id")
    if value and value.strip().lower() in {"mpesa", "safaricom", "daraja"}:
        return True, None
    return False, DataQualityFailure(
        rule=DataQualityRule("provider_valid", "validity", "Provider must be recognized", "provider in known set"),
        value=value,
        reason=f"unrecognized provider: {value!r}",
    )


def _rule_transaction_type_valid(raw: Dict[str, Any], normalized: Optional[Dict[str, Any]]) -> Tuple[bool, Optional[DataQualityFailure]]:
    if "TransactionType" not in raw and "transaction_type" not in raw:
        return True, None
    value = raw.get("TransactionType", raw.get("transaction_type"))
    if value is None:
        return True, None
    if isinstance(value, str) and value.strip() and len(value.strip()) <= 64 and not any(ord(char) < 32 for char in value):
        return True, None
    return False, DataQualityFailure(
        rule=DataQualityRule("transaction_type_valid", "validity", "Provided transaction type must be a printable string of at most 64 characters", "transaction_type is null or a non-empty printable string <= 64 characters"),
        value=value,
        reason="transaction type is malformed",
    )


def _rule_reference_valid(raw: Dict[str, Any], normalized: Optional[Dict[str, Any]]) -> Tuple[bool, Optional[DataQualityFailure]]:
    value = _pick_string(raw, "BillRefNumber", "BillReferenceNumber", "reference", "reference_number", "AccountReference")
    normalized_value = (value or "").strip()
    if (
        normalized_value
        and len(normalized_value) <= 128
        and any(character.isalnum() for character in normalized_value)
        and not any(ord(character) < 32 for character in normalized_value)
        and normalized_value.casefold() not in {"null", "none", "undefined"}
    ):
        return True, None
    return False, DataQualityFailure(
        rule=DataQualityRule("reference_valid", "consistency", "Transaction reference must be present, bounded, and well formed", "reference matches supported printable reference contract"),
        value=value,
        reason="transaction reference is missing, malformed, a placeholder, or longer than 128 characters",
    )


def _rule_timestamp_valid(raw: Dict[str, Any], normalized: Optional[Dict[str, Any]]) -> Tuple[bool, Optional[DataQualityFailure]]:
    time_aliases = [raw[key] for key in ("TransTime", "transaction_time", "timestamp", "transactionTime") if key in raw and raw[key] not in (None, "")]
    parsed_values = [_parse_timestamp(str(value)) for value in time_aliases]
    value = _pick_string(raw, "TransTime", "transaction_time", "timestamp", "transactionTime")
    parsed = parsed_values[0] if parsed_values else None
    now = datetime.now(timezone.utc)
    if (
        parsed is not None
        and all(item is not None for item in parsed_values)
        and len(set(parsed_values)) == 1
        and parsed <= now.replace(microsecond=0) + timedelta(minutes=5)
    ):
        return True, None
    return False, DataQualityFailure(
        rule=DataQualityRule("transaction_timestamp_valid", "consistency", "Transaction timestamp must be a valid, non-future instant", "timestamp parses and is not more than 5 minutes in the future"),
        value=value,
        reason="transaction timestamp is missing, malformed, conflicting, ambiguous, or unexpectedly in the future",
    )


def _rule_tenant_context_present(raw: Dict[str, Any], normalized: Optional[Dict[str, Any]]) -> Tuple[bool, Optional[DataQualityFailure]]:
    value = _pick_string(raw, "tenant_id", "TenantID", "ClientID", "client_id")
    if value and value.strip():
        return True, None
    return False, DataQualityFailure(
        rule=DataQualityRule("tenant_context_present", "consistency", "Trusted tenant context must be supplied by server-side integration routing", "trusted tenant context present"),
        value=value,
        reason="trusted tenant context is missing or empty",
    )


def _rule_schema_version_present(raw: Dict[str, Any], normalized: Optional[Dict[str, Any]]) -> Tuple[bool, Optional[DataQualityFailure]]:
    value = _pick_string(raw, "schema_version", "SchemaVersion", "version", "event_version")
    if value and value.strip():
        return True, None
    return False, DataQualityFailure(
        rule=DataQualityRule("schema_version_present", "consistency", "Payload must declare a recognized schema version", "schema version present"),
        value=value,
        reason="schema version is missing or empty",
    )
