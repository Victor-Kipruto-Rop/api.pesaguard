"""Executable HTTP request and response contract validation."""

from __future__ import annotations

from typing import Any, Mapping

from jsonschema import Draft202012Validator

from normalization import NormalizationError, normalize_amount


class ApiContractError(ValueError):
    """Raised when an HTTP request or response violates its contract."""


TRANSACTION_CREATE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "anyOf": [
        {"required": ["provider_transaction_id", "provider_account_id"]},
        {"required": ["TransID", "BusinessShortCode"]},
    ],
    "required": ["provider", "TransAmount", "Currency", "MSISDN", "TransTime"],
    "properties": {
        "provider_transaction_id": {"type": "string", "minLength": 1, "maxLength": 255},
        "provider_account_id": {"type": "string", "minLength": 1, "maxLength": 255},
        "TransID": {"type": "string", "minLength": 1, "maxLength": 255},
        "BusinessShortCode": {"type": ["string", "number"]},
        "provider": {"type": "string", "enum": ["mpesa", "safaricom", "airtel-money", "bank", "pos"]},
        "TransAmount": {"type": ["string", "number"], "pattern": "^[+]?[0-9]+(\\.[0-9]{1,2})?$"},
        "Currency": {"type": "string", "pattern": "^[A-Z]{3}$"},
        "MSISDN": {"type": "string", "pattern": "^254[17][0-9]{8}$"},
        "TransTime": {"type": "string", "minLength": 1},
        "TransactionType": {"type": "string", "maxLength": 64},
        "Status": {"type": "string", "maxLength": 64},
        "BillRefNumber": {"type": "string", "maxLength": 255},
        "AccountReference": {"type": "string", "maxLength": 255},
        "InvoiceNumber": {"type": "string", "maxLength": 255},
        "ThirdPartyTransID": {"type": "string", "maxLength": 255},
        "OrgAccountBalance": {"type": ["string", "number"]},
        "FirstName": {"type": "string", "maxLength": 255},
        "MiddleName": {"type": "string", "maxLength": 255},
        "LastName": {"type": "string", "maxLength": 255},
    },
    "additionalProperties": False,
}

TRANSACTION_ACCEPTED_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["status", "duplicate", "idempotency_key"],
    "properties": {"status": {"const": "accepted"}, "duplicate": {"type": "boolean"}, "idempotency_key": {"type": "string", "minLength": 1}},
    "additionalProperties": False,
}


def _validate(payload: Mapping[str, Any], schema: Mapping[str, Any], boundary: str) -> None:
    errors = sorted(Draft202012Validator(schema).iter_errors(payload), key=lambda error: list(error.path))
    if errors:
        error = errors[0]
        location = ".".join(str(part) for part in error.path) or "$"
        raise ApiContractError(f"{boundary} validation failed at {location}: {error.message}")


def validate_transaction_create(payload: Any) -> None:
    if not isinstance(payload, Mapping):
        raise ApiContractError("request body must be a JSON object")
    _validate(payload, TRANSACTION_CREATE_SCHEMA, "transaction request")
    try:
        normalize_amount(payload["TransAmount"])
    except NormalizationError as exc:
        raise ApiContractError(f"transaction amount is invalid: {exc}") from exc


def validate_transaction_response(payload: Mapping[str, Any]) -> None:
    _validate(payload, TRANSACTION_ACCEPTED_SCHEMA, "transaction response")