"""Fail-closed KRA PIN verification boundary.

The official GavaConnect/KRA PIN Checker API contract has not yet been supplied
or approved. Do not guess hostnames, token routes, request fields, or response
schemas. This service deliberately makes no outbound request until the verified
KRA integration contract is configured in a reviewed implementation.
"""
from __future__ import annotations

import re
from dataclasses import dataclass


PIN_PATTERN = re.compile(r"^[AP]\\d{9}[A-Z]$", re.IGNORECASE)


class KraServiceUnavailable(RuntimeError):
    """KRA PIN Checker contract or service is not available."""


@dataclass(frozen=True)
class KraPinResult:
    status: str
    message: str


def verify_kra_pin(tax_identifier: str) -> KraPinResult:
    pin = str(tax_identifier or "").strip().upper()
    if not PIN_PATTERN.fullmatch(pin):
        return KraPinResult("invalid", "Enter a valid KRA PIN: A or P, nine digits, and a final letter.")
    raise KraServiceUnavailable(
        "KRA PIN Checker is not configured. The official GavaConnect API contract must be added before verification can run."
    )
