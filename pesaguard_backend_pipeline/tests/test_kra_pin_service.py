import pytest

from kra_pin_service import KraPinResult, KraServiceUnavailable, verify_kra_pin


def test_invalid_kra_pin_format_is_rejected_without_calling_external_service():
    assert verify_kra_pin("not-a-pin") == KraPinResult(
        "invalid",
        "Enter a valid KRA PIN: A or P, nine digits, and a final letter.",
    )


def test_valid_kra_pin_fails_closed_until_official_gavaconnect_contract_is_configured():
    with pytest.raises(KraServiceUnavailable, match="official GavaConnect API contract"):
        verify_kra_pin("P123456789A")
