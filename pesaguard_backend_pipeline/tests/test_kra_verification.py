import pytest

from integrations.kra.config import KraConfig
from integrations.kra.service import KraVerificationService


def valid_pin():
    return "P318295670X"


class StubProvider:
    def __init__(self, result):
        self.result = result
        self.config = KraConfig(enabled=True, client_id="client", client_secret="secret")
        self.submitted_pins = []

    def verify_pin(self, pin, declared_legal_name=None):
        self.submitted_pins.append(pin)
        return dict(self.result)


@pytest.mark.parametrize("provider_status", ["mismatch", "success", "unexpected"])
def test_unrecognized_provider_statuses_remain_pending_review(provider_status):
    service = KraVerificationService(provider=StubProvider({
        "status": provider_status,
        "taxpayer_name": "Sensitive taxpayer name",
    }))

    result = service.submit(
        valid_pin(),
        "Acme Kenya Limited",
        tenant_id="tenant-3",
        organization_id="org-3",
    )

    assert result["status"] == "pending_review"
    assert result["reason"] == "unrecognized_response"
    assert "taxpayer_name" not in result
    assert "pin_fingerprint" not in result
    assert "declared_legal_name" not in result


def test_service_preserves_pending_review_for_ambiguous_schema():
    service = KraVerificationService(provider=StubProvider({"status": "pending_review", "reason": "response_schema_unconfirmed"}))
    result = service.submit(valid_pin(), "Acme Kenya Limited")
    assert result["status"] == "pending_review"
    assert result["provider_status"] == "pending_review"
    assert result["reason"] == "response_schema_unconfirmed"


def test_pin_normalization_accepts_documented_kra_pin_format():
    service = KraVerificationService(provider=StubProvider({"status": "verified", "taxpayer_name": "Acme Kenya Limited"}))
    pin = valid_pin()
    assert service.normalize_pin(f" {pin.lower()} ") == pin


def test_structurally_valid_pin_is_sent_to_kra_without_local_checksum_rejection():
    provider = StubProvider({"status": "invalid", "reason": "invalid_pin"})
    service = KraVerificationService(provider=provider)
    pin = "P318295670X"

    result = service.submit(pin, "Acme Kenya Limited")

    assert provider.submitted_pins == [pin]
    assert result["status"] == "invalid"


@pytest.mark.parametrize("pin", ["", "318295670X", "X318295670X", "P31829567X", "P318295670XX"])
def test_pin_normalization_rejects_values_outside_documented_kra_format(pin):
    service = KraVerificationService(provider=StubProvider({"status": "verified"}))
    with pytest.raises(ValueError):
        service.normalize_pin(pin)


def test_service_returns_verified_only_for_provider_confirmed_active_pin():
    service = KraVerificationService(provider=StubProvider({
        "status": "verified",
        "reason": "active_pin",
        "name_matches": True,
        "pin_active": True,
    }))

    assert service.submit(valid_pin(), "Acme Kenya Limited")["status"] == "verified"


def test_service_routes_pin_name_mismatch_to_review():
    service = KraVerificationService(provider=StubProvider({
        "status": "pending_review",
        "reason": "active_pin",
        "name_matches": False,
        "pin_active": True,
    }))

    result = service.submit(valid_pin(), "Acme Kenya Limited")

    assert result["status"] == "verified"
    assert result["reason"] == "taxpayer_name_mismatch"
    assert result["pin_active"] is True
    assert result["name_matches"] is False
    assert "taxpayer_name" not in result


def test_service_does_not_verify_without_a_name_comparison():
    service = KraVerificationService(provider=StubProvider({
        "status": "verified",
        "reason": "active_pin",
        "pin_active": True,
    }))

    result = service.submit(valid_pin(), "Acme Kenya Limited")

    assert result["status"] == "pending_review"
    assert result["reason"] == "taxpayer_name_comparison_unavailable"


def test_service_does_not_report_active_pin_without_activity_confirmation():
    service = KraVerificationService(provider=StubProvider({
        "status": "verified",
        "reason": "active_pin",
        "pin_active": False,
        "name_matches": True,
    }))

    result = service.submit(valid_pin(), "Acme Kenya Limited")

    assert result["status"] == "pending_review"
    assert result["reason"] == "pin_activity_unconfirmed"


def test_service_preserves_provider_invalid_decision():
    service = KraVerificationService(provider=StubProvider({"status": "invalid", "reason": "invalid_pin"}))

    assert service.submit(valid_pin(), "Acme Kenya Limited")["status"] == "invalid"
