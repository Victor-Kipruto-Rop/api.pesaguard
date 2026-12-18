from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from pesaguard.modules.identity import phone_otp_transport as transport
from pesaguard_backend_pipeline.communications.core.enums import CommunicationChannel
from pesaguard_backend_pipeline.communications.core.exceptions import (
    PermanentCommunicationError,
    TransientCommunicationError,
)

CHALLENGE = "otp_" + "a" * 32


def test_transport_disabled_and_production_requires_approval(monkeypatch):
    monkeypatch.delenv("PESAGUARD_REAWAP_PHONE_VERIFICATION_ENABLED", raising=False)
    assert transport.configured_phone_ownership_provider() is None
    monkeypatch.setenv("PESAGUARD_REAWAP_PHONE_VERIFICATION_ENABLED", "true")
    monkeypatch.setenv("PESAGUARD_REAWAP_PHONE_API_KEY", "rw_live_fixture_not_real")
    monkeypatch.setenv("PESAGUARD_REAWAP_PHONE_NUMBER_ID", "fixture-number")
    monkeypatch.setattr(transport, "runtime_environment", lambda: "production")
    monkeypatch.delenv("PESAGUARD_REAWAP_PHONE_VERIFICATION_PRODUCTION_APPROVED", raising=False)
    assert transport.configured_phone_ownership_provider() is None
    monkeypatch.setenv("PESAGUARD_REAWAP_PHONE_VERIFICATION_PRODUCTION_APPROVED", "true")
    assert transport.configured_phone_ownership_provider() is not None
    monkeypatch.delenv("PESAGUARD_REAWAP_PHONE_API_KEY")
    monkeypatch.setenv("PESAGUARD_REAWAP_API_KEY", "rw_live_alert_key_not_real")
    assert transport.configured_phone_ownership_provider() is None


def test_submits_one_code_to_whatsapp_without_using_it_as_send_key():
    phone = "+254712345678"
    provider = Mock()
    provider.send.return_value = SimpleNamespace(status="accepted", provider_message_id="fixture-id")
    assert transport.submit_phone_ownership_code(
        provider, tenant_id="fixture", challenge_id=CHALLENGE, phone=phone, code="123456"
    ) == "accepted"
    provider.send.assert_called_once()
    request = provider.send.call_args.args[0]
    assert request.recipient == phone and request.channel == CommunicationChannel.WHATSAPP
    assert request.message.count("123456") == 1
    assert request.idempotency_key == f"phone-ownership:{CHALLENGE}"


@pytest.mark.parametrize(("failure", "expected"), [
    (TransientCommunicationError("test-uncertain"), "unknown"),
    (PermanentCommunicationError("test-rejection"), "rejected"),
])
def test_transport_never_retries_or_confirms_delivery(failure, expected):
    provider = Mock()
    provider.send.side_effect = failure
    assert transport.submit_phone_ownership_code(
        provider, tenant_id="fixture", challenge_id=CHALLENGE, phone="+254712345678", code="123456"
    ) == expected
    provider.send.assert_called_once()


def test_non_kenyan_number_never_reaches_provider():
    provider = Mock()
    with pytest.raises(ValueError):
        transport.submit_phone_ownership_code(
            provider, tenant_id="fixture", challenge_id=CHALLENGE, phone="+12025550101", code="123456"
        )
    provider.send.assert_not_called()


def test_compose_passes_verification_credentials_only_to_dashboard_api():
    from infra.service_env import PHONE_OWNERSHIP_WHATSAPP_NAMES, SERVICE_NAMES, service_values

    values = dict.fromkeys(PHONE_OWNERSHIP_WHATSAPP_NAMES, "fixture")
    for service in SERVICE_NAMES:
        names = set(service_values(service, values)) & PHONE_OWNERSHIP_WHATSAPP_NAMES
        assert names == (PHONE_OWNERSHIP_WHATSAPP_NAMES if service == "dashboard_api" else set())
