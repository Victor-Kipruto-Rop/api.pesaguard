import pytest
from unittest.mock import Mock

from integrations.kra.config import KraConfig
from integrations.kra.providers import KraPinCheckerProvider


@pytest.fixture
def enabled_config():
    return KraConfig(
        enabled=True,
        environment="sandbox",
        base_url="https://sbx.kra.go.ke",
        token_url="https://sbx.kra.go.ke/v1/token/generate?grant_type=client_credentials",
        pin_check_url="https://sbx.kra.go.ke/checker/v1/pinbypin",
        client_id="client-id",
        client_secret="client-secret",
        connection_timeout_seconds=2,
        read_timeout_seconds=2,
    )


def test_successful_token_generation_uses_basic_auth_without_unconfirmed_cache(monkeypatch, enabled_config):
    calls = []

    class FakeResponse:
        status_code = 200

        @staticmethod
        def json():
            return {"access_token": "abc123"}

    def fake_get(url, **kwargs):
        calls.append((url, kwargs.get("auth")))
        return FakeResponse()

    monkeypatch.setattr("integrations.kra.providers.requests.get", fake_get)
    provider = KraPinCheckerProvider(config=enabled_config)

    assert provider.generate_access_token() == "abc123"
    assert provider.get_access_token() == "abc123"
    assert calls[0][1] == ("client-id", "client-secret")
    assert len(calls) == 2


@pytest.mark.parametrize("status", ["success", "verified", "valid", "invalid", "failed"])
def test_undocumented_pin_result_words_remain_pending_review(enabled_config, status):
    provider = KraPinCheckerProvider(config=enabled_config)

    result = provider._normalize_pin_response({
        "status": status,
        "taxpayer_name": "Sensitive taxpayer name",
    })

    assert result["status"] == "pending_review"
    assert result["reason"] == "unrecognized_response"
    assert "taxpayer_name" not in result
    assert "provider_payload" not in result


def test_approved_kra_success_schema_requires_matching_active_pin(enabled_config):
    provider = KraPinCheckerProvider(config=enabled_config)

    result = provider._normalize_pin_response({
        "ResponseCode": "23000",
        "Message": "Valid PIN",
        "Status": "OK",
        "PINDATA": {
            "KRAPIN": "P3182956702",
            "TypeOfTaxpayer": "Non Individual",
            "Name": "Example Limited",
            "StatusOfPIN": "Active",
        },
    }, "P3182956702", declared_legal_name="Example Limited")

    assert result == {
        "status": "verified",
        "reason": "active_pin",
        "name_matches": True,
        "pin_active": True,
    }


def test_kra_success_without_declared_name_requires_review(enabled_config):
    provider = KraPinCheckerProvider(config=enabled_config)

    result = provider._normalize_pin_response({
        "ResponseCode": "23000",
        "Message": "Valid PIN",
        "Status": "OK",
        "PINDATA": {
            "KRAPIN": "P3182956702",
            "TypeOfTaxpayer": "Non Individual",
            "Name": "Example Limited",
            "StatusOfPIN": "Active",
        },
    }, "P3182956702")

    assert result == {
        "status": "pending_review",
        "reason": "declared_name_missing",
        "pin_active": True,
    }


def test_kra_success_compares_official_name_without_returning_it(enabled_config):
    provider = KraPinCheckerProvider(config=enabled_config)

    result = provider._normalize_pin_response({
        "ResponseCode": "23000",
        "Message": "Valid PIN",
        "Status": "OK",
        "PINDATA": {
            "KRAPIN": "P3182956702",
            "TypeOfTaxpayer": "Non Individual",
            "Name": "Different Company Limited",
            "StatusOfPIN": "Active",
        },
    }, "P3182956702", declared_legal_name="Example Limited")

    assert result == {
        "status": "pending_review",
        "reason": "taxpayer_name_mismatch",
        "name_matches": False,
        "pin_active": True,
    }
    assert "taxpayer_name" not in result


def test_approved_invalid_pin_response_is_rejected(enabled_config):
    provider = KraPinCheckerProvider(config=enabled_config)

    result = provider._normalize_pin_response({
        "ResponseCode": "19005",
        "Status": "NOK",
        "Message": "Invalid PIN",
    }, "P3182956702")

    assert result == {"status": "invalid", "reason": "invalid_pin"}


def test_pin_checker_error_envelope_reports_invalid_pin(enabled_config):
    provider = KraPinCheckerProvider(config=enabled_config)

    result = provider._normalize_pin_response({
        "ErrorCode": "19005",
        "ErrorMessage": "Invalid PIN",
        "RequestId": "provider-request-id",
    }, "P3182956702")

    assert result == {"status": "invalid", "reason": "invalid_pin"}


def test_unknown_pin_checker_error_envelope_remains_pending_review(enabled_config):
    provider = KraPinCheckerProvider(config=enabled_config)

    result = provider._normalize_pin_response({
        "ErrorCode": "19006",
        "ErrorMessage": "Provider response could not be recognized",
        "RequestId": "provider-request-id",
    }, "P318295670X")

    assert result == {"status": "pending_review", "reason": "unrecognized_response"}


@pytest.mark.parametrize("pin_data", [
    {"KRAPIN": "A123456789Z", "TypeOfTaxpayer": "Non Individual", "Name": "Example Ltd", "StatusOfPIN": "Active"},
    {"KRAPIN": "P3182956702", "TypeOfTaxpayer": "Non Individual", "Name": "Example Ltd", "StatusOfPIN": "Suspended"},
    {"KRAPIN": "P3182956702", "TypeOfTaxpayer": "Unknown", "Name": "Example Ltd", "StatusOfPIN": "Active"},
])
def test_unmatched_or_inactive_pin_data_is_not_verified(enabled_config, pin_data):
    provider = KraPinCheckerProvider(config=enabled_config)

    result = provider._normalize_pin_response({
        "ResponseCode": "23000",
        "Message": "Valid PIN",
        "Status": "OK",
        "PINDATA": pin_data,
    }, "P3182956702")

    assert result["status"] != "verified"


def test_token_authentication_failures_return_service_unavailable(monkeypatch, enabled_config):
    class FakeResponse:
        status_code = 401

    monkeypatch.setattr("integrations.kra.providers.requests.get", lambda *args, **kwargs: FakeResponse())
    provider = KraPinCheckerProvider(config=enabled_config)

    assert provider.verify_pin("P3182956702")["status"] == "service_unavailable"


def test_malformed_response_is_treated_as_manual_review(monkeypatch, enabled_config):
    class FakeTokenResponse:
        status_code = 200

        @staticmethod
        def json():
            return {"access_token": "token-456"}

    class FakePinResponse:
        status_code = 200

        @staticmethod
        def json():
            raise ValueError("invalid json")

    monkeypatch.setattr("integrations.kra.providers.requests.get", lambda *args, **kwargs: FakeTokenResponse())
    monkeypatch.setattr("integrations.kra.providers.requests.post", lambda *args, **kwargs: FakePinResponse())
    provider = KraPinCheckerProvider(config=enabled_config)

    assert provider.verify_pin("P3182956702")["status"] == "pending_review"


def test_provider_uses_bearer_token_and_documented_alphanumeric_pin(monkeypatch, enabled_config):
    calls = []

    class FakeTokenResponse:
        status_code = 200

        @staticmethod
        def json():
            return {"access_token": "sandbox-token"}

    class FakePinResponse:
        status_code = 200

        @staticmethod
        def json():
            return {
                "ResponseCode": "23000",
                "Message": "Valid PIN",
                "Status": "OK",
                "PINDATA": {
                    "KRAPIN": "P3182956702",
                    "TypeOfTaxpayer": "Non Individual",
                    "Name": "Example Limited",
                    "StatusOfPIN": "Active",
                },
            }

    monkeypatch.setattr("integrations.kra.providers.requests.get", lambda *args, **kwargs: FakeTokenResponse())
    monkeypatch.setattr(
        "integrations.kra.providers.requests.post",
        lambda url, **kwargs: (calls.append((url, kwargs)) or FakePinResponse()),
    )

    result = KraPinCheckerProvider(config=enabled_config).verify_pin(
        "p3182956702",
        declared_legal_name="Example Limited",
    )

    assert result["status"] == "verified"
    assert result["name_matches"] is True
    assert calls[0][1]["json"] == {"KRAPIN": "P3182956702"}
    assert calls[0][1]["headers"]["Authorization"] == "Bearer sandbox-token"


def test_integration_disabled_never_verifies_pin():
    config = KraConfig(enabled=False, client_id="client-id", client_secret="client-secret")
    provider = KraPinCheckerProvider(config=config)

    result = provider.verify_pin("P3182956702")
    assert result["status"] == "service_unavailable"
    assert result["reason"] == "integration_disabled"


def test_provider_does_not_call_unapproved_production_endpoint(monkeypatch):
    config = KraConfig(
        enabled=True,
        environment="production",
        base_url="https://kra.example",
        token_url="https://kra.example/token",
        pin_check_url="https://kra.example/check",
        client_id="client-id",
        client_secret="client-secret",
        production_approved=False,
    )
    post = Mock()
    monkeypatch.setattr("integrations.kra.providers.requests.get", Mock())
    monkeypatch.setattr("integrations.kra.providers.requests.post", post)

    result = KraPinCheckerProvider(config=config).verify_pin("P3182956702")

    assert result["status"] == "service_unavailable"
    assert result["reason"] == "integration_disabled"
    post.assert_not_called()


def test_production_requires_explicit_endpoint_and_approval(monkeypatch):
    for key in (
        "PESAGUARD_KRA_BASE_URL",
        "PESAGUARD_KRA_TOKEN_URL",
        "PESAGUARD_KRA_PIN_CHECK_URL",
        "PESAGUARD_KRA_PRODUCTION_APPROVED",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("PESAGUARD_KRA_ENABLED", "1")
    monkeypatch.setenv("PESAGUARD_KRA_ENVIRONMENT", "production")
    monkeypatch.setenv("PESAGUARD_KRA_CLIENT_ID", "client-id")
    monkeypatch.setenv("PESAGUARD_KRA_CLIENT_SECRET", "client-secret")

    config = KraConfig.from_env()
    assert config.base_url == ""
    assert not config.is_ready()

    monkeypatch.setenv("PESAGUARD_KRA_BASE_URL", "https://kra.example.invalid")
    assert not KraConfig.from_env().is_ready()

    monkeypatch.setenv("PESAGUARD_KRA_PRODUCTION_APPROVED", "1")
    assert KraConfig.from_env().is_ready()


def test_config_prefers_documented_consumer_key_names(monkeypatch):
    monkeypatch.setenv("PESAGUARD_KRA_ENABLED", "1")
    monkeypatch.setenv("PESAGUARD_KRA_ENVIRONMENT", "sandbox")
    monkeypatch.setenv("PESAGUARD_KRA_CONSUMER_KEY", "consumer-key")
    monkeypatch.setenv("PESAGUARD_KRA_CONSUMER_SECRET", "consumer-secret")
    monkeypatch.setenv("PESAGUARD_KRA_CLIENT_ID", "legacy-client-id")
    monkeypatch.setenv("PESAGUARD_KRA_CLIENT_SECRET", "legacy-client-secret")

    config = KraConfig.from_env()

    assert config.token_request_auth == ("consumer-key", "consumer-secret")
    assert config.is_ready()


def test_config_rejects_kra_endpoints_outside_approved_https_origin(monkeypatch):
    for key in (
        "PESAGUARD_KRA_BASE_URL",
        "PESAGUARD_KRA_TOKEN_URL",
        "PESAGUARD_KRA_PIN_CHECK_URL",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("PESAGUARD_KRA_ENABLED", "1")
    monkeypatch.setenv("PESAGUARD_KRA_ENVIRONMENT", "sandbox")
    monkeypatch.setenv("PESAGUARD_KRA_CLIENT_ID", "client-id")
    monkeypatch.setenv("PESAGUARD_KRA_CLIENT_SECRET", "client-secret")

    monkeypatch.setenv("PESAGUARD_KRA_TOKEN_URL", "http://sbx.kra.go.ke/token")
    assert not KraConfig.from_env().is_ready()

    monkeypatch.setenv("PESAGUARD_KRA_TOKEN_URL", "https://attacker.example/token")
    assert not KraConfig.from_env().is_ready()

    monkeypatch.delenv("PESAGUARD_KRA_TOKEN_URL")
    with pytest.raises(ValueError, match="approved sandbox host"):
        monkeypatch.setenv("PESAGUARD_KRA_BASE_URL", "https://attacker.example")
        KraConfig.from_env()


def test_provider_rejects_rate_limited_upstream(monkeypatch, enabled_config):
    class FakeTokenResponse:
        status_code = 200

        @staticmethod
        def json():
            return {"access_token": "token-rate-limit"}

    class FakePinResponse:
        status_code = 429

    monkeypatch.setattr("integrations.kra.providers.requests.get", lambda *args, **kwargs: FakeTokenResponse())
    monkeypatch.setattr("integrations.kra.providers.requests.post", lambda *args, **kwargs: FakePinResponse())
    provider = KraPinCheckerProvider(config=enabled_config)

    assert provider.verify_pin("P318295670X")["status"] == "service_unavailable"
    assert provider.verify_pin("P318295670X")["reason"] == "rate_limited"
