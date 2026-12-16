"""Synthetic-only regression tests for PesaGuard's M-Pesa rollout controls."""

from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from mpesa_configuration import MpesaConfigurationError
from mpesa_initiation_policy import mpesa_initiation_policy
from mpesa_operation_service import MpesaOperationService
from mpesa_stk_service import MpesaStkService


@pytest.fixture(autouse=True)
def clean_policy_settings(monkeypatch):
    for name in ("PESAGUARD_ENVIRONMENT", "PESAGUARD_ENV", "ENVIRONMENT", "FLASK_ENV",
                 "PESAGUARD_ENABLE_SANDBOX_MPESA_INITIATION"):
        monkeypatch.delenv(name, raising=False)


@pytest.mark.parametrize("runtime,flag,daraja,expected", [
    (None, "true", "sandbox", "disabled"),
    (" ", "true", "sandbox", "disabled"),
    ("development", None, "sandbox", "disabled"),
    ("development", "1", "sandbox", "disabled"),
    ("development", "TRUE", "sandbox", "disabled"),
    ("development", "true", "sandbox", "sandbox_only"),
    ("test", "true", "sandbox", "sandbox_only"),
    ("production", "true", "sandbox", "disabled"),
    ("staging", "true", "sandbox", "disabled"),
    ("test", "true", "production", "disabled"),
    ("test", "true", None, "disabled"),
    ("unknown", "true", "sandbox", "disabled"),
])
def test_initiation_rollout_is_fail_closed(monkeypatch, runtime, flag, daraja, expected):
    if runtime is not None:
        monkeypatch.setenv("PESAGUARD_ENVIRONMENT", runtime)
    if flag is not None:
        monkeypatch.setenv("PESAGUARD_ENABLE_SANDBOX_MPESA_INITIATION", flag)
    assert mpesa_initiation_policy(daraja) == expected


def test_conflicting_environment_aliases_keep_initiation_disabled(monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "development")
    monkeypatch.setenv("FLASK_ENV", "production")
    monkeypatch.setenv("PESAGUARD_ENABLE_SANDBOX_MPESA_INITIATION", "true")
    assert mpesa_initiation_policy("sandbox") == "disabled"


def _check_guard(service, session_factory, outbound):
    configuration = Mock()
    if service == "STK_PUSH":
        initiation = MpesaStkService(session_factory, configuration, Mock(), Mock(),
                                     request_url=outbound)
        arguments = {"phone_number": "0700000000"}
    else:
        initiation = MpesaOperationService(session_factory, configuration, Mock(),
                                           request_url=outbound)
        arguments = {"service_code": service, "confirmed": True, "party_b": "0700000000",
                     "account_reference": "Fixture", "original_transaction_id": "EXAMPLE01"}
        if service == "B2B":
            arguments["party_b"] = "600001"
    configuration.fingerprint.return_value = "synthetic-digest"
    with pytest.raises(MpesaConfigurationError) as rejection:
        initiation.initiate("tenant-fixture", "organization-fixture", "integration-fixture",
                            amount=1, idempotency_key="fixture-key", **arguments)
    assert rejection.value.code == "mpesa_initiation_disabled"
    assert rejection.value.status_code == 403
    outbound.assert_not_called()


@pytest.mark.parametrize("service", ["STK_PUSH", "B2C", "B2B", "REVERSAL"])
def test_default_disabled_before_database_access_or_network(service):
    session_factory = Mock(side_effect=AssertionError("must not access the database"))
    _check_guard(service, session_factory, Mock())
    session_factory.assert_not_called()


@pytest.mark.parametrize("service", ["STK_PUSH", "B2C", "B2B", "REVERSAL"])
def test_saved_production_integration_denied_before_persistence(monkeypatch, service):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "test")
    monkeypatch.setenv("PESAGUARD_ENABLE_SANDBOX_MPESA_INITIATION", "true")
    session = Mock()
    session.query.return_value.filter_by.return_value.one_or_none.return_value = (
        SimpleNamespace(environment="production")
    )
    _check_guard(service, Mock(return_value=session), Mock())
    assert session.query.call_count == 1
    session.add.assert_not_called()
    session.commit.assert_not_called()
