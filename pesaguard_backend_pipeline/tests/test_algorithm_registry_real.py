import hashlib
import hmac
import importlib.util
import json
import pathlib
import sys
from types import SimpleNamespace

import pytest


MODULE_PATH = pathlib.Path(__file__).resolve().parents[1] / "algorithms.py"
SPEC = importlib.util.spec_from_file_location("pesaguard_algorithms_real", MODULE_PATH)
ALGORITHMS = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = ALGORITHMS
SPEC.loader.exec_module(ALGORITHMS)


def test_transaction_validation_algorithm_passes_valid_transaction():
    tx = {
        "transaction_id": "TX-1001",
        "amount": 2500.0,
        "currency": "KES",
        "timestamp": "2024-06-01T12:00:00Z",
        "status": "VALIDATED",
    }

    result = ALGORITHMS.evaluate_algorithm("Transaction Validation Algorithm", tx)

    assert result["status"] == "passed"
    assert result["metadata"]["amount"] == "2500.00"
    assert result["metadata"]["state"] == "VALIDATED"


@pytest.mark.parametrize("amount", ["NaN", "Infinity", "-Infinity", "1.001", "1e100"])
def test_transaction_validation_does_not_accept_invalid_money(amount):
    result = ALGORITHMS.evaluate_algorithm(
        "Transaction Validation Algorithm",
        {
            "transaction_id": "TX-INVALID-MONEY",
            "amount": amount,
            "currency": "KES",
            "timestamp": "2024-06-01T12:00:00Z",
            "status": "VALIDATED",
        },
    )

    assert result["status"] != "passed"


def test_transaction_validation_algorithm_rejects_unknown_lifecycle_state():
    tx = {
        "transaction_id": "TX-1002",
        "amount": 100.0,
        "currency": "KES",
        "timestamp": "2024-06-01T12:00:00Z",
        "status": "NOT_A_REAL_STATE",
    }

    result = ALGORITHMS.evaluate_algorithm("Transaction Validation Algorithm", tx)

    assert result["status"] == "failed"
    assert "not valid for the lifecycle model" in result["evidence"]


def test_transaction_normalization_uses_canonical_domain_normalizers():
    result = ALGORITHMS.evaluate_algorithm(
        "Transaction Normalization Algorithm",
        {
            "TransID": " mp-100 ",
            "TransAmount": "1,250.50",
            "Currency": "Kenyan Shilling",
            "TransTime": "2024-06-01 15:00 EAT",
            "TransactionType": "C2B",
            "Provider": "M-PESA",
        },
    )

    assert result["status"] == "passed"
    normalized = result["metadata"]["normalized"]
    assert normalized == {
        "transaction_id": "MP-100",
        "amount": "1250.50",
        "currency": "KES",
        "timestamp": "2024-06-01T12:00:00Z",
        "transaction_type": "PAYMENT",
        "provider": "mpesa",
    }


def test_transaction_normalization_rejects_invalid_amount_without_defaulting():
    result = ALGORITHMS.evaluate_algorithm(
        "Transaction Normalization Algorithm",
        {
            "TransID": "MP-101",
            "TransAmount": "NaN",
            "Currency": "KES",
            "TransTime": "20240601120000",
        },
    )

    assert result["status"] == "failed"
    assert "normalized" not in result["metadata"]


def test_transaction_normalization_uses_currency_minor_units():
    valid = ALGORITHMS.evaluate_algorithm(
        "Transaction Normalization Algorithm",
        {
            "TransID": "MP-BHD",
            "TransAmount": "1.234",
            "Currency": "BHD",
            "TransTime": "20240601120000",
        },
    )
    invalid = ALGORITHMS.evaluate_algorithm(
        "Transaction Normalization Algorithm",
        {
            "TransID": "MP-KES",
            "TransAmount": "1.001",
            "Currency": "KES",
            "TransTime": "20240601120000",
        },
    )

    assert valid["status"] == "passed"
    assert valid["metadata"]["normalized"]["amount"] == "1.234"
    assert invalid["status"] == "failed"
    assert "normalized" not in invalid["metadata"]


def test_transaction_classification_uses_canonical_type_mapping():
    result = ALGORITHMS.evaluate_algorithm(
        "Transaction Classification Algorithm",
        {"TransactionType": "STK Push"},
    )

    assert result["status"] == "passed"
    assert result["metadata"]["transaction_type"] == "PAYMENT"


def test_transaction_state_machine_checks_real_transition_graph():
    valid = ALGORITHMS.evaluate_algorithm(
        "Transaction State Machine Algorithm",
        {"from_state": "RECEIVED", "to_state": "VALIDATED"},
    )
    invalid = ALGORITHMS.evaluate_algorithm(
        "Transaction State Machine Algorithm",
        {"from_state": "RECEIVED", "to_state": "RECONCILED"},
    )

    assert valid["status"] == "passed"
    assert invalid["status"] == "failed"


def test_transaction_lifecycle_management_uses_authoritative_transition_graph():
    valid = ALGORITHMS.evaluate_algorithm(
        "Transaction Lifecycle Management Algorithm",
        {"from_state": "FAILED", "to_state": "PROCESSING"},
    )
    invalid = ALGORITHMS.evaluate_algorithm(
        "Transaction Lifecycle Management Algorithm",
        {"from_state": "RECEIVED", "to_state": "RECONCILED"},
    )

    assert valid["status"] == "passed"
    assert invalid["status"] == "failed"


def test_transaction_recovery_only_allows_canonical_failed_to_processing_retry():
    recoverable = ALGORITHMS.evaluate_algorithm(
        "Transaction Recovery Algorithm",
        {"from_state": "FAILED", "to_state": "PROCESSING"},
    )
    skip = ALGORITHMS.evaluate_algorithm(
        "Transaction Recovery Algorithm",
        {"from_state": "FAILED", "to_state": "RECONCILED"},
    )
    ordinary_transition = ALGORITHMS.evaluate_algorithm(
        "Transaction Recovery Algorithm",
        {"from_state": "PROCESSING", "to_state": "RECONCILING"},
    )

    assert recoverable["status"] == "passed"
    assert recoverable["metadata"]["recovery_eligible"] is True
    assert skip["status"] == "failed"
    assert skip["metadata"]["recovery_eligible"] is False
    assert ordinary_transition["status"] == "failed"
    assert ordinary_transition["metadata"]["recovery_eligible"] is False


def test_transaction_state_machine_fails_closed_when_lifecycle_module_unavailable(monkeypatch):
    monkeypatch.setattr(ALGORITHMS, "_load_module", lambda name: None)

    result = ALGORITHMS.evaluate_algorithm(
        "Transaction State Machine Algorithm",
        {"from_state": "RECEIVED", "to_state": "VALIDATED"},
    )

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "lifecycle_unavailable"


def test_transaction_deduplication_detects_reused_provider_transaction_id():
    result = ALGORITHMS.evaluate_algorithm(
        "Transaction Deduplication Algorithm",
        {
            "transactions": [
                {"TransID": "MP-200", "TransAmount": "25.00", "TransTime": "20240601120000"},
                {"TransID": "MP-200", "TransAmount": "25.00", "TransTime": "20240601120000"},
            ]
        },
    )

    assert result["status"] == "needs_review"
    assert result["metadata"]["duplicate_count"] == 1


def test_transaction_deduplication_fails_closed_on_invalid_amount():
    result = ALGORITHMS.evaluate_algorithm(
        "Transaction Deduplication Algorithm",
        {"transactions": [{"TransID": "BAD-AMOUNT", "TransAmount": "NaN"}]},
    )

    assert result["status"] == "failed"
    assert result["metadata"]["invalid_record_indices"] == [0]


def test_transaction_deduplication_does_not_match_records_without_identity():
    result = ALGORITHMS.evaluate_algorithm(
        "Transaction Deduplication Algorithm",
        {"transactions": [{"amount": 10}, {"amount": 10}]},
    )

    assert result["status"] == "failed"
    assert result["metadata"]["invalid_record_indices"] == [0, 1]


def test_transaction_reference_generation_uses_canonical_tenant_scoped_identity():
    payload = {
        "tenant_id": "tenant-a",
        "provider": "M-Pesa",
        "provider_transaction_id": " mp-5501 ",
    }

    first = ALGORITHMS.evaluate_algorithm(
        "Transaction Reference Generation Algorithm",
        payload,
    )
    repeated = ALGORITHMS.evaluate_algorithm(
        "Transaction Reference Generation Algorithm",
        dict(payload),
    )
    other_tenant = ALGORITHMS.evaluate_algorithm(
        "Transaction Reference Generation Algorithm",
        {**payload, "tenant_id": "tenant-b"},
    )

    assert first["status"] == "passed"
    assert first["metadata"]["transaction_id"].startswith("txn_")
    assert first["metadata"]["transaction_id"] == repeated["metadata"]["transaction_id"]
    assert first["metadata"]["transaction_id"] != other_tenant["metadata"]["transaction_id"]
    assert "mp-5501" not in str(first)


@pytest.mark.parametrize(
    "payload",
    [
        {"provider": "mpesa", "provider_transaction_id": "MP-5501"},
        {"tenant_id": "tenant-a", "provider_transaction_id": "MP-5501"},
        {"tenant_id": "tenant-a", "provider": "mpesa"},
    ],
)
def test_transaction_reference_generation_rejects_incomplete_identity(payload):
    result = ALGORITHMS.evaluate_algorithm(
        "Transaction Reference Generation Algorithm",
        payload,
    )

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "invalid_transaction_identity"


def test_idempotency_key_is_stable_without_exposing_pii():
    payload = {
        "MSISDN": "0712345678",
        "TransAmount": "1,250.00",
        "TransTime": "2024-06-01T15:00:00+03:00",
    }

    first = ALGORITHMS.evaluate_algorithm("Idempotency Key Algorithm", payload)
    second = ALGORITHMS.evaluate_algorithm("Idempotency Key Algorithm", dict(payload))

    assert first["status"] == "passed"
    assert first["metadata"]["idempotency_key"] == second["metadata"]["idempotency_key"]
    assert "0712345678" not in first["metadata"]["idempotency_key"]


def test_idempotency_key_algorithm_matches_ingestion_identity_contract():
    from idempotency import derive_idempotency_key

    payload = {
        "TransID": " mp-identity-1 ",
        "MSISDN": "0712345678",
        "TransAmount": "1,250.00",
        "Currency": "KES",
        "TransTime": "2024-06-01T15:00:00+03:00",
    }

    result = ALGORITHMS.evaluate_algorithm("Idempotency Key Algorithm", payload)

    assert result["status"] == "passed"
    assert result["metadata"]["idempotency_key"] == derive_idempotency_key(payload)


def test_idempotency_key_algorithm_rejects_invalid_money_without_generating_key():
    result = ALGORITHMS.evaluate_algorithm(
        "Idempotency Key Algorithm",
        {
            "MSISDN": "0712345678",
            "TransAmount": "NaN",
            "Currency": "KES",
            "TransTime": "2024-06-01T15:00:00+03:00",
        },
    )

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "invalid_idempotency_identity"
    assert "idempotency_key" not in result["metadata"]


def test_request_idempotency_enforcement_matches_persisted_request_fingerprint():
    from idempotency import hash_request_payload

    request_payload = {
        "provider_transaction_id": "MP-REQUEST-1",
        "provider_account_id": "600000",
        "provider": "mpesa",
        "TransAmount": "25.00",
        "Currency": "KES",
        "created_at": "2026-10-27T09:00:00Z",
    }
    request = {
        "tenant_id": "tenant-a",
        "idempotency_key": "client-key-1",
        "request_payload": request_payload,
    }

    new_request = ALGORITHMS.evaluate_algorithm(
        "Request Idempotency Enforcement Algorithm",
        request,
    )
    replay = ALGORITHMS.evaluate_algorithm(
        "Request Idempotency Enforcement Algorithm",
        {
            **request,
            "existing_request_hash": hash_request_payload(
                {**request_payload, "created_at": "2026-10-27T09:01:00Z"}
            ),
        },
    )
    conflict = ALGORITHMS.evaluate_algorithm(
        "Request Idempotency Enforcement Algorithm",
        {
            **request,
            "existing_request_hash": hash_request_payload({
                **request_payload,
                "provider_transaction_id": "MP-REQUEST-2",
            }),
        },
    )

    assert new_request["status"] == "passed"
    assert new_request["metadata"]["decision"] == "new_request"
    assert new_request["metadata"]["persisted"] is False
    assert replay["status"] == "passed"
    assert replay["metadata"]["decision"] == "duplicate"
    assert conflict["status"] == "failed"
    assert conflict["metadata"]["decision"] == "conflict"
    assert "client-key-1" not in str(new_request)


@pytest.mark.parametrize(
    "payload",
    [
        {"idempotency_key": "request-1", "request_payload": {"id": "tx-1"}},
        {"tenant_id": "tenant-a", "request_payload": {"id": "tx-1"}},
        {"tenant_id": "tenant-a", "idempotency_key": " ", "request_payload": {"id": "tx-1"}},
    ],
)
def test_request_idempotency_enforcement_requires_tenant_key_and_payload(payload):
    result = ALGORITHMS.evaluate_algorithm(
        "Request Idempotency Enforcement Algorithm",
        payload,
    )

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "invalid_idempotency_request"


def test_request_idempotency_evaluator_does_not_require_database_configuration(monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delitem(sys.modules, "pesaguard_backend_pipeline.event_store", raising=False)
    monkeypatch.delitem(sys.modules, "event_store", raising=False)
    assert "DATABASE_URL" not in __import__("os").environ

    result = ALGORITHMS.evaluate_algorithm(
        "Request Idempotency Enforcement Algorithm",
        {
            "tenant_id": "tenant-a",
            "idempotency_key": "client-key-2",
            "request_payload": {"provider_transaction_id": "MP-REQUEST-2"},
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"]["persisted"] is False


def test_transaction_ordering_flags_out_of_order_events():
    result = ALGORITHMS.evaluate_algorithm(
        "Out-of-Order Event Processing Algorithm",
        {
            "transactions": [
                {"TransID": "MP-1", "TransTime": "20240601120000"},
                {"TransID": "MP-2", "TransTime": "20240601115959"},
            ]
        },
    )

    assert result["status"] == "needs_review"
    assert result["metadata"]["out_of_order_indices"] == [1]


def test_daraja_callback_signature_requires_configured_secret_and_raw_body():
    result = ALGORITHMS.evaluate_algorithm(
        "Callback Signature Verification Algorithm",
        {
            "merchant_id": "123456",
            "amount": "2500",
            "timestamp": "20240601120000",
            "signature": "00" * 32,
        },
    )

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "tenant_id_required"
    assert "expected_signature" not in result["metadata"]


def test_daraja_callback_algorithm_verifies_hmac_signature(monkeypatch):
    secret = "shared-secret-32-bytes-long-abc123"
    monkeypatch.setenv("DARAJA_CONSUMER_SECRET", secret)
    body = b'{"merchant_id":"123456","amount":"2500","timestamp":"20240601120000","reference":"INV-404"}'
    payload = {
        "tenant_id": "tenant-a",
        "merchant_id": "123456",
        "amount": "2500",
        "timestamp": "20240601120000",
        "reference": "INV-404",
        "signed_payload": body,
    }
    payload["signature"] = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()

    result = ALGORITHMS.evaluate_algorithm("Callback Signature Verification Algorithm", payload)

    assert result["status"] == "passed"
    assert result["metadata"]["signature_verified"] is True
    assert payload["signature"] not in str(result)
    assert secret not in str(result)


def test_daraja_callback_does_not_trust_payload_secret():
    secret = "attacker-controlled-secret"
    body = b"signed body"
    payload = {
        "tenant_id": "tenant-a",
        "merchant_id": "123456",
        "amount": "2500",
        "timestamp": "20240601120000",
        "shared_secret": secret,
        "signed_payload": body,
        "signature": hmac.new(secret.encode(), body, hashlib.sha256).hexdigest(),
    }

    result = ALGORITHMS.evaluate_algorithm(
        "Callback Signature Verification Algorithm", payload
    )

    assert result["status"] == "failed"
    assert secret not in str(result)
    assert payload["signature"] not in str(result)


def test_daraja_callback_signature_requires_explicit_tenant():
    result = ALGORITHMS.evaluate_algorithm(
        "Callback Signature Verification Algorithm",
        {
            "merchant_id": "123456",
            "amount": "2500",
            "timestamp": "20240601120000",
            "signature": "00" * 32,
            "signed_payload": b"callback",
        },
    )

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "tenant_id_required"


def test_daraja_token_acquisition_delegates_to_tenant_bound_auth_client_without_exposing_token(
    monkeypatch,
):
    auth_client_module = ALGORITHMS._load_module("shared.daraja.auth_client")
    DarajaAuthClient = auth_client_module.DarajaAuthClient

    client = DarajaAuthClient("tenant-a", credentials={})
    acquired_token = "secret-daraja-access-token"
    calls = []

    def get_access_token():
        calls.append("cached_or_acquire")
        return acquired_token

    def force_refresh():
        calls.append("force_refresh")
        return acquired_token

    monkeypatch.setattr(client, "get_access_token", get_access_token)
    monkeypatch.setattr(client, "force_refresh", force_refresh)
    acquired = ALGORITHMS.evaluate_algorithm(
        "Daraja Token Acquisition and Refresh Algorithm",
        {
            "auth_client": client,
            "trusted_tenant_id": "tenant-a",
            "force_refresh": False,
        },
    )
    refreshed = ALGORITHMS.evaluate_algorithm(
        "Daraja Token Acquisition and Refresh Algorithm",
        {
            "auth_client": client,
            "trusted_tenant_id": "tenant-a",
            "force_refresh": True,
        },
    )
    denied = ALGORITHMS.evaluate_algorithm(
        "Daraja Token Acquisition and Refresh Algorithm",
        {
            "auth_client": client,
            "trusted_tenant_id": "tenant-b",
            "force_refresh": False,
        },
    )
    def fail_token_acquisition():
        raise OSError("provider unavailable")

    monkeypatch.setattr(client, "get_access_token", fail_token_acquisition)
    unavailable = ALGORITHMS.evaluate_algorithm(
        "Daraja Token Acquisition and Refresh Algorithm",
        {
            "auth_client": client,
            "trusted_tenant_id": "tenant-a",
            "force_refresh": False,
        },
    )

    assert acquired["status"] == "passed"
    assert acquired["metadata"] == {"token_acquired": True, "refreshed": False}
    assert refreshed["status"] == "passed"
    assert refreshed["metadata"] == {"token_acquired": True, "refreshed": True}
    assert denied["status"] == "failed"
    assert denied["metadata"]["reason"] == "tenant_scope_mismatch"
    assert unavailable["status"] == "failed"
    assert unavailable["metadata"]["reason"] == "token_service_unavailable"
    assert calls == ["cached_or_acquire", "force_refresh"]
    assert acquired_token not in str(acquired)
    assert acquired_token not in str(refreshed)


def test_mpesa_callback_payload_validation_uses_authoritative_daraja_validator():
    valid = {
        "TransactionType": "Pay Bill",
        "TransID": "MP-VALID-100",
        "TransTime": "20240601120000",
        "TransAmount": "2500.00",
        "BusinessShortCode": "123456",
        "MSISDN": "254700000001",
    }
    invalid = {**valid, "MSISDN": "not-a-phone"}

    accepted = ALGORITHMS.evaluate_algorithm(
        "Callback Payload Validation Algorithm", valid
    )
    rejected = ALGORITHMS.evaluate_algorithm(
        "Callback Payload Validation Algorithm", invalid
    )

    assert accepted["status"] == "passed"
    assert rejected["status"] == "failed"
    assert "254700000001" not in str(accepted)
    assert "not-a-phone" not in str(rejected)


def test_b2c_result_processing_validates_callback_but_blocks_ingestion_without_account_mapping():
    result = ALGORITHMS.evaluate_algorithm(
        "B2C Result Processing Algorithm",
        {
            "Result": {
                "ResultCode": 0,
                "ConversationID": "PRIVATE-CONVERSATION",
            },
            "account_mapping_id": "UNTRUSTED-CALLER-MAPPING",
        },
    )

    assert result["status"] == "needs_review"
    assert result["metadata"] == {
        "payload_valid": True,
        "ingestion_performed": False,
        "reason": "provider_account_mapping_required",
    }
    assert "PRIVATE-" not in str(result)
    assert "UNTRUSTED-" not in str(result)


def test_b2c_result_processing_accepts_the_standard_callback_wrapper_without_ingesting():
    result = ALGORITHMS.evaluate_algorithm(
        "B2C Result Processing Algorithm",
        {"callback": {"Result": {"ResultCode": 0}}},
    )

    assert result["status"] == "needs_review"
    assert result["metadata"]["payload_valid"] is True
    assert result["metadata"]["ingestion_performed"] is False
    assert result["metadata"]["reason"] == "provider_account_mapping_required"


def test_b2c_result_processing_rejects_malformed_callback_without_ingesting():
    result = ALGORITHMS.evaluate_algorithm(
        "B2C Result Processing Algorithm",
        {"Result": {"ConversationID": "PRIVATE-CONVERSATION"}},
    )

    assert result["status"] == "failed"
    assert result["metadata"]["payload_valid"] is False
    assert result["metadata"]["ingestion_performed"] is False
    assert "PRIVATE-" not in str(result)


def test_b2c_result_processing_fails_closed_when_canonical_validator_is_unavailable(monkeypatch):
    monkeypatch.setattr(ALGORITHMS, "_load_module", lambda _module_name: None)

    result = ALGORITHMS.evaluate_algorithm(
        "B2C Result Processing Algorithm",
        {"Result": {"ResultCode": 0}},
    )

    assert result["status"] == "failed"
    assert result["metadata"] == {
        "payload_valid": False,
        "ingestion_performed": False,
        "reason": "payload_validator_unavailable",
    }


def test_mpesa_callback_deduplication_detects_reused_receipt_ids():
    result = ALGORITHMS.evaluate_algorithm(
        "Callback Deduplication Algorithm",
        {
            "tenant_id": "tenant-a",
            "provider": "mpesa",
            "provider_account_id": "123456",
            "transactions": [
                {
                    "tenant_id": "tenant-a",
                    "TransID": "MP-REUSED-1",
                    "TransAmount": "250.00",
                    "Currency": "KES",
                },
                {
                    "tenant_id": "tenant-a",
                    "TransID": "MP-REUSED-1",
                    "TransAmount": "250.00",
                    "Currency": "KES",
                },
            ],
        },
    )

    assert result["status"] == "needs_review"
    assert result["metadata"]["duplicate_count"] == 1
    assert "MP-REUSED-1" not in str(result)


def test_mpesa_callback_deduplication_requires_tenant_scope_for_every_event():
    result = ALGORITHMS.evaluate_algorithm(
        "Callback Deduplication Algorithm",
        {
            "tenant_id": "tenant-a",
            "transactions": [
                {
                    "TransID": "MP-UNSCOPED",
                    "TransAmount": "250.00",
                    "Currency": "KES",
                }
            ],
        },
    )

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "tenant_scope_mismatch"


def test_exact_matching_algorithm_uses_reconciliation_engine():
    payload = {
        "transaction": {
            "tenant_id": "tenant-a",
            "TransID": "MP-9001",
            "TransAmount": 2500,
            "BillRefNumber": "INV-100",
            "TransTime": "20240601120000",
            "MSISDN": "254700000001",
        },
        "internal_records": [
            {
                "tenant_id": "tenant-a",
                "internal_ref": "INV-100",
                "amount": 2500,
                "timestamp": "2024-06-01T09:00:00Z",
                "phone_number": "254700000001",
            }
        ],
    }

    result = ALGORITHMS.evaluate_algorithm("Exact Transaction Matching Algorithm", payload)

    assert result["status"] == "passed"
    assert result["metadata"]["reconciliation_status"] == "MATCHED"
    assert "INV-100" not in str(result)
    assert "254700000001" not in str(result)


def test_callback_to_ledger_consistency_uses_tenant_scoped_reconciliation():
    result = ALGORITHMS.evaluate_algorithm(
        "Callback-to-Ledger Consistency Algorithm",
        {
            "transaction": {
                "tenant_id": "tenant-a",
                "TransID": "PRIVATE-CALLBACK-CONSISTENCY",
                "TransAmount": "2500.00",
                "Currency": "KES",
                "BillRefNumber": "INV-CALLBACK",
                "TransTime": "20240601120000",
            },
            "internal_records": [
                {
                    "tenant_id": "tenant-a",
                    "internal_ref": "PRIVATE-CALLBACK-LEDGER",
                    "amount": "2500.00",
                    "currency": "KES",
                    "reference": "INV-CALLBACK",
                    "timestamp": "2024-06-01T09:00:00Z",
                }
            ],
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"]["reconciliation_status"] == "MATCHED"
    assert "PRIVATE-CALLBACK" not in str(result)


@pytest.mark.parametrize(
    "algorithm_name",
    [
        "Ledger-to-Transaction Consistency Algorithm",
        "Ledger Reconciliation Algorithm",
    ],
)
def test_ledger_to_transaction_consistency_uses_tenant_scoped_reconciliation(algorithm_name):
    result = ALGORITHMS.evaluate_algorithm(
        algorithm_name,
        {
            "transaction": {
                "tenant_id": "tenant-a",
                "TransID": "PRIVATE-LEDGER-CONSISTENCY",
                "TransAmount": "2500.00",
                "Currency": "KES",
                "BillRefNumber": "INV-LEDGER",
                "TransTime": "20240601120000",
            },
            "internal_records": [
                {
                    "tenant_id": "tenant-a",
                    "internal_ref": "PRIVATE-LEDGER-RECORD",
                    "amount": "2500.00",
                    "currency": "KES",
                    "reference": "INV-LEDGER",
                    "timestamp": "2024-06-01T09:00:00Z",
                }
            ],
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"]["reconciliation_status"] == "MATCHED"
    assert "PRIVATE-LEDGER" not in str(result)


def test_exact_matching_rejects_unscoped_records():
    result = ALGORITHMS.evaluate_algorithm(
        "Exact Transaction Matching Algorithm",
        {
            "transaction": {
                "tenant_id": "tenant-a",
                "TransID": "MP-UNSCOPED-RECORD",
                "TransAmount": "25.00",
                "Currency": "KES",
                "BillRefNumber": "INV-UNSCOPED",
                "TransTime": "20240601120000",
            },
            "internal_records": [
                {
                    "internal_ref": "LEDGER-UNSCOPED",
                    "reference": "INV-UNSCOPED",
                    "amount": "25.00",
                    "Currency": "KES",
                    "timestamp": "2024-06-01T09:00:00Z",
                }
            ],
        },
    )

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "tenant_scope_mismatch"


def test_reference_amount_and_time_matching_algorithms_apply_their_named_predicates():
    transaction = {
        "tenant_id": "tenant-a",
        "TransID": "MP-REF-1",
        "TransAmount": "2500.00",
        "Currency": "KES",
        "BillRefNumber": "INV-100",
        "TransTime": "20240601120000",
    }
    matching_record = {
        "tenant_id": "tenant-a",
        "internal_ref": "LEDGER-1",
        "reference": "INV-100",
        "amount": "2500.00",
        "currency": "KES",
        "timestamp": "2024-06-01T09:05:00Z",
    }

    reference = ALGORITHMS.evaluate_algorithm(
        "Reference-Based Matching Algorithm",
        {"transaction": transaction, "internal_records": [matching_record]},
    )
    amount = ALGORITHMS.evaluate_algorithm(
        "Amount-Based Matching Algorithm",
        {
            "transaction": {**transaction, "BillRefNumber": "OTHER"},
            "internal_records": [matching_record],
        },
    )
    timestamp = ALGORITHMS.evaluate_algorithm(
        "Timestamp-Window Matching Algorithm",
        {
            "transaction": {**transaction, "TransTime": "20240601120000"},
            "internal_records": [{**matching_record, "timestamp": "2024-06-01T09:10:00Z"}],
            "window_seconds": 600,
        },
    )

    assert reference["status"] == "passed"
    assert reference["metadata"]["candidate_count"] == 1
    assert amount["status"] == "passed"
    assert amount["metadata"]["candidate_count"] == 1
    assert timestamp["status"] == "passed"
    assert timestamp["metadata"]["candidate_count"] == 1
    assert "LEDGER-1" not in str(reference)


def test_reconciliation_strategy_rejects_unscoped_transactions_and_records():
    transaction = {
        "TransID": "MP-UNSCOPED",
        "TransAmount": "100.00",
        "Currency": "KES",
        "BillRefNumber": "INV-UNSCOPED",
        "TransTime": "20240601120000",
    }
    record = {
        "internal_ref": "LEDGER-UNSCOPED",
        "reference": "INV-UNSCOPED",
        "amount": "100.00",
        "currency": "KES",
        "timestamp": "2024-06-01T09:00:00Z",
    }
    unscoped_transaction = ALGORITHMS.evaluate_algorithm(
        "Reference-Based Matching Algorithm",
        {"transaction": transaction, "internal_records": [record]},
    )
    unscoped_record = ALGORITHMS.evaluate_algorithm(
        "Reference-Based Matching Algorithm",
        {
            "transaction": {**transaction, "tenant_id": "tenant-a"},
            "internal_records": [record],
        },
    )

    assert unscoped_transaction["status"] == "failed"
    assert unscoped_transaction["metadata"]["reason"] == "tenant_scope_mismatch"
    assert unscoped_record["status"] == "failed"
    assert unscoped_record["metadata"]["reason"] == "tenant_scope_mismatch"


def test_mpesa_transaction_reference_matching_uses_provider_receipt_reference():
    result = ALGORITHMS.evaluate_algorithm(
        "Transaction Reference Matching Algorithm",
        {
            "transaction": {
                "tenant_id": "tenant-a",
                "TransID": "MP-RECEIPT-1",
                "TransAmount": "500.00",
                "Currency": "KES",
                "provider_reference": "MP-RECEIPT-1",
                "TransTime": "20240601120000",
            },
            "internal_records": [
                {
                    "tenant_id": "tenant-a",
                    "internal_ref": "LEDGER-REF",
                    "reference": "MP-RECEIPT-1",
                    "amount": "499.00",
                    "currency": "KES",
                    "timestamp": "2024-06-01T09:00:00Z",
                }
            ],
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"]["candidate_count"] == 1
    assert "LEDGER-REF" not in str(result)


def test_fuzzy_reference_matching_applies_threshold_and_rejects_ambiguous_top_candidates():
    transaction = {
        "tenant_id": "tenant-a",
        "TransID": "MP-FUZZY-1",
        "TransAmount": "100.00",
        "Currency": "KES",
        "BillRefNumber": "INV-1001",
        "TransTime": "20240601120000",
    }
    candidate = {
        "tenant_id": "tenant-a",
        "internal_ref": "LEDGER-1",
        "reference": "INV-100I",
        "amount": "100.00",
        "currency": "KES",
        "timestamp": "2024-06-01T09:00:00Z",
    }

    matched = ALGORITHMS.evaluate_algorithm(
        "Fuzzy Reference Matching Algorithm",
        {"transaction": transaction, "internal_records": [candidate], "threshold": 0.85},
    )
    rejected = ALGORITHMS.evaluate_algorithm(
        "Fuzzy Reference Matching Algorithm",
        {
            "transaction": transaction,
            "internal_records": [{**candidate, "reference": "UNRELATED"}],
            "threshold": 0.85,
        },
    )
    ambiguous = ALGORITHMS.evaluate_algorithm(
        "Fuzzy Reference Matching Algorithm",
        {
            "transaction": transaction,
            "internal_records": [
                candidate,
                {**candidate, "internal_ref": "LEDGER-2"},
            ],
            "threshold": 0.85,
        },
    )

    assert matched["status"] == "passed"
    assert matched["metadata"]["candidate_count"] == 1
    assert rejected["status"] == "failed"
    assert ambiguous["status"] == "needs_review"
    assert ambiguous["metadata"]["candidate_count"] == 2


def test_weighted_matching_uses_threshold_while_composite_matching_requires_each_key():
    transaction = {
        "tenant_id": "tenant-a",
        "TransID": "MP-WEIGHTED-1",
        "TransAmount": "2500.00",
        "Currency": "KES",
        "BillRefNumber": "INV-100",
        "TransTime": "20240601120000",
        "MSISDN": "254700000001",
        "TransName": "Jane Doe",
    }
    record = {
        "tenant_id": "tenant-a",
        "internal_ref": "PRIVATE-LEDGER-1",
        "reference": "INV-100",
        "amount": "2500.00",
        "currency": "KES",
        "timestamp": "2024-06-01T13:00:00Z",
        "phone_number": "254700000001",
        "debtor_name": "Jane Doe",
    }
    payload = {"transaction": transaction, "internal_records": [record]}

    weighted = ALGORITHMS.evaluate_algorithm(
        "Weighted Matching Score Algorithm",
        {**payload, "threshold": 0.85},
    )
    composite = ALGORITHMS.evaluate_algorithm(
        "Composite Transaction Matching Algorithm",
        payload,
    )

    assert weighted["status"] == "passed"
    assert weighted["metadata"]["score"] == 1.0
    assert weighted["metadata"]["threshold"] == 0.85
    assert composite["status"] == "failed"
    assert "PRIVATE-LEDGER-1" not in str(weighted)


def test_weighted_matching_rejects_invalid_thresholds():
    result = ALGORITHMS.evaluate_algorithm(
        "Weighted Matching Score Algorithm",
        {
            "transaction": {
                "tenant_id": "tenant-a",
                "TransID": "MP-WEIGHTED-2",
                "TransAmount": "2500.00",
                "Currency": "KES",
                "BillRefNumber": "INV-100",
                "TransTime": "20240601120000",
            },
            "internal_records": [],
            "threshold": float("nan"),
        },
    )

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "invalid_weighted_match_threshold"


def test_one_to_one_matching_batch_never_allocates_one_ledger_row_twice():
    transaction = {
        "TransAmount": "100.00",
        "Currency": "KES",
        "BillRefNumber": "INV-ONE",
        "TransTime": "20240601120000",
    }
    result = ALGORITHMS.evaluate_algorithm(
        "One-to-One Matching Algorithm",
        {
            "transactions": [
                {"TransID": "MP-ONE-1", "tenant_id": "tenant-a", **transaction},
                {"TransID": "MP-ONE-2", "tenant_id": "tenant-a", **transaction},
            ],
            "internal_records": [
                {
                    "internal_ref": "LEDGER-ONE",
                    "tenant_id": "tenant-a",
                    "reference": "INV-ONE",
                    "amount": "100.00",
                    "currency": "KES",
                    "timestamp": "2024-06-01T09:00:00Z",
                }
            ],
        },
    )

    assert result["status"] == "needs_review"
    assert result["metadata"] == {
        "transaction_count": 2,
        "record_count": 1,
        "matched_count": 1,
        "unmatched_count": 1,
        "ambiguous_count": 0,
    }
    assert "LEDGER-ONE" not in str(result)


def test_one_to_one_matching_passes_only_a_complete_unique_allocation():
    result = ALGORITHMS.evaluate_algorithm(
        "One-to-One Matching Algorithm",
        {
            "transactions": [
                {
                    "TransID": "MP-ONE-VALID",
                    "tenant_id": "tenant-a",
                    "TransAmount": "125.00",
                    "Currency": "KES",
                    "BillRefNumber": "INV-ONE-VALID",
                    "TransTime": "20240601120000",
                }
            ],
            "internal_records": [
                {
                    "internal_ref": "LEDGER-ONE-VALID",
                    "tenant_id": "tenant-a",
                    "reference": "INV-ONE-VALID",
                    "amount": "125.00",
                    "currency": "KES",
                    "timestamp": "2024-06-01T09:00:00Z",
                }
            ],
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"]["matched_count"] == 1
    assert result["metadata"]["unmatched_count"] == 0
    assert "LEDGER-ONE-VALID" not in str(result)


def test_reconciliation_snapshot_generation_returns_tenant_safe_aggregate():
    result = ALGORITHMS.evaluate_algorithm(
        "Reconciliation Snapshot Generation Algorithm",
        {
            "transactions": [
                {
                    "tenant_id": "tenant-a",
                    "TransID": "PRIVATE-SNAPSHOT-1",
                    "TransAmount": "100.00",
                    "Currency": "KES",
                    "BillRefNumber": "INV-SNAPSHOT-1",
                    "TransTime": "20240601120000",
                },
                {
                    "tenant_id": "tenant-a",
                    "TransID": "PRIVATE-SNAPSHOT-2",
                    "TransAmount": "250.00",
                    "Currency": "KES",
                    "BillRefNumber": "INV-SNAPSHOT-2",
                    "TransTime": "20240601120000",
                },
            ],
            "internal_records": [
                {
                    "tenant_id": "tenant-a",
                    "internal_ref": "PRIVATE-LEDGER-SNAPSHOT-1",
                    "amount": "100.00",
                    "currency": "KES",
                    "reference": "INV-SNAPSHOT-1",
                    "timestamp": "2024-06-01T09:00:00Z",
                },
                {
                    "tenant_id": "tenant-a",
                    "internal_ref": "PRIVATE-LEDGER-SNAPSHOT-2",
                    "amount": "200.00",
                    "currency": "KES",
                    "reference": "INV-SNAPSHOT-2",
                    "timestamp": "2024-06-01T09:00:00Z",
                },
            ],
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"]["transaction_count"] == 2
    assert result["metadata"]["outcome_counts"]["MATCHED"] == 1
    assert result["metadata"]["outcome_counts"]["PARTIAL"] == 1
    assert "PRIVATE-" not in str(result)


def test_reconciliation_finalization_requires_full_unique_batch_completeness():
    complete = ALGORITHMS.evaluate_algorithm(
        "Reconciliation Finalization Algorithm",
        {
            "transactions": [
                {
                    "tenant_id": "tenant-a",
                    "TransID": "PRIVATE-FINAL-1",
                    "TransAmount": "100.00",
                    "Currency": "KES",
                    "BillRefNumber": "INV-FINAL-1",
                    "TransTime": "20240601120000",
                }
            ],
            "internal_records": [
                {
                    "tenant_id": "tenant-a",
                    "internal_ref": "PRIVATE-LEDGER-FINAL-1",
                    "amount": "100.00",
                    "currency": "KES",
                    "reference": "INV-FINAL-1",
                    "timestamp": "2024-06-01T09:00:00Z",
                }
            ],
        },
    )
    incomplete = ALGORITHMS.evaluate_algorithm(
        "Reconciliation Finalization Algorithm",
        {
            "transactions": [
                {
                    "tenant_id": "tenant-a",
                    "TransID": "PRIVATE-FINAL-2",
                    "TransAmount": "100.00",
                    "Currency": "KES",
                    "BillRefNumber": "INV-FINAL-2",
                    "TransTime": "20240601120000",
                }
            ],
            "internal_records": [
                {
                    "tenant_id": "tenant-a",
                    "internal_ref": "PRIVATE-LEDGER-FINAL-2",
                    "amount": "90.00",
                    "currency": "KES",
                    "reference": "INV-FINAL-2",
                    "timestamp": "2024-06-01T09:00:00Z",
                }
            ],
        },
    )

    assert complete["status"] == "passed"
    assert complete["metadata"]["finalization_eligible"] is True
    assert incomplete["status"] == "needs_review"
    assert incomplete["metadata"]["finalization_eligible"] is False
    assert "PRIVATE-" not in str(complete)
    assert "PRIVATE-" not in str(incomplete)


def test_reconciliation_exception_resolution_requires_review_and_resolution_evidence():
    result = ALGORITHMS.evaluate_algorithm(
        "Reconciliation Exception Resolution Algorithm",
        {
            "tenant_id": "tenant-a",
            "case": {
                "tenant_id": "tenant-a",
                "case_id": "PRIVATE-CASE",
                "state": "reviewed",
                "reviewer_id": "PRIVATE-REVIEWER",
                "resolution_code": "ledger_reference_corrected",
            },
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"]["resolution_eligible"] is True
    assert result["metadata"]["target_state"] == "resolved"
    assert "PRIVATE-" not in str(result)


def test_reconciliation_exception_resolution_rejects_unreviewed_and_cross_tenant_cases():
    unreviewed = ALGORITHMS.evaluate_algorithm(
        "Reconciliation Exception Resolution Algorithm",
        {
            "tenant_id": "tenant-a",
            "case": {
                "tenant_id": "tenant-a",
                "case_id": "PRIVATE-CASE",
                "state": "needs_review",
                "reviewer_id": "PRIVATE-REVIEWER",
                "resolution_code": "ledger_reference_corrected",
            },
        },
    )
    cross_tenant = ALGORITHMS.evaluate_algorithm(
        "Reconciliation Exception Resolution Algorithm",
        {
            "tenant_id": "tenant-a",
            "case": {
                "tenant_id": "tenant-b",
                "case_id": "PRIVATE-CASE",
                "state": "reviewed",
                "reviewer_id": "PRIVATE-REVIEWER",
                "resolution_code": "ledger_reference_corrected",
            },
        },
    )

    assert unreviewed["status"] == "failed"
    assert unreviewed["metadata"]["reason"] == "invalid_lifecycle_transition"
    assert cross_tenant["status"] == "failed"
    assert cross_tenant["metadata"]["reason"] == "tenant_scope_mismatch"


def test_request_correlation_id_generation_delegates_to_validated_context_service():
    result = ALGORITHMS.evaluate_algorithm(
        "Request Correlation ID Generation Algorithm",
        {
            "headers": {
                "X-Request-ID": "req-test-1",
                "X-Correlation-ID": "corr-test-1",
            },
            "trusted_tenant_id": "tenant-a",
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"]["request_id"] == "req-test-1"
    assert result["metadata"]["correlation_id"] == "corr-test-1"
    assert result["metadata"]["tenant_id"] == "tenant-a"


def test_request_correlation_id_generation_rejects_untrusted_invalid_header_values():
    result = ALGORITHMS.evaluate_algorithm(
        "Request Correlation ID Generation Algorithm",
        {
            "headers": {
                "X-Request-ID": "bad\r\nInjected: yes",
                "X-Correlation-ID": "bad\r\nInjected: yes",
            },
            "tenant_id": "untrusted-tenant",
        },
    )

    assert result["status"] == "passed"
    assert "Injected" not in result["metadata"]["request_id"]
    assert "Injected" not in result["metadata"]["correlation_id"]
    assert result["metadata"]["tenant_id"] == ""
    assert result["metadata"]["request_id"] == result["metadata"]["correlation_id"]


def test_trace_context_propagation_uses_valid_w3c_parent_trace_id():
    trace_id = "1" * 32
    result = ALGORITHMS.evaluate_algorithm(
        "Trace Context Propagation Algorithm",
        {
            "headers": {
                "traceparent": f"00-{trace_id}-{'2' * 16}-01",
            },
            "trusted_tenant_id": "tenant-a",
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"]["trace_id"] == trace_id
    assert result["metadata"]["traceparent"].startswith(f"00-{trace_id}-")
    assert result["metadata"]["span_id"] != "2" * 16


def test_ledger_balance_calculation_delegates_to_posted_entry_read_model(tmp_path):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from double_entry_ledger import LedgerEntryInput, post_transaction
    from models import Base, Ledger, LedgerAccount

    engine = create_engine(f"sqlite:///{tmp_path / 'algorithm-ledger.db'}")
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, expire_on_commit=False)
    session = session_factory()
    try:
        ledger = Ledger(tenant_id="tenant-a", slug="main", name="Main Ledger")
        session.add(ledger)
        session.flush()
        session.add_all(
            [
                LedgerAccount(
                    tenant_id="tenant-a",
                    ledger_id=ledger.id,
                    code="cash",
                    name="Cash",
                    currency="KES",
                    normal_balance="debit",
                ),
                LedgerAccount(
                    tenant_id="tenant-a",
                    ledger_id=ledger.id,
                    code="revenue",
                    name="Revenue",
                    currency="KES",
                    normal_balance="credit",
                ),
            ]
        )
        session.commit()
        post_transaction(
            session,
            tenant_id="tenant-a",
            ledger_id=ledger.id,
            external_id="PRIVATE-LEDGER-POST",
            entries=[
                LedgerEntryInput(account_code="cash", direction="debit", amount_minor=25_000),
                LedgerEntryInput(account_code="revenue", direction="credit", amount_minor=25_000),
            ],
        )
        session.commit()

        result = ALGORITHMS.evaluate_algorithm(
            "Ledger Balance Calculation Algorithm",
            {
                "session": session,
                "tenant_id": "tenant-a",
                "ledger_id": ledger.id,
                "account_code": "cash",
            },
        )
        chain_results = [
            ALGORITHMS.evaluate_algorithm(
                algorithm_name,
                {
                    "session": session,
                    "tenant_id": "tenant-a",
                    "ledger_id": ledger.id,
                },
            )
            for algorithm_name in (
                "Immutable Ledger Entry Algorithm",
                "Ledger Transaction Ordering Algorithm",
            )
        ]
        cross_tenant_result = ALGORITHMS.evaluate_algorithm(
            "Ledger Balance Calculation Algorithm",
            {
                "session": session,
                "tenant_id": "tenant-b",
                "ledger_id": ledger.id,
                "account_code": "cash",
            },
        )
    finally:
        session.close()
        engine.dispose()

    assert result["status"] == "passed"
    assert result["metadata"]["balances_minor"] == {"KES": 25_000}
    assert result["metadata"]["currency"] == "KES"
    assert "PRIVATE-" not in str(result)
    assert all(item["status"] == "passed" for item in chain_results)
    assert all(item["metadata"]["chain_valid"] is True for item in chain_results)
    assert all(item["metadata"]["entries_checked"] == 1 for item in chain_results)
    assert all("PRIVATE-" not in str(item) for item in chain_results)
    assert cross_tenant_result["status"] == "failed"
    assert cross_tenant_result["metadata"]["reason"] == "ledger_account_unavailable"
    assert ledger.id not in str(cross_tenant_result)


@pytest.mark.parametrize(
    ("internal_reason", "expected_public_error"),
    [
        ("credential_expired", "authentication_required"),
        ("missing_scope", "insufficient_scope"),
        ("tenant_mismatch", "access_denied"),
        ("unrecognized_internal_error", "access_denied"),
    ],
)
def test_api_error_classification_delegates_to_safe_authorization_mapping(
    internal_reason,
    expected_public_error,
):
    result = ALGORITHMS.evaluate_algorithm(
        "API Error Classification Algorithm",
        {"internal_reason": internal_reason},
    )

    assert result["status"] == "passed"
    assert result["metadata"]["public_error"] == expected_public_error
    assert "unrecognized_internal_error" not in str(result)


@pytest.mark.parametrize("internal_reason", [None, "", 17, "x" * 129])
def test_api_error_classification_rejects_invalid_internal_reason(internal_reason):
    result = ALGORITHMS.evaluate_algorithm(
        "API Error Classification Algorithm",
        {"internal_reason": internal_reason},
    )

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "invalid_internal_error_code"


def test_request_schema_validation_uses_transaction_api_contract():
    result = ALGORITHMS.evaluate_algorithm(
        "Request Schema Validation Algorithm",
        {
            "provider_transaction_id": "tx-schema-1",
            "provider_account_id": "account-1",
            "provider": "mpesa",
            "TransAmount": "10.50",
            "Currency": "KES",
            "MSISDN": "254700000000",
            "TransTime": "20260923120000",
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"]["contract"] == "transaction_create"


def test_request_schema_validation_rejects_invalid_transaction_without_echoing_payload():
    private_identifier = "PRIVATE-INVALID-TRANSACTION"
    result = ALGORITHMS.evaluate_algorithm(
        "Request Schema Validation Algorithm",
        {
            "provider_transaction_id": private_identifier,
            "provider_account_id": "account-1",
            "provider": "unsupported-provider",
            "TransAmount": "10.50",
            "Currency": "KES",
            "MSISDN": "254700000000",
            "TransTime": "20260923120000",
        },
    )

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "request_contract_validation_failed"
    assert private_identifier not in str(result)


def test_secure_response_serialization_emits_contract_valid_json():
    result = ALGORITHMS.evaluate_algorithm(
        "Secure Response Serialization Algorithm",
        {
            "status": "accepted",
            "duplicate": False,
            "idempotency_key": "transid:MP-SECURE-1",
        },
    )

    assert result["status"] == "passed"
    assert json.loads(result["metadata"]["serialized_response"]) == {
        "status": "accepted",
        "duplicate": False,
        "idempotency_key": "transid:MP-SECURE-1",
    }
    assert result["metadata"]["contract"] == "transaction_response"


def test_secure_response_serialization_rejects_invalid_contract_without_echoing_payload():
    private_value = "PRIVATE-RESPONSE"
    result = ALGORITHMS.evaluate_algorithm(
        "Secure Response Serialization Algorithm",
        {
            "status": "accepted",
            "duplicate": False,
            "idempotency_key": "key-1",
            "private": private_value,
        },
    )

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "response_contract_validation_failed"
    assert private_value not in str(result)


def test_api_pagination_uses_api_route_defaults_and_bounds():
    defaulted = ALGORITHMS.evaluate_algorithm("API Pagination Algorithm", {})
    normalized = ALGORITHMS.evaluate_algorithm(
        "API Pagination Algorithm",
        {"page": "-2", "per_page": "500"},
    )

    assert defaulted["status"] == "passed"
    assert defaulted["metadata"]["pagination"] == {"page": 1, "per_page": 20}
    assert normalized["status"] == "passed"
    assert normalized["metadata"]["pagination"] == {"page": 1, "per_page": 100}


def test_api_pagination_uses_safe_defaults_for_malformed_query_values():
    result = ALGORITHMS.evaluate_algorithm(
        "API Pagination Algorithm",
        {"page": "invalid", "per_page": "invalid"},
    )

    assert result["status"] == "passed"
    assert result["metadata"]["pagination"] == {"page": 1, "per_page": 20}


def test_api_filtering_and_sorting_uses_transaction_search_contract():
    valid = ALGORITHMS.evaluate_algorithm(
        "API Filtering and Sorting Validation Algorithm",
        {"sort": "trans_amount:asc", "filter": "receipt-123"},
    )
    invalid_sort = ALGORITHMS.evaluate_algorithm(
        "API Filtering and Sorting Validation Algorithm",
        {"sort": "tenant_id:asc", "filter": "receipt-123"},
    )
    invalid_filter = ALGORITHMS.evaluate_algorithm(
        "API Filtering and Sorting Validation Algorithm",
        {"sort": "created_at:desc", "filter": "x" * 201},
    )

    assert valid["status"] == "passed"
    assert valid["metadata"]["sort"] == {"field": "trans_amount", "direction": "asc"}
    assert valid["metadata"]["filter_length"] == len("receipt-123")
    assert "receipt-123" not in str(valid)
    assert invalid_sort["status"] == "failed"
    assert invalid_sort["metadata"]["reason"] == "invalid_sort"
    assert "tenant_id" not in str(invalid_sort)
    assert invalid_filter["status"] == "failed"
    assert invalid_filter["metadata"]["reason"] == "invalid_filter"
    assert "x" * 201 not in str(invalid_filter)


def test_api_version_routing_uses_canonical_api_policy():
    supported = ALGORITHMS.evaluate_algorithm(
        "API Version Routing Algorithm",
        {"path": "/api/v1/transactions"},
    )
    legacy = ALGORITHMS.evaluate_algorithm(
        "API Version Routing Algorithm",
        {"path": "/transactions"},
    )
    unsupported = ALGORITHMS.evaluate_algorithm(
        "API Version Routing Algorithm",
        {"path": "/api/v2/transactions"},
    )

    assert supported["status"] == "passed"
    assert supported["metadata"]["version"] == "1.0"
    assert legacy["status"] == "passed"
    assert legacy["metadata"]["version"] is None
    assert unsupported["status"] == "failed"
    assert unsupported["metadata"]["reason"] == "unsupported_api_version"
    assert "/api/v2/transactions" not in str(unsupported)


def test_request_size_enforcement_uses_shared_body_limit_contract():
    allowed = ALGORITHMS.evaluate_algorithm(
        "Request Size Enforcement Algorithm",
        {"body_size_bytes": 1024, "max_body_bytes": 1024},
    )
    oversized = ALGORITHMS.evaluate_algorithm(
        "Request Size Enforcement Algorithm",
        {"body_size_bytes": 1025, "max_body_bytes": 1024},
    )
    invalid = ALGORITHMS.evaluate_algorithm(
        "Request Size Enforcement Algorithm",
        {"body_size_bytes": -1, "max_body_bytes": 1024},
    )

    assert allowed["status"] == "passed"
    assert allowed["metadata"]["within_limit"] is True
    assert oversized["status"] == "failed"
    assert oversized["metadata"]["within_limit"] is False
    assert invalid["status"] == "failed"
    assert invalid["metadata"]["reason"] == "invalid_body_size"


def test_request_timeout_enforcement_uses_bounded_deadline_contract():
    allowed = ALGORITHMS.evaluate_algorithm(
        "Request Timeout Enforcement Algorithm",
        {
            "request_started_at": "2026-01-01T00:00:00+00:00",
            "evaluated_at": "2026-01-01T00:00:02.500+00:00",
            "timeout_ms": 5000,
        },
    )
    expired = ALGORITHMS.evaluate_algorithm(
        "Request Timeout Enforcement Algorithm",
        {
            "request_started_at": "2026-01-01T00:00:00+00:00",
            "evaluated_at": "2026-01-01T00:00:06+00:00",
            "timeout_ms": 3000,
        },
    )
    invalid = ALGORITHMS.evaluate_algorithm(
        "Request Timeout Enforcement Algorithm",
        {
            "request_started_at": "2026-01-01T00:00:00",
            "evaluated_at": "2026-01-01T00:00:01+00:00",
            "timeout_ms": 3000,
        },
    )

    assert allowed["status"] == "passed"
    assert allowed["metadata"]["timed_out"] is False
    assert expired["status"] == "failed"
    assert expired["metadata"]["reason"] == "request_timed_out"
    assert invalid["status"] == "failed"
    assert invalid["metadata"]["reason"] == "invalid_timeout_window"


def test_session_validation_algorithm_uses_access_token_contract():
    from auth_rbac import AuthRBAC

    token = AuthRBAC.generate_token(
        user_id="user-otp-session",
        username="session-user",
        tenant_id="tenant-a",
        roles=["customer-user"],
        session_id="session-1",
    )

    result = ALGORITHMS.evaluate_algorithm(
        "Session Creation and Validation Algorithm",
        {"access_token": token},
    )

    assert result["status"] == "passed"
    assert result["metadata"]["authenticated"] is True
    assert result["metadata"]["tenant_id"] == "tenant-a"


def test_refresh_token_rotation_algorithm_reissues_reusable_family_tokens():
    from auth_rbac import AuthRBAC

    refresh = AuthRBAC.generate_refresh_token(
        user_id="user-refresh-rotation",
        username="refresh-user",
        tenant_id="tenant-a",
        roles=["customer-user"],
        session_id="session-refresh",
        device_id="device-a",
    )

    result = ALGORITHMS.evaluate_algorithm(
        "Refresh Token Rotation Algorithm",
        {"refresh_token": refresh, "device_id": "device-a"},
    )

    assert result["status"] == "passed"
    assert result["metadata"]["rotated"] is True
    assert result["metadata"]["tenant_id"] == "tenant-a"


def test_api_key_rotation_algorithm_validates_lifecycle_payload_without_exposing_secret():
    result = ALGORITHMS.evaluate_algorithm(
        "API Key Creation and Rotation Algorithm",
        {
            "action": "rotate",
            "api_key": "pk_live-key-value",
            "key_id": "key-001",
            "rotated_from_id": "key-000",
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"]["operation"] == "rotate"
    assert "pk_live-key-value" not in str(result)


def test_otp_verification_uses_tenant_scoped_communications_contract():
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from communications.domain import issue_otp
    from communications.models import CommunicationOtpChallenge
    from models import Base

    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    try:
        challenge, code = issue_otp(
            session,
            tenant_id="tenant-a",
            recipient="+254700000001",
            purpose="login",
        )

        verified = ALGORITHMS.evaluate_algorithm(
            "One-Time Password Verification Algorithm",
            {
                "session": session,
                "tenant_id": "tenant-a",
                "challenge_id": challenge.id,
                "code": code,
            },
        )
        cross_tenant = ALGORITHMS.evaluate_algorithm(
            "One-Time Password Verification Algorithm",
            {
                "session": session,
                "tenant_id": "tenant-b",
                "challenge_id": challenge.id,
                "code": code,
            },
        )
        replay = ALGORITHMS.evaluate_algorithm(
            "One-Time Password Verification Algorithm",
            {
                "session": session,
                "tenant_id": "tenant-a",
                "challenge": session.query(CommunicationOtpChallenge).filter_by(id=challenge.id).one(),
                "code": code,
            },
        )
    finally:
        session.close()
        engine.dispose()

    assert verified["status"] == "passed"
    assert verified["metadata"]["verified"] is True
    assert cross_tenant["status"] == "failed"
    assert cross_tenant["metadata"]["verified"] is False
    assert replay["status"] == "failed"
    assert replay["metadata"]["verified"] is False
    assert code not in str(verified)
    assert challenge.id not in str(verified)
    assert "+254700000001" not in str(verified)


def test_otp_generation_uses_canonical_issuer_without_exposing_code_or_recipient():
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from communications.models import CommunicationOtpChallenge
    from models import Base

    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    try:
        result = ALGORITHMS.evaluate_algorithm(
            "One-Time Password Generation Algorithm",
            {
                "session": session,
                "tenant_id": "tenant-a",
                "recipient": "+254700000002",
                "purpose": "login",
            },
        )
        challenge = session.query(CommunicationOtpChallenge).filter_by(
            tenant_id="tenant-a",
            recipient="+254700000002",
        ).one()
    finally:
        session.close()
        engine.dispose()

    assert result["status"] == "passed"
    assert result["metadata"]["delivery_required"] is True
    assert result["metadata"]["challenge_id"] == challenge.id
    assert result["metadata"]["attempt_limit"] == challenge.max_attempts
    assert "code" not in result["metadata"]
    assert "recipient" not in result["metadata"]
    assert "+254700000002" not in str(result)


def test_mfa_algorithm_reports_enrollment_readiness_without_claiming_authentication():
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from models import Base, MFAFactor, UserAccount

    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    session.add(UserAccount(
        id="mfa-readiness-user",
        username="mfa-readiness-user",
        tenant_id="tenant-a",
        roles=["admin"],
        permissions=[],
        status="active",
        authorization_version=1,
    ))
    session.flush()
    session.add(MFAFactor(
        id="mfa-readiness-factor",
        tenant_id="tenant-a",
        user_id="mfa-readiness-user",
        factor_type="totp",
        factor_kind="totp",
        display_name="Authenticator",
        status="active",
        failed_attempts=0,
    ))
    session.add(UserAccount(
        id="mfa-unconfigured-user",
        username="mfa-unconfigured-user",
        tenant_id="tenant-a",
        roles=["admin"],
        permissions=[],
        status="active",
        authorization_version=1,
    ))
    session.commit()
    try:
        ready = ALGORITHMS.evaluate_algorithm(
            "Multi-Factor Authentication Algorithm",
            {
                "session": session,
                "trusted_tenant_id": "tenant-a",
                "user_id": "mfa-readiness-user",
            },
        )
        unconfigured = ALGORITHMS.evaluate_algorithm(
            "Multi-Factor Authentication Algorithm",
            {
                "session": session,
                "trusted_tenant_id": "tenant-a",
                "user_id": "mfa-unconfigured-user",
            },
        )
        cross_tenant = ALGORITHMS.evaluate_algorithm(
            "Multi-Factor Authentication Algorithm",
            {
                "session": session,
                "trusted_tenant_id": "tenant-b",
                "user_id": "mfa-readiness-user",
            },
        )
    finally:
        session.close()
        engine.dispose()

    assert ready["status"] == "needs_review"
    assert ready["metadata"] == {
        "mfa_required": True,
        "configured_factor_count": 1,
        "ready_for_challenge": True,
        "authentication_performed": False,
    }
    assert unconfigured["status"] == "failed"
    assert unconfigured["metadata"] == {
        "mfa_required": True,
        "configured_factor_count": 0,
        "ready_for_challenge": False,
        "authentication_performed": False,
    }
    assert cross_tenant["status"] == "failed"
    assert cross_tenant["metadata"]["reason"] == "user_unavailable"
    assert "mfa-readiness-user" not in str(ready)
    assert "tenant-a" not in str(ready)


def test_available_balance_is_an_indicative_explicit_hold_calculation():
    result = ALGORITHMS.evaluate_algorithm(
        "Available Balance Calculation Algorithm",
        {
            "trusted_tenant_id": "tenant-a",
            "currency": "KES",
            "posted_balance": "1000.00",
            "holds": [{"tenant_id": "tenant-a", "amount": "125.00"}],
            "pending_debits": [{"tenant_id": "tenant-a", "amount": "75.00"}],
        },
    )
    cross_tenant = ALGORITHMS.evaluate_algorithm(
        "Available Balance Calculation Algorithm",
        {
            "trusted_tenant_id": "tenant-a",
            "currency": "KES",
            "posted_balance": "1000.00",
            "holds": [{"tenant_id": "tenant-b", "amount": "125.00"}],
            "pending_debits": [],
        },
    )

    assert result["status"] == "needs_review"
    assert result["metadata"]["indicative_available_balance"] == "800.00"
    assert result["metadata"]["authoritative_balance"] is False
    assert cross_tenant["status"] == "failed"
    assert cross_tenant["metadata"]["reason"] == "tenant_scope_mismatch"


def test_financial_period_close_readiness_does_not_persist_a_close():
    result = ALGORITHMS.evaluate_algorithm(
        "Financial Period Closing Algorithm",
        {
            "trusted_tenant_id": "tenant-a",
            "period_start": "2026-01-01T00:00:00+00:00",
            "period_end": "2026-02-01T00:00:00+00:00",
            "entries": [
                {
                    "tenant_id": "tenant-a",
                    "currency": "KES",
                    "debit": "25.00",
                    "credit": "0.00",
                    "occurred_at": "2026-01-15T12:00:00+00:00",
                },
                {
                    "tenant_id": "tenant-a",
                    "currency": "KES",
                    "debit": "0.00",
                    "credit": "25.00",
                    "occurred_at": "2026-01-16T12:00:00+00:00",
                },
            ],
            "unresolved_exception_count": 0,
        },
    )

    assert result["status"] == "needs_review"
    assert result["metadata"]["balanced"] is True
    assert result["metadata"]["close_persisted"] is False
    assert result["metadata"]["provider_settlement_verified"] is False


def test_receipt_sequence_gaps_are_candidate_signals_not_fraud_proof():
    result = ALGORITHMS.evaluate_algorithm(
        "Missing Receipt Sequence Analysis Algorithm",
        {
            "trusted_tenant_id": "tenant-a",
            "receipts": [
                {"tenant_id": "tenant-a", "receipt_id": "AB123"},
                {"tenant_id": "tenant-a", "receipt_id": "AB125"},
            ],
        },
    )

    assert result["status"] == "needs_review"
    assert result["metadata"]["candidate_gap_count"] == 1
    assert result["metadata"]["sequential_contract_verified"] is False
    assert result["metadata"]["fraud_concluded"] is False


def test_mpesa_status_reconciliation_compares_supplied_evidence_without_querying_provider():
    result = ALGORITHMS.evaluate_algorithm(
        "M-Pesa Transaction Status Reconciliation Algorithm",
        {
            "trusted_tenant_id": "tenant-a",
            "transactions": [
                {"tenant_id": "tenant-a", "transaction_id": "tx-1", "status": "RECEIVED"},
                {"tenant_id": "tenant-a", "transaction_id": "tx-2", "status": "PROCESSING"},
            ],
            "provider_observations": [
                {"tenant_id": "tenant-a", "transaction_id": "tx-1", "status": "RECEIVED"},
                {"tenant_id": "tenant-a", "transaction_id": "tx-2", "status": "FAILED"},
            ],
        },
    )

    assert result["status"] == "needs_review"
    assert result["metadata"]["matched_count"] == 1
    assert result["metadata"]["discrepancy_count"] == 1
    assert result["metadata"]["provider_query_performed"] is False
    assert result["metadata"]["lifecycle_mutated"] is False


def test_daraja_unknown_outcome_never_retries_or_resolves_without_authority():
    result = ALGORITHMS.evaluate_algorithm(
        "Daraja Timeout and Unknown-Outcome Resolution Algorithm",
        {
            "trusted_tenant_id": "tenant-a",
            "transaction_id": "tx-unknown",
            "request_started_at": "2026-10-30T10:00:00+00:00",
            "evaluated_at": "2026-10-30T10:01:00+00:00",
            "timeout_ms": 5000,
            "provider_observation": None,
            "idempotency_key": "safe-retry-key",
        },
    )

    assert result["status"] == "needs_review"
    assert result["metadata"]["outcome"] == "unknown"
    assert result["metadata"]["retry_authorized"] is False
    assert result["metadata"]["provider_query_performed"] is False
    assert result["metadata"]["lifecycle_mutated"] is False


def test_token_bucket_rate_limiting_uses_tenant_scoped_canonical_limiter():
    from rate_limiter import TokenBucketRateLimiter

    limiter = TokenBucketRateLimiter(default_max_per_minute=1)
    request = {
        "limiter": limiter,
        "trusted_tenant_id": "tenant-a",
        "client_id": "client-private",
        "endpoint": "transactions:create",
    }

    allowed = ALGORITHMS.evaluate_algorithm("Token Bucket Rate-Limiting Algorithm", request)
    blocked = ALGORITHMS.evaluate_algorithm("Token Bucket Rate-Limiting Algorithm", request)
    other_tenant = ALGORITHMS.evaluate_algorithm(
        "Token Bucket Rate-Limiting Algorithm",
        {**request, "trusted_tenant_id": "tenant-b"},
    )

    assert allowed["status"] == "passed"
    assert allowed["metadata"]["allowed"] is True
    assert blocked["status"] == "failed"
    assert blocked["metadata"]["allowed"] is False
    assert other_tenant["status"] == "passed"
    assert "client-private" not in str(allowed)
    assert "tenant-a" not in str(allowed)


def test_sliding_window_rate_limit_fails_closed_when_distributed_limiter_is_unavailable():
    from rate_limiter import (
        RedisSlidingWindowRateLimiter,
        SlidingWindowRateLimiterUnavailable,
    )

    class UnavailableRedisLimiter(RedisSlidingWindowRateLimiter):
        def is_allowed(self, _client_id, _endpoint):
            raise SlidingWindowRateLimiterUnavailable("backend unavailable")

    result = ALGORITHMS.evaluate_algorithm(
        "Sliding-Window Rate-Limiting Algorithm",
        {
            "limiter": UnavailableRedisLimiter(
                max_requests=2,
                window_seconds=60,
                redis_url="redis://redis.example",
            ),
            "trusted_tenant_id": "tenant-a",
            "client_id": "client-a",
            "endpoint": "transactions:create",
        },
    )

    assert result["status"] == "failed"
    assert result["metadata"] == {
        "allowed": False,
        "reason": "rate_limiter_unavailable",
    }


def test_daraja_rate_limit_handling_respects_bounded_retry_after():
    result = ALGORITHMS.evaluate_algorithm(
        "Daraja Rate-Limit Handling Algorithm",
        {
            "status_code": 429,
            "headers": {"Retry-After": "12"},
            "max_retry_after_seconds": 60,
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"] == {
        "rate_limited": True,
        "retry": True,
        "retry_after_seconds": 12,
        "reason": "provider_retry_after",
    }


def test_daraja_rate_limit_handling_does_not_retry_without_valid_provider_delay():
    missing = ALGORITHMS.evaluate_algorithm(
        "Daraja Rate-Limit Handling Algorithm",
        {"status_code": 429, "headers": {}},
    )
    excessive = ALGORITHMS.evaluate_algorithm(
        "Daraja Rate-Limit Handling Algorithm",
        {
            "status_code": 429,
            "headers": {"Retry-After": "120"},
            "max_retry_after_seconds": 60,
        },
    )
    malformed = ALGORITHMS.evaluate_algorithm(
        "Daraja Rate-Limit Handling Algorithm",
        {"status_code": 429, "headers": {"Retry-After": "9" * 5000}},
    )

    assert missing["status"] == "failed"
    assert missing["metadata"]["retry"] is False
    assert missing["metadata"]["reason"] == "retry_after_missing"
    assert excessive["status"] == "failed"
    assert excessive["metadata"]["retry"] is False
    assert excessive["metadata"]["reason"] == "retry_after_exceeds_policy"
    assert malformed["status"] == "failed"
    assert malformed["metadata"]["retry"] is False
    assert malformed["metadata"]["reason"] == "retry_after_invalid"


def test_daraja_rate_limit_handling_parses_http_date_and_suppresses_context():
    result = ALGORITHMS.evaluate_algorithm(
        "Daraja Rate-Limit Handling Algorithm",
        context={
            "status_code": 429,
            "headers": {
                "retry-after": "Wed, 21 Oct 2015 07:28:00 GMT",
                "Authorization": "Bearer private-token",
            },
            "now": "2015-10-21T07:27:30Z",
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"]["retry_after_seconds"] == 30
    assert "context" not in result["metadata"]
    assert "private-token" not in str(result)


def test_provider_availability_uses_canonical_daraja_health_check(monkeypatch):
    import health

    calls = []

    def check(timeout):
        calls.append(timeout)
        return {"status": "ok", "daraja": {"status": "ok"}}

    monkeypatch.setattr(health, "check_daraja_connectivity", check)
    result = ALGORITHMS.evaluate_algorithm(
        "Provider Availability Monitoring Algorithm",
        {"provider": "daraja", "timeout_seconds": 3},
    )

    assert calls == [3]
    assert result["status"] == "passed"
    assert result["metadata"] == {
        "provider": "daraja",
        "available": True,
        "status": "ok",
    }


def test_provider_availability_fails_closed_and_redacts_health_details(monkeypatch):
    import health

    monkeypatch.setattr(
        health,
        "check_daraja_connectivity",
        lambda timeout: {
            "status": "failed",
            "daraja": {"status": "failed", "error": "secret provider detail"},
        },
    )
    result = ALGORITHMS.evaluate_algorithm(
        "Provider Availability Monitoring Algorithm",
        {"provider": "daraja"},
    )

    assert result["status"] == "failed"
    assert result["metadata"] == {
        "provider": "daraja",
        "available": False,
        "status": "failed",
        "reason": "provider_unavailable",
    }
    assert "secret provider detail" not in str(result)


def test_token_bucket_rate_limit_key_separates_ambiguous_tenant_client_pairs():
    from rate_limiter import TokenBucketRateLimiter

    limiter = TokenBucketRateLimiter(default_max_per_minute=1)
    first = ALGORITHMS.evaluate_algorithm(
        "Token Bucket Rate-Limiting Algorithm",
        {
            "limiter": limiter,
            "trusted_tenant_id": "a_client_b",
            "client_id": "c",
            "endpoint": "transactions:create",
        },
    )
    second = ALGORITHMS.evaluate_algorithm(
        "Token Bucket Rate-Limiting Algorithm",
        {
            "limiter": limiter,
            "trusted_tenant_id": "a",
            "client_id": "b_client_c",
            "endpoint": "transactions:create",
        },
    )

    assert first["metadata"]["allowed"] is True
    assert second["metadata"]["allowed"] is True


def test_sliding_window_rate_limit_uses_tenant_scoped_canonical_limiter():
    from rate_limiter import SlidingWindowRateLimiter

    limiter = SlidingWindowRateLimiter(max_requests=1, window_seconds=60)
    request = {
        "limiter": limiter,
        "trusted_tenant_id": "tenant-a",
        "client_id": "client-private",
        "endpoint": "transactions:create",
    }

    allowed = ALGORITHMS.evaluate_algorithm("Sliding-Window Rate-Limiting Algorithm", request)
    blocked = ALGORITHMS.evaluate_algorithm("Sliding-Window Rate-Limiting Algorithm", request)
    other_tenant = ALGORITHMS.evaluate_algorithm(
        "Sliding-Window Rate-Limiting Algorithm",
        {**request, "trusted_tenant_id": "tenant-b"},
    )

    assert allowed["status"] == "passed"
    assert allowed["metadata"]["allowed"] is True
    assert blocked["status"] == "failed"
    assert blocked["metadata"]["allowed"] is False
    assert other_tenant["status"] == "passed"
    assert "client-private" not in str(allowed)
    assert "tenant-a" not in str(allowed)
    context_result = ALGORITHMS.evaluate_algorithm(
        "Sliding-Window Rate-Limiting Algorithm",
        context={
            **request,
            "client_id": "another-client",
            "trusted_tenant_id": "another-tenant",
        },
    )
    assert context_result["status"] == "passed"
    assert "context" not in context_result["metadata"]
    assert "another-client" not in str(context_result)


def test_one_to_one_matching_requires_complete_individual_allocations():
    one_to_many = ALGORITHMS.evaluate_algorithm(
        "One-to-One Matching Algorithm",
        {
            "transactions": [
                {
                    "TransID": "MP-ONE-1",
                    "tenant_id": "tenant-a",
                    "TransAmount": "100.00",
                    "Currency": "KES",
                    "BillRefNumber": "INV-COMPLETE",
                    "TransTime": "20240601120000",
                }
            ],
            "internal_records": [
                {
                    "internal_ref": "LEDGER-COMPLETE",
                    "tenant_id": "tenant-a",
                    "reference": "INV-COMPLETE",
                    "amount": "40.00",
                    "currency": "KES",
                    "timestamp": "2024-06-01T09:00:00Z",
                },
                {
                    "internal_ref": "LEDGER-SECOND",
                    "tenant_id": "tenant-a",
                    "reference": "INV-COMPLETE",
                    "amount": "60.00",
                    "currency": "KES",
                    "timestamp": "2024-06-01T09:00:00Z",
                },
            ],
        },
    )
    many_to_one = ALGORITHMS.evaluate_algorithm(
        "One-to-One Matching Algorithm",
        {
            "transactions": [
                {
                    "TransID": "MP-ONE-2",
                    "tenant_id": "tenant-a",
                    "TransAmount": "40.00",
                    "Currency": "KES",
                    "BillRefNumber": "INV-GROUP",
                    "TransTime": "20240601120000",
                },
                {
                    "TransID": "MP-ONE-3",
                    "tenant_id": "tenant-a",
                    "TransAmount": "60.00",
                    "Currency": "KES",
                    "BillRefNumber": "INV-GROUP",
                    "TransTime": "20240601120000",
                },
            ],
            "internal_records": [
                {
                    "internal_ref": "LEDGER-GROUP",
                    "tenant_id": "tenant-a",
                    "reference": "INV-GROUP",
                    "amount": "100.00",
                    "currency": "KES",
                    "timestamp": "2024-06-01T09:00:00Z",
                }
            ],
        },
    )

    assert one_to_many["status"] == "needs_review"
    assert one_to_many["metadata"]["matched_count"] == 0
    assert one_to_many["metadata"]["ambiguous_count"] == 1
    assert many_to_one["status"] == "needs_review"
    assert many_to_one["metadata"]["matched_count"] == 0
    assert many_to_one["metadata"]["ambiguous_count"] == 2


def test_one_to_one_matching_rejects_invalid_windows_and_cross_tenant_batches():
    transaction = {
        "TransID": "MP-ONE-3",
        "TransAmount": "25.00",
        "Currency": "KES",
        "BillRefNumber": "INV-TENANT",
        "TransTime": "20240601120000",
        "tenant_id": "tenant-a",
    }
    record = {
        "internal_ref": "LEDGER-TENANT",
        "reference": "INV-TENANT",
        "amount": "25.00",
        "currency": "KES",
        "timestamp": "2024-06-01T09:00:00Z",
        "tenant_id": "tenant-b",
    }
    invalid_window = ALGORITHMS.evaluate_algorithm(
        "One-to-One Matching Algorithm",
        {"transactions": [transaction], "internal_records": [record], "window_seconds": -1},
    )
    tenant_mismatch = ALGORITHMS.evaluate_algorithm(
        "One-to-One Matching Algorithm",
        {"transactions": [transaction], "internal_records": [record]},
    )

    assert invalid_window["status"] == "failed"
    assert invalid_window["metadata"]["reason"] == "invalid_window"
    assert tenant_mismatch["status"] == "failed"
    assert tenant_mismatch["metadata"]["reason"] == "tenant_scope_mismatch"


def test_one_to_one_matching_rejects_an_empty_batch():
    result = ALGORITHMS.evaluate_algorithm(
        "One-to-One Matching Algorithm",
        {"transactions": [], "internal_records": []},
    )

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "empty_reconciliation_batch"


def test_one_to_many_and_many_to_one_algorithms_require_their_named_grouping():
    one_to_many = ALGORITHMS.evaluate_algorithm(
        "One-to-Many Matching Algorithm",
        {
            "transactions": [
                {
                    "TransID": "MP-OTM-1",
                    "tenant_id": "tenant-a",
                    "TransAmount": "100.00",
                    "Currency": "KES",
                    "BillRefNumber": "INV-OTM",
                    "TransTime": "20240601120000",
                }
            ],
            "internal_records": [
                {
                    "internal_ref": "LEDGER-OTM-1",
                    "tenant_id": "tenant-a",
                    "reference": "INV-OTM",
                    "amount": "40.00",
                    "currency": "KES",
                    "timestamp": "2024-06-01T09:00:00Z",
                },
                {
                    "internal_ref": "LEDGER-OTM-2",
                    "tenant_id": "tenant-a",
                    "reference": "INV-OTM",
                    "amount": "60.00",
                    "currency": "KES",
                    "timestamp": "2024-06-01T09:00:00Z",
                },
            ],
        },
    )
    many_to_one = ALGORITHMS.evaluate_algorithm(
        "Many-to-One Matching Algorithm",
        {
            "transactions": [
                {
                    "TransID": "MP-MTO-1",
                    "tenant_id": "tenant-a",
                    "TransAmount": "40.00",
                    "Currency": "KES",
                    "BillRefNumber": "INV-MTO",
                    "TransTime": "20240601120000",
                },
                {
                    "TransID": "MP-MTO-2",
                    "tenant_id": "tenant-a",
                    "TransAmount": "60.00",
                    "Currency": "KES",
                    "BillRefNumber": "INV-MTO",
                    "TransTime": "20240601120000",
                },
            ],
            "internal_records": [
                {
                    "internal_ref": "LEDGER-MTO",
                    "tenant_id": "tenant-a",
                    "reference": "INV-MTO",
                    "amount": "100.00",
                    "currency": "KES",
                    "timestamp": "2024-06-01T09:00:00Z",
                }
            ],
        },
    )
    single_pair = {
        "transactions": [
            {
                "TransID": "MP-SINGLE-PAIR",
                "tenant_id": "tenant-a",
                "TransAmount": "100.00",
                "Currency": "KES",
                "BillRefNumber": "INV-SINGLE-PAIR",
                "TransTime": "20240601120000",
            }
        ],
        "internal_records": [
            {
                "internal_ref": "LEDGER-SINGLE-PAIR",
                "tenant_id": "tenant-a",
                "reference": "INV-SINGLE-PAIR",
                "amount": "100.00",
                "currency": "KES",
                "timestamp": "2024-06-01T09:00:00Z",
            }
        ],
    }
    one_to_many_without_group = ALGORITHMS.evaluate_algorithm(
        "One-to-Many Matching Algorithm", single_pair
    )
    many_to_one_without_group = ALGORITHMS.evaluate_algorithm(
        "Many-to-One Matching Algorithm", single_pair
    )

    assert one_to_many["status"] == "passed"
    assert one_to_many["metadata"]["grouped_match_count"] == 1
    assert many_to_one["status"] == "passed"
    assert many_to_one["metadata"]["grouped_match_count"] == 1
    assert one_to_many_without_group["status"] == "needs_review"
    assert one_to_many_without_group["metadata"]["grouped_match_count"] == 0
    assert many_to_one_without_group["status"] == "needs_review"
    assert many_to_one_without_group["metadata"]["grouped_match_count"] == 0
    assert "LEDGER-" not in str(one_to_many)
    assert "LEDGER-" not in str(many_to_one)


def test_grouped_reconciliation_does_not_pass_mixed_allocation_shapes():
    mixed_batch = {
        "transactions": [
            {
                "TransID": "MP-GROUPED",
                "tenant_id": "tenant-a",
                "TransAmount": "100.00",
                "Currency": "KES",
                "BillRefNumber": "INV-GROUPED",
                "TransTime": "20240601120000",
            },
            {
                "TransID": "MP-INDIVIDUAL",
                "tenant_id": "tenant-a",
                "TransAmount": "25.00",
                "Currency": "KES",
                "BillRefNumber": "INV-INDIVIDUAL",
                "TransTime": "20240601120000",
            },
        ],
        "internal_records": [
            {
                "internal_ref": "LEDGER-GROUP-1",
                "tenant_id": "tenant-a",
                "reference": "INV-GROUPED",
                "amount": "40.00",
                "currency": "KES",
                "timestamp": "2024-06-01T09:00:00Z",
            },
            {
                "internal_ref": "LEDGER-GROUP-2",
                "tenant_id": "tenant-a",
                "reference": "INV-GROUPED",
                "amount": "60.00",
                "currency": "KES",
                "timestamp": "2024-06-01T09:00:00Z",
            },
            {
                "internal_ref": "LEDGER-INDIVIDUAL",
                "tenant_id": "tenant-a",
                "reference": "INV-INDIVIDUAL",
                "amount": "25.00",
                "currency": "KES",
                "timestamp": "2024-06-01T09:00:00Z",
            },
        ],
    }

    result = ALGORITHMS.evaluate_algorithm(
        "One-to-Many Matching Algorithm", mixed_batch
    )

    assert result["status"] == "needs_review"
    assert result["metadata"]["grouped_match_count"] == 1
    assert result["metadata"]["ambiguous_count"] == 1


def test_batch_reconciliation_rejects_missing_tenant_identity():
    result = ALGORITHMS.evaluate_algorithm(
        "One-to-One Matching Algorithm",
        {
            "transactions": [
                {
                    "TransID": "MP-NO-TENANT",
                    "TransAmount": "25.00",
                    "Currency": "KES",
                    "BillRefNumber": "INV-NO-TENANT",
                    "TransTime": "20240601120000",
                }
            ],
            "internal_records": [
                {
                    "internal_ref": "LEDGER-NO-TENANT",
                    "reference": "INV-NO-TENANT",
                    "amount": "25.00",
                    "currency": "KES",
                    "timestamp": "2024-06-01T09:00:00Z",
                }
            ],
        },
    )

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "tenant_scope_mismatch"


def test_missing_transaction_detection_uses_batch_reconciliation_summary():
    complete = {
        "transactions": [
            {
                "TransID": "MP-COMPLETE-1",
                "tenant_id": "tenant-a",
                "TransAmount": "100.00",
                "Currency": "KES",
                "BillRefNumber": "INV-COMPLETE-1",
                "TransTime": "20240601120000",
            }
        ],
        "internal_records": [
            {
                "internal_ref": "LEDGER-COMPLETE-1",
                "tenant_id": "tenant-a",
                "reference": "INV-COMPLETE-1",
                "amount": "100.00",
                "currency": "KES",
                "timestamp": "2024-06-01T09:00:00Z",
            }
        ],
    }
    missing_ledger = {
        **complete,
        "internal_records": [
            {
                "internal_ref": "LEDGER-UNRELATED",
                "tenant_id": "tenant-a",
                "reference": "INV-UNRELATED",
                "amount": "20.00",
                "currency": "KES",
                "timestamp": "2024-06-01T09:00:00Z",
            }
        ],
    }

    complete_result = ALGORITHMS.evaluate_algorithm(
        "Missing Transaction Detection Algorithm", complete
    )
    missing_result = ALGORITHMS.evaluate_algorithm(
        "Missing Transaction Detection Algorithm", missing_ledger
    )

    assert complete_result["status"] == "passed"
    assert complete_result["metadata"]["missing_payment_count"] == 0
    assert complete_result["metadata"]["missing_ledger_count"] == 0
    assert missing_result["status"] == "needs_review"
    assert missing_result["metadata"]["missing_payment_count"] == 1
    assert missing_result["metadata"]["missing_ledger_count"] == 1
    assert "LEDGER-" not in str(complete_result)
    assert "LEDGER-" not in str(missing_result)


def test_reconciliation_difference_calculation_returns_only_currency_totals():
    result = ALGORITHMS.evaluate_algorithm(
        "Reconciliation Difference Calculation Algorithm",
        {
            "transactions": [
                {
                    "TransID": "MP-DIFF-1",
                    "tenant_id": "tenant-a",
                    "TransAmount": "100.00",
                    "Currency": "KES",
                    "BillRefNumber": "INV-DIFF",
                    "TransTime": "20240601120000",
                }
            ],
            "internal_records": [
                {
                    "internal_ref": "LEDGER-DIFF",
                    "tenant_id": "tenant-a",
                    "reference": "INV-DIFF",
                    "amount": "80.00",
                    "currency": "KES",
                    "timestamp": "2024-06-01T09:00:00Z",
                }
            ],
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"] == {"difference_by_currency": {"KES": "20.00"}}
    assert "LEDGER-DIFF" not in str(result)


def test_reconciliation_completeness_requires_all_unique_rows_to_match():
    complete = {
        "transactions": [
            {
                "TransID": "MP-COMPLETE-2",
                "tenant_id": "tenant-a",
                "TransAmount": "100.00",
                "Currency": "KES",
                "BillRefNumber": "INV-COMPLETE-2",
                "TransTime": "20240601120000",
            }
        ],
        "internal_records": [
            {
                "internal_ref": "LEDGER-COMPLETE-2",
                "tenant_id": "tenant-a",
                "reference": "INV-COMPLETE-2",
                "amount": "100.00",
                "currency": "KES",
                "timestamp": "2024-06-01T09:00:00Z",
            }
        ],
    }
    incomplete = {
        **complete,
        "transactions": [
            {
                **complete["transactions"][0],
                "TransID": "MP-COMPLETE-3",
                "BillRefNumber": "INV-MISSING",
            }
        ],
    }

    complete_result = ALGORITHMS.evaluate_algorithm(
        "Reconciliation Completeness Verification Algorithm", complete
    )
    incomplete_result = ALGORITHMS.evaluate_algorithm(
        "Reconciliation Completeness Verification Algorithm", incomplete
    )

    assert complete_result["status"] == "passed"
    assert complete_result["metadata"]["complete"] is True
    assert incomplete_result["status"] == "needs_review"
    assert incomplete_result["metadata"]["complete"] is False


def test_unmatched_transaction_classification_returns_status_counts_only():
    result = ALGORITHMS.evaluate_algorithm(
        "Unmatched Transaction Classification Algorithm",
        {
            "transactions": [
                {
                    "TransID": "MP-CLASSIFY-1",
                    "tenant_id": "tenant-a",
                    "TransAmount": "100.00",
                    "Currency": "KES",
                    "BillRefNumber": "INV-MATCHED",
                    "TransTime": "20240601120000",
                },
                {
                    "TransID": "MP-CLASSIFY-2",
                    "tenant_id": "tenant-a",
                    "TransAmount": "30.00",
                    "Currency": "KES",
                    "BillRefNumber": "INV-MISSING",
                    "TransTime": "20240601120000",
                },
            ],
            "internal_records": [
                {
                    "internal_ref": "LEDGER-MATCHED",
                    "tenant_id": "tenant-a",
                    "reference": "INV-MATCHED",
                    "amount": "100.00",
                    "currency": "KES",
                    "timestamp": "2024-06-01T09:00:00Z",
                }
            ],
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"]["classification_counts"] == {
        "MATCHED": 1,
        "UNMATCHED": 1,
    }
    assert "MP-CLASSIFY" not in str(result)
    assert "LEDGER-" not in str(result)


def test_reconciliation_confidence_scoring_aggregates_engine_scores():
    result = ALGORITHMS.evaluate_algorithm(
        "Reconciliation Confidence Scoring Algorithm",
        {
            "transactions": [
                {
                    "TransID": "MP-CONFIDENCE-1",
                    "tenant_id": "tenant-a",
                    "TransAmount": "100.00",
                    "Currency": "KES",
                    "BillRefNumber": "INV-CONFIDENCE",
                    "TransTime": "20240601120000",
                }
            ],
            "internal_records": [
                {
                    "internal_ref": "LEDGER-CONFIDENCE",
                    "tenant_id": "tenant-a",
                    "reference": "INV-CONFIDENCE",
                    "amount": "100.00",
                    "currency": "KES",
                    "timestamp": "2024-06-01T09:00:00Z",
                }
            ],
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"]["scored_transaction_count"] == 1
    assert 0.0 <= result["metadata"]["average_confidence"] <= 1.0
    assert "LEDGER-" not in str(result)


def test_risk_scoring_algorithm_uses_fraud_engine():
    payload = {
        "TransID": "FRAUD-42",
        "TransAmount": 900000,
        "MSISDN": "254700000666",
        "BusinessShortCode": "123456",
        "TransTime": "20240601120000",
        "history": [
            {
                "TransID": "FRAUD-41",
                "TransAmount": 5000,
                "MSISDN": "254700000666",
                "BusinessShortCode": "123456",
                "TransTime": "20240601110000",
            }
        ],
        "tenant_baseline": {"mean_amount": 5000, "std_amount": 2000},
    }

    result = ALGORITHMS.evaluate_algorithm("Risk Score Calculation Algorithm", payload)

    assert result["status"] in {"passed", "needs_review"}
    assert "risk_score" in result["metadata"], result
    assert 0.0 <= float(result["metadata"]["risk_score"]) <= 1.0


def test_risk_scoring_accepts_derived_baselines_with_subminor_precision():
    result = ALGORITHMS.evaluate_algorithm(
        "Risk Score Calculation Algorithm",
        {
            "TransID": "DERIVED-BASELINE",
            "TransAmount": "10.00",
            "Currency": "KES",
            "TransTime": "20240601120000",
            "tenant_baseline": {
                "currency": "KES",
                "mean_amount": "10.005",
                "std_amount": "1.001",
            },
        },
    )

    assert result["status"] in {"passed", "needs_review"}
    assert "risk_score" in result["metadata"]


def test_risk_scoring_algorithm_routes_high_risk_to_human_review():
    payload = {
        "TransID": "FRAUD-2",
        "TransAmount": 300000,
        "MSISDN": "254700000666",
        "BusinessShortCode": "123456",
        "TransTime": "20240601030000",
        "history": [
            {
                "TransID": "FRAUD-41",
                "TransAmount": 299000,
                "MSISDN": "254700000666",
                "BusinessShortCode": "123456",
                "TransTime": "20240601025959",
            },
            *[
                {
                    "TransID": f"FRAUD-{index}",
                    "TransAmount": 298000 - index * 1000,
                    "MSISDN": "254700000666",
                    "BusinessShortCode": "123456",
                    "TransTime": f"202406010259{59 - index:02d}",
                }
                for index in range(4)
            ],
        ],
    }

    result = ALGORITHMS.evaluate_algorithm("Risk Score Calculation Algorithm", payload)

    assert result["status"] == "needs_review"
    assert result["metadata"]["risk_level"] in {"HIGH", "CRITICAL"}
    assert result["metadata"]["action"] in {"review", "escalate"}
    assert result["metadata"]["action"] != "confirm_fraud"
    assert "MSISDN" not in result["metadata"]


def test_transaction_velocity_scoring_uses_tenant_scoped_redis_velocity(monkeypatch):
    class RedisClient:
        calls = 0

        def eval(self, *_args):
            self.calls += 1
            return 5

    monkeypatch.setenv("JWT_SECRET_KEY", "velocity-test-secret-that-is-at-least-32-bytes")
    redis_client = RedisClient()
    velocity_module = ALGORITHMS._load_module("fraud_velocity")
    assert velocity_module is not None
    monkeypatch.setattr(velocity_module, "_default_redis_client", lambda: redis_client)
    transaction = {
        "TransID": "PRIVATE-RECEIPT-1",
        "TransAmount": "1000.00",
        "Currency": "KES",
        "MSISDN": "254700000001",
        "BusinessShortCode": "123456",
        "TransTime": "20261024120000",
    }

    result = ALGORITHMS.evaluate_algorithm(
        "Transaction Velocity Scoring Algorithm",
        {"tenant_id": "tenant-a", "transaction": transaction, "history": []},
    )

    assert result["status"] in {"passed", "needs_review"}
    assert result["metadata"]["velocity"] == 1.0
    assert "velocity" in result["metadata"]["rules_triggered"]
    assert "254700000001" not in str(result)
    assert "PRIVATE-RECEIPT-1" not in str(result)
    assert redis_client.calls == 1

    mismatched_tenant = ALGORITHMS.evaluate_algorithm(
        "Transaction Velocity Scoring Algorithm",
        {
            "tenant_id": "tenant-a",
            "transaction": {**transaction, "tenant_id": "tenant-b"},
            "history": [],
        },
    )

    assert mismatched_tenant["status"] == "failed"
    assert mismatched_tenant["metadata"]["reason"] == "invalid_velocity_scope_or_identity"
    assert redis_client.calls == 1


@pytest.mark.parametrize(
    "payload",
    [
        {"TransID": "MISSING-AMOUNT", "TransTime": "20240601120000"},
        {"TransID": "NAN-AMOUNT", "TransAmount": "nan", "TransTime": "20240601120000"},
        {"TransID": "UNREPRESENTABLE-AMOUNT", "TransAmount": "1e10000", "TransTime": "20240601120000"},
        {"TransID": "NO-TIME", "TransAmount": 100},
        {"TransID": "BAD-TIME", "TransAmount": 100, "TransTime": "not-a-time"},
        {
            "TransID": "BAD-HISTORY",
            "TransAmount": 100,
            "TransTime": "20240601120000",
            "history": ["not-a-transaction"],
        },
        {
            "TransID": "BAD-HISTORY-AMOUNT",
            "TransAmount": 100,
            "TransTime": "20240601120000",
            "history": [{"TransID": "OLD", "TransAmount": "NaN"}],
        },
        {
            "TransID": "BAD-BASELINE",
            "TransAmount": 100,
            "TransTime": "20240601120000",
            "tenant_baseline": {"mean_amount": "Infinity"},
        },
    ],
)
def test_risk_scoring_algorithm_fails_closed_on_invalid_inputs(payload):
    result = ALGORITHMS.evaluate_algorithm("Risk Score Calculation Algorithm", payload)

    assert result["status"] == "failed"
    assert "risk_score" not in result["metadata"]


def test_risk_scoring_algorithm_fails_when_engine_is_unavailable(monkeypatch):
    monkeypatch.setattr(ALGORITHMS, "_load_module", lambda _module_name: None)

    result = ALGORITHMS.evaluate_algorithm(
        "Risk Score Calculation Algorithm",
        {
            "TransID": "ENGINE-UNAVAILABLE",
            "TransAmount": 100,
            "TransTime": "20240601120000",
        },
    )

    assert result["status"] == "failed"
    assert "engine is unavailable" in result["evidence"]
    assert "risk_score" not in result["metadata"]


@pytest.mark.parametrize(
    ("risk_score", "risk_level", "action", "status"),
    [
        (0.34, "LOW", "process", "passed"),
        (0.35, "MEDIUM", "monitor", "passed"),
        (0.65, "HIGH", "review", "needs_review"),
        (0.85, "CRITICAL", "escalate", "needs_review"),
    ],
)
def test_risk_threshold_classification_uses_authoritative_risk_bands(
    risk_score,
    risk_level,
    action,
    status,
):
    result = ALGORITHMS.evaluate_algorithm(
        "Risk Threshold Classification Algorithm",
        {"risk_score": risk_score},
    )

    assert result["status"] == status
    assert result["metadata"]["risk_level"] == risk_level
    assert result["metadata"]["action"] == action


@pytest.mark.parametrize("risk_score", [True, -0.01, 1.01, float("nan")])
def test_risk_threshold_classification_rejects_invalid_scores(risk_score):
    result = ALGORITHMS.evaluate_algorithm(
        "Risk Threshold Classification Algorithm",
        {"risk_score": risk_score},
    )

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "invalid_risk_score"


def test_risk_model_performance_monitoring_aggregates_tenant_scoped_labels():
    result = ALGORITHMS.evaluate_algorithm(
        "Risk Model Performance Monitoring Algorithm",
        {
            "tenant_id": "tenant-a",
            "predictions": [
                {
                    "tenant_id": "tenant-a",
                    "risk_level": "HIGH",
                    "actual_fraud": True,
                    "detected_at": "2026-10-25T01:00:00Z",
                },
                {
                    "tenant_id": "tenant-a",
                    "risk_level": "LOW",
                    "actual_fraud": True,
                    "detected_at": "2026-10-25T01:00:00Z",
                },
                {
                    "tenant_id": "tenant-a",
                    "risk_level": "CRITICAL",
                    "actual_fraud": False,
                    "detected_at": "2026-10-25T01:00:00Z",
                },
                {
                    "tenant_id": "tenant-a",
                    "risk_level": "MEDIUM",
                    "actual_fraud": False,
                    "detected_at": "2026-10-25T01:00:00Z",
                },
            ],
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"]["sample_count"] == 4
    assert result["metadata"]["precision"] == 0.5
    assert result["metadata"]["recall"] == 0.5
    assert result["metadata"]["false_positives"] == 1
    assert result["metadata"]["false_negatives"] == 1


def test_risk_model_performance_monitoring_rejects_mixed_tenant_or_non_boolean_labels():
    mixed_tenant = ALGORITHMS.evaluate_algorithm(
        "Risk Model Performance Monitoring Algorithm",
        {
            "tenant_id": "tenant-a",
            "predictions": [
                {
                    "tenant_id": "tenant-a",
                    "risk_level": "LOW",
                    "actual_fraud": False,
                    "detected_at": "2026-10-25T01:00:00Z",
                },
                {
                    "tenant_id": "tenant-b",
                    "risk_level": "HIGH",
                    "actual_fraud": True,
                    "detected_at": "2026-10-25T01:00:00Z",
                },
            ],
        },
    )
    invalid_label = ALGORITHMS.evaluate_algorithm(
        "Risk Model Performance Monitoring Algorithm",
        {
            "tenant_id": "tenant-a",
            "predictions": [
                {
                    "tenant_id": "tenant-a",
                    "risk_level": "LOW",
                    "actual_fraud": 1,
                    "detected_at": "2026-10-25T01:00:00Z",
                }
            ],
        },
    )

    assert mixed_tenant["status"] == "failed"
    assert mixed_tenant["metadata"]["reason"] == "invalid_model_metrics_scope"
    assert invalid_label["status"] == "failed"
    assert invalid_label["metadata"]["reason"] == "invalid_model_metrics_record"


def test_risk_model_performance_monitoring_rejects_invalid_risk_levels():
    result = ALGORITHMS.evaluate_algorithm(
        "Risk Model Performance Monitoring Algorithm",
        {
            "tenant_id": "tenant-a",
            "predictions": [
                {
                    "tenant_id": "tenant-a",
                    "risk_level": "UNKNOWN",
                    "actual_fraud": False,
                    "detected_at": "2026-10-25T01:00:00Z",
                }
            ],
        },
    )

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "invalid_model_metrics_record"


def test_risk_model_performance_monitoring_handles_zero_positive_denominators():
    result = ALGORITHMS.evaluate_algorithm(
        "Risk Model Performance Monitoring Algorithm",
        {
            "tenant_id": "tenant-a",
            "predictions": [
                {
                    "tenant_id": "tenant-a",
                    "risk_level": "LOW",
                    "actual_fraud": False,
                    "detected_at": "2026-10-25T01:00:00Z",
                }
            ],
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"]["precision"] == 0.0
    assert result["metadata"]["recall"] == 0.0
    assert result["metadata"]["false_positives"] == 0
    assert result["metadata"]["false_negatives"] == 0


def test_fraud_alert_prioritization_uses_authoritative_correlated_signal_escalation():
    result = ALGORITHMS.evaluate_algorithm(
        "Fraud Alert Prioritization Algorithm",
        {
            "tenant_id": "tenant-a",
            "risk_level": "MEDIUM",
            "rules_triggered": ["velocity", "correlated_indicators"],
        },
    )

    assert result["status"] == "needs_review"
    assert result["metadata"]["priority"] == "P2"
    assert result["metadata"]["correlated_signals"] is True


def test_fraud_alert_prioritization_rejects_missing_tenant_or_invalid_risk_level():
    missing_tenant = ALGORITHMS.evaluate_algorithm(
        "Fraud Alert Prioritization Algorithm",
        {"risk_level": "HIGH", "rules_triggered": []},
    )
    invalid_level = ALGORITHMS.evaluate_algorithm(
        "Fraud Alert Prioritization Algorithm",
        {
            "tenant_id": "tenant-a",
            "risk_level": "UNKNOWN",
            "rules_triggered": [],
        },
    )

    assert missing_tenant["status"] == "failed"
    assert missing_tenant["metadata"]["reason"] == "invalid_alert_priority_input"
    assert invalid_level["status"] == "failed"
    assert invalid_level["metadata"]["reason"] == "invalid_alert_priority_input"


def test_risk_signal_aggregation_returns_tenant_scoped_signal_counts_only():
    result = ALGORITHMS.evaluate_algorithm(
        "Risk Signal Aggregation Algorithm",
        {
            "tenant_id": "tenant-a",
            "transactions": [
                {
                    "tenant_id": "tenant-a",
                    "TransID": "PRIVATE-RISK-1",
                    "TransAmount": "200000.00",
                    "Currency": "KES",
                    "TransTime": "20240601120000",
                    "tenant_baseline": {
                        "tenant_id": "tenant-a",
                        "currency": "KES",
                        "mean_amount": "1000.00",
                        "std_amount": "100.00",
                    },
                },
                {
                    "tenant_id": "tenant-a",
                    "TransID": "PRIVATE-RISK-2",
                    "TransAmount": "100.00",
                    "Currency": "KES",
                    "TransTime": "20240601120000",
                },
            ],
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"]["sample_count"] == 2
    assert sum(result["metadata"]["risk_level_counts"].values()) == 2
    assert result["metadata"]["triggered_signal_counts"]["amount_threshold"] == 1
    assert "PRIVATE-RISK" not in str(result)


def test_risk_signal_aggregation_rejects_cross_tenant_batch_and_history():
    mixed_batch = ALGORITHMS.evaluate_algorithm(
        "Risk Signal Aggregation Algorithm",
        {
            "tenant_id": "tenant-a",
            "transactions": [
                {
                    "tenant_id": "tenant-b",
                    "TransID": "PRIVATE-RISK",
                    "TransAmount": "100.00",
                    "Currency": "KES",
                    "TransTime": "20240601120000",
                }
            ],
        },
    )
    mixed_history = ALGORITHMS.evaluate_algorithm(
        "Risk Signal Aggregation Algorithm",
        {
            "tenant_id": "tenant-a",
            "transactions": [
                {
                    "tenant_id": "tenant-a",
                    "TransID": "PRIVATE-RISK",
                    "TransAmount": "100.00",
                    "Currency": "KES",
                    "TransTime": "20240601120000",
                    "history": [
                        {
                            "tenant_id": "tenant-b",
                            "TransID": "PRIVATE-HISTORY",
                            "TransAmount": "100.00",
                            "Currency": "KES",
                            "TransTime": "20240601110000",
                        }
                    ],
                }
            ],
        },
    )

    assert mixed_batch["status"] == "failed"
    assert mixed_batch["metadata"]["reason"] == "invalid_signal_aggregation_scope"
    assert mixed_history["status"] == "failed"
    assert mixed_history["metadata"]["reason"] == "invalid_signal_aggregation_scope"


def test_fraud_rule_engine_returns_authoritative_rules_without_transaction_identifiers():
    result = ALGORITHMS.evaluate_algorithm(
        "Fraud Rule Evaluation Engine",
        {
            "tenant_id": "tenant-a",
            "transaction": {
                "tenant_id": "tenant-a",
                "TransID": "PRIVATE-FRAUD-ENGINE",
                "TransAmount": "200000.00",
                "Currency": "KES",
                "TransTime": "20240601120000",
            },
            "history": [],
        },
    )

    assert result["status"] in {"passed", "needs_review"}
    assert "amount_threshold" in result["metadata"]["rules_triggered"]
    assert "PRIVATE-FRAUD-ENGINE" not in str(result)


def test_fraud_rule_engine_rejects_unscoped_history():
    result = ALGORITHMS.evaluate_algorithm(
        "Fraud Rule Evaluation Engine",
        {
            "tenant_id": "tenant-a",
            "transaction": {
                "tenant_id": "tenant-a",
                "TransID": "PRIVATE-FRAUD-ENGINE",
                "TransAmount": "100.00",
                "Currency": "KES",
                "TransTime": "20240601120000",
            },
            "history": [
                {
                    "TransID": "PRIVATE-HISTORY",
                    "TransAmount": "100.00",
                    "Currency": "KES",
                    "TransTime": "20240601110000",
                }
            ],
        },
    )

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "invalid_fraud_rule_engine_scope"


def test_unusual_till_activity_counts_only_same_tenant_merchant_hourly_activity():
    result = ALGORITHMS.evaluate_algorithm(
        "Unusual Till Activity Detection Algorithm",
        {
            "tenant_id": "tenant-a",
            "hourly_limit": 2,
            "transaction": {
                "tenant_id": "tenant-a",
                "TransID": "PRIVATE-TILL-CURRENT",
                "TransAmount": "10.00",
                "Currency": "KES",
                "BusinessShortCode": "TILL-A",
                "TransTime": "20240601120000",
            },
            "history": [
                {
                    "tenant_id": "tenant-a",
                    "TransID": "PRIVATE-TILL-1",
                    "TransAmount": "10.00",
                    "Currency": "KES",
                    "BusinessShortCode": "TILL-A",
                    "TransTime": "20240601113000",
                },
                {
                    "tenant_id": "tenant-a",
                    "TransID": "PRIVATE-TILL-2",
                    "TransAmount": "10.00",
                    "Currency": "KES",
                    "BusinessShortCode": "TILL-A",
                    "TransTime": "20240601114500",
                },
                {
                    "tenant_id": "tenant-a",
                    "TransID": "PRIVATE-OTHER-TILL",
                    "TransAmount": "10.00",
                    "Currency": "KES",
                    "BusinessShortCode": "TILL-B",
                    "TransTime": "20240601115000",
                },
                {
                    "tenant_id": "tenant-a",
                    "TransID": "PRIVATE-OLD-TILL",
                    "TransAmount": "10.00",
                    "Currency": "KES",
                    "BusinessShortCode": "TILL-A",
                    "TransTime": "20240601105959",
                },
            ],
        },
    )

    assert result["status"] == "needs_review"
    assert result["metadata"]["observed_count"] == 3
    assert result["metadata"]["hourly_limit"] == 2
    assert "PRIVATE-" not in str(result)


def test_unusual_till_activity_rejects_cross_tenant_history():
    result = ALGORITHMS.evaluate_algorithm(
        "Unusual Till Activity Detection Algorithm",
        {
            "tenant_id": "tenant-a",
            "hourly_limit": 2,
            "transaction": {
                "tenant_id": "tenant-a",
                "TransID": "PRIVATE-TILL-CURRENT",
                "TransAmount": "10.00",
                "Currency": "KES",
                "BusinessShortCode": "TILL-A",
                "TransTime": "20240601120000",
            },
            "history": [
                {
                    "tenant_id": "tenant-b",
                    "TransID": "PRIVATE-OTHER-TENANT",
                    "TransAmount": "10.00",
                    "Currency": "KES",
                    "BusinessShortCode": "TILL-A",
                    "TransTime": "20240601115000",
                }
            ],
        },
    )

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "invalid_till_activity_scope"


def test_false_positive_review_reports_closed_outcome_metrics_per_tenant():
    result = ALGORITHMS.evaluate_algorithm(
        "False Positive Review Algorithm",
        {
            "tenant_id": "tenant-a",
            "reviews": [
                {"tenant_id": "tenant-a", "outcome": "false_positive"},
                {"tenant_id": "tenant-a", "outcome": "confirmed_fraud"},
                {"tenant_id": "tenant-a", "outcome": "inconclusive"},
            ],
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"]["closed_review_count"] == 3
    assert result["metadata"]["false_positives"] == 1
    assert result["metadata"]["false_positive_rate"] == pytest.approx(1 / 3)
    assert result["metadata"]["by_outcome"]["inconclusive"] == 1


def test_false_positive_review_rejects_cross_tenant_and_unknown_outcomes():
    mixed_tenant = ALGORITHMS.evaluate_algorithm(
        "False Positive Review Algorithm",
        {
            "tenant_id": "tenant-a",
            "reviews": [{"tenant_id": "tenant-b", "outcome": "false_positive"}],
        },
    )
    unknown_outcome = ALGORITHMS.evaluate_algorithm(
        "False Positive Review Algorithm",
        {
            "tenant_id": "tenant-a",
            "reviews": [{"tenant_id": "tenant-a", "outcome": "needs_review"}],
        },
    )

    assert mixed_tenant["status"] == "failed"
    assert mixed_tenant["metadata"]["reason"] == "invalid_false_positive_review_scope"
    assert unknown_outcome["status"] == "failed"
    assert unknown_outcome["metadata"]["reason"] == "invalid_false_positive_review_record"


def test_unexpected_payment_pattern_uses_correlated_independent_risk_families():
    result = ALGORITHMS.evaluate_algorithm(
        "Unexpected Payment Pattern Detection Algorithm",
        {
            "tenant_id": "tenant-a",
            "transaction": {
                "tenant_id": "tenant-a",
                "TransID": "PRIVATE-PATTERN-CURRENT",
                "TransAmount": "300000.00",
                "Currency": "KES",
                "MSISDN": "254700000001",
                "BusinessShortCode": "TILL-A",
                "TransTime": "20240601030000",
            },
            "history": [
                {
                    "tenant_id": "tenant-a",
                    "TransID": f"PRIVATE-PATTERN-{index}",
                    "TransAmount": str(1000 + index * 1000),
                    "Currency": "KES",
                    "MSISDN": "254700000001",
                    "BusinessShortCode": "TILL-A",
                    "TransTime": f"202406010259{59 - index:02d}",
                }
                for index in range(5)
            ],
        },
    )

    assert result["status"] == "needs_review"
    assert result["metadata"]["unexpected_pattern"] is True
    assert result["metadata"]["independent_signal_families"] >= 3
    assert "PRIVATE-PATTERN" not in str(result)


def test_unexpected_payment_pattern_rejects_cross_tenant_history():
    result = ALGORITHMS.evaluate_algorithm(
        "Unexpected Payment Pattern Detection Algorithm",
        {
            "tenant_id": "tenant-a",
            "transaction": {
                "tenant_id": "tenant-a",
                "TransID": "PRIVATE-PATTERN-CURRENT",
                "TransAmount": "100.00",
                "Currency": "KES",
                "MSISDN": "254700000001",
                "BusinessShortCode": "TILL-A",
                "TransTime": "20240601120000",
            },
            "history": [
                {
                    "tenant_id": "tenant-b",
                    "TransID": "PRIVATE-PATTERN-OTHER",
                    "TransAmount": "100.00",
                    "Currency": "KES",
                    "MSISDN": "254700000001",
                    "BusinessShortCode": "TILL-A",
                    "TransTime": "20240601110000",
                }
            ],
        },
    )

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "invalid_payment_pattern_scope"


def test_late_arriving_transaction_detection_uses_utc_lateness_window():
    result = ALGORITHMS.evaluate_algorithm(
        "Late-Arriving Transaction Handling Algorithm",
        {
            "tenant_id": "tenant-a",
            "max_lateness_minutes": 15,
            "transaction": {
                "tenant_id": "tenant-a",
                "TransID": "PRIVATE-LATE-TRANSACTION",
                "TransTime": "20240601120000",
            },
            "ingested_at": "2024-06-01T12:31:00Z",
        },
    )

    assert result["status"] == "needs_review"
    assert result["metadata"]["late"] is True
    assert result["metadata"]["late_by_minutes"] == 31
    assert "PRIVATE-LATE-TRANSACTION" not in str(result)


def test_late_arriving_transaction_detection_rejects_future_or_cross_tenant_events():
    future_event = ALGORITHMS.evaluate_algorithm(
        "Late-Arriving Transaction Handling Algorithm",
        {
            "tenant_id": "tenant-a",
            "transaction": {
                "tenant_id": "tenant-a",
                "TransID": "PRIVATE-FUTURE",
                "TransTime": "20240601130000",
            },
            "ingested_at": "2024-06-01T12:31:00Z",
        },
    )
    cross_tenant = ALGORITHMS.evaluate_algorithm(
        "Late-Arriving Transaction Handling Algorithm",
        {
            "tenant_id": "tenant-a",
            "transaction": {
                "tenant_id": "tenant-b",
                "TransID": "PRIVATE-CROSS-TENANT",
                "TransTime": "20240601120000",
            },
            "ingested_at": "2024-06-01T12:31:00Z",
        },
    )

    assert future_event["status"] == "failed"
    assert future_event["metadata"]["reason"] == "invalid_transaction_time_order"
    assert cross_tenant["status"] == "failed"
    assert cross_tenant["metadata"]["reason"] == "invalid_late_transaction_scope"


def test_transaction_expiration_evaluates_only_explicit_deadline_without_mutating_lifecycle():
    expired = ALGORITHMS.evaluate_algorithm(
        "Transaction Expiration Algorithm",
        {
            "expires_at": "2024-06-01T12:00:00Z",
            "evaluated_at": "2024-06-01T12:00:01+00:00",
        },
    )
    active = ALGORITHMS.evaluate_algorithm(
        "Transaction Expiration Algorithm",
        {
            "expires_at": "2024-06-01T12:00:00+03:00",
            "evaluated_at": "2024-06-01T08:59:59Z",
        },
    )

    assert expired["status"] == "needs_review"
    assert expired["metadata"] == {
        "expired": True,
        "state_transition_performed": False,
    }
    assert active["status"] == "passed"
    assert active["metadata"] == {
        "expired": False,
        "state_transition_performed": False,
    }


def test_transaction_expiration_rejects_missing_or_invalid_expiry_evidence():
    missing_deadline = ALGORITHMS.evaluate_algorithm(
        "Transaction Expiration Algorithm",
        {"evaluated_at": "2024-06-01T12:00:00Z"},
    )
    invalid_deadline = ALGORITHMS.evaluate_algorithm(
        "Transaction Expiration Algorithm",
        {
            "expires_at": "yesterday",
            "evaluated_at": "2024-06-01T12:00:00Z",
        },
    )
    naive_deadline = ALGORITHMS.evaluate_algorithm(
        "Transaction Expiration Algorithm",
        {
            "expires_at": "2024-06-01T12:00:00",
            "evaluated_at": "2024-06-01T12:00:00Z",
        },
    )

    assert missing_deadline["status"] == "failed"
    assert invalid_deadline["status"] == "failed"
    assert naive_deadline["status"] == "failed"
    assert missing_deadline["metadata"]["reason"] == "invalid_expiration_deadline"
    assert invalid_deadline["metadata"]["reason"] == "invalid_expiration_deadline"
    assert naive_deadline["metadata"]["reason"] == "invalid_expiration_deadline"


def test_transaction_status_resolution_uses_domain_lifecycle_state():
    result = ALGORITHMS.evaluate_algorithm(
        "Transaction Status Resolution Algorithm",
        {
            "transaction": {
                "TransID": "PRIVATE-STATUS-1",
                "ResultCode": 0,
                "status": "received",
            }
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"]["resolved_status"] == "RECEIVED"
    assert "PRIVATE-STATUS-1" not in str(result)


def test_transaction_status_resolution_rejects_unknown_or_incomplete_status():
    unknown = ALGORITHMS.evaluate_algorithm(
        "Transaction Status Resolution Algorithm",
        {"transaction": {"status": "unknown"}},
    )
    missing = ALGORITHMS.evaluate_algorithm(
        "Transaction Status Resolution Algorithm",
        {"transaction": {"TransID": "PRIVATE-STATUS-2"}},
    )

    assert unknown["status"] == "failed"
    assert unknown["metadata"]["reason"] == "invalid_transaction_status"
    assert missing["status"] == "failed"
    assert missing["metadata"]["reason"] == "missing_transaction_status"


def test_transaction_validation_requires_explicit_tenant_and_redacts_identity():
    result = ALGORITHMS.evaluate_algorithm(
        "Transaction Validation Algorithm",
        {
            "tenant_id": "tenant-a",
            "transaction": {
                "tenant_id": "tenant-a",
                "TransID": "PRIVATE-VALIDATION-ID",
                "TransAmount": "2500.00",
                "Currency": "KES",
                "TransTime": "20240601120000",
                "status": "VALIDATED",
            },
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"]["currency"] == "KES"
    assert result["metadata"]["state"] == "VALIDATED"
    assert "transaction_id" not in result["metadata"]
    assert "PRIVATE-VALIDATION-ID" not in str(result)


def test_transaction_validation_rejects_missing_or_cross_tenant_scope():
    missing_scope = ALGORITHMS.evaluate_algorithm(
        "Transaction Validation Algorithm",
        {
            "transaction": {
                "tenant_id": "tenant-a",
                "TransID": "PRIVATE-VALIDATION-ID",
                "TransAmount": "2500.00",
                "Currency": "KES",
                "TransTime": "20240601120000",
            }
        },
    )
    cross_tenant = ALGORITHMS.evaluate_algorithm(
        "Transaction Validation Algorithm",
        {
            "tenant_id": "tenant-a",
            "transaction": {
                "tenant_id": "tenant-b",
                "TransID": "PRIVATE-VALIDATION-ID",
                "TransAmount": "2500.00",
                "Currency": "KES",
                "TransTime": "20240601120000",
            },
        },
    )

    assert missing_scope["status"] == "failed"
    assert missing_scope["metadata"]["reason"] == "invalid_transaction_validation_scope"
    assert cross_tenant["status"] == "failed"
    assert cross_tenant["metadata"]["reason"] == "invalid_transaction_validation_scope"


def test_mpesa_receipt_validation_uses_canonical_identifier_rules_without_echoing_receipt():
    result = ALGORITHMS.evaluate_algorithm(
        "M-Pesa Receipt Validation Algorithm",
        {
            "tenant_id": "tenant-a",
            "transaction": {
                "tenant_id": "tenant-a",
                "MpesaReceiptNumber": " ab 123 ",
            },
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"]["receipt_valid"] is True
    assert result["metadata"]["normalized_length"] == 5
    assert "AB123" not in str(result)


def test_mpesa_receipt_validation_rejects_missing_and_oversized_receipts():
    missing = ALGORITHMS.evaluate_algorithm(
        "M-Pesa Receipt Validation Algorithm",
        {
            "tenant_id": "tenant-a",
            "transaction": {"tenant_id": "tenant-a"},
        },
    )
    oversized = ALGORITHMS.evaluate_algorithm(
        "M-Pesa Receipt Validation Algorithm",
        {
            "tenant_id": "tenant-a",
            "transaction": {
                "tenant_id": "tenant-a",
                "MpesaReceiptNumber": "R" * 256,
            },
        },
    )

    assert missing["status"] == "failed"
    assert missing["metadata"]["reason"] == "invalid_mpesa_receipt"
    assert oversized["status"] == "failed"
    assert oversized["metadata"]["reason"] == "invalid_mpesa_receipt"


def test_suspicious_activity_case_management_validates_supported_case_transition():
    result = ALGORITHMS.evaluate_algorithm(
        "Suspicious Activity Case Management Algorithm",
        {
            "tenant_id": "tenant-a",
            "from_state": "needs_review",
            "to_state": "escalated",
        },
    )

    assert result["status"] == "needs_review"
    assert result["metadata"]["transition_valid"] is True
    assert result["metadata"]["case_state"] == "escalated"


def test_suspicious_activity_case_management_rejects_invalid_transition_or_tenant():
    invalid_transition = ALGORITHMS.evaluate_algorithm(
        "Suspicious Activity Case Management Algorithm",
        {
            "tenant_id": "tenant-a",
            "from_state": "needs_review",
            "to_state": "resolved",
        },
    )
    missing_tenant = ALGORITHMS.evaluate_algorithm(
        "Suspicious Activity Case Management Algorithm",
        {"from_state": "needs_review", "to_state": "reviewed"},
    )

    assert invalid_transition["status"] == "failed"
    assert invalid_transition["metadata"]["reason"] == "invalid_case_transition"
    assert missing_tenant["status"] == "failed"
    assert missing_tenant["metadata"]["reason"] == "invalid_case_scope"


def test_transaction_reversal_detection_classifies_only_consistent_same_tenant_records():
    result = ALGORITHMS.evaluate_algorithm(
        "Transaction Reversal Detection Algorithm",
        {
            "tenant_id": "tenant-a",
            "transaction": {
                "tenant_id": "tenant-a",
                "TransID": "PRIVATE-REVERSAL",
                "OriginalTransID": "PRIVATE-ORIGINAL",
                "TransactionType": "REVERSAL",
                "TransAmount": "100.00",
                "Currency": "KES",
                "TransTime": "20240601130000",
            },
            "history": [
                {
                    "tenant_id": "tenant-a",
                    "TransID": "PRIVATE-ORIGINAL",
                    "TransactionType": "PAYMENT",
                    "TransAmount": "100.00",
                    "Currency": "KES",
                    "TransTime": "20240601120000",
                }
            ],
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"]["reversal_candidate"] is True
    assert result["metadata"]["original_found"] is True
    assert "PRIVATE-" not in str(result)


def test_reconciliation_correction_and_reversal_classifies_against_original_without_moving_funds():
    result = ALGORITHMS.evaluate_algorithm(
        "Reconciliation Correction and Reversal Algorithm",
        {
            "tenant_id": "tenant-a",
            "transaction": {
                "tenant_id": "tenant-a",
                "TransID": "PRIVATE-REVERSAL",
                "OriginalTransID": "PRIVATE-ORIGINAL",
                "TransactionType": "REVERSAL",
                "TransAmount": "100.00",
                "Currency": "KES",
                "TransTime": "20240601130000",
            },
            "history": [
                {
                    "tenant_id": "tenant-a",
                    "TransID": "PRIVATE-ORIGINAL",
                    "TransactionType": "PAYMENT",
                    "TransAmount": "100.00",
                    "Currency": "KES",
                    "TransTime": "20240601120000",
                }
            ],
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"]["reversal_candidate"] is True
    assert result["metadata"]["original_found"] is True
    assert "PRIVATE-" not in str(result)


def test_transaction_batch_processing_validates_rows_and_returns_aggregate_counts():
    result = ALGORITHMS.evaluate_algorithm(
        "Transaction Batch Processing Algorithm",
        {
            "tenant_id": "tenant-a",
            "transactions": [
                {
                    "tenant_id": "tenant-a",
                    "TransID": "PRIVATE-BATCH-1",
                    "TransAmount": "25.00",
                    "Currency": "KES",
                    "TransTime": "20240601120000",
                    "TransactionType": "C2B",
                },
                {
                    "tenant_id": "tenant-a",
                    "TransID": "PRIVATE-BATCH-2",
                    "TransAmount": "50.00",
                    "Currency": "KES",
                    "TransTime": "20240601120100",
                    "TransactionType": "STK PUSH",
                },
            ],
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"]["batch_size"] == 2
    assert result["metadata"]["normalized_count"] == 2
    assert result["metadata"]["invalid_row_indices"] == []
    assert "PRIVATE-BATCH" not in str(result)


def test_transaction_batch_processing_rejects_mixed_tenant_and_duplicate_ids():
    mixed_tenant = ALGORITHMS.evaluate_algorithm(
        "Transaction Batch Processing Algorithm",
        {
            "tenant_id": "tenant-a",
            "transactions": [
                {
                    "tenant_id": "tenant-b",
                    "TransID": "PRIVATE-BATCH",
                    "TransAmount": "25.00",
                    "Currency": "KES",
                    "TransTime": "20240601120000",
                }
            ],
        },
    )
    duplicate_ids = ALGORITHMS.evaluate_algorithm(
        "Transaction Batch Processing Algorithm",
        {
            "tenant_id": "tenant-a",
            "transactions": [
                {
                    "tenant_id": "tenant-a",
                    "TransID": "PRIVATE-DUPLICATE",
                    "TransAmount": "25.00",
                    "Currency": "KES",
                    "TransTime": "20240601120000",
                },
                {
                    "tenant_id": "tenant-a",
                    "TransID": "PRIVATE-DUPLICATE",
                    "TransAmount": "25.00",
                    "Currency": "KES",
                    "TransTime": "20240601120000",
                },
            ],
        },
    )

    assert mixed_tenant["status"] == "failed"
    assert mixed_tenant["metadata"]["reason"] == "invalid_transaction_batch_scope"
    assert duplicate_ids["status"] == "needs_review"
    assert duplicate_ids["metadata"]["duplicate_count"] == 1


def test_account_and_till_matching_requires_matching_account_and_ledger_signals():
    result = ALGORITHMS.evaluate_algorithm(
        "Account and Till Matching Algorithm",
        {
            "transaction": {
                "tenant_id": "tenant-a",
                "TransID": "PRIVATE-ACCOUNT-TX",
                "TransAmount": "50.00",
                "Currency": "KES",
                "BusinessShortCode": "TILL-01",
                "BillRefNumber": "INV-01",
                "TransTime": "20240601120000",
            },
            "internal_records": [
                {
                    "tenant_id": "tenant-a",
                    "internal_ref": "PRIVATE-LEDGER-MATCH",
                    "amount": "50.00",
                    "currency": "KES",
                    "provider_account_id": "TILL-01",
                    "reference": "INV-01",
                    "timestamp": "2024-06-01T09:00:00Z",
                },
                {
                    "tenant_id": "tenant-a",
                    "internal_ref": "PRIVATE-LEDGER-OTHER",
                    "amount": "50.00",
                    "currency": "KES",
                    "provider_account_id": "TILL-02",
                    "reference": "INV-01",
                    "timestamp": "2024-06-01T09:00:00Z",
                },
            ],
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"]["candidate_count"] == 1
    assert result["metadata"]["account_mismatch_count"] == 1
    assert "PRIVATE-" not in str(result)


def test_account_and_till_matching_rejects_missing_account_mapping():
    result = ALGORITHMS.evaluate_algorithm(
        "Account and Till Matching Algorithm",
        {
            "transaction": {
                "tenant_id": "tenant-a",
                "TransID": "PRIVATE-ACCOUNT-TX",
                "TransAmount": "50.00",
                "Currency": "KES",
                "BillRefNumber": "INV-01",
                "TransTime": "20240601120000",
            },
            "internal_records": [],
        },
    )

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "missing_account_mapping"


def test_account_and_till_matching_rejects_cross_tenant_unmatched_candidates():
    result = ALGORITHMS.evaluate_algorithm(
        "Account and Till Matching Algorithm",
        {
            "transaction": {
                "tenant_id": "tenant-a",
                "TransID": "PRIVATE-ACCOUNT-TX",
                "TransAmount": "50.00",
                "Currency": "KES",
                "BusinessShortCode": "TILL-01",
                "BillRefNumber": "INV-01",
                "TransTime": "20240601120000",
            },
            "internal_records": [
                {
                    "tenant_id": "tenant-a",
                    "internal_ref": "PRIVATE-LEDGER-MATCH",
                    "amount": "50.00",
                    "currency": "KES",
                    "provider_account_id": "TILL-01",
                    "reference": "INV-01",
                    "timestamp": "2024-06-01T09:00:00Z",
                },
                {
                    "tenant_id": "tenant-b",
                    "internal_ref": "PRIVATE-LEDGER-CROSS",
                    "amount": "50.00",
                    "currency": "KES",
                    "provider_account_id": "TILL-OTHER",
                    "reference": "INV-01",
                    "timestamp": "2024-06-01T09:00:00Z",
                },
            ],
        },
    )

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "tenant_scope_mismatch"


@pytest.mark.parametrize(
    ("algorithm_name", "payment_amount", "expected_difference"),
    [
        ("Partial Payment Detection Algorithm", "60.00", "40.00"),
        ("Underpayment Detection Algorithm", "60.00", "40.00"),
        ("Overpayment Detection Algorithm", "120.00", "20.00"),
    ],
)
def test_payment_variance_algorithms_classify_exact_reference_amount_direction(
    algorithm_name,
    payment_amount,
    expected_difference,
):
    result = ALGORITHMS.evaluate_algorithm(
        algorithm_name,
        {
            "transaction": {
                "tenant_id": "tenant-a",
                "TransID": "PRIVATE-VARIANCE-PAYMENT",
                "TransAmount": payment_amount,
                "Currency": "KES",
                "BillRefNumber": "INV-VARIANCE",
                "TransTime": "20240601120000",
            },
            "internal_records": [
                {
                    "tenant_id": "tenant-a",
                    "internal_ref": "PRIVATE-VARIANCE-LEDGER",
                    "amount": "100.00",
                    "currency": "KES",
                    "reference": "INV-VARIANCE",
                    "timestamp": "2024-06-01T09:00:00Z",
                }
            ],
        },
    )

    assert result["status"] == "needs_review"
    assert result["metadata"]["variance_detected"] is True
    assert result["metadata"]["difference"] == expected_difference
    assert "PRIVATE-VARIANCE" not in str(result)


def test_payment_variance_algorithms_reject_mixed_tenant_records():
    result = ALGORITHMS.evaluate_algorithm(
        "Underpayment Detection Algorithm",
        {
            "transaction": {
                "tenant_id": "tenant-a",
                "TransID": "PRIVATE-VARIANCE-PAYMENT",
                "TransAmount": "60.00",
                "Currency": "KES",
                "BillRefNumber": "INV-VARIANCE",
                "TransTime": "20240601120000",
            },
            "internal_records": [
                {
                    "tenant_id": "tenant-b",
                    "internal_ref": "PRIVATE-VARIANCE-LEDGER",
                    "amount": "100.00",
                    "currency": "KES",
                    "reference": "INV-VARIANCE",
                    "timestamp": "2024-06-01T09:00:00Z",
                }
            ],
        },
    )

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "tenant_scope_mismatch"


def test_payment_variance_algorithms_do_not_flag_an_exact_full_payment():
    result = ALGORITHMS.evaluate_algorithm(
        "Underpayment Detection Algorithm",
        {
            "transaction": {
                "tenant_id": "tenant-a",
                "TransID": "PRIVATE-VARIANCE-PAYMENT",
                "TransAmount": "100.00",
                "Currency": "KES",
                "BillRefNumber": "INV-VARIANCE",
                "TransTime": "20240601120000",
            },
            "internal_records": [
                {
                    "tenant_id": "tenant-a",
                    "internal_ref": "PRIVATE-VARIANCE-LEDGER",
                    "amount": "100.00",
                    "currency": "KES",
                    "reference": "INV-VARIANCE",
                    "timestamp": "2024-06-01T09:00:00Z",
                }
            ],
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"]["variance_detected"] is False
    assert result["metadata"]["difference"] == "0.00"


def test_payment_variance_algorithms_do_not_infer_variance_without_exact_reference():
    result = ALGORITHMS.evaluate_algorithm(
        "Underpayment Detection Algorithm",
        {
            "transaction": {
                "tenant_id": "tenant-a",
                "TransID": "PRIVATE-VARIANCE-PAYMENT",
                "TransAmount": "60.00",
                "Currency": "KES",
                "BillRefNumber": "INV-UNMATCHED",
                "TransTime": "20240601120000",
            },
            "internal_records": [
                {
                    "tenant_id": "tenant-a",
                    "internal_ref": "PRIVATE-VARIANCE-LEDGER",
                    "amount": "100.00",
                    "currency": "KES",
                    "reference": "INV-VARIANCE",
                    "timestamp": "2024-06-01T09:00:00Z",
                }
            ],
        },
    )

    assert result["status"] == "needs_review"
    assert result["metadata"]["variance_detected"] is False
    assert "difference" not in result["metadata"]


@pytest.mark.parametrize(
    ("payment_amount", "ledger_reference", "expected_engine_status", "expected_decision"),
    [
        ("100.00", "INV-DECISION", "MATCHED", "MATCHED"),
        ("60.00", "INV-DECISION", "MISMATCH", "FLAGGED_ANOMALY"),
        ("100.00", "OTHER-REFERENCE", "PARTIAL", "FLAGGED_ANOMALY"),
    ],
)
def test_automatic_reconciliation_decision_maps_engine_outcomes(
    payment_amount,
    ledger_reference,
    expected_engine_status,
    expected_decision,
):
    result = ALGORITHMS.evaluate_algorithm(
        "Automatic Reconciliation Decision Algorithm",
        {
            "transaction": {
                "tenant_id": "tenant-a",
                "TransID": "PRIVATE-DECISION-PAYMENT",
                "TransAmount": payment_amount,
                "Currency": "KES",
                "BillRefNumber": "INV-DECISION",
                "TransTime": "20240601120000",
            },
            "internal_records": [
                {
                    "tenant_id": "tenant-a",
                    "internal_ref": "PRIVATE-DECISION-LEDGER",
                    "amount": "100.00",
                    "currency": "KES",
                    "reference": ledger_reference,
                    "timestamp": "2024-06-01T09:00:00Z",
                }
            ],
        },
    )

    assert result["metadata"]["reconciliation_status"] == expected_engine_status
    assert result["metadata"]["decision_state"] == expected_decision
    assert "PRIVATE-DECISION" not in str(result)


def test_automatic_reconciliation_decision_rejects_cross_tenant_candidates():
    result = ALGORITHMS.evaluate_algorithm(
        "Automatic Reconciliation Decision Algorithm",
        {
            "transaction": {
                "tenant_id": "tenant-a",
                "TransID": "PRIVATE-DECISION-PAYMENT",
                "TransAmount": "100.00",
                "Currency": "KES",
                "BillRefNumber": "INV-DECISION",
                "TransTime": "20240601120000",
            },
            "internal_records": [
                {
                    "tenant_id": "tenant-b",
                    "internal_ref": "PRIVATE-DECISION-LEDGER",
                    "amount": "100.00",
                    "currency": "KES",
                    "reference": "INV-DECISION",
                    "timestamp": "2024-06-01T09:00:00Z",
                }
            ],
        },
    )

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "tenant_scope_mismatch"


def test_reconciliation_run_state_management_uses_canonical_lifecycle():
    result = ALGORITHMS.evaluate_algorithm(
        "Reconciliation Run State Management Algorithm",
        {
            "tenant_id": "tenant-a",
            "current_state": "pending",
            "target_state": "processing",
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"]["state"] == "processing"


def test_reconciliation_run_state_management_rejects_terminal_regression():
    result = ALGORITHMS.evaluate_algorithm(
        "Reconciliation Run State Management Algorithm",
        {
            "tenant_id": "tenant-a",
            "current_state": "completed",
            "target_state": "processing",
        },
    )

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "invalid_lifecycle_transition"


@pytest.mark.parametrize(
    ("amount", "reference", "expected_route"),
    [
        ("100.00", "INV-ROUTE", "no_review_required"),
        ("60.00", "INV-ROUTE", "reconciliation_review"),
        ("100.00", "OTHER-REFERENCE", "reconciliation_review"),
    ],
)
def test_manual_review_routing_uses_reconciliation_outcome(
    amount,
    reference,
    expected_route,
):
    result = ALGORITHMS.evaluate_algorithm(
        "Manual Review Routing Algorithm",
        {
            "transaction": {
                "tenant_id": "tenant-a",
                "TransID": "PRIVATE-ROUTE-PAYMENT",
                "TransAmount": amount,
                "Currency": "KES",
                "BillRefNumber": "INV-ROUTE",
                "TransTime": "20240601120000",
            },
            "internal_records": [
                {
                    "tenant_id": "tenant-a",
                    "internal_ref": "PRIVATE-ROUTE-LEDGER",
                    "amount": "100.00",
                    "currency": "KES",
                    "reference": reference,
                    "timestamp": "2024-06-01T09:00:00Z",
                }
            ],
        },
    )

    assert result["status"] in {"passed", "needs_review"}
    assert result["metadata"]["route"] == expected_route
    assert "PRIVATE-ROUTE" not in str(result)


def test_manual_review_routing_rejects_mixed_tenant_candidates():
    result = ALGORITHMS.evaluate_algorithm(
        "Manual Review Routing Algorithm",
        {
            "transaction": {
                "tenant_id": "tenant-a",
                "TransID": "PRIVATE-ROUTE-PAYMENT",
                "TransAmount": "100.00",
                "Currency": "KES",
                "BillRefNumber": "INV-ROUTE",
                "TransTime": "20240601120000",
            },
            "internal_records": [
                {
                    "tenant_id": "tenant-b",
                    "internal_ref": "PRIVATE-ROUTE-LEDGER",
                    "amount": "100.00",
                    "currency": "KES",
                    "reference": "INV-ROUTE",
                    "timestamp": "2024-06-01T09:00:00Z",
                }
            ],
        },
    )

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "tenant_scope_mismatch"


def test_reconciliation_audit_trail_verifies_canonical_tenant_scoped_chain_event():
    audit_event = {
        "tenant_id": "tenant-a",
        "event_id": "audit-event-1",
        "previous_hash": "0" * 64,
        "event": {"decision": "MATCHED", "engine_version": "1"},
    }
    canonical = json.dumps(
        audit_event,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    expected_hash = hashlib.sha256(canonical).hexdigest()

    result = ALGORITHMS.evaluate_algorithm(
        "Reconciliation Audit Trail Algorithm",
        {"audit_event": audit_event, "expected_sha256": expected_hash},
    )

    assert result["status"] == "passed"
    assert result["metadata"]["integrity_verified"] is True
    assert result["metadata"]["hash_algorithm"] == "sha256"
    assert "audit-event-1" not in str(result)


def test_reconciliation_audit_trail_rejects_invalid_previous_chain_hash():
    audit_event = {
        "tenant_id": "tenant-a",
        "event_id": "audit-event-private",
        "previous_hash": "not-a-hash",
        "event": {"decision": "MATCHED"},
    }

    result = ALGORITHMS.evaluate_algorithm(
        "Reconciliation Audit Trail Algorithm",
        {"audit_event": audit_event, "expected_sha256": "0" * 64},
    )

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "invalid_previous_digest"
    assert "audit-event-private" not in str(result)


def test_reconciliation_audit_trail_rejects_tampered_event_digest():
    result = ALGORITHMS.evaluate_algorithm(
        "Reconciliation Audit Trail Algorithm",
        {
            "audit_event": {
                "tenant_id": "tenant-a",
                "event_id": "audit-event-private",
                "previous_hash": "0" * 64,
                "event": {"decision": "MATCHED"},
            },
            "expected_sha256": "0" * 64,
        },
    )

    assert result["status"] == "failed"
    assert result["metadata"]["integrity_verified"] is False
    assert "audit-event-private" not in str(result)


def test_transaction_reprocessing_uses_authorized_failed_to_processing_transition():
    result = ALGORITHMS.evaluate_algorithm(
        "Transaction Reprocessing Algorithm",
        {
            "transaction": {
                "tenant_id": "tenant-a",
                "transaction_id": "PRIVATE-REPROCESS-TX",
                "status": "FAILED",
            }
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"]["from_state"] == "FAILED"
    assert result["metadata"]["to_state"] == "PROCESSING"
    assert "PRIVATE-REPROCESS-TX" not in str(result)


def test_transaction_reprocessing_rejects_nonfailed_and_unscoped_transactions():
    nonfailed = ALGORITHMS.evaluate_algorithm(
        "Transaction Reprocessing Algorithm",
        {
            "transaction": {
                "tenant_id": "tenant-a",
                "transaction_id": "PRIVATE-REPROCESS-TX",
                "status": "RECONCILED",
            }
        },
    )
    unscoped = ALGORITHMS.evaluate_algorithm(
        "Transaction Reprocessing Algorithm",
        {
            "transaction": {
                "transaction_id": "PRIVATE-REPROCESS-TX",
                "status": "FAILED",
            }
        },
    )

    assert nonfailed["status"] == "failed"
    assert nonfailed["metadata"]["reason"] == "reprocessing_requires_failed_state"
    assert unscoped["status"] == "failed"
    assert unscoped["metadata"]["reason"] == "tenant_scope_mismatch"


def test_stk_push_request_correlation_matches_tenant_scoped_daraja_identifiers():
    result = ALGORITHMS.evaluate_algorithm(
        "STK Push Request Correlation Algorithm",
        {
            "tenant_id": "tenant-a",
            "request": {
                "tenant_id": "tenant-a",
                "MerchantRequestID": "PRIVATE-MERCHANT-REQUEST",
                "CheckoutRequestID": "PRIVATE-CHECKOUT",
            },
            "callback": {
                "tenant_id": "tenant-a",
                "MerchantRequestID": "PRIVATE-MERCHANT-REQUEST",
                "CheckoutRequestID": "PRIVATE-CHECKOUT",
            },
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"]["correlation_verified"] is True
    assert result["metadata"]["matched_identifiers"] == [
        "MerchantRequestID",
        "CheckoutRequestID",
    ]
    assert "PRIVATE-" not in str(result)


@pytest.mark.parametrize(
    ("callback_tenant", "checkout_id", "expected_reason"),
    [
        ("tenant-a", "OTHER-CHECKOUT", "request_correlation_mismatch"),
        ("tenant-b", "PRIVATE-CHECKOUT", "tenant_scope_mismatch"),
    ],
)
def test_stk_push_request_correlation_rejects_mismatched_callbacks(
    callback_tenant,
    checkout_id,
    expected_reason,
):
    result = ALGORITHMS.evaluate_algorithm(
        "STK Push Request Correlation Algorithm",
        {
            "tenant_id": "tenant-a",
            "request": {
                "tenant_id": "tenant-a",
                "MerchantRequestID": "PRIVATE-MERCHANT-REQUEST",
                "CheckoutRequestID": "PRIVATE-CHECKOUT",
            },
            "callback": {
                "tenant_id": callback_tenant,
                "MerchantRequestID": "PRIVATE-MERCHANT-REQUEST",
                "CheckoutRequestID": checkout_id,
            },
        },
    )

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == expected_reason
    assert "PRIVATE-" not in str(result)


def test_stk_push_result_processing_validates_success_and_reports_only_safe_outcome():
    result = ALGORITHMS.evaluate_algorithm(
        "STK Push Result Processing Algorithm",
        {
            "tenant_id": "tenant-a",
            "callback": {
                "Body": {
                    "stkCallback": {
                        "ResultCode": 0,
                        "MerchantRequestID": "PRIVATE-MERCHANT",
                        "CheckoutRequestID": "PRIVATE-CHECKOUT",
                        "CallbackMetadata": {
                            "Item": [
                                {"Name": "Amount", "Value": "250.00"},
                                {"Name": "MpesaReceiptNumber", "Value": "PRIVATE-RECEIPT"},
                                {"Name": "TransactionDate", "Value": "20240601120000"},
                                {"Name": "PhoneNumber", "Value": "254700000001"},
                            ]
                        },
                    }
                }
            },
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"]["result_outcome"] == "success"
    assert result["metadata"]["result_code"] == 0
    assert "PRIVATE-" not in str(result)
    assert "254700000001" not in str(result)


def test_stk_push_result_processing_classifies_provider_failure_without_treating_as_payment():
    result = ALGORITHMS.evaluate_algorithm(
        "STK Push Result Processing Algorithm",
        {
            "tenant_id": "tenant-a",
            "callback": {
                "Body": {
                    "stkCallback": {
                        "ResultCode": 1032,
                        "ResultDesc": "PRIVATE PROVIDER DETAIL",
                        "MerchantRequestID": "PRIVATE-MERCHANT",
                        "CheckoutRequestID": "PRIVATE-CHECKOUT",
                    }
                }
            },
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"]["result_outcome"] == "provider_failed"
    assert result["metadata"]["result_code"] == 1032
    assert "PRIVATE" not in str(result)


@pytest.mark.parametrize(
    "algorithm_name",
    [
        "C2B Confirmation Processing Algorithm",
        "C2B Validation Processing Algorithm",
    ],
)
def test_tenant_scoped_c2b_handlers_validate_supported_daraja_callbacks(algorithm_name):
    result = ALGORITHMS.evaluate_algorithm(
        algorithm_name,
        {
            "tenant_id": "tenant-a",
            "callback": {
                "TransID": "PRIVATE-C2B-RECEIPT",
                "TransAmount": "250.00",
                "BillRefNumber": "PRIVATE-INVOICE",
                "TransTime": "20240601120000",
                "TransactionType": "Pay Bill",
                "BusinessShortCode": "123456",
                "MSISDN": "254700000001",
            },
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"]["payload_valid"] is True
    assert "PRIVATE-" not in str(result)
    assert "254700000001" not in str(result)


def test_c2b_processing_rejects_unscoped_callbacks():
    result = ALGORITHMS.evaluate_algorithm(
        "C2B Confirmation Processing Algorithm",
        {
            "callback": {
                "TransID": "PRIVATE-C2B-RECEIPT",
                "TransAmount": "250.00",
                "BillRefNumber": "PRIVATE-INVOICE",
                "TransTime": "20240601120000",
                "TransactionType": "Pay Bill",
                "BusinessShortCode": "123456",
                "MSISDN": "254700000001",
            }
        },
    )

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "tenant_scope_mismatch"


def test_amount_deviation_detection_uses_tenant_baseline_and_flags_outliers():
    result = ALGORITHMS.evaluate_algorithm(
        "Amount Deviation Detection Algorithm",
        {
            "tenant_id": "tenant-a",
            "TransID": "PRIVATE-RECEIPT",
            "TransAmount": "1400.00",
            "Currency": "KES",
            "TransTime": "20240601120000",
            "tenant_baseline": {
                "tenant_id": "tenant-a",
                "currency": "KES",
                "mean_amount": "1000.00",
                "std_amount": "100.00",
            },
        },
    )

    assert result["status"] == "needs_review"
    assert result["metadata"]["amount_deviation"] == 0.8
    assert result["metadata"]["threshold"] == 0.6
    assert "PRIVATE-RECEIPT" not in str(result)


def test_amount_deviation_detection_can_build_a_baseline_from_tenant_history():
    result = ALGORITHMS.evaluate_algorithm(
        "Amount Deviation Detection Algorithm",
        {
            "tenant_id": "tenant-a",
            "TransID": "TX-HISTORY-BASELINE",
            "TransAmount": "1400.00",
            "Currency": "KES",
            "TransTime": "20240601120000",
            "history": [
                {
                    "tenant_id": "tenant-a",
                    "TransID": "TX-HISTORY-1",
                    "TransAmount": "900.00",
                    "Currency": "KES",
                    "TransTime": "20240601100000",
                },
                {
                    "tenant_id": "tenant-a",
                    "TransID": "TX-HISTORY-2",
                    "TransAmount": "1100.00",
                    "Currency": "KES",
                    "TransTime": "20240601110000",
                },
            ],
        },
    )

    assert result["status"] == "needs_review"
    assert result["metadata"]["amount_deviation"] == 0.8
    assert result["metadata"]["baseline_sample_count"] == 2
    assert "TX-HISTORY-1" not in str(result)


def test_amount_deviation_detection_passes_within_baseline_range():
    result = ALGORITHMS.evaluate_algorithm(
        "Amount Deviation Detection Algorithm",
        {
            "tenant_id": "tenant-a",
            "TransID": "TX-WITHIN-BASELINE",
            "TransAmount": "1100.00",
            "Currency": "KES",
            "TransTime": "20240601120000",
            "tenant_baseline": {
                "tenant_id": "tenant-a",
                "currency": "KES",
                "mean_amount": "1000.00",
                "std_amount": "100.00",
            },
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"]["amount_deviation"] == 0.2


def test_amount_deviation_detection_rejects_cross_tenant_baseline_or_history():
    result = ALGORITHMS.evaluate_algorithm(
        "Amount Deviation Detection Algorithm",
        {
            "tenant_id": "tenant-a",
            "TransID": "TX-CROSS-TENANT",
            "TransAmount": "1400.00",
            "Currency": "KES",
            "TransTime": "20240601120000",
            "tenant_baseline": {
                "tenant_id": "tenant-b",
                "currency": "KES",
                "mean_amount": "1000.00",
                "std_amount": "100.00",
            },
            "history": [
                {
                    "tenant_id": "tenant-b",
                    "TransID": "OTHER-TENANT-TX",
                    "TransAmount": "1000.00",
                    "TransTime": "20240601110000",
                }
            ],
        },
    )

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "invalid_amount_deviation_scope"
    assert "OTHER-TENANT-TX" not in str(result)


def test_amount_deviation_detection_does_not_pass_without_a_comparison_baseline():
    result = ALGORITHMS.evaluate_algorithm(
        "Amount Deviation Detection Algorithm",
        {
            "tenant_id": "tenant-a",
            "TransID": "TX-NO-BASELINE",
            "TransAmount": "1400.00",
            "Currency": "KES",
            "TransTime": "20240601120000",
        },
    )

    assert result["status"] == "needs_review"
    assert result["metadata"]["reason"] == "insufficient_baseline"


def test_amount_deviation_detection_requires_explicit_tenant_scope():
    result = ALGORITHMS.evaluate_algorithm(
        "Amount Deviation Detection Algorithm",
        {
            "TransID": "TX-UNSCOPED",
            "TransAmount": "1400.00",
            "Currency": "KES",
            "TransTime": "20240601120000",
        },
    )

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "invalid_amount_deviation_scope"


def test_transaction_frequency_anomaly_counts_only_same_tenant_customer_history():
    payload = {
        "tenant_id": "tenant-a",
        "TransID": "TX-FREQUENCY",
        "TransAmount": "100.00",
        "Currency": "KES",
        "MSISDN": "254700000001",
        "TransTime": "20240601120000",
        "max_transactions_per_hour": 2,
        "history": [
            {
                "tenant_id": "tenant-a",
                "TransID": "TX-OLD-1",
                "TransAmount": "80.00",
                "Currency": "KES",
                "MSISDN": "254700000001",
                "TransTime": "20240601115000",
            },
            {
                "tenant_id": "tenant-a",
                "TransID": "TX-OLD-2",
                "TransAmount": "90.00",
                "Currency": "KES",
                "MSISDN": "254700000001",
                "TransTime": "20240601114000",
            },
            {
                "tenant_id": "tenant-a",
                "TransID": "TX-OTHER-CUSTOMER",
                "TransAmount": "90.00",
                "Currency": "KES",
                "MSISDN": "254700000002",
                "TransTime": "20240601113000",
            },
        ],
    }

    result = ALGORITHMS.evaluate_algorithm(
        "Transaction Frequency Anomaly Detection Algorithm",
        payload,
    )

    assert result["status"] == "needs_review"
    assert result["metadata"]["observed_count_lower_bound"] == 3
    assert result["metadata"]["configured_hourly_limit"] == 2
    assert "254700000001" not in str(result)


def test_transaction_frequency_anomaly_requires_scoped_identity_and_limit():
    result = ALGORITHMS.evaluate_algorithm(
        "Transaction Frequency Anomaly Detection Algorithm",
        {
            "tenant_id": "tenant-a",
            "TransID": "TX-NO-CUSTOMER",
            "TransAmount": "100.00",
            "TransTime": "20240601120000",
            "max_transactions_per_hour": 2,
        },
    )

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "invalid_frequency_scope_or_limit"


def test_repeated_failed_payment_detection_counts_only_scoped_customer_failures():
    result = ALGORITHMS.evaluate_algorithm(
        "Repeated Failed Payment Detection Algorithm",
        {
            "tenant_id": "tenant-a",
            "transaction": {
                "tenant_id": "tenant-a",
                "TransID": "TX-CURRENT-FAILURE",
                "TransAmount": "100.00",
                "Currency": "KES",
                "MSISDN": "254700000001",
                "TransTime": "20240601120000",
            },
            "failure_limit": 3,
            "history": [
                {
                    "tenant_id": "tenant-a",
                    "TransID": f"TX-FAILED-{index}",
                    "TransAmount": "50.00",
                    "Currency": "KES",
                    "MSISDN": "254700000001",
                    "Status": "FAILED",
                    "TransTime": f"20240601110{index}00",
                }
                for index in range(3)
            ],
        },
    )

    assert result["status"] == "needs_review"
    assert result["metadata"]["customer_failure_count"] == 3
    assert result["metadata"]["merchant_failure_count"] == 0
    assert "254700000001" not in str(result)


def test_repeated_failed_payment_detection_rejects_cross_tenant_history():
    result = ALGORITHMS.evaluate_algorithm(
        "Repeated Failed Payment Detection Algorithm",
        {
            "tenant_id": "tenant-a",
            "transaction": {
                "tenant_id": "tenant-a",
                "TransID": "TX-CURRENT",
                "TransAmount": "100.00",
                "Currency": "KES",
                "MSISDN": "254700000001",
                "TransTime": "20240601120000",
            },
            "history": [
                {
                    "tenant_id": "tenant-b",
                    "TransID": f"TX-OTHER-{index}",
                    "TransAmount": "50.00",
                    "Currency": "KES",
                    "MSISDN": "254700000001",
                    "Status": "FAILED",
                    "TransTime": "20240601110000",
                }
                for index in range(3)
            ],
        },
    )

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "invalid_fraud_signal_scope"


def test_receipt_reference_reuse_detection_flags_configured_reuse_limit():
    result = ALGORITHMS.evaluate_algorithm(
        "Receipt and Reference Reuse Detection Algorithm",
        {
            "tenant_id": "tenant-a",
            "transaction": {
                "tenant_id": "tenant-a",
                "TransID": "TX-CURRENT-REFERENCE",
                "TransAmount": "100.00",
                "Currency": "KES",
                "BillRefNumber": "INV-REUSED",
                "TransTime": "20240601120000",
            },
            "reference_limit": 2,
            "history": [
                {
                    "tenant_id": "tenant-a",
                    "TransID": f"TX-PRIOR-{index}",
                    "TransAmount": "100.00",
                    "Currency": "KES",
                    "BillRefNumber": "INV-REUSED",
                    "TransTime": f"20240601110{index}00",
                }
                for index in range(2)
            ],
        },
    )

    assert result["status"] == "needs_review"
    assert result["metadata"]["reuse_count"] == 2
    assert "INV-REUSED" not in str(result)


def test_receipt_reference_reuse_detection_rejects_records_without_identity():
    result = ALGORITHMS.evaluate_algorithm(
        "Receipt and Reference Reuse Detection Algorithm",
        {
            "tenant_id": "tenant-a",
            "transaction": {
                "tenant_id": "tenant-a",
                "TransID": "TX-CURRENT-REFERENCE",
                "TransAmount": "100.00",
                "Currency": "KES",
                "BillRefNumber": "INV-REUSED",
                "TransTime": "20240601120000",
            },
            "history": [
                {
                    "tenant_id": "tenant-a",
                    "TransAmount": "100.00",
                    "BillRefNumber": "INV-REUSED",
                    "TransTime": "20240601110000",
                }
            ],
        },
    )

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "invalid_fraud_signal_scope"


def test_suspicious_reversal_detection_flags_missing_original_reference():
    result = ALGORITHMS.evaluate_algorithm(
        "Suspicious Reversal Detection Algorithm",
        {
            "tenant_id": "tenant-a",
            "transaction": {
                "tenant_id": "tenant-a",
                "TransID": "TX-REVERSAL-MISSING-ORIGINAL",
                "TransAmount": "100.00",
                "Currency": "KES",
                "TransactionType": "REVERSAL",
                "TransTime": "20240601120000",
            },
            "history": [],
        },
    )

    assert result["status"] == "needs_review"
    assert result["metadata"]["indicators"] == ["missing_original_reference"]
    assert "TX-REVERSAL-MISSING-ORIGINAL" not in str(result)


def test_suspicious_reversal_detection_flags_original_amount_mismatch():
    result = ALGORITHMS.evaluate_algorithm(
        "Suspicious Reversal Detection Algorithm",
        {
            "tenant_id": "tenant-a",
            "transaction": {
                "tenant_id": "tenant-a",
                "TransID": "TX-REVERSAL",
                "TransAmount": "90.00",
                "Currency": "KES",
                "TransactionType": "REFUND",
                "OriginalTransID": "TX-ORIGINAL",
                "TransTime": "20240601120000",
            },
            "history": [
                {
                    "tenant_id": "tenant-a",
                    "TransID": "TX-ORIGINAL",
                    "TransAmount": "100.00",
                    "Currency": "KES",
                    "TransactionType": "PAYMENT",
                    "TransTime": "20240601100000",
                }
            ],
        },
    )

    assert result["status"] == "needs_review"
    assert result["metadata"]["indicators"] == ["original_amount_mismatch"]
    assert result["metadata"]["original_found"] is True


def test_suspicious_reversal_detection_rejects_cross_tenant_original():
    result = ALGORITHMS.evaluate_algorithm(
        "Suspicious Reversal Detection Algorithm",
        {
            "tenant_id": "tenant-a",
            "transaction": {
                "tenant_id": "tenant-a",
                "TransID": "TX-REVERSAL",
                "TransAmount": "100.00",
                "Currency": "KES",
                "TransactionType": "REVERSAL",
                "OriginalTransID": "TX-ORIGINAL",
                "TransTime": "20240601120000",
            },
            "history": [
                {
                    "tenant_id": "tenant-b",
                    "TransID": "TX-ORIGINAL",
                    "TransAmount": "100.00",
                    "Currency": "KES",
                    "TransTime": "20240601100000",
                }
            ],
        },
    )

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "invalid_reversal_scope"


def test_suspicious_reversal_detection_passes_consistent_same_tenant_original():
    result = ALGORITHMS.evaluate_algorithm(
        "Suspicious Reversal Detection Algorithm",
        {
            "tenant_id": "tenant-a",
            "transaction": {
                "tenant_id": "tenant-a",
                "TransID": "TX-REVERSAL",
                "TransAmount": "100.00",
                "Currency": "KES",
                "TransactionType": "REVERSAL",
                "OriginalTransID": "TX-ORIGINAL",
                "TransTime": "20240601120000",
            },
            "history": [
                {
                    "tenant_id": "tenant-a",
                    "TransID": "TX-ORIGINAL",
                    "TransAmount": "100.00",
                    "Currency": "KES",
                    "TransactionType": "PAYMENT",
                    "TransTime": "20240601100000",
                }
            ],
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"]["indicators"] == []


def test_merchant_behavior_baseline_calculates_tenant_scoped_summary():
    result = ALGORITHMS.evaluate_algorithm(
        "Merchant Behavior Baseline Algorithm",
        {
            "tenant_id": "tenant-a",
            "merchant_id": "merchant-private",
            "transactions": [
                {
                    "tenant_id": "tenant-a",
                    "merchant_id": "merchant-private",
                    "TransID": f"TX-MERCHANT-{index}",
                    "TransAmount": amount,
                    "Currency": "KES",
                }
                for index, amount in enumerate(("100.00", "100.00", "300.00", "300.00"))
            ],
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"]["sample_count"] == 4
    assert result["metadata"]["mean_amount"] == "200.00"
    assert result["metadata"]["std_amount"] == "100.00"
    assert result["metadata"]["currency"] == "KES"
    assert "merchant-private" not in str(result)


def test_merchant_behavior_baseline_requires_minimum_history_and_single_tenant():
    insufficient = ALGORITHMS.evaluate_algorithm(
        "Merchant Behavior Baseline Algorithm",
        {
            "tenant_id": "tenant-a",
            "merchant_id": "merchant-a",
            "transactions": [
                {
                    "tenant_id": "tenant-a",
                    "merchant_id": "merchant-a",
                    "TransID": f"TX-INSUFFICIENT-{index}",
                    "TransAmount": "100.00",
                    "Currency": "KES",
                }
                for index in range(3)
            ],
        },
    )
    cross_tenant = ALGORITHMS.evaluate_algorithm(
        "Merchant Behavior Baseline Algorithm",
        {
            "tenant_id": "tenant-a",
            "merchant_id": "merchant-a",
            "transactions": [
                {
                    "tenant_id": tenant,
                    "merchant_id": "merchant-a",
                    "TransID": f"TX-{index}",
                    "TransAmount": "100.00",
                    "Currency": "KES",
                }
                for index, tenant in enumerate(("tenant-a", "tenant-a", "tenant-a", "tenant-b"))
            ],
        },
    )

    assert insufficient["status"] == "needs_review"
    assert insufficient["metadata"]["reason"] == "insufficient_merchant_baseline"
    assert cross_tenant["status"] == "failed"
    assert cross_tenant["metadata"]["reason"] == "invalid_merchant_baseline_scope"


def test_statistical_outlier_detection_uses_rolling_zscore_engine():
    transactions = [
        {
            "TransID": f"PRIVATE-STAT-{index}",
            "TransAmount": amount,
            "TransTime": f"2024060{index + 1}120000",
            "tenant_id": "tenant-a",
        }
        for index, amount in enumerate((100, 110, 90, 105, 95, 10000))
    ]

    result = ALGORITHMS.evaluate_algorithm(
        "Statistical Outlier Detection Algorithm",
        {"tenant_id": "tenant-a", "transactions": transactions},
    )

    assert result["status"] == "needs_review"
    assert result["metadata"]["flagged_indices"] == [5]
    assert "PRIVATE-STAT-" not in str(result["metadata"])


@pytest.mark.parametrize(
    ("timestamp", "expected_status"),
    [
        ("20240601120000", "passed"),
        ("2024-06-01T06:00:00+03:00", "needs_review"),
        ("2024-06-01T23:00:00+03:00", "passed"),
    ],
)
def test_unusual_transaction_timing_uses_utc_and_returns_no_transaction_data(
    timestamp,
    expected_status,
):
    result = ALGORITHMS.evaluate_algorithm(
        "Unusual Transaction Timing Detection Algorithm",
        {
            "tenant_id": "tenant-a",
            "TransID": "PRIVATE-TIMING-TX",
            "TransAmount": "100.00",
            "Currency": "KES",
            "TransTime": timestamp,
        },
    )

    assert result["status"] == expected_status
    assert result["metadata"]["unusual_time"] is (expected_status == "needs_review")
    assert "PRIVATE-TIMING-TX" not in str(result)


@pytest.mark.parametrize("threshold", [True, -0.1, 1.1, "not-a-number"])
def test_amount_deviation_detection_rejects_invalid_thresholds(threshold):
    result = ALGORITHMS.evaluate_algorithm(
        "Amount Deviation Detection Algorithm",
        {
            "tenant_id": "tenant-a",
            "TransID": "TX-THRESHOLD",
            "TransAmount": "1400.00",
            "Currency": "KES",
            "TransTime": "20240601120000",
            "amount_deviation_threshold": threshold,
            "tenant_baseline": {
                "tenant_id": "tenant-a",
                "currency": "KES",
                "mean_amount": "1000.00",
                "std_amount": "100.00",
            },
        },
    )

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "invalid_amount_deviation_threshold"


def test_risk_scoring_algorithm_rejects_invalid_engine_decision(monkeypatch):
    engine = SimpleNamespace(
        assess_transaction=lambda *_args: SimpleNamespace(
            risk_score=float("nan"),
            risk_level="LOW",
            action="process",
            model_version="test-model",
            reason_codes=(),
            rules_triggered=(),
        )
    )
    monkeypatch.setattr(ALGORITHMS, "_load_module", lambda _module_name: engine)

    result = ALGORITHMS.evaluate_algorithm(
        "Risk Score Calculation Algorithm",
        {
            "TransID": "INVALID-DECISION",
            "TransAmount": 100,
            "TransTime": "20240601120000",
        },
    )

    assert result["status"] == "failed"
    assert "risk_score" not in result["metadata"]


def test_callback_replay_protection_algorithm_generates_request_hash():
    payload = {
        "TransID": "MP-9002",
        "merchant_id": "123456",
        "amount": 100.0,
        "timestamp": "20240601120000",
        "reference": "INV-200",
    }

    result = ALGORITHMS.evaluate_algorithm("Callback Replay Protection Algorithm", payload)

    assert result["status"] == "passed"
    assert result["metadata"]["request_hash"]


def test_ledger_algorithm_enforces_balance_invariant():
    entry = {"debit": 200.0, "credit": 250.0, "balance": 50.0}

    result = ALGORITHMS.evaluate_algorithm("Debit-Credit Balance Validation Algorithm", entry)

    assert result["status"] == "passed"
    assert result["metadata"]["expected_balance"] == 50.0

    bad_entry = {"debit": 200.0, "credit": 250.0, "balance": 12.0}
    bad_result = ALGORITHMS.evaluate_algorithm("Debit-Credit Balance Validation Algorithm", bad_entry)

    assert bad_result["status"] == "failed"


@pytest.mark.parametrize(
    "entry",
    [
        {"debit": 10, "credit": 10},
        {"debit": "invalid", "credit": 0, "balance": 0},
        {"debit": "NaN", "credit": 0, "balance": 0},
        {"debit": 10, "credit": 10, "balance": "Infinity"},
        {"debit": "1e10000", "credit": 0, "balance": 0},
        {"debit": -1, "credit": 0, "balance": 0},
    ],
)
def test_ledger_algorithm_rejects_incomplete_or_invalid_values(entry):
    result = ALGORITHMS.evaluate_algorithm("Debit-Credit Balance Validation Algorithm", entry)

    assert result["status"] == "failed"


def test_ledger_algorithm_uses_decimal_precision_for_balance_invariant():
    entry = {"debit": "0.10", "credit": "0.30", "balance": "0.20"}

    result = ALGORITHMS.evaluate_algorithm("Debit-Credit Balance Validation Algorithm", entry)

    assert result["status"] == "passed"
    assert result["metadata"]["expected_balance"] == pytest.approx(0.2)


def test_ledger_algorithm_preserves_existing_one_cent_tolerance():
    within_tolerance = ALGORITHMS.evaluate_algorithm(
        "Debit-Credit Balance Validation Algorithm",
        {"debit": "0", "credit": "1", "balance": "0.99"},
    )
    outside_tolerance = ALGORITHMS.evaluate_algorithm(
        "Debit-Credit Balance Validation Algorithm",
        {"debit": "0", "credit": "1", "balance": "0.9899"},
    )

    assert within_tolerance["status"] == "passed"
    assert outside_tolerance["status"] == "failed"


def test_ledger_chain_integrity_requires_tenant_scoped_ledger_session():
    result = ALGORITHMS.evaluate_algorithm(
        "Immutable Ledger Entry Algorithm",
        {"debit": 10, "credit": 10, "balance": 0},
    )

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "invalid_ledger_chain_scope"


def test_duplicate_transaction_anomaly_detects_reused_provider_transaction_ids():
    result = ALGORITHMS.evaluate_algorithm(
        "Duplicate Transaction Anomaly Detection Algorithm",
        {
            "transactions": [
                {"TransID": "DUP-1", "TransAmount": "100.00", "TransTime": "20240601120000"},
                {"TransID": "DUP-1", "TransAmount": "100.00", "TransTime": "20240601120000"},
            ]
        },
    )

    assert result["status"] == "needs_review"
    assert result["metadata"]["duplicate_count"] == 1
    assert result["metadata"]["duplicates"][0]["first_index"] == 0
    assert result["metadata"]["duplicates"][0]["duplicate_index"] == 1
    assert "DUP-1" not in str(result["metadata"])


def test_duplicate_transaction_anomaly_detects_reused_id_with_changed_details():
    result = ALGORITHMS.evaluate_algorithm(
        "Duplicate Transaction Anomaly Detection Algorithm",
        {
            "transactions": [
                {"TransID": "REUSED-RECEIPT", "TransAmount": "100.00", "TransTime": "20240601120000"},
                {"TransID": "REUSED-RECEIPT", "TransAmount": "900.00", "TransTime": "20240601130000"},
            ]
        },
    )

    assert result["status"] == "needs_review"
    assert result["metadata"]["duplicate_count"] == 1
    assert result["metadata"]["conflicting_reuse_count"] == 1
    assert "REUSED-RECEIPT" not in str(result["metadata"])


def test_duplicate_transaction_anomaly_scopes_receipt_ids_to_provider_account():
    result = ALGORITHMS.evaluate_algorithm(
        "Duplicate Transaction Anomaly Detection Algorithm",
        {
            "transactions": [
                {
                    "TransID": "ACCOUNT-LOCAL-ID",
                    "TransAmount": "100.00",
                    "provider": "mpesa",
                    "provider_account_id": "paybill-1",
                },
                {
                    "TransID": "ACCOUNT-LOCAL-ID",
                    "TransAmount": "100.00",
                    "provider": "mpesa",
                    "provider_account_id": "paybill-2",
                },
            ]
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"]["duplicate_count"] == 0


def test_duplicate_transaction_anomaly_passes_distinct_transaction_ids():
    result = ALGORITHMS.evaluate_algorithm(
        "Duplicate Transaction Anomaly Detection Algorithm",
        {
            "transactions": [
                {"TransID": "DUP-1", "TransAmount": "100.00", "TransTime": "20240601120000"},
                {"TransID": "DUP-2", "TransAmount": "100.00", "TransTime": "20240601120000"},
            ]
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"]["duplicate_count"] == 0


def test_duplicate_transaction_anomaly_rejects_records_without_identity():
    result = ALGORITHMS.evaluate_algorithm(
        "Duplicate Transaction Anomaly Detection Algorithm",
        {"transactions": [{"TransAmount": "100.00", "TransTime": "20240601120000"}]},
    )

    assert result["status"] == "failed"
    assert result["metadata"]["invalid_record_indices"] == [0]


def test_z_score_anomaly_algorithm_flags_outlier_without_returning_transaction_data():
    transactions = [
        {
            "TransID": f"PRIVATE-{index}",
            "TransAmount": amount,
            "TransTime": f"2024060{index + 1}120000",
            "tenant_id": "tenant-a",
        }
        for index, amount in enumerate((100, 110, 90, 105, 95, 10000))
    ]

    result = ALGORITHMS.evaluate_algorithm(
        "Z-Score Anomaly Detection Algorithm",
        {"tenant_id": "tenant-a", "transactions": transactions},
    )

    assert result["status"] == "needs_review"
    assert result["metadata"]["flagged_indices"] == [5]
    assert result["metadata"]["total_analyzed"] == 6
    assert "PRIVATE-" not in str(result["metadata"])


def test_z_score_anomaly_algorithm_requires_sufficient_history():
    result = ALGORITHMS.evaluate_algorithm(
        "Z-Score Anomaly Detection Algorithm",
        {
            "transactions": [
                {"TransAmount": "10.00", "TransTime": "20240601120000"},
                {"TransAmount": "100.00", "TransTime": "20240601130000"},
            ]
        },
    )

    assert result["status"] == "needs_review"
    assert result["metadata"]["reason"] == "insufficient_baseline"


def test_z_score_anomaly_algorithm_passes_consistent_transaction_history():
    result = ALGORITHMS.evaluate_algorithm(
        "Z-Score Anomaly Detection Algorithm",
        {
            "transactions": [
                {"TransAmount": amount, "TransTime": f"2024060{index + 1}120000"}
                for index, amount in enumerate((100, 110, 90, 105, 95, 102))
            ]
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"]["flagged_indices"] == []


def test_iqr_anomaly_algorithm_flags_amount_outlier_without_returning_transaction_data():
    transactions = [
        {
            "TransID": f"PRIVATE-IQR-{index}",
            "TransAmount": amount,
            "Currency": "KES",
            "tenant_id": "tenant-a",
        }
        for index, amount in enumerate(("10.00", "11.00", "12.00", "100.00"))
    ]

    result = ALGORITHMS.evaluate_algorithm(
        "Interquartile Range Anomaly Detection Algorithm",
        {"tenant_id": "tenant-a", "transactions": transactions},
    )

    assert result["status"] == "needs_review"
    assert result["metadata"]["flagged_indices"] == [3]
    assert result["metadata"]["total_analyzed"] == 4
    assert "PRIVATE-IQR" not in str(result["metadata"])


def test_iqr_anomaly_algorithm_requires_tenant_scoped_baseline_and_enough_records():
    insufficient = ALGORITHMS.evaluate_algorithm(
        "Interquartile Range Anomaly Detection Algorithm",
        {
            "tenant_id": "tenant-a",
            "transactions": [
                {"TransAmount": "10.00", "tenant_id": "tenant-a"},
                {"TransAmount": "11.00", "tenant_id": "tenant-a"},
                {"TransAmount": "12.00", "tenant_id": "tenant-a"},
            ],
        },
    )
    mixed_scope = ALGORITHMS.evaluate_algorithm(
        "Interquartile Range Anomaly Detection Algorithm",
        {
            "tenant_id": "tenant-a",
            "transactions": [
                {"TransAmount": "10.00", "tenant_id": "tenant-a"},
                {"TransAmount": "11.00", "tenant_id": "tenant-b"},
                {"TransAmount": "12.00", "tenant_id": "tenant-a"},
                {"TransAmount": "13.00", "tenant_id": "tenant-a"},
            ],
        },
    )

    assert insufficient["status"] == "needs_review"
    assert insufficient["metadata"]["reason"] == "insufficient_baseline"
    assert mixed_scope["status"] == "failed"
    assert mixed_scope["metadata"]["reason"] == "invalid_tenant_scope"


def test_iqr_anomaly_algorithm_rejects_invalid_multiplier():
    result = ALGORITHMS.evaluate_algorithm(
        "Interquartile Range Anomaly Detection Algorithm",
        {
            "tenant_id": "tenant-a",
            "transactions": [
                {"TransAmount": str(amount), "tenant_id": "tenant-a"}
                for amount in (10, 11, 12, 13)
            ],
            "iqr_multiplier": float("inf"),
        },
    )

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "invalid_iqr_multiplier"


@pytest.mark.parametrize(
    "transactions",
    [
        [
            {"TransAmount": "10.00", "TransTime": "20240601120000", "tenant_id": "tenant-a"},
            {"TransAmount": "11.00", "TransTime": "20240601130000", "tenant_id": "tenant-b"},
            {"TransAmount": "12.00", "TransTime": "20240601140000", "tenant_id": "tenant-a"},
        ],
        [
            {"TransAmount": "10.00", "Currency": "KES", "TransTime": "20240601120000"},
            {"TransAmount": "11.00", "Currency": "USD", "TransTime": "20240601130000"},
            {"TransAmount": "12.00", "Currency": "KES", "TransTime": "20240601140000"},
        ],
        [
            {"TransAmount": "NaN", "TransTime": "20240601120000"},
            {"TransAmount": "11.00", "TransTime": "20240601130000"},
            {"TransAmount": "12.00", "TransTime": "20240601140000"},
        ],
    ],
)
def test_z_score_anomaly_algorithm_fails_closed_on_invalid_or_mixed_inputs(transactions):
    result = ALGORITHMS.evaluate_algorithm(
        "Z-Score Anomaly Detection Algorithm",
        {"tenant_id": "tenant-a", "transactions": transactions},
    )

    assert result["status"] == "failed"
    assert "flagged_indices" not in result["metadata"]


def test_isolation_forest_algorithm_uses_existing_detector_and_returns_only_indices():
    transactions = [
        {"TransID": f"PRIVATE-{index}", "TransAmount": str(10 + index % 5)}
        for index in range(30)
    ]
    transactions.append({"TransID": "PRIVATE-OUTLIER", "TransAmount": "10000"})

    result = ALGORITHMS.evaluate_algorithm(
        "Isolation Forest Anomaly Detection Algorithm",
        {"transactions": transactions},
    )

    assert result["status"] == "needs_review"
    assert 30 in result["metadata"]["flagged_indices"]
    assert "PRIVATE-" not in str(result["metadata"])


def test_isolation_forest_algorithm_does_not_score_insufficient_history():
    result = ALGORITHMS.evaluate_algorithm(
        "Isolation Forest Anomaly Detection Algorithm",
        {
            "transactions": [
                {"TransAmount": "10.00"},
                {"TransAmount": "100.00"},
            ]
        },
    )

    assert result["status"] == "needs_review"
    assert result["metadata"]["reason"] == "insufficient_baseline"
    assert result["metadata"]["total_analyzed"] == 2


def test_isolation_forest_algorithm_rejects_mixed_tenant_inputs():
    result = ALGORITHMS.evaluate_algorithm(
        "Isolation Forest Anomaly Detection Algorithm",
        {
            "transactions": [
                {"TransAmount": "10.00", "tenant_id": "tenant-a"},
                {"TransAmount": "11.00", "tenant_id": "tenant-b"},
            ]
        },
    )

    assert result["status"] == "failed"
    assert result["metadata"]["invalid_record_indices"] == [0, 1]


@pytest.mark.parametrize(
    ("algorithm_name", "records"),
    [
        (
            "Z-Score Anomaly Detection Algorithm",
            [
                {"TransAmount": "10.00", "TransTime": "20240601120000"},
                {"TransAmount": "11.00", "TransTime": "20240601130000"},
                {"TransAmount": "12.00", "TransTime": "20240601140000"},
            ],
        ),
        ("Isolation Forest Anomaly Detection Algorithm", [{"TransAmount": "10.00"}]),
    ],
)
def test_statistical_anomaly_registry_fails_if_detector_is_unavailable(
    monkeypatch, algorithm_name, records
):
    load_module = ALGORITHMS._load_module
    monkeypatch.setattr(
        ALGORITHMS,
        "_load_module",
        lambda name: None if name == "anomaly_detection_engine" else load_module(name),
    )

    result = ALGORITHMS.evaluate_algorithm(algorithm_name, {"transactions": records})

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "detector_unavailable"


@pytest.mark.parametrize(
    ("algorithm_name", "records", "minimum_samples"),
    [
        (
            "Z-Score Anomaly Detection Algorithm",
            [
                {"TransAmount": "10.00", "TransTime": "20240601120000"},
                {"TransAmount": "11.00", "TransTime": "20240601130000"},
                {"TransAmount": "12.00", "TransTime": "20240601140000"},
            ],
            3,
        ),
        ("Isolation Forest Anomaly Detection Algorithm", [{"TransAmount": "10.00"}], 1),
    ],
)
def test_statistical_anomaly_registry_surfaces_detector_input_errors(
    monkeypatch, algorithm_name, records, minimum_samples
):
    class FailingDetector:
        DEFAULT_z_score_threshold = 3.0
        DEFAULT_min_samples_for_ml = minimum_samples

        @staticmethod
        def detect_anomalies_rolling_zscore(*args, **kwargs):
            raise ValueError("invalid detector input")

        @staticmethod
        def detect_anomalies_isolation_forest(*args, **kwargs):
            raise ValueError("invalid detector input")

    load_module = ALGORITHMS._load_module
    monkeypatch.setattr(
        ALGORITHMS,
        "_load_module",
        lambda name: FailingDetector if name == "anomaly_detection_engine" else load_module(name),
    )

    result = ALGORITHMS.evaluate_algorithm(algorithm_name, {"transactions": records})

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "detector_input_rejected"


def test_daraja_callback_uses_tenant_configured_secret(monkeypatch):
    secret = "tenant-secret-abc123"
    monkeypatch.setenv("DARAJA_CONSUMER_SECRET", secret)

    body = b'{"merchant_id":"123456","amount":"2500","timestamp":"20240601120000","reference":"INV-404"}'
    payload = {
        "tenant_id": "tenant-a",
        "merchant_id": "123456",
        "amount": "2500",
        "timestamp": "20240601120000",
        "reference": "INV-404",
        # no shared_secret in payload; evaluator should look up tenant config
        "signed_payload": body,
    }
    payload["signature"] = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()

    result = ALGORITHMS.evaluate_algorithm("Callback Signature Verification Algorithm", payload)

    assert result["status"] == "passed"
    assert result["metadata"]["signature_verified"] is True


def test_tenant_context_resolution_uses_trusted_scope_not_client_header():
    result = ALGORITHMS.evaluate_algorithm(
        "Tenant Context Resolution Algorithm",
        {
            "trusted_tenant_id": "tenant-a",
            "headers": {
                "X-Tenant-ID": "tenant-b",
                "X-Request-ID": "req-tenant-context",
            },
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"]["tenant_id"] == "tenant-a"
    assert result["metadata"]["request_id"] == "req-tenant-context"
    assert result["metadata"]["tenant_id"] != "tenant-b"


def test_tenant_context_resolution_rejects_untrusted_header_without_trusted_scope():
    result = ALGORITHMS.evaluate_algorithm(
        "Tenant Context Resolution Algorithm",
        {"headers": {"X-Tenant-ID": "tenant-a"}},
    )

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "trusted_tenant_id_required"


def test_tenant_isolation_enforcement_rejects_cross_tenant_records():
    result = ALGORITHMS.evaluate_algorithm(
        "Tenant Isolation Enforcement Algorithm",
        {
            "trusted_tenant_id": "tenant-a",
            "resource_tenant_ids": ["tenant-a", "tenant-b"],
        },
    )

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "tenant_scope_mismatch"


def test_tenant_isolation_enforcement_accepts_only_same_tenant_records():
    result = ALGORITHMS.evaluate_algorithm(
        "Tenant Isolation Enforcement Algorithm",
        {
            "trusted_tenant_id": "tenant-a",
            "resource_tenant_ids": ["tenant-a", "tenant-a"],
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"]["tenant_isolated"] is True
    assert result["metadata"]["resource_count"] == 2


def test_api_key_scope_authorization_uses_customer_scope_allowlist():
    result = ALGORITHMS.evaluate_algorithm(
        "API Key Scope Authorization Algorithm",
        {"scopes": ["read:transactions", "read:analytics"]},
    )

    assert result["status"] == "passed"
    assert result["metadata"] == {
        "authorized": True,
        "scope_count": 2,
    }


def test_api_key_scope_authorization_rejects_wildcard_scopes():
    result = ALGORITHMS.evaluate_algorithm(
        "API Key Scope Authorization Algorithm",
        {"scopes": ["*"]},
    )

    assert result["status"] == "failed"
    assert result["metadata"]["authorized"] is False
    assert result["metadata"]["reason"] == "invalid_customer_scopes"


def test_role_based_access_control_uses_canonical_role_permissions():
    granted = ALGORITHMS.evaluate_algorithm(
        "Role-Based Access Control Algorithm",
        {"role": "customer-user", "permission": "read:discrepancies"},
    )
    denied = ALGORITHMS.evaluate_algorithm(
        "Role-Based Access Control Algorithm",
        {"role": "customer-user", "permission": "manage:api_keys"},
    )

    assert granted["status"] == "passed"
    assert granted["metadata"]["permission_granted"] is True
    assert denied["status"] == "failed"
    assert denied["metadata"]["permission_granted"] is False


def test_api_key_hash_verification_uses_sha256_without_exposing_key_material():
    api_key = "pk_test-key-material"
    expected_hash = hashlib.sha256(api_key.encode("utf-8")).hexdigest()

    result = ALGORITHMS.evaluate_algorithm(
        "API Key Hash Verification Algorithm",
        {"api_key": api_key, "expected_sha256": expected_hash},
    )

    assert result["status"] == "passed"
    assert result["metadata"] == {
        "hash_verified": True,
        "hash_algorithm": "sha256",
    }
    assert api_key not in str(result)
    assert expected_hash not in str(result)


def test_api_key_hash_verification_rejects_mismatched_hash_without_leaking_key():
    api_key = "pgk_test-key-material"

    result = ALGORITHMS.evaluate_algorithm(
        "API Key Hash Verification Algorithm",
        {"api_key": api_key, "expected_sha256": "0" * 64},
    )

    assert result["status"] == "failed"
    assert result["metadata"] == {
        "hash_verified": False,
        "hash_algorithm": "sha256",
    }
    assert api_key not in str(result)


def test_api_key_authentication_delegates_to_authoritative_verifier(monkeypatch):
    class Principal:
        tenant_id = "tenant-a"
        permissions = ["read:transactions"]

    class AuthService:
        @staticmethod
        def verify_api_key(api_key):
            return Principal() if api_key == "pk_valid-test-key" else None

    def load_module(name):
        if name == "auth_rbac":
            return SimpleNamespace(AuthRBAC=AuthService)
        if name == "tenant_context":
            return SimpleNamespace(is_valid_tenant_id=lambda value: value == "tenant-a")
        return None

    monkeypatch.setattr(ALGORITHMS, "_load_module", load_module)

    authenticated = ALGORITHMS.evaluate_algorithm(
        "API Key Authentication Algorithm",
        {"api_key": "pk_valid-test-key"},
    )
    rejected = ALGORITHMS.evaluate_algorithm(
        "API Key Authentication Algorithm",
        {"api_key": "pk_invalid-test-key"},
    )

    assert authenticated["status"] == "passed"
    assert authenticated["metadata"] == {
        "authenticated": True,
        "tenant_id": "tenant-a",
        "scope_count": 1,
    }
    assert rejected["status"] == "failed"
    assert rejected["metadata"]["authenticated"] is False
    assert "pk_valid-test-key" not in str(authenticated)
    assert "pk_invalid-test-key" not in str(rejected)


def test_api_key_lifecycle_evaluates_tenant_scoped_persisted_status_without_mutation(tmp_path):
    from datetime import datetime, timedelta, timezone, tzinfo

    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from models import ApiKeyRecord, Base

    engine = create_engine(f"sqlite:///{tmp_path / 'api-key-lifecycle.db'}")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine, expire_on_commit=False)()
    now = datetime.now(timezone.utc)

    class InvalidTimezone(tzinfo):
        def utcoffset(self, dt):
            raise ValueError("invalid timezone offset")

        def dst(self, dt):
            return None

        def tzname(self, dt):
            return "invalid"

    try:
        session.add_all(
            [
                ApiKeyRecord(
                    id="active-key",
                    tenant_id="tenant-a",
                    key_hash="a" * 64,
                    key_prefix="pk_active",
                    role="read-only",
                    scopes=["read:transactions"],
                    expires_at=now + timedelta(hours=1),
                    active=True,
                ),
                ApiKeyRecord(
                    id="expired-key",
                    tenant_id="tenant-a",
                    key_hash="b" * 64,
                    key_prefix="pk_expired",
                    role="read-only",
                    scopes=["read:transactions"],
                    expires_at=now - timedelta(seconds=1),
                    active=True,
                ),
                ApiKeyRecord(
                    id="revoked-key",
                    tenant_id="tenant-a",
                    key_hash="c" * 64,
                    key_prefix="pk_revoked",
                    role="read-only",
                    scopes=["read:transactions"],
                    active=False,
                    revoked_at=now - timedelta(minutes=5),
                ),
                ApiKeyRecord(
                    id="no-expiry-key",
                    tenant_id="tenant-a",
                    key_hash="d" * 64,
                    key_prefix="pk_no_expiry",
                    role="read-only",
                    scopes=["read:transactions"],
                    expires_at=None,
                    active=True,
                ),
                ApiKeyRecord(
                    id="revoked-timestamp-key",
                    tenant_id="tenant-a",
                    key_hash="e" * 64,
                    key_prefix="pk_revoked_timestamp",
                    role="read-only",
                    scopes=["read:transactions"],
                    active=True,
                    revoked_at=now - timedelta(minutes=2),
                ),
            ]
        )
        session.commit()
        payload = {"session": session, "trusted_tenant_id": "tenant-a"}

        active = ALGORITHMS.evaluate_algorithm(
            "API Key Revocation and Expiration Algorithm",
            {**payload, "key_id": "active-key", "evaluated_at": now.isoformat()},
        )
        expired = ALGORITHMS.evaluate_algorithm(
            "API Key Revocation and Expiration Algorithm",
            {**payload, "key_id": "expired-key", "evaluated_at": now.isoformat()},
        )
        revoked = ALGORITHMS.evaluate_algorithm(
            "API Key Revocation and Expiration Algorithm",
            {**payload, "key_id": "revoked-key", "evaluated_at": now.isoformat()},
        )
        no_expiry = ALGORITHMS.evaluate_algorithm(
            "API Key Revocation and Expiration Algorithm",
            {**payload, "key_id": "no-expiry-key", "evaluated_at": now.isoformat()},
        )
        revoked_timestamp = ALGORITHMS.evaluate_algorithm(
            "API Key Revocation and Expiration Algorithm",
            {
                **payload,
                "key_id": "revoked-timestamp-key",
                "evaluated_at": now.isoformat(),
            },
        )
        cross_tenant = ALGORITHMS.evaluate_algorithm(
            "API Key Revocation and Expiration Algorithm",
            {
                **payload,
                "trusted_tenant_id": "tenant-b",
                "key_id": "active-key",
                "evaluated_at": now.isoformat(),
            },
        )
        malformed_time = ALGORITHMS.evaluate_algorithm(
            "API Key Revocation and Expiration Algorithm",
            {**payload, "key_id": "active-key", "evaluated_at": "not-a-time"},
        )
        malformed_timezone = ALGORITHMS.evaluate_algorithm(
            "API Key Revocation and Expiration Algorithm",
            {
                **payload,
                "key_id": "active-key",
                "evaluated_at": datetime(2026, 10, 28, tzinfo=InvalidTimezone()),
            },
        )
        context_result = ALGORITHMS.evaluate_algorithm(
            "API Key Revocation and Expiration Algorithm",
            context={
                **payload,
                "key_id": "active-key",
                "evaluated_at": now.isoformat(),
            },
        )

        assert active["status"] == "passed"
        assert active["metadata"] == {"valid": True, "expired": False, "revoked": False}
        assert expired["status"] == "failed"
        assert expired["metadata"] == {"valid": False, "expired": True, "revoked": False}
        assert revoked["status"] == "failed"
        assert revoked["metadata"] == {"valid": False, "expired": False, "revoked": True}
        assert no_expiry["status"] == "passed"
        assert no_expiry["metadata"] == {
            "valid": True,
            "expired": False,
            "revoked": False,
        }
        assert revoked_timestamp["status"] == "failed"
        assert revoked_timestamp["metadata"] == {
            "valid": False,
            "expired": False,
            "revoked": True,
        }
        assert cross_tenant["status"] == "failed"
        assert cross_tenant["metadata"]["reason"] == "api_key_unavailable"
        assert malformed_time["status"] == "failed"
        assert malformed_time["metadata"]["reason"] == "invalid_evaluation_time"
        assert malformed_timezone["status"] == "failed"
        assert malformed_timezone["metadata"]["reason"] == "invalid_evaluation_time"
        assert "active-key" not in str(context_result)
        assert "tenant-a" not in str(context_result)
        assert session.query(ApiKeyRecord).filter_by(id="active-key").one().active is True
        assert "active-key" not in str(active)
        assert "pk_active" not in str(active)
    finally:
        session.close()
        engine.dispose()


def test_api_key_lifecycle_fails_closed_on_database_query_error(monkeypatch):
    from sqlalchemy.exc import SQLAlchemyError

    import models

    class BrokenSession:
        def query(self, _model):
            raise SQLAlchemyError("private database connection detail")

    monkeypatch.setattr(
        ALGORITHMS,
        "_load_module",
        lambda name: models if name == "models" else None,
    )
    result = ALGORITHMS.evaluate_algorithm(
        "API Key Revocation and Expiration Algorithm",
        {
            "session": BrokenSession(),
            "trusted_tenant_id": "tenant-a",
            "key_id": "key-private",
        },
    )

    assert result["status"] == "failed"
    assert result["metadata"] == {
        "valid": False,
        "reason": "api_key_lifecycle_unavailable",
    }
    assert "private database connection detail" not in str(result)
    assert "key-private" not in str(result)


def test_otp_expiration_uses_tenant_scoped_persisted_challenge(tmp_path):
    from datetime import datetime, timedelta, timezone

    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from models import Base, MFAChallenge

    engine = create_engine(f"sqlite:///{tmp_path / 'otp-expiration.db'}")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine, expire_on_commit=False)()
    now = datetime.now(timezone.utc)
    try:
        session.add_all(
            [
                MFAChallenge(
                    id="challenge-expired",
                    user_id="user-a",
                    tenant_id="tenant-a",
                    code_hash="private-expired-code-hash",
                    challenge_type="email_otp_login",
                    status="pending",
                    attempts=1,
                    expires_at=now - timedelta(seconds=1),
                ),
                MFAChallenge(
                    id="challenge-valid",
                    user_id="user-a",
                    tenant_id="tenant-a",
                    code_hash="private-valid-code-hash",
                    challenge_type="email_otp_login",
                    status="pending",
                    attempts=1,
                    expires_at=now + timedelta(minutes=5),
                ),
                MFAChallenge(
                    id="challenge-other-tenant",
                    user_id="user-b",
                    tenant_id="tenant-b",
                    code_hash="private-other-code-hash",
                    challenge_type="email_otp_login",
                    status="pending",
                    attempts=0,
                    expires_at=now + timedelta(minutes=5),
                ),
            ]
        )
        session.commit()
        payload = {
            "session": session,
            "trusted_tenant_id": "tenant-a",
            "challenge_id": "challenge-expired",
        }

        expired = ALGORITHMS.evaluate_algorithm("OTP Expiration Algorithm", payload)
        valid = ALGORITHMS.evaluate_algorithm(
            "OTP Expiration Algorithm",
            {**payload, "challenge_id": "challenge-valid"},
        )
        cross_tenant = ALGORITHMS.evaluate_algorithm(
            "OTP Expiration Algorithm",
            {**payload, "challenge_id": "challenge-other-tenant"},
        )
        context_result = ALGORITHMS.evaluate_algorithm(
            "OTP Expiration Algorithm",
            context=payload,
        )

        assert expired["status"] == "failed"
        assert expired["metadata"] == {"expired": True}
        assert valid["status"] == "passed"
        assert valid["metadata"] == {"expired": False}
        assert cross_tenant["status"] == "failed"
        assert cross_tenant["metadata"]["reason"] == "challenge_unavailable"
        assert "challenge-expired" not in str(context_result)
        assert "tenant-a" not in str(context_result)
        assert "private-expired-code-hash" not in str(context_result)
        assert "context" not in context_result["metadata"]
        assert session.query(MFAChallenge).filter_by(id="challenge-valid").one().attempts == 1
    finally:
        session.close()
        engine.dispose()


def test_otp_expiration_fails_closed_when_persisted_state_is_unavailable(monkeypatch):
    from sqlalchemy.exc import SQLAlchemyError

    import models

    class BrokenSession:
        def query(self, _model):
            raise SQLAlchemyError("private MFA database detail")

    monkeypatch.setattr(ALGORITHMS, "_load_module", lambda name: models if name == "models" else None)
    result = ALGORITHMS.evaluate_algorithm(
        "OTP Expiration Algorithm",
        {
            "session": BrokenSession(),
            "trusted_tenant_id": "tenant-a",
            "challenge_id": "private-challenge-id",
        },
    )

    assert result["status"] == "failed"
    assert result["metadata"] == {
        "expired": True,
        "reason": "mfa_state_unavailable",
    }
    assert "private MFA database detail" not in str(result)
    assert "private-challenge-id" not in str(result)


def test_otp_attempt_limit_uses_tenant_scoped_persisted_challenge_and_policy(tmp_path):
    from datetime import datetime, timedelta, timezone

    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from models import Base, MFAChallenge, MFAPolicy

    engine = create_engine(f"sqlite:///{tmp_path / 'otp-attempt-limit.db'}")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine, expire_on_commit=False)()
    now = datetime.now(timezone.utc)
    try:
        session.add_all(
            [
                MFAChallenge(
                    id="challenge-near-limit",
                    user_id="user-a",
                    tenant_id="tenant-a",
                    code_hash="private-code-hash",
                    challenge_type="email_otp_login",
                    status="pending",
                    attempts=2,
                    expires_at=now + timedelta(minutes=5),
                ),
                MFAChallenge(
                    id="challenge-at-limit",
                    user_id="user-a",
                    tenant_id="tenant-a",
                    code_hash="another-private-code-hash",
                    challenge_type="email_otp_login",
                    status="pending",
                    attempts=3,
                    expires_at=now + timedelta(minutes=5),
                ),
                MFAChallenge(
                    id="challenge-other-tenant",
                    user_id="user-b",
                    tenant_id="tenant-b",
                    code_hash="third-private-code-hash",
                    challenge_type="email_otp_login",
                    status="pending",
                    attempts=0,
                    expires_at=now + timedelta(minutes=5),
                ),
                MFAChallenge(
                    id="challenge-terminal",
                    user_id="user-a",
                    tenant_id="tenant-a",
                    code_hash="terminal-private-code-hash",
                    challenge_type="email_otp_login",
                    status="verified",
                    attempts=1,
                    expires_at=now + timedelta(minutes=5),
                ),
                MFAPolicy(
                    id="policy-tenant-a",
                    tenant_id="tenant-a",
                    policy={"attempt_limit": 3},
                    version=1,
                ),
            ]
        )
        session.commit()

        payload = {
            "session": session,
            "trusted_tenant_id": "tenant-a",
            "challenge_id": "challenge-near-limit",
        }
        near_limit = ALGORITHMS.evaluate_algorithm("OTP Attempt Limiting Algorithm", payload)
        at_limit = ALGORITHMS.evaluate_algorithm(
            "OTP Attempt Limiting Algorithm",
            {**payload, "challenge_id": "challenge-at-limit"},
        )
        cross_tenant = ALGORITHMS.evaluate_algorithm(
            "OTP Attempt Limiting Algorithm",
            {**payload, "trusted_tenant_id": "tenant-a", "challenge_id": "challenge-other-tenant"},
        )
        terminal = ALGORITHMS.evaluate_algorithm(
            "OTP Attempt Limiting Algorithm",
            {**payload, "challenge_id": "challenge-terminal"},
        )
        context_result = ALGORITHMS.evaluate_algorithm(
            "OTP Attempt Limiting Algorithm",
            context=payload,
        )

        assert near_limit["status"] == "passed"
        assert near_limit["metadata"] == {
            "allowed": True,
            "attempts_remaining": 1,
            "attempt_limit": 3,
        }
        assert at_limit["status"] == "failed"
        assert at_limit["metadata"] == {
            "allowed": False,
            "attempts_remaining": 0,
            "attempt_limit": 3,
            "reason": "attempt_limit_reached",
        }
        assert cross_tenant["status"] == "failed"
        assert cross_tenant["metadata"]["reason"] == "challenge_unavailable"
        assert terminal["status"] == "failed"
        assert terminal["metadata"]["reason"] == "challenge_not_pending"
        assert "challenge-near-limit" not in str(near_limit)
        assert "tenant-a" not in str(near_limit)
        assert "private-code-hash" not in str(near_limit)
        assert "challenge-near-limit" not in str(context_result)
        assert "context" not in context_result["metadata"]
        assert session.query(MFAChallenge).filter_by(id="challenge-near-limit").one().attempts == 2
    finally:
        session.close()
        engine.dispose()


def test_otp_attempt_limit_fails_closed_when_database_state_is_unavailable(monkeypatch):
    from sqlalchemy.exc import SQLAlchemyError

    import models
    import app_4_advanced_features

    class BrokenSession:
        def query(self, _model):
            raise SQLAlchemyError("private MFA database detail")

    monkeypatch.setattr(
        ALGORITHMS,
        "_load_module",
        lambda name: {
            "models": models,
            "app_4_advanced_features": app_4_advanced_features,
        }.get(name),
    )
    result = ALGORITHMS.evaluate_algorithm(
        "OTP Attempt Limiting Algorithm",
        {
            "session": BrokenSession(),
            "trusted_tenant_id": "tenant-a",
            "challenge_id": "private-challenge-id",
        },
    )

    assert result["status"] == "failed"
    assert result["metadata"] == {
        "allowed": False,
        "reason": "mfa_state_unavailable",
    }
    assert "private MFA database detail" not in str(result)
    assert "private-challenge-id" not in str(result)


def test_login_attempt_tracking_uses_canonical_tenant_scoped_lockout_service(
    tmp_path,
    monkeypatch,
):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    import app_4_advanced_features
    from models import Base, UserAccount

    class AllowingLimiter:
        def set_limits(self, _limit):
            return None

        def record_distinct(self, _client_id, _key, _fingerprint, _window):
            return 1

        def is_allowed(self, _client_id, _key):
            return True, {}

    class UnavailableLimiter:
        def set_limits(self, _limit):
            return None

        def record_distinct(self, _client_id, _key, _fingerprint, _window):
            return 1

        def is_allowed(self, _client_id, _key):
            raise RuntimeError("private limiter connection detail")

    engine = create_engine(f"sqlite:///{tmp_path / 'login-attempt-tracking.db'}")
    Base.metadata.create_all(engine)
    test_sessions = sessionmaker(bind=engine, expire_on_commit=False)
    monkeypatch.setattr(app_4_advanced_features, "SessionLocal", test_sessions)
    monkeypatch.setattr(
        app_4_advanced_features,
        "_LOGIN_PROTECTION_LIMITERS",
        {
            "account": AllowingLimiter(),
            "ip": AllowingLimiter(),
            "device": AllowingLimiter(),
        },
    )
    try:
        with test_sessions() as session:
            session.add(
                UserAccount(
                    id="login-user-a",
                    tenant_id="tenant-a",
                    username="user-a",
                    status="active",
                    attributes={},
                )
            )
            session.commit()
        with test_sessions() as session:
            user_record = session.query(UserAccount).filter_by(
                id="login-user-a",
                tenant_id="tenant-a",
            ).one()
            payload = {
                "session": session,
                "user_id": user_record.id,
                "trusted_tenant_id": "tenant-a",
                "ip_address": "192.0.2.10",
                "device_id": "device-sensitive",
            }
            tracked = ALGORITHMS.evaluate_algorithm(
                "Login Attempt Tracking Algorithm",
                payload,
            )
            cross_tenant = ALGORITHMS.evaluate_algorithm(
                "Login Attempt Tracking Algorithm",
                {**payload, "trusted_tenant_id": "tenant-b"},
            )
            session.rollback()
            context_result = ALGORITHMS.evaluate_algorithm(
                "Login Attempt Tracking Algorithm",
                context=payload,
            )
            session.commit()
            app_4_advanced_features._LOGIN_PROTECTION_LIMITERS["account"] = UnavailableLimiter()
            unavailable = ALGORITHMS.evaluate_algorithm(
                "Login Attempt Tracking Algorithm",
                payload,
            )

        assert tracked["status"] == "passed"
        assert tracked["metadata"]["tracked"] is True
        assert tracked["metadata"]["failed_login_count"] == 1
        assert tracked["metadata"]["account_locked"] is False
        assert cross_tenant["status"] == "failed"
        assert cross_tenant["metadata"]["reason"] == "account_unavailable"
        assert "login-user-a" not in str(context_result)
        assert "tenant-a" not in str(context_result)
        assert "192.0.2.10" not in str(context_result)
        assert "device-sensitive" not in str(context_result)
        assert "context" not in context_result["metadata"]
        assert unavailable["status"] == "failed"
        assert unavailable["metadata"] == {
            "tracked": False,
            "reason": "rate_limiter_unavailable",
            "retry_after": 1,
        }
        assert "private limiter connection detail" not in str(unavailable)
        with test_sessions() as session:
            updated = session.query(UserAccount).filter_by(
                id="login-user-a",
                tenant_id="tenant-a",
            ).one()
            assert updated.attributes["failed_login_count"] == 1
    finally:
        engine.dispose()


def test_account_lockout_registry_reads_persisted_tenant_scoped_lock_state(tmp_path):
    from datetime import datetime, timedelta, timezone

    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from models import Base, UserAccount

    engine = create_engine(f"sqlite:///{tmp_path / 'account-lockout.db'}")
    Base.metadata.create_all(engine)
    test_sessions = sessionmaker(bind=engine, expire_on_commit=False)
    now = datetime.now(timezone.utc)
    try:
        with test_sessions() as session:
            session.add_all(
                [
                    UserAccount(
                        id="locked-active",
                        tenant_id="tenant-a",
                        username="locked-active",
                        status="locked",
                        attributes={"locked_until": (now + timedelta(minutes=5)).isoformat()},
                    ),
                    UserAccount(
                        id="locked-expired",
                        tenant_id="tenant-a",
                        username="locked-expired",
                        status="locked",
                        attributes={"locked_until": (now - timedelta(seconds=1)).isoformat()},
                    ),
                    UserAccount(
                        id="locked-malformed",
                        tenant_id="tenant-a",
                        username="locked-malformed",
                        status="locked",
                        attributes={"locked_until": "not-a-deadline"},
                    ),
                    UserAccount(
                        id="locked-other-tenant",
                        tenant_id="tenant-b",
                        username="locked-other-tenant",
                        status="locked",
                        attributes={"locked_until": (now + timedelta(minutes=5)).isoformat()},
                    ),
                ]
            )
            session.commit()

        with test_sessions() as session:
            payload = {
                "session": session,
                "trusted_tenant_id": "tenant-a",
                "user_id": "locked-active",
            }
            active = ALGORITHMS.evaluate_algorithm("Account Lockout and Recovery Algorithm", payload)
            expired = ALGORITHMS.evaluate_algorithm(
                "Account Lockout and Recovery Algorithm",
                {**payload, "user_id": "locked-expired"},
            )
            malformed = ALGORITHMS.evaluate_algorithm(
                "Account Lockout and Recovery Algorithm",
                {**payload, "user_id": "locked-malformed"},
            )
            cross_tenant = ALGORITHMS.evaluate_algorithm(
                "Account Lockout and Recovery Algorithm",
                {**payload, "trusted_tenant_id": "tenant-b"},
            )
            context_result = ALGORITHMS.evaluate_algorithm(
                "Account Lockout and Recovery Algorithm",
                context=payload,
            )

        assert active["status"] == "failed"
        assert active["metadata"]["locked"] is True
        assert active["metadata"]["recovery_required"] is True
        assert active["metadata"]["reason"] == "lockout_active"
        assert expired["status"] == "passed"
        assert expired["metadata"] == {
            "locked": False,
            "recovery_required": False,
            "reason": "lockout_expired",
        }
        assert malformed["status"] == "failed"
        assert malformed["metadata"]["locked"] is True
        assert malformed["metadata"]["reason"] == "invalid_lockout_deadline"
        assert cross_tenant["status"] == "failed"
        assert cross_tenant["metadata"]["reason"] == "account_unavailable"
        assert "locked-active" not in str(context_result)
        assert "tenant-a" not in str(context_result)
        assert "locked_until" not in str(context_result)
        with test_sessions() as session:
            expired_record = session.query(UserAccount).filter_by(id="locked-expired").one()
            assert expired_record.status == "locked"
            assert "locked_until" in expired_record.attributes
    finally:
        engine.dispose()


def test_email_verification_token_registry_checks_latest_persisted_challenge(tmp_path, monkeypatch):
    from datetime import datetime, timedelta, timezone

    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    import app_4_advanced_features
    from models import Base, PasswordlessChallenge, UserAccount

    monkeypatch.setenv("JWT_SECRET_KEY", "test-only-verification-pepper")
    engine = create_engine(f"sqlite:///{tmp_path / 'email-verification-token.db'}")
    Base.metadata.create_all(engine)
    test_sessions = sessionmaker(bind=engine, expire_on_commit=False)
    now = datetime.now(timezone.utc)
    token = "482951"
    try:
        with test_sessions() as session:
            session.add_all(
                [
                    UserAccount(
                        id=user_id,
                        tenant_id=tenant_id,
                        username=user_id,
                        status="pending_verification",
                        attributes={"email_verified": False},
                    )
                    for user_id, tenant_id in (
                        ("user-a", "tenant-a"),
                        ("user-expired", "tenant-a"),
                        ("user-exhausted", "tenant-a"),
                        ("user-b", "tenant-b"),
                    )
                ]
            )
            session.add_all(
                [
                    PasswordlessChallenge(
                        id="email-current",
                        user_id="user-a",
                        tenant_id="tenant-a",
                        token_hash=app_4_advanced_features._password_reset_token_hash(token),
                        status="pending",
                        created_at=now,
                        expires_at=now + timedelta(minutes=5),
                        attempts=0,
                    ),
                    PasswordlessChallenge(
                        id="email-expired",
                        user_id="user-expired",
                        tenant_id="tenant-a",
                        token_hash=app_4_advanced_features._password_reset_token_hash(token),
                        status="pending",
                        created_at=now - timedelta(minutes=10),
                        expires_at=now - timedelta(minutes=5),
                        attempts=0,
                    ),
                    PasswordlessChallenge(
                        id="email-exhausted",
                        user_id="user-exhausted",
                        tenant_id="tenant-a",
                        token_hash=app_4_advanced_features._password_reset_token_hash(token),
                        status="pending",
                        created_at=now - timedelta(minutes=2),
                        expires_at=now + timedelta(minutes=5),
                        attempts=5,
                    ),
                    PasswordlessChallenge(
                        id="email-other-tenant",
                        user_id="user-b",
                        tenant_id="tenant-b",
                        token_hash=app_4_advanced_features._password_reset_token_hash(token),
                        status="pending",
                        created_at=now,
                        expires_at=now + timedelta(minutes=5),
                        attempts=0,
                    ),
                ]
            )
            session.commit()

        with test_sessions() as session:
            payload = {
                "session": session,
                "trusted_tenant_id": "tenant-a",
                "user_id": "user-a",
                "token": token,
            }
            valid = ALGORITHMS.evaluate_algorithm("Email Verification Token Algorithm", payload)
            wrong = ALGORITHMS.evaluate_algorithm(
                "Email Verification Token Algorithm",
                {**payload, "token": "000000"},
            )
            exhausted = ALGORITHMS.evaluate_algorithm(
                "Email Verification Token Algorithm",
                {**payload, "user_id": "user-exhausted"},
            )
            expired = ALGORITHMS.evaluate_algorithm(
                "Email Verification Token Algorithm",
                {**payload, "user_id": "user-expired"},
            )
            cross_tenant = ALGORITHMS.evaluate_algorithm(
                "Email Verification Token Algorithm",
                {**payload, "trusted_tenant_id": "tenant-b"},
            )
            context_result = ALGORITHMS.evaluate_algorithm(
                "Email Verification Token Algorithm",
                context=payload,
            )

        assert valid["status"] == "passed"
        assert valid["metadata"] == {
            "candidate_valid": True,
            "challenge_usable": True,
            "reason": "token_matches",
        }
        assert wrong["status"] == "failed"
        assert wrong["metadata"]["reason"] == "token_mismatch"
        assert exhausted["status"] == "failed"
        assert exhausted["metadata"]["reason"] == "attempt_limit_reached"
        assert expired["status"] == "failed"
        assert expired["metadata"]["reason"] == "challenge_expired"
        assert cross_tenant["status"] == "failed"
        assert cross_tenant["metadata"]["reason"] == "challenge_unavailable"
        assert token not in str(context_result)
        assert "user-a" not in str(context_result)
        assert "tenant-a" not in str(context_result)
        assert "context" not in context_result["metadata"]
        with test_sessions() as session:
            challenge = session.query(PasswordlessChallenge).filter_by(id="email-current").one()
            assert challenge.attempts == 0
            assert challenge.status == "pending"
    finally:
        engine.dispose()


def test_password_reset_token_registry_checks_latest_persisted_state_read_only(tmp_path, monkeypatch):
    from datetime import datetime, timedelta, timezone

    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    import app_4_advanced_features
    from models import Base, PasswordResetState, UserAccount

    monkeypatch.setenv("JWT_SECRET_KEY", "test-only-reset-pepper")
    engine = create_engine(f"sqlite:///{tmp_path / 'password-reset-token.db'}")
    Base.metadata.create_all(engine)
    test_sessions = sessionmaker(bind=engine, expire_on_commit=False)
    now = datetime.now(timezone.utc)
    tokens = {
        "user-a": "reset-token-current",
        "user-expired": "reset-token-expired",
        "user-exhausted": "reset-token-exhausted",
        "user-b": "reset-token-other-tenant",
    }
    try:
        with test_sessions() as session:
            session.add_all(
                [
                    UserAccount(
                        id=user_id,
                        tenant_id=tenant_id,
                        username=user_id,
                        status="active",
                    )
                    for user_id, tenant_id in (
                        ("user-a", "tenant-a"),
                        ("user-expired", "tenant-a"),
                        ("user-exhausted", "tenant-a"),
                        ("user-b", "tenant-b"),
                    )
                ]
            )
            session.add_all(
                [
                    PasswordResetState(
                        reset_id="reset-current",
                        user_id="user-a",
                        tenant_id="tenant-a",
                        token_hash=app_4_advanced_features._password_reset_token_hash(tokens["user-a"]),
                        status="PENDING",
                        requested_at=now,
                        expires_at=now + timedelta(minutes=10),
                        attempts=0,
                    ),
                    PasswordResetState(
                        reset_id="reset-expired",
                        user_id="user-expired",
                        tenant_id="tenant-a",
                        token_hash=app_4_advanced_features._password_reset_token_hash(tokens["user-expired"]),
                        status="PENDING",
                        requested_at=now - timedelta(minutes=30),
                        expires_at=now - timedelta(minutes=10),
                        attempts=0,
                    ),
                    PasswordResetState(
                        reset_id="reset-exhausted",
                        user_id="user-exhausted",
                        tenant_id="tenant-a",
                        token_hash=app_4_advanced_features._password_reset_token_hash(tokens["user-exhausted"]),
                        status="PENDING",
                        requested_at=now,
                        expires_at=now + timedelta(minutes=10),
                        attempts=5,
                    ),
                    PasswordResetState(
                        reset_id="reset-other-tenant",
                        user_id="user-b",
                        tenant_id="tenant-b",
                        token_hash=app_4_advanced_features._password_reset_token_hash(tokens["user-b"]),
                        status="PENDING",
                        requested_at=now,
                        expires_at=now + timedelta(minutes=10),
                        attempts=0,
                    ),
                ]
            )
            session.commit()

        with test_sessions() as session:
            payload = {
                "session": session,
                "trusted_tenant_id": "tenant-a",
                "user_id": "user-a",
                "token": tokens["user-a"],
            }
            valid = ALGORITHMS.evaluate_algorithm("Password Reset Token Algorithm", payload)
            wrong = ALGORITHMS.evaluate_algorithm(
                "Password Reset Token Algorithm",
                {**payload, "token": "wrong-reset-token"},
            )
            expired = ALGORITHMS.evaluate_algorithm(
                "Password Reset Token Algorithm",
                {**payload, "user_id": "user-expired", "token": tokens["user-expired"]},
            )
            exhausted = ALGORITHMS.evaluate_algorithm(
                "Password Reset Token Algorithm",
                {**payload, "user_id": "user-exhausted", "token": tokens["user-exhausted"]},
            )
            cross_tenant = ALGORITHMS.evaluate_algorithm(
                "Password Reset Token Algorithm",
                {**payload, "trusted_tenant_id": "tenant-b"},
            )
            context_result = ALGORITHMS.evaluate_algorithm(
                "Password Reset Token Algorithm",
                context=payload,
            )

        assert valid["status"] == "passed"
        assert valid["metadata"] == {
            "candidate_valid": True,
            "reset_usable": True,
            "reason": "token_matches",
        }
        assert wrong["status"] == "failed"
        assert wrong["metadata"]["reason"] == "token_mismatch"
        assert expired["status"] == "failed"
        assert expired["metadata"]["reason"] == "reset_expired"
        assert exhausted["status"] == "failed"
        assert exhausted["metadata"]["reason"] == "attempt_limit_reached"
        assert cross_tenant["status"] == "failed"
        assert cross_tenant["metadata"]["reason"] == "reset_unavailable"
        assert tokens["user-a"] not in str(context_result)
        assert "user-a" not in str(context_result)
        assert "tenant-a" not in str(context_result)
        assert "context" not in context_result["metadata"]
        with test_sessions() as session:
            unchanged = session.query(PasswordResetState).filter_by(
                reset_id="reset-current"
            ).one()
            assert unchanged.attempts == 0
            assert unchanged.status == "PENDING"
    finally:
        engine.dispose()


def test_daraja_circuit_breaker_registry_reports_runtime_state_without_context_echo():
    from shared.daraja.circuit_breaker import CircuitBreaker

    current_time = [10.0]
    breaker = CircuitBreaker(
        failure_threshold=1,
        recovery_timeout_seconds=30,
        clock=lambda: current_time[0],
    )
    closed = ALGORITHMS.evaluate_algorithm(
        "Daraja API Circuit Breaker Algorithm",
        context={"circuit_breaker": breaker, "tenant_id": "tenant-private"},
    )

    with pytest.raises(RuntimeError):
        breaker.call(lambda: (_ for _ in ()).throw(RuntimeError("upstream failure")))
    opened = ALGORITHMS.evaluate_algorithm(
        "Daraja API Circuit Breaker Algorithm",
        {"circuit_breaker": breaker},
    )
    current_time[0] += 30
    half_open = ALGORITHMS.evaluate_algorithm(
        "Daraja API Circuit Breaker Algorithm",
        {"circuit_breaker": breaker},
    )

    assert closed["status"] == "passed"
    assert closed["metadata"] == {
        "state": "closed",
        "can_attempt": True,
        "consecutive_failures": 0,
        "retry_after_seconds": 0,
    }
    assert opened["status"] == "failed"
    assert opened["metadata"]["state"] == "open"
    assert opened["metadata"]["can_attempt"] is False
    assert half_open["status"] == "passed"
    assert half_open["metadata"]["state"] == "half_open"
    assert half_open["metadata"]["can_attempt"] is True
    assert "tenant-private" not in str(closed)
    assert "context" not in closed["metadata"]


def test_brute_force_protection_reads_recent_tenant_scoped_account_failures(tmp_path):
    from datetime import datetime, timedelta, timezone

    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from models import Base, UserAccount

    engine = create_engine(f"sqlite:///{tmp_path / 'brute-force-protection.db'}")
    Base.metadata.create_all(engine)
    test_sessions = sessionmaker(bind=engine, expire_on_commit=False)
    now = datetime.now(timezone.utc)
    try:
        with test_sessions() as session:
            session.add_all(
                [
                    UserAccount(
                        id="user-at-threshold",
                        tenant_id="tenant-a",
                        username="threshold",
                        status="active",
                        attributes={
                            "failed_login_count": 5,
                            "failed_login_window_started_at": now.isoformat(),
                        },
                    ),
                    UserAccount(
                        id="user-below-threshold",
                        tenant_id="tenant-a",
                        username="below",
                        status="active",
                        attributes={
                            "failed_login_count": 4,
                            "failed_login_window_started_at": now.isoformat(),
                        },
                    ),
                    UserAccount(
                        id="user-stale",
                        tenant_id="tenant-a",
                        username="stale",
                        status="active",
                        attributes={
                            "failed_login_count": 10,
                            "failed_login_window_started_at": (now - timedelta(hours=1)).isoformat(),
                        },
                    ),
                ]
            )
            session.commit()

        with test_sessions() as session:
            payload = {
                "session": session,
                "trusted_tenant_id": "tenant-a",
                "user_id": "user-at-threshold",
            }
            detected = ALGORITHMS.evaluate_algorithm("Brute-Force Protection Algorithm", payload)
            below = ALGORITHMS.evaluate_algorithm(
                "Brute-Force Protection Algorithm",
                {**payload, "user_id": "user-below-threshold"},
            )
            stale = ALGORITHMS.evaluate_algorithm(
                "Brute-Force Protection Algorithm",
                {**payload, "user_id": "user-stale"},
            )
            cross_tenant = ALGORITHMS.evaluate_algorithm(
                "Brute-Force Protection Algorithm",
                {**payload, "trusted_tenant_id": "tenant-b"},
            )
            context_result = ALGORITHMS.evaluate_algorithm(
                "Brute-Force Protection Algorithm",
                context=payload,
            )

        assert detected["status"] == "failed"
        assert detected["metadata"] == {
            "brute_force_detected": True,
            "account_locked": False,
            "failed_attempts": 5,
            "threshold": 5,
            "reason": "failure_threshold_reached",
        }
        assert below["status"] == "passed"
        assert below["metadata"]["brute_force_detected"] is False
        assert stale["status"] == "passed"
        assert stale["metadata"]["failed_attempts"] == 0
        assert cross_tenant["status"] == "failed"
        assert cross_tenant["metadata"]["reason"] == "account_unavailable"
        assert "user-at-threshold" not in str(context_result)
        assert "tenant-a" not in str(context_result)
        with test_sessions() as session:
            unchanged = session.query(UserAccount).filter_by(id="user-at-threshold").one()
            assert unchanged.attributes["failed_login_count"] == 5
    finally:
        engine.dispose()


def test_refresh_token_reuse_detection_uses_signed_tenant_scoped_state(monkeypatch):
    from datetime import datetime, timezone

    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    import auth_rbac

    engine = create_engine("sqlite:///:memory:")
    auth_rbac._RevocationBase.metadata.create_all(engine)
    test_sessions = sessionmaker(bind=engine, expire_on_commit=False)
    monkeypatch.setattr(auth_rbac, "_RevocationSession", test_sessions)
    monkeypatch.setattr(auth_rbac, "_revocation_engine", engine)
    monkeypatch.setattr(auth_rbac, "_revocation_store_checked", True)
    monkeypatch.setattr(auth_rbac, "_ensure_revocation_store_ready", lambda: None)
    monkeypatch.setattr(auth_rbac, "_account_authorization_version", lambda *_: 0)
    load_module = ALGORITHMS._load_module
    monkeypatch.setattr(
        ALGORITHMS,
        "_load_module",
        lambda name: auth_rbac if name == "auth_rbac" else load_module(name),
    )

    token = auth_rbac.AuthRBAC.generate_refresh_token(
        user_id="user-a",
        username="user-a",
        tenant_id="tenant-a",
        roles=["read-only"],
        session_id="session-a",
    )
    try:
        with test_sessions() as session:
            payload = {
                "session": session,
                "trusted_tenant_id": "tenant-a",
                "refresh_token": token,
            }
            active = ALGORITHMS.evaluate_algorithm(
                "Refresh Token Reuse Detection Algorithm", payload
            )
            context_result = ALGORITHMS.evaluate_algorithm(
                "Refresh Token Reuse Detection Algorithm",
                context=payload,
            )
            record = session.query(auth_rbac.RefreshTokenRecord).one()
            assert record.used_at is None
            record.used_at = datetime.now(timezone.utc)
            session.commit()

            reused = ALGORITHMS.evaluate_algorithm(
                "Refresh Token Reuse Detection Algorithm", payload
            )
            reused_at = record.used_at
            cross_tenant = ALGORITHMS.evaluate_algorithm(
                "Refresh Token Reuse Detection Algorithm",
                {**payload, "trusted_tenant_id": "tenant-b"},
            )
            tampered = ALGORITHMS.evaluate_algorithm(
                "Refresh Token Reuse Detection Algorithm",
                {**payload, "refresh_token": token + "tampered"},
            )
            assert record.used_at is not None
    finally:
        engine.dispose()

    assert active["status"] == "passed"
    assert active["metadata"] == {
        "reuse_detected": False,
        "reason": "token_not_reused",
    }
    assert reused["status"] == "failed"
    assert reused["metadata"] == {
        "reuse_detected": True,
        "reason": "token_reuse_detected",
    }
    assert cross_tenant["status"] == "failed"
    assert cross_tenant["metadata"]["reuse_detected"] is False
    assert cross_tenant["metadata"]["reason"] == "token_scope_mismatch"
    assert tampered["status"] == "failed"
    assert tampered["metadata"]["reason"] == "invalid_refresh_token"
    assert token not in str(active)
    assert token not in str(context_result)
    assert token not in str(reused)
    assert "context" not in context_result["metadata"]
    assert reused_at is not None


def test_request_canonicalization_is_stable_across_object_key_order():
    first = ALGORITHMS.evaluate_algorithm(
        "Request Canonicalization Algorithm",
        {"request": {"amount": 25, "reference": "INV-1"}},
    )
    reordered = ALGORITHMS.evaluate_algorithm(
        "Request Canonicalization Algorithm",
        {"request": {"reference": "INV-1", "amount": 25}},
    )

    assert first["status"] == "passed"
    assert first["metadata"]["request_hash"] == reordered["metadata"]["request_hash"]
    assert first["metadata"]["hash_algorithm"] == "sha256"
    assert "INV-1" not in str(first)


def test_request_canonicalization_rejects_non_json_values():
    result = ALGORITHMS.evaluate_algorithm(
        "Request Canonicalization Algorithm",
        {"request": {"amount": float("nan")}},
    )

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "invalid_canonical_request"


def test_access_token_validation_uses_authoritative_authentication_service(monkeypatch):
    class Principal:
        tenant_id = "tenant-a"
        permissions = ["read:transactions", "read:analytics"]

    class AuthService:
        @staticmethod
        def verify_token(token):
            return Principal() if token == "valid.jwt.token" else None

    def load_module(name):
        if name == "auth_rbac":
            return SimpleNamespace(AuthRBAC=AuthService)
        if name == "tenant_context":
            return SimpleNamespace(is_valid_tenant_id=lambda value: value == "tenant-a")
        return None

    monkeypatch.setattr(ALGORITHMS, "_load_module", load_module)

    valid = ALGORITHMS.evaluate_algorithm(
        "Access Token Validation Algorithm",
        {"access_token": "valid.jwt.token"},
    )
    invalid = ALGORITHMS.evaluate_algorithm(
        "Access Token Validation Algorithm",
        {"access_token": "invalid.jwt.token"},
    )

    assert valid["status"] == "passed"
    assert valid["metadata"] == {
        "authenticated": True,
        "tenant_id": "tenant-a",
        "scope_count": 2,
    }
    assert invalid["status"] == "failed"
    assert invalid["metadata"]["authenticated"] is False
    assert "valid.jwt.token" not in str(valid)


def test_attribute_based_access_control_checks_tenant_and_resource(monkeypatch):
    class Principal:
        tenant_id = "tenant-a"

    class AuthService:
        @staticmethod
        def verify_token(token):
            return Principal() if token == "valid.jwt.token" else None

        @staticmethod
        def check_tenant_access(principal, tenant_id):
            return principal.tenant_id == tenant_id

        @staticmethod
        def check_resource_permission(principal, permission, resource_id):
            return (
                permission == "read:transactions"
                and resource_id == "resource-a"
            )

    def load_module(name):
        if name == "auth_rbac":
            return SimpleNamespace(AuthRBAC=AuthService)
        if name == "tenant_context":
            return SimpleNamespace(
                is_valid_tenant_id=lambda value: value in {"tenant-a", "tenant-b"}
            )
        return None

    monkeypatch.setattr(ALGORITHMS, "_load_module", load_module)
    payload = {
        "access_token": "valid.jwt.token",
        "trusted_tenant_id": "tenant-a",
        "resource_id": "resource-a",
        "permission": "read:transactions",
    }

    allowed = ALGORITHMS.evaluate_algorithm(
        "Attribute-Based Access Control Algorithm", payload
    )
    denied = ALGORITHMS.evaluate_algorithm(
        "Attribute-Based Access Control Algorithm",
        {**payload, "resource_id": "resource-b"},
    )
    cross_tenant = ALGORITHMS.evaluate_algorithm(
        "Attribute-Based Access Control Algorithm",
        {**payload, "trusted_tenant_id": "tenant-b"},
    )
    invalid_token = ALGORITHMS.evaluate_algorithm(
        "Attribute-Based Access Control Algorithm",
        {**payload, "access_token": "invalid.jwt.token"},
    )

    assert allowed["status"] == "passed"
    assert allowed["metadata"] == {"authorized": True}
    assert denied["status"] == "failed"
    assert denied["metadata"] == {
        "authorized": False,
        "reason": "access_denied",
    }
    assert cross_tenant["status"] == "failed"
    assert cross_tenant["metadata"]["reason"] == "access_denied"
    assert invalid_token["metadata"]["reason"] == "credential_rejected"
    assert "valid.jwt.token" not in str(allowed)
    assert "resource-a" not in str(allowed)


def test_organization_to_tenant_mapping_requires_matching_database_scope():
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from models import Base, Organization

    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    session.add(
        Organization(
            id="org-a",
            tenant_id="tenant-a",
            name="Acme",
            slug="acme",
            status="active",
        )
    )
    session.commit()
    try:
        mapped = ALGORITHMS.evaluate_algorithm(
            "Organization-to-Tenant Mapping Verification Algorithm",
            {"session": session, "organization_id": "org-a", "trusted_tenant_id": "tenant-a"},
        )
        cross_tenant = ALGORITHMS.evaluate_algorithm(
            "Organization-to-Tenant Mapping Verification Algorithm",
            {"session": session, "organization_id": "org-a", "trusted_tenant_id": "tenant-b"},
        )
    finally:
        session.close()
        engine.dispose()

    assert mapped["status"] == "passed"
    assert mapped["metadata"] == {"mapping_verified": True}
    assert cross_tenant["status"] == "failed"
    assert cross_tenant["metadata"]["reason"] == "organization_tenant_mismatch"
    assert "org-a" not in str(mapped)


def test_project_environment_access_requires_active_tenant_consistent_records():
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from models import Base, Organization, Project, ProjectEnvironment

    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    session.add_all(
        [
            Organization(
                id="org-a",
                tenant_id="tenant-a",
                name="Acme",
                slug="acme",
                status="active",
            ),
            Organization(
                id="org-b",
                tenant_id="tenant-b",
                name="Other",
                slug="other",
                status="active",
            ),
            Project(
                id="project-a",
                tenant_id="tenant-a",
                organization_id="org-a",
                name="Payments",
                slug="payments",
                status="active",
                created_by="user-a",
                owner_user_id="user-a",
            ),
            Project(
                id="project-b",
                tenant_id="tenant-b",
                organization_id="org-b",
                name="Other",
                slug="other",
                status="active",
                created_by="user-b",
                owner_user_id="user-b",
            ),
            ProjectEnvironment(
                id="env-a",
                tenant_id="tenant-a",
                organization_id="org-a",
                project_id="project-a",
                name="Development",
                environment_type="development",
                status="active",
                created_by="user-a",
            ),
            ProjectEnvironment(
                id="env-b",
                tenant_id="tenant-b",
                organization_id="org-b",
                project_id="project-b",
                name="Development",
                environment_type="development",
                status="active",
                created_by="user-b",
            ),
        ]
    )
    session.commit()
    try:
        allowed = ALGORITHMS.evaluate_algorithm(
            "Project and Environment Access Validation Algorithm",
            {
                "session": session,
                "trusted_tenant_id": "tenant-a",
                "project_id": "project-a",
                "environment_id": "env-a",
            },
        )
        cross_tenant_project = ALGORITHMS.evaluate_algorithm(
            "Project and Environment Access Validation Algorithm",
            {
                "session": session,
                "trusted_tenant_id": "tenant-a",
                "project_id": "project-b",
            },
        )
        mismatched_environment = ALGORITHMS.evaluate_algorithm(
            "Project and Environment Access Validation Algorithm",
            {
                "session": session,
                "trusted_tenant_id": "tenant-a",
                "project_id": "project-a",
                "environment_id": "env-b",
            },
        )
    finally:
        session.close()
        engine.dispose()

    assert allowed["status"] == "passed"
    assert allowed["metadata"] == {"authorized": True}
    assert cross_tenant_project["status"] == "failed"
    assert mismatched_environment["status"] == "failed"
    assert "project-a" not in str(allowed)
    assert "env-a" not in str(allowed)


def test_api_quota_enforcement_uses_tenant_scoped_usage_and_limits():
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from models import Base, Organization, TenantLimit, TenantUsage

    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    session.add_all(
        [
            Organization(
                id="org-a",
                tenant_id="tenant-a",
                name="Acme",
                slug="acme",
                status="active",
            ),
            Organization(
                id="org-b",
                tenant_id="tenant-b",
                name="Other",
                slug="other",
                status="active",
            ),
            TenantLimit(
                id="limit-a",
                tenant_id="tenant-a",
                organization_id="org-a",
                metric_name="api_requests",
                limit_value=10,
                period="monthly",
            ),
            TenantUsage(
                id="usage-a",
                tenant_id="tenant-a",
                organization_id="org-a",
                metric_name="api_requests",
                current_usage=7,
                period="monthly",
            ),
        ]
    )
    session.commit()
    try:
        allowed = ALGORITHMS.evaluate_algorithm(
            "API Quota Enforcement Algorithm",
            {
                "session": session,
                "trusted_tenant_id": "tenant-a",
                "organization_id": "org-a",
                "metric_name": "api_requests",
                "requested_value": 3,
                "period": "monthly",
            },
        )
        exceeded = ALGORITHMS.evaluate_algorithm(
            "API Quota Enforcement Algorithm",
            {
                "session": session,
                "trusted_tenant_id": "tenant-a",
                "organization_id": "org-a",
                "metric_name": "api_requests",
                "requested_value": 4,
                "period": "monthly",
            },
        )
        cross_tenant = ALGORITHMS.evaluate_algorithm(
            "API Quota Enforcement Algorithm",
            {
                "session": session,
                "trusted_tenant_id": "tenant-b",
                "organization_id": "org-a",
                "metric_name": "api_requests",
                "requested_value": 1,
                "period": "monthly",
            },
        )
    finally:
        session.close()
        engine.dispose()

    assert allowed["status"] == "passed"
    assert allowed["metadata"]["allowed"] is True
    assert exceeded["status"] == "failed"
    assert exceeded["metadata"]["allowed"] is False
    assert cross_tenant["status"] == "failed"
    assert cross_tenant["metadata"]["reason"] == "organization_tenant_mismatch"


def test_device_session_risk_assessment_uses_tenant_policy_without_echoing_signals():
    risk = ALGORITHMS.evaluate_algorithm(
        "Device and Session Risk Assessment Algorithm",
        {
            "trusted_tenant_id": "tenant-a",
            "signals": {"credential_compromise": True},
        },
    )
    invalid_signal = ALGORITHMS.evaluate_algorithm(
        "Device and Session Risk Assessment Algorithm",
        {
            "trusted_tenant_id": "tenant-a",
            "signals": {"arbitrary_policy_override": True},
        },
    )

    assert risk["status"] == "passed"
    assert risk["metadata"]["decision"] == "block"
    assert risk["metadata"]["risk_level"] == "high"
    assert risk["metadata"]["requires_reauth"] is False
    assert "tenant-a" not in str(risk)
    assert "credential_compromise" not in str(risk)
    assert invalid_signal["status"] == "failed"
    assert invalid_signal["metadata"]["reason"] == "invalid_risk_signals"


def test_session_revocation_requires_authenticated_owner_or_user_manager(monkeypatch):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from models import Base, UserSession

    principals = {
        "owner-token": SimpleNamespace(
            user_id="user-a",
            tenant_id="tenant-a",
            permissions=[],
        ),
        "other-user-token": SimpleNamespace(
            user_id="user-other",
            tenant_id="tenant-a",
            permissions=[],
        ),
        "manager-token": SimpleNamespace(
            user_id="user-manager",
            tenant_id="tenant-a",
            permissions=["manage:users"],
        ),
    }

    class AuthRBAC:
        @staticmethod
        def verify_token(token):
            return principals.get(token)

    load_module = ALGORITHMS._load_module
    monkeypatch.setattr(
        ALGORITHMS,
        "_load_module",
        lambda name: SimpleNamespace(AuthRBAC=AuthRBAC)
        if name == "auth_rbac"
        else load_module(name),
    )

    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine, expire_on_commit=False)()
    session.add_all(
        [
            UserSession(
                id="session-tenant-a",
                tenant_id="tenant-a",
                user_id="user-a",
                active=True,
                state="ACTIVE",
            ),
            UserSession(
                id="session-tenant-a-other",
                tenant_id="tenant-a",
                user_id="user-other",
                active=True,
                state="ACTIVE",
            ),
            UserSession(
                id="session-tenant-a-managed",
                tenant_id="tenant-a",
                user_id="user-other",
                active=True,
                state="ACTIVE",
            ),
            UserSession(
                id="session-tenant-b",
                tenant_id="tenant-b",
                user_id="user-b",
                active=True,
                state="ACTIVE",
            ),
        ]
    )
    session.commit()
    try:
        revoked = ALGORITHMS.evaluate_algorithm(
            "Session Revocation Algorithm",
            {
                "session": session,
                "session_id": "session-tenant-a",
                "reason": "user_logout",
                "access_token": "owner-token",
            },
        )
        unauthorized = ALGORITHMS.evaluate_algorithm(
            "Session Revocation Algorithm",
            {
                "session": session,
                "session_id": "session-tenant-a-other",
                "reason": "administrative_action",
                "access_token": "owner-token",
            },
        )
        managed = ALGORITHMS.evaluate_algorithm(
            "Session Revocation Algorithm",
            {
                "session": session,
                "session_id": "session-tenant-a-managed",
                "reason": "administrative_action",
                "access_token": "manager-token",
            },
        )
        cross_tenant = ALGORITHMS.evaluate_algorithm(
            "Session Revocation Algorithm",
            {
                "session": session,
                "session_id": "session-tenant-b",
                "reason": "administrative_action",
                "access_token": "manager-token",
            },
        )
        unauthenticated = ALGORITHMS.evaluate_algorithm(
            "Session Revocation Algorithm",
            {
                "session": session,
                "session_id": "session-tenant-a-other",
                "reason": "administrative_action",
                "access_token": "invalid-token",
            },
        )
        session.expire_all()
        owner_session = session.query(UserSession).filter_by(
            id="session-tenant-a"
        ).one()
        unauthorized_session = session.query(UserSession).filter_by(
            id="session-tenant-a-other"
        ).one()
        managed_session = session.query(UserSession).filter_by(
            id="session-tenant-a-managed"
        ).one()
        tenant_b_session = session.query(UserSession).filter_by(
            id="session-tenant-b"
        ).one()
    finally:
        session.close()
        engine.dispose()

    assert revoked["status"] == "passed"
    assert revoked["metadata"] == {"revoked": True}
    assert unauthorized["status"] == "failed"
    assert unauthorized["metadata"]["revoked"] is False
    assert managed["status"] == "passed"
    assert managed["metadata"] == {"revoked": True}
    assert cross_tenant["status"] == "failed"
    assert cross_tenant["metadata"] == {
        "revoked": False,
        "reason": "session_not_found",
    }
    assert unauthenticated["status"] == "failed"
    assert unauthenticated["metadata"]["revoked"] is False
    assert owner_session.active is False
    assert owner_session.state == "REVOKED"
    assert owner_session.revoked_at is not None
    assert unauthorized_session.active is True
    assert unauthorized_session.state == "ACTIVE"
    assert managed_session.active is False
    assert managed_session.state == "REVOKED"
    assert tenant_b_session.active is True
    assert "session-tenant-a" not in str(revoked)
    assert "user-a" not in str(revoked)


def test_password_policy_validation_delegates_without_exposing_password(monkeypatch):
    class PasswordPolicy:
        @staticmethod
        def _password_policy_error(password):
            return None if password == "A secure passphrase 2026" else "rejected"

    load_module = ALGORITHMS._load_module
    monkeypatch.setattr(
        ALGORITHMS,
        "_load_module",
        lambda name: PasswordPolicy
        if name == "app_4_advanced_features"
        else load_module(name),
    )
    accepted_password = "A secure passphrase 2026"

    accepted = ALGORITHMS.evaluate_algorithm(
        "Password Policy Validation Algorithm", {"password": accepted_password}
    )
    rejected = ALGORITHMS.evaluate_algorithm(
        "Password Policy Validation Algorithm", {"password": "short"}
    )

    assert accepted["status"] == "passed"
    assert accepted["metadata"] == {"policy_valid": True}
    assert rejected["status"] == "failed"
    assert rejected["metadata"] == {
        "policy_valid": False,
        "reason": "password_policy_rejected",
    }
    assert accepted_password not in str(accepted)
    assert "short" not in str(rejected)


def test_password_hashing_registry_uses_argon2id_without_echoing_plaintext():
    password = "Correct Horse Battery 2026!"
    hashed = ALGORITHMS.evaluate_algorithm(
        "Password Hashing and Verification Algorithm",
        {"operation": "hash", "password": password},
    )

    assert hashed["status"] == "passed"
    password_hash = hashed["metadata"]["password_hash"]
    assert password_hash.startswith("$argon2id$")
    assert password not in str(hashed)
    from app_4_advanced_features import _argon2_verify_password
    assert _argon2_verify_password(password_hash, password)

    verified = ALGORITHMS.evaluate_algorithm(
        "Password Hashing and Verification Algorithm",
        {
            "operation": "verify",
            "password": password,
            "password_hash": password_hash,
        },
    )
    rejected = ALGORITHMS.evaluate_algorithm(
        "Password Hashing and Verification Algorithm",
        {
            "operation": "verify",
            "password": "Incorrect password",
            "password_hash": password_hash,
        },
    )

    assert verified["status"] == "passed"
    assert verified["metadata"] == {"verified": True, "hash_algorithm": "argon2id"}
    assert rejected["status"] == "failed"
    assert rejected["metadata"] == {"verified": False, "hash_algorithm": "argon2id"}
    assert password not in str(verified)
    assert password not in str(rejected)


@pytest.mark.parametrize(
    "payload",
    [
        {"operation": "hash", "password": ""},
        {"operation": "verify", "password": "nonempty"},
        {"operation": "unknown", "password": "nonempty"},
    ],
)
def test_password_hashing_registry_rejects_invalid_operation_inputs(payload):
    result = ALGORITHMS.evaluate_algorithm(
        "Password Hashing and Verification Algorithm",
        payload,
    )

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "invalid_password_hash_request"


def test_password_hashing_registry_rejects_non_argon2id_encoded_hash():
    result = ALGORITHMS.evaluate_algorithm(
        "Password Hashing and Verification Algorithm",
        {
            "operation": "verify",
            "password": "Correct Horse Battery 2026!",
            "password_hash": "not-an-argon2id-hash",
        },
    )

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "invalid_password_hash_request"


def test_settlement_calculation_uses_internal_service_without_claiming_transfer(tmp_path):
    from datetime import datetime, timezone

    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from models import Base

    engine = create_engine(f"sqlite:///{tmp_path / 'algorithm-settlement.db'}")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine, expire_on_commit=False)()
    try:
        result = ALGORITHMS.evaluate_algorithm(
            "Settlement Calculation Algorithm",
            {
                "session": session,
                "trusted_tenant_id": "tenant-a",
                "settlement_key": "2026-10-kes",
                "currency": "KES",
                "period_start": datetime(2026, 10, 1, tzinfo=timezone.utc),
                "period_end": datetime(2026, 10, 31, tzinfo=timezone.utc),
                "lines": [
                    {
                        "transaction_id": "tx-1",
                        "amount": "100.00",
                        "fee": "2.50",
                        "currency": "KES",
                    },
                    {
                        "transaction_id": "tx-2",
                        "amount": "50.00",
                        "fee": "1.00",
                        "currency": "KES",
                    },
                ],
            },
        )
        assert result["status"] == "passed"
        session.flush()
        from models import Settlement

        assert session.query(Settlement).filter_by(
            tenant_id="tenant-a", settlement_key="2026-10-kes"
        ).count() == 1
    finally:
        session.close()
        engine.dispose()

    assert result["metadata"] == {
        "calculated": True,
        "transaction_count": 2,
        "currency": "KES",
        "gross_amount": "150.00",
        "fee_amount": "3.50",
        "net_amount": "146.50",
        "fund_movement_executed": False,
        "provider_settlement_verified": False,
    }


def test_settlement_batch_generation_persists_internal_batch_without_fund_movement(tmp_path):
    from datetime import datetime, timezone

    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from models import Base, Settlement, SettlementLine

    engine = create_engine(f"sqlite:///{tmp_path / 'algorithm-settlement-batch.db'}")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine, expire_on_commit=False)()
    try:
        payload = {
            "session": session,
            "trusted_tenant_id": "tenant-a",
            "settlement_key": "batch-2026-10-kes",
            "currency": "KES",
            "period_start": datetime(2026, 10, 1, tzinfo=timezone.utc),
            "period_end": datetime(2026, 10, 31, tzinfo=timezone.utc),
            "lines": [
                {
                    "transaction_id": "tx-batch-1",
                    "amount": "125.00",
                    "fee": "2.50",
                    "currency": "KES",
                },
            ],
        }
        result = ALGORITHMS.evaluate_algorithm(
            "Settlement Batch Generation Algorithm", payload
        )
        session.flush()
        batch = session.query(Settlement).filter_by(
            tenant_id="tenant-a",
            settlement_key="batch-2026-10-kes",
            currency="KES",
        ).one()
        line_count = session.query(SettlementLine).filter_by(
            tenant_id="tenant-a",
            settlement_id=batch.id,
        ).count()

        invalid_batch = ALGORITHMS.evaluate_algorithm(
            "Settlement Batch Generation Algorithm",
            {
                **payload,
                "settlement_key": "invalid-batch",
                "lines": [payload["lines"][0], payload["lines"][0]],
            },
        )

        assert result["status"] == "passed"
        assert result["metadata"] == {
            "batch_generated": True,
            "transaction_count": 1,
            "currency": "KES",
            "gross_amount": "125.00",
            "fee_amount": "2.50",
            "net_amount": "122.50",
            "fund_movement_executed": False,
            "provider_settlement_verified": False,
        }
        assert batch.status == "calculated"
        assert line_count == 1
        assert invalid_batch["status"] == "failed"
        assert invalid_batch["metadata"]["batch_generated"] is False
        assert session.query(Settlement).filter_by(
            tenant_id="tenant-a", settlement_key="invalid-batch"
        ).count() == 0
    finally:
        session.close()
        engine.dispose()


def test_api_usage_metering_records_usage_within_trusted_tenant(tmp_path):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from models import Base
    from tenant_organization_service import TenantOrganizationService

    engine = create_engine(f"sqlite:///{tmp_path / 'algorithm-usage.db'}")
    Base.metadata.create_all(engine)
    service = TenantOrganizationService(
        session_factory=sessionmaker(bind=engine, expire_on_commit=False)
    )
    organization = service.create_organization("Northwind", tenant_id="tenant-a")
    try:
        result = ALGORITHMS.evaluate_algorithm(
            "API Usage Metering Algorithm",
            {
                "service": service,
                "trusted_tenant_id": "tenant-a",
                "organization_id": organization["id"],
                "metric_name": "api_requests",
                "delta": 2,
                "period": "monthly",
            },
        )

        assert result["status"] == "passed"
        assert result["metadata"] == {"recorded": True, "current_usage": 2.0}
    finally:
        engine.dispose()


def test_api_usage_metering_rejects_organization_from_another_tenant(tmp_path):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from models import Base
    from tenant_organization_service import TenantOrganizationService

    engine = create_engine(f"sqlite:///{tmp_path / 'algorithm-usage-scope.db'}")
    Base.metadata.create_all(engine)
    service = TenantOrganizationService(
        session_factory=sessionmaker(bind=engine, expire_on_commit=False)
    )
    organization = service.create_organization("Northwind", tenant_id="tenant-b")
    try:
        result = ALGORITHMS.evaluate_algorithm(
            "API Usage Metering Algorithm",
            {
                "service": service,
                "trusted_tenant_id": "tenant-a",
                "organization_id": organization["id"],
                "metric_name": "api_requests",
                "delta": 1,
            },
        )

        assert result["status"] == "failed"
        assert result["metadata"] == {
            "recorded": False,
            "reason": "organization_tenant_mismatch",
        }
    finally:
        engine.dispose()


@pytest.mark.parametrize("delta", [0, -1, "NaN", "Infinity", "1e10000", True, None])
def test_api_usage_metering_rejects_invalid_delta_without_service(delta):
    result = ALGORITHMS.evaluate_algorithm(
        "API Usage Metering Algorithm",
        {
            "trusted_tenant_id": "tenant-a",
            "organization_id": "org-1",
            "metric_name": "api_requests",
            "delta": delta,
        },
    )

    assert result["status"] == "failed"
    assert result["metadata"] == {
        "recorded": False,
        "reason": "invalid_usage_metering_input",
    }


def test_ledger_posting_idempotency_uses_canonical_posting_contract(tmp_path):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from models import Base, Ledger, LedgerAccount, LedgerTransaction

    engine = create_engine(f"sqlite:///{tmp_path / 'algorithm-ledger-idempotency.db'}")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine, expire_on_commit=False)()
    try:
        ledger = Ledger(tenant_id="tenant-a", slug="main", name="Main Ledger")
        session.add(ledger)
        session.flush()
        session.add_all(
            [
                LedgerAccount(
                    tenant_id="tenant-a",
                    ledger_id=ledger.id,
                    code="cash",
                    name="Cash",
                    currency="KES",
                    normal_balance="debit",
                ),
                LedgerAccount(
                    tenant_id="tenant-a",
                    ledger_id=ledger.id,
                    code="revenue",
                    name="Revenue",
                    currency="KES",
                    normal_balance="credit",
                ),
            ]
        )
        session.commit()
        payload = {
            "session": session,
            "trusted_tenant_id": "tenant-a",
            "ledger_id": ledger.id,
            "external_id": "algorithm-post-1",
            "entries": [
                {
                    "account_code": "cash",
                    "direction": "debit",
                    "amount_minor": 1250,
                    "currency": "KES",
                },
                {
                    "account_code": "revenue",
                    "direction": "credit",
                    "amount_minor": 1250,
                    "currency": "KES",
                },
            ],
        }

        first = ALGORITHMS.evaluate_algorithm(
            "Ledger Posting Idempotency Algorithm", payload
        )
        replay = ALGORITHMS.evaluate_algorithm(
            "Ledger Posting Idempotency Algorithm", payload
        )

        assert first["status"] == "passed"
        assert replay["status"] == "passed"
        assert session.query(LedgerTransaction).filter_by(
            tenant_id="tenant-a",
            ledger_id=ledger.id,
            external_id="algorithm-post-1",
        ).count() == 1

        conflicting_payload = {
            **payload,
            "entries": [
                {
                    "account_code": "cash",
                    "direction": "debit",
                    "amount_minor": 1300,
                    "currency": "KES",
                },
                {
                    "account_code": "revenue",
                    "direction": "credit",
                    "amount_minor": 1300,
                    "currency": "KES",
                },
            ],
        }
        conflict = ALGORITHMS.evaluate_algorithm(
            "Ledger Posting Idempotency Algorithm", conflicting_payload
        )
        assert conflict["status"] == "failed"
        assert conflict["metadata"]["reason"] == "idempotency_conflict"
        assert session.query(LedgerTransaction).filter_by(
            tenant_id="tenant-a",
            ledger_id=ledger.id,
            external_id="algorithm-post-1",
        ).count() == 1
    finally:
        session.close()
        engine.dispose()


def test_daraja_retry_backoff_registry_uses_bounded_retry_schedule():
    result = ALGORITHMS.evaluate_algorithm(
        "Daraja Retry and Backoff Algorithm",
        {
            "attempt": 2,
            "base": 1.5,
            "max_backoff": 5,
            "jitter": "none",
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"] == {
        "retry": True,
        "attempt": 2,
        "jitter": "none",
        "delay_seconds": 5.0,
    }


def test_daraja_retry_backoff_registry_requires_explicit_full_jitter_sample():
    result = ALGORITHMS.evaluate_algorithm(
        "Daraja Retry and Backoff Algorithm",
        {
            "attempt": 1,
            "base": 10,
            "max_backoff": 30,
            "jitter": "full",
            "random_fraction": 0.25,
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"]["delay_seconds"] == 5.0


def test_append_only_ledger_enforcement_does_not_pass_without_database_guards(tmp_path):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from models import Base

    engine = create_engine(f"sqlite:///{tmp_path / 'ledger-append-only-guards.db'}")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    try:
        result = ALGORITHMS.evaluate_algorithm(
            "Append-Only Ledger Enforcement Algorithm",
            {"session": session},
        )

        assert result["status"] == "needs_review"
        assert result["metadata"] == {
            "enforced": False,
            "database": "sqlite",
            "reason": "database_trigger_enforcement_unavailable",
        }
    finally:
        session.close()
        engine.dispose()


def test_append_only_ledger_enforcement_passes_only_when_all_database_guards_exist(monkeypatch):
    class LedgerGuards:
        @staticmethod
        def verify_ledger_append_only_guards(session):
            return {
                "enforced": True,
                "dialect": "postgresql",
                "missing_guards": [],
            }

    load_module = ALGORITHMS._load_module
    monkeypatch.setattr(
        ALGORITHMS,
        "_load_module",
        lambda name: LedgerGuards if name == "double_entry_ledger" else load_module(name),
    )
    result = ALGORITHMS.evaluate_algorithm(
        "Append-Only Ledger Enforcement Algorithm",
        {"session": SimpleNamespace(execute=lambda *_: None, get_bind=lambda: None)},
    )

    assert result["status"] == "passed"
    assert result["metadata"] == {
        "enforced": True,
        "database": "postgresql",
        "missing_guards": [],
    }


def test_privilege_escalation_prevention_delegates_only_actor_permissions(monkeypatch):
    class AuthService:
        @staticmethod
        def verify_token(token):
            return (
                SimpleNamespace(
                    user_id="actor-1",
                    tenant_id="tenant-a",
                    principal_type="user",
                )
                if token == "valid-token"
                else None
            )

        @staticmethod
        def check_permission(principal, permission):
            return permission in {"manage:users", "read:transactions"}

    load_module = ALGORITHMS._load_module
    monkeypatch.setattr(
        ALGORITHMS,
        "_load_module",
        lambda name: SimpleNamespace(AuthRBAC=AuthService)
        if name == "auth_rbac"
        else SimpleNamespace(is_valid_tenant_id=lambda tenant_id: tenant_id == "tenant-a")
        if name == "tenant_context"
        else load_module(name),
    )
    delegated = ALGORITHMS.evaluate_algorithm(
        "Privilege Escalation Prevention Algorithm",
        {
            "access_token": "valid-token",
            "requested_permissions": ["read:transactions"],
        },
    )
    escalation = ALGORITHMS.evaluate_algorithm(
        "Privilege Escalation Prevention Algorithm",
        {
            "access_token": "valid-token",
            "requested_permissions": ["manage:all_tenants"],
        },
    )

    assert delegated["status"] == "passed"
    assert delegated["metadata"] == {
        "delegation_allowed": True,
        "requested_permission_count": 1,
        "denied_permission_count": 0,
    }
    assert escalation["status"] == "failed"
    assert escalation["metadata"] == {
        "delegation_allowed": False,
        "requested_permission_count": 1,
        "denied_permission_count": 1,
    }
    assert "valid-token" not in str(delegated)
    assert "manage:all_tenants" not in str(escalation)


def test_privilege_escalation_prevention_rejects_unverified_or_unbounded_requests():
    for payload in (
        {"requested_permissions": ["read:transactions"]},
        {"access_token": "unverified", "requested_permissions": ["read:transactions"]},
        {"access_token": "valid", "requested_permissions": ["*"]},
        {"access_token": "valid", "requested_permissions": ["x" * 129]},
    ):
        result = ALGORITHMS.evaluate_algorithm(
            "Privilege Escalation Prevention Algorithm",
            payload,
        )
        assert result["status"] == "failed"
        assert result["metadata"]["delegation_allowed"] is False


def test_otp_expiration_registry_detects_expired_and_active_deadlines():
    from datetime import datetime, timedelta, timezone

    now = datetime.now(timezone.utc)
    expired = ALGORITHMS.evaluate_algorithm(
        "OTP Expiration Algorithm",
        {"expires_at": now - timedelta(seconds=1)},
    )
    active = ALGORITHMS.evaluate_algorithm(
        "OTP Expiration Algorithm",
        {"expires_at": now + timedelta(minutes=5)},
    )

    assert expired["status"] == "failed"
    assert expired["metadata"] == {"expired": True}
    assert active["status"] == "passed"
    assert active["metadata"] == {"expired": False}


def test_financial_report_consistency_compares_scoped_balances_with_ledger(tmp_path):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from double_entry_ledger import LedgerEntryInput, post_transaction
    from models import Base, Ledger, LedgerAccount

    engine = create_engine(f"sqlite:///{tmp_path / 'financial-report-consistency.db'}")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine, expire_on_commit=False)()
    try:
        ledger = Ledger(tenant_id="tenant-a", slug="main", name="Main Ledger")
        session.add(ledger)
        session.flush()
        session.add_all(
            [
                LedgerAccount(
                    tenant_id="tenant-a",
                    ledger_id=ledger.id,
                    code="cash",
                    name="Cash",
                    currency="KES",
                    normal_balance="debit",
                ),
                LedgerAccount(
                    tenant_id="tenant-a",
                    ledger_id=ledger.id,
                    code="revenue",
                    name="Revenue",
                    currency="KES",
                    normal_balance="credit",
                ),
            ]
        )
        session.commit()
        post_transaction(
            session,
            tenant_id="tenant-a",
            ledger_id=ledger.id,
            external_id="report-check-1",
            entries=[
                LedgerEntryInput("cash", "debit", 1_250, "KES"),
                LedgerEntryInput("revenue", "credit", 1_250, "KES"),
            ],
        )
        session.commit()
        payload = {
            "session": session,
            "trusted_tenant_id": "tenant-a",
            "ledger_id": ledger.id,
            "reported_balances": [
                {"account_code": "cash", "currency": "KES", "balance_minor": 1_250},
                {"account_code": "revenue", "currency": "KES", "balance_minor": 1_250},
            ],
        }

        consistent = ALGORITHMS.evaluate_algorithm(
            "Financial Report Consistency Algorithm", payload
        )
        inconsistent = ALGORITHMS.evaluate_algorithm(
            "Financial Report Consistency Algorithm",
            {
                **payload,
                "reported_balances": [
                    {"account_code": "cash", "currency": "KES", "balance_minor": 1_300},
                ],
            },
        )
        wrong_tenant = ALGORITHMS.evaluate_algorithm(
            "Financial Report Consistency Algorithm",
            {**payload, "trusted_tenant_id": "tenant-b"},
        )
        duplicate_balance = ALGORITHMS.evaluate_algorithm(
            "Financial Report Consistency Algorithm",
            {
                **payload,
                "reported_balances": [
                    {"account_code": "cash", "currency": "KES", "balance_minor": 1_250},
                    {"account_code": "cash", "currency": "KES", "balance_minor": 1_250},
                ],
            },
        )

        assert consistent["status"] == "passed"
        assert consistent["metadata"] == {
            "consistent": True,
            "balances_checked": 2,
            "mismatch_count": 0,
        }
        assert inconsistent["status"] == "failed"
        assert inconsistent["metadata"] == {
            "consistent": False,
            "balances_checked": 1,
            "mismatch_count": 1,
        }
        assert wrong_tenant["status"] == "failed"
        assert wrong_tenant["metadata"]["reason"] == "ledger_account_unavailable"
        assert duplicate_balance["status"] == "failed"
        assert duplicate_balance["metadata"]["reason"] == "duplicate_report_balance"
    finally:
        session.close()
        engine.dispose()


def test_ledger_correction_posts_idempotent_tenant_scoped_reversal(tmp_path):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from double_entry_ledger import (
        LedgerEntryInput,
        account_balance,
        post_transaction,
        verify_ledger_chain,
    )
    from models import Base, Ledger, LedgerAccount, LedgerTransaction

    engine = create_engine(f"sqlite:///{tmp_path / 'ledger-reversal.db'}")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine, expire_on_commit=False)()
    try:
        ledger = Ledger(tenant_id="tenant-a", slug="main", name="Main Ledger")
        session.add(ledger)
        session.flush()
        session.add_all(
            [
                LedgerAccount(
                    tenant_id="tenant-a",
                    ledger_id=ledger.id,
                    code="cash",
                    name="Cash",
                    currency="KES",
                    normal_balance="debit",
                ),
                LedgerAccount(
                    tenant_id="tenant-a",
                    ledger_id=ledger.id,
                    code="revenue",
                    name="Revenue",
                    currency="KES",
                    normal_balance="credit",
                ),
            ]
        )
        session.commit()
        original = post_transaction(
            session,
            tenant_id="tenant-a",
            ledger_id=ledger.id,
            external_id="original-posting",
            entries=[
                LedgerEntryInput("cash", "debit", 2_500, "KES"),
                LedgerEntryInput("revenue", "credit", 2_500, "KES"),
            ],
        )
        session.commit()
        reversal_payload = {
            "session": session,
            "trusted_tenant_id": "tenant-a",
            "source_transaction_id": original.id,
        }

        reversal = ALGORITHMS.evaluate_algorithm(
            "Ledger Correction Through Reversal Algorithm", reversal_payload
        )
        replay = ALGORITHMS.evaluate_algorithm(
            "Ledger Correction Through Reversal Algorithm", reversal_payload
        )
        wrong_tenant = ALGORITHMS.evaluate_algorithm(
            "Ledger Correction Through Reversal Algorithm",
            {**reversal_payload, "trusted_tenant_id": "tenant-b"},
        )
        session.commit()

        assert reversal["status"] == "passed"
        assert reversal["metadata"] == {"reversed": True, "entry_count": 2}
        assert replay["status"] == "passed"
        assert replay["metadata"] == {"reversed": True, "entry_count": 2}
        assert wrong_tenant["status"] == "failed"
        assert wrong_tenant["metadata"]["reason"] == "source_transaction_unavailable"
        assert session.query(LedgerTransaction).filter_by(
            tenant_id="tenant-a",
            ledger_id=ledger.id,
        ).count() == 2
        assert account_balance(
            session,
            tenant_id="tenant-a",
            ledger_id=ledger.id,
            account_code="cash",
        )["balances_minor"] == {"KES": 0}
        assert account_balance(
            session,
            tenant_id="tenant-a",
            ledger_id=ledger.id,
            account_code="revenue",
        )["balances_minor"] == {"KES": 0}
        assert verify_ledger_chain(
            session,
            tenant_id="tenant-a",
            ledger_id=ledger.id,
        )["valid"] is True
    finally:
        session.close()
        engine.dispose()


def test_transaction_cancellation_voids_only_pending_tenant_scoped_ledger_rows(tmp_path):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from double_entry_ledger import LedgerEntryInput, post_transaction
    from models import Base, Ledger, LedgerAccount, LedgerTransaction

    engine = create_engine(f"sqlite:///{tmp_path / 'ledger-pending-cancellation.db'}")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine, expire_on_commit=False)()
    try:
        ledger = Ledger(tenant_id="tenant-a", slug="main", name="Main Ledger")
        session.add(ledger)
        session.flush()
        session.add_all(
            [
                LedgerAccount(
                    tenant_id="tenant-a",
                    ledger_id=ledger.id,
                    code="cash",
                    name="Cash",
                    currency="KES",
                    normal_balance="debit",
                ),
                LedgerAccount(
                    tenant_id="tenant-a",
                    ledger_id=ledger.id,
                    code="revenue",
                    name="Revenue",
                    currency="KES",
                    normal_balance="credit",
                ),
            ]
        )
        pending = LedgerTransaction(
            tenant_id="tenant-a",
            ledger_id=ledger.id,
            external_id="pending-operation",
            status="pending",
        )
        session.add(pending)
        session.commit()
        posted = post_transaction(
            session,
            tenant_id="tenant-a",
            ledger_id=ledger.id,
            external_id="posted-operation",
            entries=[
                LedgerEntryInput("cash", "debit", 100, "KES"),
                LedgerEntryInput("revenue", "credit", 100, "KES"),
            ],
        )
        session.commit()
        payload = {
            "session": session,
            "trusted_tenant_id": "tenant-a",
            "transaction_id": pending.id,
        }

        cancelled = ALGORITHMS.evaluate_algorithm(
            "Transaction Cancellation Handling Algorithm", payload
        )
        replay = ALGORITHMS.evaluate_algorithm(
            "Transaction Cancellation Handling Algorithm", payload
        )
        wrong_tenant = ALGORITHMS.evaluate_algorithm(
            "Transaction Cancellation Handling Algorithm",
            {**payload, "trusted_tenant_id": "tenant-b"},
        )
        posted_cancellation = ALGORITHMS.evaluate_algorithm(
            "Transaction Cancellation Handling Algorithm",
            {**payload, "transaction_id": posted.id},
        )
        session.commit()

        assert cancelled["status"] == "passed"
        assert cancelled["metadata"] == {
            "cancelled": True,
            "status": "voided",
            "provider_action": False,
        }
        assert replay["status"] == "passed"
        assert replay["metadata"] == cancelled["metadata"]
        assert wrong_tenant["status"] == "failed"
        assert wrong_tenant["metadata"]["reason"] == "transaction_unavailable"
        assert posted_cancellation["status"] == "failed"
        assert posted_cancellation["metadata"]["reason"] == "transaction_not_cancellable"
        assert session.get(LedgerTransaction, pending.id).status == "voided"
        assert session.get(LedgerTransaction, posted.id).status == "posted"
        assert pending.id not in str(cancelled)
    finally:
        session.close()
        engine.dispose()


@pytest.mark.parametrize("expires_at", [None, "not-a-timestamp", 123])
def test_otp_expiration_registry_rejects_invalid_deadline(expires_at):
    result = ALGORITHMS.evaluate_algorithm(
        "OTP Expiration Algorithm",
        {"expires_at": expires_at},
    )

    assert result["status"] == "failed"
    assert result["metadata"] == {"expired": True, "reason": "invalid_expiration_deadline"}


@pytest.mark.parametrize(
    "payload",
    [
        {"attempt": -1, "base": 1, "max_backoff": 10, "jitter": "none"},
        {"attempt": 1, "base": 1, "max_backoff": "Infinity", "jitter": "none"},
        {"attempt": 1, "base": 1, "max_backoff": 10, "jitter": "full"},
        {
            "attempt": 1,
            "base": 1,
            "max_backoff": 10,
            "jitter": "full",
            "random_fraction": 1.1,
        },
    ],
)
def test_daraja_retry_backoff_registry_rejects_invalid_policy(payload):
    result = ALGORITHMS.evaluate_algorithm(
        "Daraja Retry and Backoff Algorithm",
        payload,
    )

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "invalid_retry_policy"


def test_settlement_completeness_reconciles_lines_and_aggregate_totals(tmp_path):
    from datetime import datetime, timezone
    from decimal import Decimal

    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from models import Base, Settlement, SettlementLine

    engine = create_engine(f"sqlite:///{tmp_path / 'algorithm-completeness.db'}")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine, expire_on_commit=False)()
    settlement = Settlement(
        id="settlement-a",
        tenant_id="tenant-a",
        settlement_key="2026-10-kes",
        currency="KES",
        period_start=datetime(2026, 10, 1, tzinfo=timezone.utc),
        period_end=datetime(2026, 10, 31, tzinfo=timezone.utc),
        status="calculated",
        transaction_count=2,
        gross_amount=Decimal("150.00"),
        fee_amount=Decimal("3.50"),
        net_amount=Decimal("146.50"),
    )
    session.add(settlement)
    session.add_all(
        [
            SettlementLine(
                id="line-a",
                tenant_id="tenant-a",
                settlement_id="settlement-a",
                transaction_id="tx-1",
                amount=Decimal("100.00"),
                fee=Decimal("2.50"),
                net=Decimal("97.50"),
            ),
            SettlementLine(
                id="line-b",
                tenant_id="tenant-a",
                settlement_id="settlement-a",
                transaction_id="tx-2",
                amount=Decimal("50.00"),
                fee=Decimal("1.00"),
                net=Decimal("49.00"),
            ),
        ]
    )
    session.commit()
    try:
        complete = ALGORITHMS.evaluate_algorithm(
            "Settlement Completeness Verification Algorithm",
            {
                "session": session,
                "trusted_tenant_id": "tenant-a",
                "settlement_id": "settlement-a",
            },
        )
        session.query(SettlementLine).filter_by(id="line-b").update(
            {"net": Decimal("48.00")}
        )
        session.commit()
        inconsistent = ALGORITHMS.evaluate_algorithm(
            "Settlement Completeness Verification Algorithm",
            {
                "session": session,
                "trusted_tenant_id": "tenant-a",
                "settlement_id": "settlement-a",
            },
        )
    finally:
        session.close()
        engine.dispose()

    assert complete["status"] == "passed"
    assert complete["metadata"] == {
        "complete": True,
        "transaction_count": 2,
        "currency": "KES",
        "provider_settlement_verified": False,
    }
    assert inconsistent["status"] == "failed"
    assert inconsistent["metadata"]["reason"] == "settlement_line_totals_mismatch"
    assert "settlement-a" not in str(complete)
    assert "tx-1" not in str(complete)


def test_file_hash_integrity_verification_checks_content_without_exposing_it():
    file_bytes = b"%PDF-1.7\nprivate compliance statement"
    expected_hash = hashlib.sha256(file_bytes).hexdigest()

    result = ALGORITHMS.evaluate_algorithm(
        "File Hash Integrity Verification Algorithm",
        {"file_bytes": file_bytes, "expected_sha256": expected_hash},
    )

    assert result["status"] == "passed"
    assert result["metadata"] == {
        "integrity_verified": True,
        "hash_algorithm": "sha256",
    }
    assert "private compliance statement" not in str(result)
    assert expected_hash not in str(result)


def test_file_hash_integrity_verification_rejects_mismatch_and_invalid_payloads():
    mismatch = ALGORITHMS.evaluate_algorithm(
        "File Hash Integrity Verification Algorithm",
        {"file_bytes": b"original", "expected_sha256": "0" * 64},
    )
    invalid = ALGORITHMS.evaluate_algorithm(
        "File Hash Integrity Verification Algorithm",
        {"file_bytes": "not bytes", "expected_sha256": "0" * 64},
    )

    assert mismatch["status"] == "failed"
    assert mismatch["metadata"]["integrity_verified"] is False
    assert invalid["status"] == "failed"
    assert invalid["metadata"]["reason"] == "invalid_file_hash_input"


def test_file_format_validation_uses_authoritative_evidence_file_contract():
    result = ALGORITHMS.evaluate_algorithm(
        "File Format and Metadata Validation Algorithm",
        {
            "filename": "certificate.pdf",
            "content_type": "application/pdf",
            "file_bytes": b"%PDF-1.7\nprivate certificate",
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"] == {
        "detected_content_type": "application/pdf",
        "file_size_bytes": len(b"%PDF-1.7\nprivate certificate"),
        "validation_scope": "format_and_size_only",
    }


def test_file_format_validation_rejects_mismatched_magic_bytes():
    result = ALGORITHMS.evaluate_algorithm(
        "File Format and Metadata Validation Algorithm",
        {
            "filename": "certificate.pdf",
            "content_type": "application/pdf",
            "file_bytes": b"<html>not a certificate</html>",
        },
    )

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "invalid_evidence_file"


def test_transaction_ingestion_algorithm_uses_supported_mpesa_adapter_without_persistence():
    result = ALGORITHMS.evaluate_algorithm(
        "Transaction Ingestion Algorithm",
        {
            "tenant_id": "tenant-a",
            "provider": "mpesa",
            "payload": {
                "TransactionType": "Pay Bill",
                "TransID": "MP-INGEST-1",
                "TransTime": "20261027100000",
                "TransAmount": "10.50",
                "BusinessShortCode": "123456",
                "MSISDN": "254700000000",
            },
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"] == {
        "ready_for_ingestion": True,
        "provider": "mpesa",
        "schema_version": 1,
        "processing_scope": "normalize_and_validate_only",
        "persisted": False,
    }
    assert "254700000000" not in str(result)


def test_transaction_ingestion_algorithm_rejects_unsupported_or_invalid_sources():
    unsupported = ALGORITHMS.evaluate_algorithm(
        "Transaction Ingestion Algorithm",
        {
            "tenant_id": "tenant-a",
            "provider": "bank",
            "payload": {"transaction_id": "BANK-1"},
        },
    )
    invalid_tenant = ALGORITHMS.evaluate_algorithm(
        "Transaction Ingestion Algorithm",
        {"tenant_id": "../other", "provider": "mpesa", "payload": {}},
    )

    assert unsupported["status"] == "failed"
    assert unsupported["metadata"]["reason"] == "unsupported_ingestion_provider"
    assert invalid_tenant["status"] == "failed"
    assert invalid_tenant["metadata"]["reason"] == "invalid_tenant_scope"


def _statement_row(**fields):
    return {"tenant_id": "tenant-a", **fields}


def _statement_row_hash(row):
    canonical = json.dumps(
        {key: value for key, value in row.items() if key != "row_hash"},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def test_statement_schema_validation_checks_bounded_tenant_scoped_rows():
    valid = ALGORITHMS.evaluate_algorithm(
        "Statement Schema Validation Algorithm",
        {
            "tenant_id": "tenant-a",
            "file_hash": "a" * 64,
            "rows": [
                _statement_row(
                    reference="REF-1",
                    amount="12.00",
                    currency="KES",
                    timestamp="2026-10-27T10:00:00Z",
                )
            ],
        },
    )
    cross_tenant = ALGORITHMS.evaluate_algorithm(
        "Statement Schema Validation Algorithm",
        {
            "tenant_id": "tenant-a",
            "file_hash": "a" * 64,
            "rows": [_statement_row(tenant_id="tenant-b", reference="REF-1")],
        },
    )

    assert valid["status"] == "passed"
    assert valid["metadata"]["row_count"] == 1
    assert cross_tenant["status"] == "failed"
    assert cross_tenant["metadata"]["reason"] == "invalid_statement_scope"


def test_statement_schema_validation_rejects_malformed_timestamps_and_missing_currency():
    malformed = ALGORITHMS.evaluate_algorithm(
        "Statement Schema Validation Algorithm",
        {
            "tenant_id": "tenant-a",
            "file_hash": "a" * 64,
            "rows": [
                _statement_row(
                    reference="REF-1",
                    amount="12.00",
                    currency="KES",
                    timestamp="not-a-timestamp",
                )
            ],
        },
    )
    missing_currency = ALGORITHMS.evaluate_algorithm(
        "Statement Schema Validation Algorithm",
        {
            "tenant_id": "tenant-a",
            "file_hash": "a" * 64,
            "rows": [
                _statement_row(
                    reference="REF-1",
                    amount="12.00",
                    timestamp="2026-10-27T10:00:00Z",
                )
            ],
        },
    )

    assert malformed["status"] == "failed"
    assert missing_currency["status"] == "failed"


def test_statement_row_integrity_recomputes_hashes_without_claiming_provenance():
    row = _statement_row(reference="REF-1", amount="12.00", currency="KES")
    row["row_hash"] = _statement_row_hash(row)

    result = ALGORITHMS.evaluate_algorithm(
        "Statement Row Integrity Validation Algorithm",
        {"tenant_id": "tenant-a", "rows": [row]},
    )

    assert result["status"] == "passed"
    assert result["metadata"] == {
        "checked_row_count": 1,
        "integrity_mismatch_count": 0,
        "source_authenticity_verified": False,
    }


def test_duplicate_statement_entry_detection_flags_reused_references():
    row = _statement_row(reference="REF-1", amount="12.00", currency="KES")

    result = ALGORITHMS.evaluate_algorithm(
        "Duplicate Statement Entry Detection Algorithm",
        {"tenant_id": "tenant-a", "rows": [row, dict(row)]},
    )

    assert result["status"] == "needs_review"
    assert result["metadata"]["duplicate_entry_count"] == 1


def test_statement_missing_record_detection_compares_explicit_expected_references():
    result = ALGORITHMS.evaluate_algorithm(
        "Missing Record Detection Algorithm",
        {
            "tenant_id": "tenant-a",
            "rows": [_statement_row(reference="REF-1")],
            "expected_references": ["REF-1", "REF-2"],
        },
    )

    assert result["status"] == "needs_review"
    assert result["metadata"]["missing_record_count"] == 1
    assert "REF-2" not in str(result)


def test_statement_to_callback_matching_uses_exact_tenant_scoped_evidence():
    result = ALGORITHMS.evaluate_algorithm(
        "Statement-to-Callback Matching Algorithm",
        {
            "tenant_id": "tenant-a",
            "rows": [_statement_row(reference="REF-1", amount="12.00", currency="KES")],
            "comparison_rows": [
                _statement_row(reference="REF-1", amount="12.00", currency="KES")
            ],
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"]["matched_count"] == 1
    assert result["metadata"]["source_provenance_verified"] is False


def test_statement_to_ledger_matching_reports_amount_discrepancies():
    result = ALGORITHMS.evaluate_algorithm(
        "Statement-to-Ledger Matching Algorithm",
        {
            "tenant_id": "tenant-a",
            "rows": [_statement_row(reference="REF-1", amount="12.00", currency="KES")],
            "comparison_rows": [
                _statement_row(reference="REF-1", amount="13.00", currency="KES")
            ],
        },
    )

    assert result["status"] == "needs_review"
    assert result["metadata"]["amount_mismatch_count"] == 1


def test_statement_amount_and_running_balance_consistency():
    valid = ALGORITHMS.evaluate_algorithm(
        "Amount and Balance Consistency Algorithm",
        {
            "tenant_id": "tenant-a",
            "opening_balance": "100.00",
            "rows": [
                _statement_row(direction="credit", amount="25.00", balance="125.00")
            ],
        },
    )
    invalid = ALGORITHMS.evaluate_algorithm(
        "Amount and Balance Consistency Algorithm",
        {
            "tenant_id": "tenant-a",
            "opening_balance": "100.00",
            "rows": [
                _statement_row(direction="credit", amount="25.00", balance="124.00")
            ],
        },
    )

    assert valid["status"] == "passed"
    assert valid["metadata"]["inconsistent_balance_count"] == 0
    assert invalid["status"] == "needs_review"
    assert invalid["metadata"]["inconsistent_balance_count"] == 1


def test_opening_to_closing_balance_verification_checks_control_equation():
    result = ALGORITHMS.evaluate_algorithm(
        "Opening-to-Closing Balance Verification Algorithm",
        {
            "tenant_id": "tenant-a",
            "currency": "KES",
            "opening_balance": "100.00",
            "total_credits": "25.00",
            "total_debits": "5.00",
            "closing_balance": "120.00",
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"]["balance_consistent"] is True


def test_statement_period_completeness_uses_explicit_expected_references():
    result = ALGORITHMS.evaluate_algorithm(
        "Statement Period Completeness Algorithm",
        {
            "tenant_id": "tenant-a",
            "period_start": "2026-10-01T00:00:00Z",
            "period_end": "2026-10-31T23:59:59Z",
            "expected_references": ["REF-1", "REF-2"],
            "rows": [
                _statement_row(
                    reference="REF-1",
                    timestamp="2026-10-02T10:00:00Z",
                )
            ],
        },
    )

    assert result["status"] == "needs_review"
    assert result["metadata"]["missing_record_count"] == 1
    assert result["metadata"]["period_boundary_coverage_verified"] is False


def test_statement_provenance_fails_closed_without_trusted_verifier():
    result = ALGORITHMS.evaluate_algorithm(
        "Statement Provenance Verification Algorithm",
        {
            "tenant_id": "tenant-a",
            "source": "claimed-bank",
            "file_hash": "a" * 64,
        },
    )

    assert result["status"] == "needs_review"
    assert result["metadata"]["reason"] == "trusted_provenance_verifier_unavailable"
    assert result["metadata"]["provenance_verified"] is False


def test_suspicious_record_modification_detects_row_hash_changes():
    current_row = _statement_row(reference="REF-1", amount="99.00")
    original_row = _statement_row(reference="REF-1", amount="12.00")

    result = ALGORITHMS.evaluate_algorithm(
        "Suspicious Record Modification Detection Algorithm",
        {
            "tenant_id": "tenant-a",
            "rows": [current_row],
            "expected_row_hashes": {"REF-1": _statement_row_hash(original_row)},
        },
    )

    assert result["status"] == "needs_review"
    assert result["metadata"]["modified_record_count"] == 1
    assert result["metadata"]["trusted_baseline_verified"] is False


def test_statement_anomaly_scoring_uses_tenant_scoped_iqr_screening():
    result = ALGORITHMS.evaluate_algorithm(
        "Statement Anomaly Scoring Algorithm",
        {
            "tenant_id": "tenant-a",
            "rows": [
                _statement_row(amount=value, currency="KES")
                for value in ("10.00", "11.00", "12.00", "1000.00")
            ],
        },
    )

    assert result["status"] == "needs_review"
    assert result["metadata"]["outlier_indices"] == [3]
    assert result["metadata"]["scoring_method"] == "interquartile_range"


def test_evidence_preservation_hashes_without_claiming_durable_storage():
    result = ALGORITHMS.evaluate_algorithm(
        "Evidence Preservation and Audit Trail Algorithm",
        {
            "tenant_id": "tenant-a",
            "evidence": {"case": "CASE-1", "rows": [_statement_row(reference="REF-1")]},
        },
    )

    assert result["status"] == "needs_review"
    assert len(result["metadata"]["evidence_hash"]) == 64
    assert result["metadata"]["persisted"] is False


def test_evidence_preservation_rejects_missing_evidence():
    result = ALGORITHMS.evaluate_algorithm(
        "Evidence Preservation and Audit Trail Algorithm",
        {"tenant_id": "tenant-a"},
    )

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "invalid_evidence_payload"


def test_backup_code_algorithm_never_generates_or_verifies_outside_canonical_flow():
    result = ALGORITHMS.evaluate_algorithm(
        "Backup Code Generation and Verification Algorithm",
        {"action": "generate"},
    )

    assert result["status"] == "needs_review"
    assert result["metadata"]["reason"] == "authenticated_mfa_route_required"
    assert "recovery_codes" not in result["metadata"]


def test_secure_account_recovery_algorithm_requires_canonical_recovery_flow():
    result = ALGORITHMS.evaluate_algorithm(
        "Secure Account Recovery Algorithm",
        {"action": "recover"},
    )

    assert result["status"] == "needs_review"
    assert result["metadata"]["reason"] == "authenticated_recovery_route_required"
