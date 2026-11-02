import hashlib
import importlib.util
import json
import pathlib
import sys

import pytest


MODULE_PATH = pathlib.Path(__file__).resolve().parents[1] / "algorithms.py"
SPEC = importlib.util.spec_from_file_location("pesaguard_algorithms_integrity", MODULE_PATH)
ALGORITHMS = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = ALGORITHMS
SPEC.loader.exec_module(ALGORITHMS)


def _sha256(value):
    canonical = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def test_transaction_integrity_verifies_canonical_sha256_without_exposing_hash_or_payload():
    transaction = {
        "transaction_id": "TX-001",
        "amount": "2500.00",
        "currency": "KES",
        "payer_email": "private@example.test",
    }

    result = ALGORITHMS.evaluate_algorithm(
        "Transaction Integrity Verification Algorithm",
        {"transaction": transaction, "expected_sha256": _sha256(transaction)},
    )

    assert result["status"] == "passed"
    assert result["metadata"] == {
        "integrity_verified": True,
        "hash_algorithm": "sha256",
    }
    assert "private@example.test" not in str(result)
    assert _sha256(transaction) not in str(result)


def test_transaction_integrity_rejects_a_changed_transaction():
    original = {"transaction_id": "TX-002", "amount": "10.00", "currency": "KES"}

    result = ALGORITHMS.evaluate_algorithm(
        "Transaction Integrity Verification Algorithm",
        {
            "transaction": {**original, "amount": "100.00"},
            "expected_sha256": _sha256(original),
        },
    )

    assert result["status"] == "failed"
    assert result["metadata"] == {
        "integrity_verified": False,
        "hash_algorithm": "sha256",
    }


def test_transaction_integrity_fails_closed_for_missing_hash_and_non_json_values():
    missing_hash = ALGORITHMS.evaluate_algorithm(
        "Transaction Integrity Verification Algorithm",
        {"transaction": {"transaction_id": "TX-003"}},
    )
    non_json_value = ALGORITHMS.evaluate_algorithm(
        "Transaction Integrity Verification Algorithm",
        {
            "transaction": {"transaction_id": "TX-004", "amount": float("nan")},
            "expected_sha256": "0" * 64,
        },
    )

    assert missing_hash["status"] == "failed"
    assert non_json_value["status"] == "failed"
    assert "integrity_verified" not in missing_hash["metadata"]
    assert "integrity_verified" not in non_json_value["metadata"]


def test_double_entry_bookkeeping_validates_balances_per_currency_without_exposing_entries():
    result = ALGORITHMS.evaluate_algorithm(
        "Double-Entry Bookkeeping Algorithm",
        {
            "entries": [
                {
                    "account_code": "cash-account",
                    "direction": "debit",
                    "amount_minor": 12500,
                    "currency": "KES",
                    "memo": "customer payment",
                },
                {
                    "account_code": "revenue-account",
                    "direction": "credit",
                    "amount_minor": 12500,
                    "currency": "KES",
                    "memo": "private entry memo",
                },
            ]
        },
    )

    assert result["status"] == "passed"
    assert result["metadata"] == {
        "entry_count": 2,
        "currencies": ["KES"],
        "balanced": True,
    }
    assert "cash-account" not in str(result)
    assert "private entry memo" not in str(result)


def test_double_entry_bookkeeping_rejects_imbalanced_or_malformed_entries():
    imbalanced = ALGORITHMS.evaluate_algorithm(
        "Double-Entry Bookkeeping Algorithm",
        {
            "entries": [
                {"account_code": "cash", "direction": "debit", "amount_minor": 101},
                {"account_code": "revenue", "direction": "credit", "amount_minor": 100},
            ]
        },
    )
    malformed = ALGORITHMS.evaluate_algorithm(
        "Double-Entry Bookkeeping Algorithm",
        {
            "entries": [
                {"account_code": "cash", "direction": "debit", "amount_minor": True},
                {"account_code": "revenue", "direction": "credit", "amount_minor": 1},
            ]
        },
    )

    assert imbalanced["status"] == "failed"
    assert malformed["status"] == "failed"
    assert imbalanced["metadata"]["balanced"] is False
    assert malformed["metadata"]["balanced"] is False


def test_currency_precision_validation_uses_the_authoritative_currency_contract():
    valid = ALGORITHMS.evaluate_algorithm(
        "Currency Precision Validation Algorithm",
        {"amount": "1250.00", "currency": "KES"},
    )
    invalid = ALGORITHMS.evaluate_algorithm(
        "Currency Precision Validation Algorithm",
        {"amount": "1250.001", "currency": "KES"},
    )

    assert valid["status"] == "passed"
    assert valid["metadata"] == {"amount": "1250.00", "currency": "KES"}
    assert invalid["status"] == "failed"
    assert "amount" not in invalid["metadata"]


@pytest.mark.parametrize(
    ("amount", "currency", "expected"),
    [
        ("1.005", "KES", "1.01"),
        ("-1.005", "KES", "-1.01"),
        ("1.2345", "BHD", "1.235"),
    ],
)
def test_financial_rounding_uses_currency_minor_units_and_half_up(amount, currency, expected):
    result = ALGORITHMS.evaluate_algorithm(
        "Financial Rounding Algorithm",
        {"amount": amount, "currency": currency},
    )

    assert result["status"] == "passed"
    assert result["metadata"]["rounded_amount"] == expected


def test_financial_rounding_rejects_non_finite_amounts():
    result = ALGORITHMS.evaluate_algorithm(
        "Financial Rounding Algorithm",
        {"amount": "Infinity", "currency": "KES"},
    )

    assert result["status"] == "failed"
    assert "rounded_amount" not in result["metadata"]


def test_password_hashing_registry_rejects_missing_hash_operation():
    result = ALGORITHMS.evaluate_algorithm(
        "Password Hashing and Verification Algorithm",
        {"identifier": "user-1", "password": "unverified-password"},
    )

    assert result["status"] == "failed"
    assert result["metadata"]["reason"] == "invalid_password_hash_request"
    assert "unverified-password" not in str(result)


def test_module_loader_returns_unavailable_for_missing_modules(monkeypatch):
    def missing_module(_name):
        raise ModuleNotFoundError("module unavailable")

    monkeypatch.setattr(ALGORITHMS.importlib, "import_module", missing_module)

    assert ALGORITHMS._load_module("unavailable_for_test") is None


def test_every_catalog_algorithm_resolves_to_a_dedicated_handler():
    algorithms = ALGORITHMS.list_algorithms()
    unmapped = [
        name
        for name in algorithms
        if ALGORITHMS._normalize_name(name) not in ALGORITHMS.SPECIALIZED_ALGORITHM_HANDLERS
    ]

    assert len(algorithms) == 173
    assert unmapped == []
