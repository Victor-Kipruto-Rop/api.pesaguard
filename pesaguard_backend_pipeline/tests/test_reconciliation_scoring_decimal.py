import pytest

from reconciliation_scoring import score_match


def _event(amount):
    return {"BillRefNumber": "INV-100", "TransAmount": amount}


def _record(amount):
    return {"internal_ref": "INV-100", "amount": amount}


def test_amount_evidence_uses_exact_decimal_arithmetic():
    score, reasons = score_match(_event("90071992547409.93"), _record("90071992547409.93"))
    assert reasons["amount_evidence"]["valid"] is True
    assert reasons["amount_evidence"]["exact"] is True
    assert reasons["components"]["amount_diff_normalized"] == 1.0
    assert reasons["score_is_probability"] is False


@pytest.mark.parametrize("amount", ["NaN", "Infinity", "-Infinity", float("nan"), float("inf"), True, False, None, "bad", "0", "-1"])
def test_invalid_amounts_never_contribute_positive_amount_evidence(amount):
    score, reasons = score_match(_event(amount), _record("10.00"))
    assert reasons["amount_evidence"]["valid"] is False
    assert reasons["amount_evidence"]["exact"] is False
    assert reasons["components"]["amount_diff_normalized"] == 0.0
    assert "amount_invalid_or_missing" in reasons["anomaly_features"]


def test_decimal_amount_mismatch_is_not_rounded_into_an_exact_match():
    _score, reasons = score_match(_event("10.01"), _record("10.00"))
    assert reasons["amount_evidence"]["valid"] is True
    assert reasons["amount_evidence"]["exact"] is False
    assert reasons["components"]["amount_diff_normalized"] < 1.0
