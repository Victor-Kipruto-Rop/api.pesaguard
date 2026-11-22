"""Tests for statistical/ML anomaly scoring functionality."""
import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

from anomaly_rules import score_transaction_anomaly, check_for_anomalies

def test_anomaly_scoring_standard():
    # standard low transaction
    event = {"TransID": "A1", "TransAmount": "5000", "TransTime": "20260715120000"}
    score = score_transaction_anomaly(event)
    assert score < 0.5
    anomalies = check_for_anomalies(event, set())
    assert not any("high_anomaly_score" in a for a in anomalies)

def test_anomaly_scoring_highly_anomalous():
    # very high amount + off-hours + odd value
    event = {"TransID": "A2", "TransAmount": "260123", "TransTime": "20260715010000"}
    score = score_transaction_anomaly(event)
    assert score >= 0.8
    anomalies = check_for_anomalies(event, set())
    assert any("high_anomaly_score" in a for a in anomalies)


def test_off_hours_scoring_normalizes_to_east_africa_time():
    compact_eat = {
        "TransID": "eat-compact",
        "TransAmount": "1000",
        "TransTime": "20260715010000",
    }
    utc_iso = {
        "TransID": "eat-utc",
        "TransAmount": "1000",
        "TransTime": "2026-07-14T22:00:00Z",
    }
    daytime_iso = {
        "TransID": "eat-day",
        "TransAmount": "1000",
        "TransTime": "2026-07-15T12:00:00Z",
    }

    compact_score = score_transaction_anomaly(compact_eat)
    assert compact_score == score_transaction_anomaly(utc_iso)
    assert compact_score - score_transaction_anomaly(daytime_iso) == 0.2


def test_amount_threshold_comparisons_keep_decimal_precision():
    assert score_transaction_anomaly({
        "TransID": "exact-threshold",
        "TransAmount": "150000.00",
    }) == 0.0
    assert score_transaction_anomaly({
        "TransID": "above-threshold",
        "TransAmount": "150000.00000000001",
    }) >= 0.3
