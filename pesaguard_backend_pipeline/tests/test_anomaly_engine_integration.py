"""Integration tests connecting anomaly detection to PesaGuard's event rules."""

from collections import deque
from datetime import datetime, timedelta, timezone

import pytest

from anomaly_detection_engine import (
    DEFAULT_isolation_n_estimators,
    DEFAULT_macd_fast,
    DEFAULT_macd_signal,
    DEFAULT_macd_slow,
    DEFAULT_min_samples_for_ml,
    DEFAULT_rolling_window_hours,
    DEFAULT_z_score_threshold,
    AnomalyDetectionWorker,
    detect_anomalies_isolation_forest,
    detect_anomalies_macd_spike,
    detect_anomalies_rolling_zscore,
    detect_anomalies_volume_alarm,
)
from anomaly_rules import check_for_anomalies, score_transaction_anomaly


def test_worker_flags_large_amount_against_recent_tenant_baseline():
    worker = AnomalyDetectionWorker(
        tenant_id="tenant_001",
        z_score_threshold=1.0,
        window_hours=1,
    )
    for index in range(10):
        worker.ingest_transaction(
            {"amount": 100 + index, "tenant_id": "tenant_001"}
        )

    result = worker.ingest_transaction(
        {"amount": 5000, "tenant_id": "tenant_001"}
    )

    assert result["z_score"] > 1.0
    assert result["is_anomaly"] is True
    assert result["advisory"] is True


def test_worker_rejects_cross_tenant_events():
    worker = AnomalyDetectionWorker(tenant_id="tenant_001")

    with pytest.raises(ValueError, match="tenant"):
        worker.ingest_transaction({"tenant_id": "tenant_002", "amount": 100})


def test_worker_does_not_score_against_future_events():
    worker = AnomalyDetectionWorker(tenant_id="tenant_001")
    future = datetime(2026, 1, 2, tzinfo=timezone.utc)
    worker.ingest_transaction(
        {"amount": 100, "transaction_time": future.isoformat()}
    )
    worker.ingest_transaction(
        {"amount": 101, "transaction_time": (future + timedelta(hours=1)).isoformat()}
    )

    result = worker.ingest_transaction(
        {
            "amount": 1000,
            "transaction_time": (future - timedelta(hours=1)).isoformat(),
        }
    )

    assert result["z_score"] == 0


def test_rolling_zscore_compares_to_prior_events_only():
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    transactions = [
        {
            "amount": amount,
            "transaction_time": (start + timedelta(minutes=index)).isoformat(),
        }
        for index, amount in enumerate([100, 101, 99, 100, 1000])
    ]

    result = detect_anomalies_rolling_zscore(transactions, z_score_threshold=3)

    assert result["z_scores"][-1] > 3
    assert transactions[-1] in result["flagged_transactions"]
    assert detect_anomalies_rolling_zscore(
        200.0, deque([98.0, 100.0, 102.0, 99.0, 101.0])
    ) > 3


def test_volume_alarm_compares_elapsed_windows_per_tenant():
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    transactions = [
        {
            "transaction_time": (start + timedelta(hours=hour)).isoformat(),
            "tenant_id": "tenant_001",
        }
        for hour in range(48)
    ]

    result = detect_anomalies_volume_alarm(
        {"tenant_001": transactions},
        ["tenant_001"],
        window_hours=24,
        threshold_percent=50,
    )

    assert result["volume_anomalies"]["tenant_001"]["current_volume"] == 24
    assert result["volume_anomalies"]["tenant_001"]["baseline_volume"] == 24
    assert result["volume_anomalies"]["tenant_001"]["is_anomaly"] is False


def test_volume_alarm_rejects_mixed_tenant_input():
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    transactions = [
        {
            "transaction_time": (start + timedelta(hours=hour)).isoformat(),
            "tenant_id": "tenant_002",
        }
        for hour in range(12)
    ]

    with pytest.raises(ValueError, match="tenant"):
        detect_anomalies_volume_alarm(
            {"tenant_001": transactions}, ["tenant_001"]
        )


def test_macd_spike_wrapper_supports_short_series():
    macd_line, signal_line, histogram = detect_anomalies_macd_spike(
        [100.0, 105.0, 110.0, 500.0, 115.0, 120.0]
    )

    assert macd_line is not None
    assert signal_line is not None
    assert histogram is not None


def test_isolation_forest_ranks_extreme_amount_and_returns_bounded_scores():
    transactions = [
        {"amount": 500, "tenant_id": "tenant_001"},
        {"amount": 550, "tenant_id": "tenant_001"},
        {"amount": 480, "tenant_id": "tenant_001"},
        {"amount": 50000, "tenant_id": "tenant_001"},
    ]

    result = detect_anomalies_isolation_forest(
        transactions, tenant_id="tenant_001", random_state=7
    )

    assert all(0 <= score <= 1 for score in result["anomaly_scores"])
    assert result["anomaly_scores"][-1] == max(result["anomaly_scores"])
    assert transactions[-1] in result["flagged_transactions"]


def test_anomaly_rules_flag_high_risk_transaction_but_not_normal_one():
    normal = {"TransID": "A1", "TransAmount": "5000", "TransTime": "20260715120000"}
    suspicious = {
        "TransID": "A2",
        "TransAmount": "260123",
        "TransTime": "20260715010000",
    }

    assert score_transaction_anomaly(normal) < 0.5
    assert score_transaction_anomaly(suspicious) >= 0.8
    assert not any("high_anomaly_score" in issue for issue in check_for_anomalies(normal, set()))
    assert any(
        "high_anomaly_score" in issue
        for issue in check_for_anomalies(suspicious, set())
    )


def test_anomaly_configuration_defaults_are_positive():
    assert DEFAULT_isolation_n_estimators > 0
    assert DEFAULT_z_score_threshold > 0
    assert DEFAULT_macd_fast > 0
    assert DEFAULT_macd_slow > 0
    assert DEFAULT_macd_signal > 0
    assert DEFAULT_min_samples_for_ml > 0
    assert DEFAULT_rolling_window_hours > 0
