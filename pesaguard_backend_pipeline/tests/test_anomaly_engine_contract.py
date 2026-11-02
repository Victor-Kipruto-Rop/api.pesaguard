from collections import deque
from datetime import datetime, timedelta, timezone
import math
import random

import pytest

from anomaly_detection_engine import (
    AnomalyDetectionWorker,
    IsolationForest,
    compute_macd,
    detect_anomalies_isolation_forest,
    detect_anomalies_rolling_zscore,
    detect_anomalies_volume_spike,
)


def test_isolation_forest_scores_are_finite_and_rank_extreme_amount_highest():
    transactions = [
        {"amount": 99},
        {"amount": 100},
        {"amount": 101},
        {"amount": 1000},
    ]

    result = detect_anomalies_isolation_forest(
        transactions,
        n_estimators=40,
        max_samples=4,
        random_state=7,
    )

    scores = result["anomaly_scores"]
    assert len(scores) == len(transactions)
    assert all(math.isfinite(score) and 0 <= score <= 1 for score in scores)
    assert scores[3] == max(scores)


def test_isolation_forest_is_deterministic_without_mutating_global_random_state():
    transactions = [{"amount": amount} for amount in [10, 11, 12, 1000]]
    random.seed(51)
    expected_next = random.random()
    random.seed(51)

    first = IsolationForest(n_estimators=16, max_samples=4, random_state=9).fit(
        [[float(tx["amount"])] for tx in transactions]
    )
    scores = first.anomaly_scores([[float(tx["amount"])] for tx in transactions])
    actual_next = random.random()
    second = IsolationForest(n_estimators=16, max_samples=4, random_state=9).fit(
        [[float(tx["amount"])] for tx in transactions]
    )

    assert actual_next == expected_next
    assert scores == second.anomaly_scores([[float(tx["amount"])] for tx in transactions])


def test_isolation_forest_handles_samples_smaller_than_configured_subsample():
    model = IsolationForest(n_estimators=4, max_samples=256, random_state=1)
    model.fit([[10.0], [12.0], [500.0]])

    assert len(model.anomaly_scores([[10.0], [12.0], [500.0]])) == 3


def test_rolling_z_score_numeric_api_uses_supplied_prior_window():
    score = detect_anomalies_rolling_zscore(
        200.0,
        deque([98.0, 100.0, 102.0, 99.0, 101.0], maxlen=5),
    )

    assert score > 3.0


def test_rolling_z_score_transaction_api_uses_prior_events_only():
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    transactions = [
        {
            "amount": amount,
            "transaction_time": (start + timedelta(minutes=index)).isoformat(),
        }
        for index, amount in enumerate([100, 101, 99, 100, 1000])
    ]

    result = detect_anomalies_rolling_zscore(transactions, z_score_threshold=3)

    assert result["z_scores"][-1] > 3.0
    assert transactions[-1] in result["flagged_transactions"]


def test_volume_spike_uses_elapsed_time_not_hour_of_day_alone():
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    transactions = [
        {"transaction_time": (start + timedelta(hours=hour)).isoformat()}
        for hour in range(48)
    ]

    result = detect_anomalies_volume_spike(
        {"tenant-a": transactions},
        ["tenant-a"],
        window_hours=24,
        threshold_percent=50,
    )

    assert result["volume_anomalies"]["tenant-a"]["current_volume"] == 24
    assert result["volume_anomalies"]["tenant-a"]["baseline_volume"] == 24
    assert result["volume_anomalies"]["tenant-a"]["is_anomaly"] is False


def test_worker_rejects_transactions_from_a_different_tenant():
    worker = AnomalyDetectionWorker(tenant_id="tenant-a")

    with pytest.raises(ValueError, match="tenant"):
        worker.ingest_transaction({"tenant_id": "tenant-b", "amount": 100})


def test_macd_handles_short_series_without_division_errors():
    assert compute_macd([1.0, 2.0, 3.0]) == (None, None, None)
