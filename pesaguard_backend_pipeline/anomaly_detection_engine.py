"""Tenant-scoped, advisory anomaly detection for financial transactions."""

from __future__ import annotations

import logging
import math
import os
import random
from collections import deque
from datetime import datetime, timedelta, timezone
from statistics import mean, stdev
from typing import Any, Deque, Dict, List, Optional, Sequence, Tuple, Union

logger = logging.getLogger("pesaguard.anomaly_detection_engine")

DEFAULT_isolation_n_estimators = int(os.getenv("ANOMALY_N_ESTIMATORS", "100"))
DEFAULT_isolation_max_samples = int(os.getenv("ANOMALY_MAX_SAMPLES", "256"))
DEFAULT_isolation_score_threshold = float(
    os.getenv("ANOMALY_ISOLATION_SCORE_THRESHOLD", "0.7")
)
DEFAULT_rolling_window_hours = int(
    os.getenv("ANOMALY_ROLLING_WINDOW_HOURS", "168")
)
DEFAULT_z_score_threshold = float(os.getenv("ANOMALY_Z_SCORE_THRESHOLD", "3.0"))
DEFAULT_macd_fast = int(os.getenv("ANOMALY_MACD_FAST", "12"))
DEFAULT_macd_slow = int(os.getenv("ANOMALY_MACD_SLOW", "26"))
DEFAULT_macd_signal = int(os.getenv("ANOMALY_MACD_SIGNAL", "9"))
DEFAULT_min_samples_for_ml = int(os.getenv("ANOMALY_MIN_SAMPLES_ML", "30"))


def _as_finite_float(value: Any, *, default: Optional[float] = None) -> float:
    try:
        result = float(value)
    except (TypeError, ValueError, OverflowError):
        if default is not None:
            return default
        raise ValueError("Anomaly detection features must be numeric")
    if not math.isfinite(result):
        if default is not None:
            return default
        raise ValueError("Anomaly detection features must be finite")
    return result


def _expected_path_length(sample_count: int) -> float:
    """Return the isolation-forest correction for a leaf containing n rows."""
    if sample_count <= 1:
        return 0.0
    if sample_count == 2:
        return 1.0
    harmonic_number = sum(1.0 / value for value in range(1, sample_count))
    return 2.0 * harmonic_number - (2.0 * (sample_count - 1) / sample_count)


class IsolationTreeNode:
    """A split node or terminal leaf in an isolation tree."""

    def __init__(
        self,
        feature_index: Optional[int] = None,
        split_value: Optional[float] = None,
        left: Optional["IsolationTreeNode"] = None,
        right: Optional["IsolationTreeNode"] = None,
        size: int = 0,
    ) -> None:
        self.feature_index = feature_index
        self.split_value = split_value
        self.left = left
        self.right = right
        self.size = size


class IsolationTree:
    """One randomly partitioned tree used by :class:`IsolationForest`."""

    def __init__(
        self,
        n_features: int,
        max_samples: Optional[int] = None,
        random_state: Optional[int] = None,
    ) -> None:
        if n_features <= 0:
            raise ValueError("n_features must be positive")
        self.n_features = n_features
        self.max_samples = max_samples or 256
        self.random_state = random_state
        self.root: Optional[IsolationTreeNode] = None
        self.height_limit = 0

    def _build(
        self,
        rows: List[List[float]],
        depth: int,
        rng: random.Random,
    ) -> IsolationTreeNode:
        if len(rows) <= 1 or depth >= self.height_limit:
            return IsolationTreeNode(size=len(rows))

        splittable = [
            index
            for index in range(self.n_features)
            if min(row[index] for row in rows) < max(row[index] for row in rows)
        ]
        if not splittable:
            return IsolationTreeNode(size=len(rows))

        feature_index = rng.choice(splittable)
        values = [row[feature_index] for row in rows]
        split_value = rng.uniform(min(values), max(values))
        left_rows = [row for row in rows if row[feature_index] < split_value]
        right_rows = [row for row in rows if row[feature_index] >= split_value]
        if not left_rows or not right_rows:
            return IsolationTreeNode(size=len(rows))

        return IsolationTreeNode(
            feature_index=feature_index,
            split_value=split_value,
            left=self._build(left_rows, depth + 1, rng),
            right=self._build(right_rows, depth + 1, rng),
            size=len(rows),
        )

    def fit(self, X: Sequence[Sequence[float]]) -> "IsolationTree":
        rows = [[_as_finite_float(value) for value in row] for row in X]
        if not rows:
            raise ValueError("IsolationTree requires at least one sample")
        if any(len(row) != self.n_features for row in rows):
            raise ValueError("All samples must have the configured feature count")
        self.height_limit = max(1, math.ceil(math.log2(len(rows))))
        self.root = self._build(rows, 0, random.Random(self.random_state))
        return self

    def _path_length(
        self,
        node: Optional[IsolationTreeNode],
        row: Sequence[float],
        depth: int,
    ) -> float:
        if node is None:
            return float(depth)
        if node.feature_index is None or node.split_value is None:
            return depth + _expected_path_length(node.size)
        if row[node.feature_index] < node.split_value:
            return self._path_length(node.left, row, depth + 1)
        return self._path_length(node.right, row, depth + 1)

    def path_length(self, X: Sequence[Sequence[float]]) -> List[float]:
        if self.root is None:
            raise ValueError("IsolationTree must be fitted before scoring")
        return [
            self._path_length(self.root, row, 0)
            for row in X
        ]


class IsolationForest:
    """Pure-Python isolation forest with deterministic, local random state."""

    def __init__(
        self,
        n_estimators: int = DEFAULT_isolation_n_estimators,
        max_samples: Optional[int] = DEFAULT_isolation_max_samples,
        random_state: Optional[int] = 42,
    ) -> None:
        if n_estimators <= 0:
            raise ValueError("n_estimators must be positive")
        if max_samples is not None and max_samples <= 0:
            raise ValueError("max_samples must be positive")
        self.n_estimators = n_estimators
        self.max_samples = max_samples
        self.random_state = random_state
        self.trees: List[IsolationTree] = []
        self.n_features_: Optional[int] = None
        self.sample_size_: int = 0

    def fit(self, X: Sequence[Sequence[float]]) -> "IsolationForest":
        rows = [[_as_finite_float(value) for value in row] for row in X]
        if not rows:
            raise ValueError("IsolationForest requires at least one sample")
        feature_count = len(rows[0])
        if feature_count == 0 or any(len(row) != feature_count for row in rows):
            raise ValueError("All samples must have the same non-zero feature count")

        self.n_features_ = feature_count
        self.sample_size_ = min(self.max_samples or len(rows), len(rows))
        rng = random.Random(self.random_state)
        self.trees = []
        for _ in range(self.n_estimators):
            sample = rng.sample(rows, self.sample_size_)
            tree = IsolationTree(
                n_features=feature_count,
                max_samples=self.sample_size_,
                random_state=rng.randrange(0, 2**32),
            )
            self.trees.append(tree.fit(sample))
        return self

    def anomaly_scores(self, X: Sequence[Sequence[float]]) -> List[float]:
        rows = [[_as_finite_float(value) for value in row] for row in X]
        if not rows:
            return []
        if self.n_features_ is None or not self.trees:
            return [0.5] * len(rows)
        if any(len(row) != self.n_features_ for row in rows):
            raise ValueError("All samples must have the fitted feature count")
        if self.sample_size_ < 3:
            return [0.5] * len(rows)

        path_totals = [0.0] * len(rows)
        for tree in self.trees:
            for index, path in enumerate(tree.path_length(rows)):
                path_totals[index] += path

        normalizer = _expected_path_length(self.sample_size_)
        if normalizer <= 0:
            return [0.5] * len(rows)
        scores = []
        for total in path_totals:
            average_path = total / len(self.trees)
            # Scale path depth into an advisory 0..1 risk score; short paths
            # indicate isolation, while the midpoint remains a neutral score.
            score = 1.05 * (1.0 - average_path / (2.0 * normalizer))
            scores.append(max(0.0, min(1.0, score)))
        return scores


def _transaction_amount(transaction: Dict[str, Any]) -> float:
    value = transaction.get("amount")
    if value is None:
        value = transaction.get("TransAmount", 0)
    return _as_finite_float(value, default=0.0)


def _features_for_transaction(
    transaction: Dict[str, Any],
    features: Sequence[str],
) -> List[float]:
    amount = _transaction_amount(transaction)
    result = []
    for feature in features:
        if feature == "log_amount":
            result.append(math.log10(max(amount, 1e-10)))
        elif feature in ("amount", "TransAmount"):
            result.append(amount)
        else:
            result.append(_as_finite_float(transaction.get(feature), default=0.0))
    return result


def detect_anomalies_isolation_forest(
    transactions: List[Dict[str, Any]],
    features: Optional[List[str]] = None,
    tenant_id: str = "",
    model: Optional[IsolationForest] = None,
    n_estimators: int = DEFAULT_isolation_n_estimators,
    max_samples: Optional[int] = DEFAULT_isolation_max_samples,
    random_state: Optional[int] = 42,
) -> Dict[str, Any]:
    """Return per-transaction advisory isolation scores for one tenant."""
    if not transactions:
        return {
            "anomaly_scores": [],
            "flagged_transactions": [],
            "model_trained": False,
            "features_used": features or [],
            "score_threshold": DEFAULT_isolation_score_threshold,
            "model": model,
            "tenant_id": tenant_id,
        }

    for transaction in transactions:
        if not isinstance(transaction, dict):
            raise ValueError("Each transaction must be a mapping")
        transaction_tenant = transaction.get("tenant_id")
        if tenant_id and transaction_tenant and transaction_tenant != tenant_id:
            raise ValueError("Transaction tenant does not match requested tenant")

    selected_features = features or ["amount", "log_amount"]
    if not selected_features:
        raise ValueError("At least one feature is required")
    matrix = [
        _features_for_transaction(transaction, selected_features)
        for transaction in transactions
    ]
    trained_here = model is None
    if model is None:
        model = IsolationForest(
            n_estimators=n_estimators,
            max_samples=max_samples,
            random_state=random_state,
        ).fit(matrix)
    scores = model.anomaly_scores(matrix)
    flagged = [
        transaction
        for transaction, score in zip(transactions, scores)
        if score >= DEFAULT_isolation_score_threshold
    ]
    return {
        "anomaly_scores": scores,
        "flagged_transactions": flagged,
        "model_trained": trained_here,
        "features_used": list(selected_features),
        "score_threshold": DEFAULT_isolation_score_threshold,
        "model": model,
        "tenant_id": tenant_id,
    }


def _parse_timestamp(value: Any) -> Optional[datetime]:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            if len(text) >= 14 and text[:14].isdigit():
                parsed = datetime.strptime(text[:14], "%Y%m%d%H%M%S")
            else:
                parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def rolling_z_score(
    value: float,
    window: Deque[float],
    mean_value: Optional[float] = None,
    std: Optional[float] = None,
) -> float:
    """Compute a sample z-score against prior observations only."""
    observations = [_as_finite_float(item) for item in window]
    if len(observations) < 2:
        return 0.0
    center = mean(observations) if mean_value is None else mean_value
    spread = stdev(observations) if std is None else std
    current = _as_finite_float(value)
    if spread == 0:
        return 0.0
    return (current - center) / spread


def detect_anomalies_rolling_zscore(
    transactions: Union[List[Dict[str, Any]], float, int],
    window_hours: Union[int, Deque[float]] = DEFAULT_rolling_window_hours,
    z_score_threshold: float = DEFAULT_z_score_threshold,
    timestamp_key: str = "transaction_time",
    amount_key: str = "amount",
    tenant_id: str = "",
) -> Union[Dict[str, Any], float]:
    """Score a value against a deque or score transactions against past events."""
    if isinstance(transactions, (int, float)):
        prior_window = window_hours if isinstance(window_hours, deque) else deque()
        return rolling_z_score(float(transactions), prior_window)
    if window_hours <= 0:
        raise ValueError("window_hours must be positive")
    if z_score_threshold <= 0:
        raise ValueError("z_score_threshold must be positive")
    if not transactions:
        return {
            "z_scores": [],
            "flagged_transactions": [],
            "rolling_stats": [],
            "flagged_count": 0,
            "total_analyzed": 0,
            "tenant_id": tenant_id,
        }

    indexed = []
    for index, transaction in enumerate(transactions):
        if not isinstance(transaction, dict):
            raise ValueError("Each transaction must be a mapping")
        transaction_tenant = transaction.get("tenant_id")
        if tenant_id and transaction_tenant and transaction_tenant != tenant_id:
            raise ValueError("Transaction tenant does not match requested tenant")
        indexed.append(
            (
                index,
                _parse_timestamp(transaction.get(timestamp_key)),
                _transaction_amount(
                    {
                        "amount": transaction.get(amount_key)
                        if transaction.get(amount_key) is not None
                        else transaction.get("TransAmount", 0)
                    }
                ),
                transaction,
            )
        )
    indexed.sort(
        key=lambda item: (
            item[1] is None,
            item[1] or datetime.max.replace(tzinfo=timezone.utc),
            item[0],
        )
    )

    scores = [0.0] * len(transactions)
    stats: List[Tuple[float, float]] = [(0.0, 0.0)] * len(transactions)
    history: Deque[Tuple[datetime, float]] = deque()
    fallback_history: Deque[float] = deque(maxlen=100)
    cutoff = timedelta(hours=window_hours)
    for index, event_time, amount, _transaction in indexed:
        if event_time is None:
            prior_values = list(fallback_history)
        else:
            while history and event_time - history[0][0] > cutoff:
                history.popleft()
            prior_values = [prior_amount for _, prior_amount in history]
        prior_window = deque(prior_values)
        score = rolling_z_score(amount, prior_window)
        scores[index] = score
        if prior_values:
            stats[index] = (
                mean(prior_values),
                stdev(prior_values) if len(prior_values) > 1 else 0.0,
            )
        if event_time is not None:
            history.append((event_time, amount))
        fallback_history.append(amount)

    flagged = [
        transactions[index]
        for index, score in enumerate(scores)
        if abs(score) > z_score_threshold
    ]
    return {
        "z_scores": scores,
        "flagged_transactions": flagged,
        "rolling_stats": stats,
        "flagged_count": len(flagged),
        "total_analyzed": len(transactions),
        "tenant_id": tenant_id,
    }


def _ema_series(values: Sequence[float], alpha: float) -> List[float]:
    if not values:
        return []
    result = [float(values[0])]
    for value in values[1:]:
        result.append(alpha * float(value) + (1.0 - alpha) * result[-1])
    return result


def _ema(values: List[float], alpha: float) -> float:
    series = _ema_series(values, alpha)
    return series[-1] if series else 0.0


def compute_macd(
    values: List[float],
    fast: int = DEFAULT_macd_fast,
    slow: int = DEFAULT_macd_slow,
    signal: int = DEFAULT_macd_signal,
) -> Tuple[Optional[float], Optional[float], Optional[float]]:
    """Compute the final MACD line, signal line, and histogram."""
    if fast <= 0 or slow <= 0 or signal <= 0 or fast >= slow:
        raise ValueError("MACD requires positive periods and fast < slow")
    if len(values) < slow + signal:
        return None, None, None
    numeric_values = [_as_finite_float(value) for value in values]
    fast_series = _ema_series(numeric_values, 2.0 / (fast + 1))
    slow_series = _ema_series(numeric_values, 2.0 / (slow + 1))
    macd_series = [
        fast_value - slow_value
        for fast_value, slow_value in zip(fast_series, slow_series)
    ]
    signal_series = _ema_series(macd_series, 2.0 / (signal + 1))
    macd_line = macd_series[-1]
    signal_line = signal_series[-1]
    return macd_line, signal_line, macd_line - signal_line


def detect_anomalies_macd_spike(
    values: List[float],
    fast: Optional[int] = None,
    slow: Optional[int] = None,
    signal: Optional[int] = None,
) -> Tuple[Optional[float], Optional[float], Optional[float]]:
    """Compute MACD with compact periods suitable for short transaction series."""
    if len(values) < 2:
        return None, None, None
    selected_fast = fast or min(DEFAULT_macd_fast, max(1, len(values) // 3))
    selected_slow = slow or min(DEFAULT_macd_slow, max(selected_fast + 1, (2 * len(values)) // 3))
    selected_signal = signal or min(DEFAULT_macd_signal, max(1, len(values) - selected_slow))
    if len(values) < selected_slow + selected_signal:
        selected_slow = max(selected_fast + 1, len(values) - 1)
        selected_signal = 1
    return compute_macd(values, selected_fast, selected_slow, selected_signal)


def detect_anomalies_volume_spike(
    transactions_per_tenant: Dict[str, List[Dict[str, Any]]],
    tenant_ids: List[str],
    window_hours: int = 24,
    threshold_percent: float = 50.0,
) -> Dict[str, Any]:
    """Compare each tenant's latest time window with its preceding equal window."""
    if window_hours <= 0 or threshold_percent < 0:
        raise ValueError("window_hours must be positive and threshold non-negative")
    results: Dict[str, Any] = {
        "volume_anomalies": {},
        "spike_alarms": [],
        "drop_alarms": [],
    }
    window = timedelta(hours=window_hours)
    for tenant_id in tenant_ids:
        tenant_transactions = transactions_per_tenant.get(tenant_id, [])
        timestamps = []
        for transaction in tenant_transactions:
            if not isinstance(transaction, dict):
                raise ValueError("Each transaction must be a mapping")
            transaction_tenant = transaction.get("tenant_id")
            if transaction_tenant and transaction_tenant != tenant_id:
                raise ValueError("Transaction tenant does not match volume tenant")
            event_time = _parse_timestamp(
                transaction.get("transaction_time", transaction.get("timestamp"))
            )
            if event_time is not None:
                timestamps.append(event_time)

        if len(timestamps) < 10:
            current_volume = baseline_volume = 0
        else:
            latest = max(timestamps)
            current_start = latest - window
            baseline_start = latest - 2 * window
            current_volume = sum(current_start < timestamp <= latest for timestamp in timestamps)
            baseline_volume = sum(
                baseline_start < timestamp <= current_start for timestamp in timestamps
            )

        change_percent = (
            ((current_volume - baseline_volume) / baseline_volume) * 100.0
            if baseline_volume
            else (100.0 if current_volume else 0.0)
        )
        is_anomaly = bool(baseline_volume and abs(change_percent) >= threshold_percent)
        detail = {
            "baseline_volume": baseline_volume,
            "current_volume": current_volume,
            "change_percent": round(change_percent, 2),
            "is_anomaly": is_anomaly,
        }
        results["volume_anomalies"][tenant_id] = detail
        if is_anomaly:
            alarm = {"tenant_id": tenant_id, **detail}
            results["spike_alarms" if change_percent > 0 else "drop_alarms"].append(alarm)
    return results


def detect_anomalies_volume_alarm(
    transactions_per_tenant: Dict[str, List[Dict[str, Any]]],
    tenant_ids: List[str],
    window_hours: int = 24,
    threshold_percent: float = 50.0,
) -> Dict[str, Any]:
    """Backward-compatible name for the tenant volume-spike detector."""
    return detect_anomalies_volume_spike(
        transactions_per_tenant,
        tenant_ids,
        window_hours=window_hours,
        threshold_percent=threshold_percent,
    )


class AnomalyDetectionWorker:
    """Maintain a bounded, tenant-specific amount baseline for live ingestion."""

    def __init__(
        self,
        tenant_id: str,
        z_score_threshold: float = DEFAULT_z_score_threshold,
        window_hours: int = DEFAULT_rolling_window_hours,
        history_limit: int = 1000,
    ) -> None:
        if not tenant_id:
            raise ValueError("tenant_id is required")
        if z_score_threshold <= 0 or window_hours <= 0 or history_limit < 2:
            raise ValueError("Anomaly worker settings must be positive")
        self.tenant_id = tenant_id
        self.z_score_threshold = z_score_threshold
        self.window = timedelta(hours=window_hours)
        self._history: Deque[Tuple[Optional[datetime], float]] = deque(
            maxlen=history_limit
        )

    def ingest_transaction(self, transaction: Dict[str, Any]) -> Dict[str, Any]:
        if not isinstance(transaction, dict):
            raise ValueError("Transaction must be a mapping")
        transaction_tenant = transaction.get("tenant_id")
        if transaction_tenant and transaction_tenant != self.tenant_id:
            raise ValueError("Transaction tenant does not match worker tenant")
        amount = _transaction_amount(transaction)
        timestamp = _parse_timestamp(
            transaction.get("transaction_time", transaction.get("timestamp"))
        )
        if timestamp is not None:
            while self._history and self._history[0][0] is not None:
                previous_time = self._history[0][0]
                if timestamp - previous_time <= self.window:
                    break
                self._history.popleft()
        prior_values = [
            previous_amount
            for previous_time, previous_amount in self._history
            if timestamp is None
            or previous_time is None
            or timedelta(0) <= timestamp - previous_time <= self.window
        ]
        score = rolling_z_score(amount, deque(prior_values))
        self._history.append((timestamp, amount))
        return {
            "tenant_id": self.tenant_id,
            "z_score": score,
            "is_anomaly": abs(score) > self.z_score_threshold,
            "advisory": True,
        }

    def reset(self) -> None:
        self._history.clear()
