"""Deterministic, privacy-conscious algorithms for workspace growth analytics."""

from __future__ import annotations

import math
import random
import hashlib
import hmac
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping, Sequence


def _matrix(values: Sequence[Sequence[float]]) -> list[list[float]]:
    if not values:
        raise ValueError("at least one observation is required")
    rows = [[float(value) for value in row] for row in values]
    width = len(rows[0])
    if not width or any(len(row) != width for row in rows):
        raise ValueError("observations must have the same non-zero feature width")
    if any(not math.isfinite(value) for row in rows for value in row):
        raise ValueError("features must be finite numbers")
    return rows


def standardize_features(values: Sequence[Sequence[float]]) -> list[list[float]]:
    """Z-score numeric features so scale differences do not dominate clustering."""
    rows = _matrix(values)
    means = [sum(row[column] for row in rows) / len(rows) for column in range(len(rows[0]))]
    deviations = [
        math.sqrt(sum((row[column] - means[column]) ** 2 for row in rows) / len(rows))
        for column in range(len(rows[0]))
    ]
    return [
        [
            (row[column] - means[column]) / deviations[column]
            if deviations[column] else 0.0
            for column in range(len(row))
        ]
        for row in rows
    ]


def assign_experiment_variant(
    *,
    tenant_id: str,
    experiment_id: str,
    subject_id: str,
    variants: Sequence[str],
    secret: str,
    weights: Sequence[float] | None = None,
) -> str:
    """Assign a workspace to a stable, weighted experiment variant using HMAC."""
    if not tenant_id or not experiment_id or not subject_id or len(secret.encode("utf-8")) < 32:
        raise ValueError("tenant, experiment, subject, and a 32-byte secret are required")
    if not variants or len(set(variants)) != len(variants) or any(not variant for variant in variants):
        raise ValueError("variants must be a non-empty list of unique names")
    allocation = [1.0] * len(variants) if weights is None else [float(weight) for weight in weights]
    if len(allocation) != len(variants) or any(not math.isfinite(value) or value <= 0 for value in allocation):
        raise ValueError("variant weights must be finite, positive, and match variants")
    digest = hmac.new(
        secret.encode("utf-8"),
        f"{tenant_id}:{experiment_id}:{subject_id}".encode("utf-8"),
        hashlib.sha256,
    ).digest()
    bucket = int.from_bytes(digest[:8], "big") / 2**64 * sum(allocation)
    for variant, weight in zip(variants, allocation):
        bucket -= weight
        if bucket < 0:
            return variant
    return variants[-1]


def _timestamp(value: Any) -> datetime:
    if not isinstance(value, datetime):
        raise ValueError("event timestamps must be datetime values")
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("event timestamps must be timezone-aware")
    return value.astimezone(timezone.utc)


def _finite_number(value: Any, name: str) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError(f"{name} must be a finite number") from exc
    if not math.isfinite(number):
        raise ValueError(f"{name} must be a finite number")
    return number


def _distance_squared(left: Sequence[float], right: Sequence[float]) -> float:
    return sum((a - b) ** 2 for a, b in zip(left, right))


def rfm_segments(
    transactions: Sequence[Mapping[str, Any]],
    *,
    tenant_id: str,
    as_of: datetime,
    lapsed_after_days: int = 60,
) -> dict[str, dict[str, Any]]:
    """Aggregate tenant-provided transactions and assign relative 1-5 RFM scores."""
    reference = _timestamp(as_of)
    if not isinstance(tenant_id, str) or not tenant_id.strip():
        raise ValueError("tenant_id is required")
    if lapsed_after_days < 1:
        raise ValueError("lapsed_after_days must be positive")
    totals: dict[str, dict[str, Any]] = {}
    for transaction in transactions:
        workspace = transaction.get("workspace_id")
        if not isinstance(workspace, str) or not workspace.strip():
            raise ValueError("every transaction requires a workspace_id")
        if transaction.get("tenant_id") != tenant_id:
            raise ValueError("transactions must belong to the requested tenant")
        occurred_at = _timestamp(transaction.get("occurred_at"))
        amount = float(transaction.get("amount"))
        if not math.isfinite(amount) or amount < 0:
            raise ValueError("transaction amounts must be finite and non-negative")
        if occurred_at > reference:
            raise ValueError("transaction timestamps cannot be in the future")
        current = totals.setdefault(
            workspace,
            {"frequency": 0, "monetary": 0.0, "recency_days": None},
        )
        current["frequency"] += 1
        current["monetary"] += amount
        days = (reference - occurred_at).total_seconds() / 86400
        current["recency_days"] = min(current["recency_days"] or days, days)

    if not totals:
        return {}
    rows = list(totals.items())

    def score(key: str, *, higher_is_better: bool) -> dict[str, int]:
        ordered = sorted(rows, key=lambda pair: pair[1][key], reverse=higher_is_better)
        result: dict[str, int] = {}
        for index, (workspace, _) in enumerate(ordered):
            percentile = 1.0 if len(ordered) == 1 else 1 - index / (len(ordered) - 1)
            result[workspace] = min(5, max(1, math.ceil(percentile * 5)))
        return result

    recency_scores = score("recency_days", higher_is_better=False)
    frequency_scores = score("frequency", higher_is_better=True)
    monetary_scores = score("monetary", higher_is_better=True)
    for workspace, values in rows:
        r_score = recency_scores[workspace]
        f_score = frequency_scores[workspace]
        m_score = monetary_scores[workspace]
        days = values["recency_days"]
        if days > lapsed_after_days:
            segment = "lapsed"
        elif days <= 30 and f_score >= 4 and m_score >= 4:
            segment = "active_high_value"
        elif days > 30:
            segment = "at_risk"
        else:
            segment = "active"
        values.update({
            "recency_days": int(days),
            "r_score": r_score,
            "f_score": f_score,
            "m_score": m_score,
            "rfm_score": r_score + f_score + m_score,
            "segment": segment,
        })
    return totals


def kmeans(
    points: Sequence[Sequence[float]],
    *,
    clusters: int,
    seed: int = 0,
    max_iterations: int = 100,
) -> list[int]:
    """Cluster numeric workspace feature vectors with reproducible Lloyd iterations."""
    rows = _matrix(points)
    if not 1 <= clusters <= len(rows):
        raise ValueError("clusters must be between one and the number of observations")
    if max_iterations < 1:
        raise ValueError("max_iterations must be positive")
    rng = random.Random(seed)
    best_labels: list[int] | None = None
    best_inertia = math.inf
    for _ in range(min(10, max(1, len(rows) * 2))):
        centroids = [rows[rng.randrange(len(rows))][:]]
        while len(centroids) < clusters:
            distances = [min(_distance_squared(row, center) for center in centroids) for row in rows]
            total_distance = sum(distances)
            if total_distance == 0:
                candidate = next((row for row in rows if row not in centroids), centroids[0])
            else:
                threshold = rng.random() * total_distance
                running = 0.0
                candidate = rows[-1]
                for row, distance in zip(rows, distances):
                    running += distance
                    if running >= threshold:
                        candidate = row
                        break
            centroids.append(candidate[:])
        labels = [-1] * len(rows)
        for _ in range(max_iterations):
            updated = [min(range(clusters), key=lambda index: _distance_squared(row, centroids[index])) for row in rows]
            next_centroids = []
            for cluster in range(clusters):
                members = [row for row, label in zip(rows, updated) if label == cluster]
                next_centroids.append(
                    [sum(row[column] for row in members) / len(members) for column in range(len(rows[0]))]
                    if members else centroids[cluster]
                )
            if updated == labels and next_centroids == centroids:
                break
            labels, centroids = updated, next_centroids
        inertia = sum(_distance_squared(row, centroids[label]) for row, label in zip(rows, labels))
        if inertia < best_inertia:
            best_labels, best_inertia = labels[:], inertia
    return best_labels or []


def dbscan(
    points: Sequence[Sequence[float]],
    *,
    epsilon: float,
    min_samples: int,
) -> list[int]:
    """Density-based clustering; points labelled -1 are noise."""
    rows = _matrix(points)
    if not math.isfinite(epsilon) or epsilon <= 0 or min_samples < 1:
        raise ValueError("epsilon and min_samples must be positive")
    neighbors = [
        [j for j, candidate in enumerate(rows) if _distance_squared(point, candidate) <= epsilon ** 2]
        for point in rows
    ]
    labels = [-2] * len(rows)
    cluster = 0
    for point in range(len(rows)):
        if labels[point] != -2:
            continue
        if len(neighbors[point]) < min_samples:
            labels[point] = -1
            continue
        labels[point] = cluster
        seeds = list(neighbors[point])
        visited = set(seeds)
        index = 0
        while index < len(seeds):
            candidate = seeds[index]
            if labels[candidate] == -1:
                labels[candidate] = cluster
            if labels[candidate] == -2:
                labels[candidate] = cluster
                if len(neighbors[candidate]) >= min_samples:
                    for neighbor in neighbors[candidate]:
                        if neighbor not in visited:
                            visited.add(neighbor)
                            seeds.append(neighbor)
            index += 1
        cluster += 1
    return labels


def predict_clv(
    *,
    monthly_frequency: float,
    average_contribution: float,
    monthly_retention: float,
    monthly_discount_rate: float,
    horizon_months: int,
) -> float:
    """Estimate discounted contribution value, requiring actual contribution inputs."""
    values = (monthly_frequency, average_contribution, monthly_retention, monthly_discount_rate)
    if any(not math.isfinite(value) for value in values):
        raise ValueError("CLV inputs must be finite")
    if monthly_frequency < 0 or average_contribution < 0:
        raise ValueError("frequency and contribution must be non-negative")
    if not 0 <= monthly_retention <= 1 or monthly_discount_rate < 0:
        raise ValueError("retention must be in [0, 1] and discount rate non-negative")
    if not 1 <= horizon_months <= 600:
        raise ValueError("horizon_months must be between 1 and 600")
    monthly_contribution = monthly_frequency * average_contribution
    return sum(
        monthly_contribution * monthly_retention ** month / (1 + monthly_discount_rate) ** month
        for month in range(horizon_months)
    )


def _cosine(left: Mapping[str, float], right: Mapping[str, float]) -> float:
    if any(
        not math.isfinite(float(value))
        for values in (left, right)
        for value in values.values()
    ):
        raise ValueError("recommendation features must be finite")
    keys = left.keys() & right.keys()
    numerator = sum(left[key] * right[key] for key in keys)
    left_norm = math.sqrt(sum(value * value for value in left.values()))
    right_norm = math.sqrt(sum(value * value for value in right.values()))
    return numerator / (left_norm * right_norm) if left_norm and right_norm else 0.0


def collaborative_recommendations(
    interactions: Mapping[str, Mapping[str, Mapping[str, float]]],
    *,
    tenant_id: str,
    workspace_id: str,
    limit: int = 5,
) -> list[dict[str, Any]]:
    """Recommend unadopted modules using positive cosine-similar workspace signals."""
    if not tenant_id or not workspace_id or limit < 1:
        raise ValueError("tenant_id, workspace_id, and a positive limit are required")
    tenant_interactions = interactions.get(tenant_id, {})
    target = tenant_interactions.get(workspace_id)
    if target is None:
        return []
    if any(
        not math.isfinite(float(value)) or float(value) < 0
        for items in tenant_interactions.values()
        for value in items.values()
    ):
        raise ValueError("interaction strengths must be finite and non-negative")
    scores: defaultdict[str, float] = defaultdict(float)
    for other_id, other in tenant_interactions.items():
        if other_id == workspace_id:
            continue
        similarity = _cosine(target, other)
        if similarity <= 0:
            continue
        for item, strength in other.items():
            if item not in target:
                scores[item] += similarity * float(strength)
    return [
        {"item": item, "score": score}
        for item, score in sorted(scores.items(), key=lambda pair: (-pair[1], pair[0]))[:limit]
    ]


def content_recommendations(
    profile: Mapping[str, float],
    items: Mapping[str, Mapping[str, float]],
    *,
    limit: int = 5,
) -> list[dict[str, Any]]:
    """Rank items by cosine similarity between workspace and item features."""
    if limit < 1:
        raise ValueError("limit must be positive")
    if any(not math.isfinite(float(value)) or float(value) < 0 for value in profile.values()):
        raise ValueError("profile features must be finite and non-negative")
    ranked = [
        {"item": item, "score": _cosine(profile, features)}
        for item, features in items.items()
    ]
    return sorted(ranked, key=lambda row: (-row["score"], row["item"]))[:limit]


def _solve(matrix: list[list[float]], vector: list[float]) -> list[float]:
    size = len(vector)
    augmented = [matrix[row][:] + [vector[row]] for row in range(size)]
    for column in range(size):
        pivot = max(range(column, size), key=lambda row: abs(augmented[row][column]))
        if abs(augmented[pivot][column]) < 1e-12:
            raise ValueError("model matrix is singular")
        augmented[column], augmented[pivot] = augmented[pivot], augmented[column]
        scale = augmented[column][column]
        augmented[column] = [value / scale for value in augmented[column]]
        for row in range(size):
            if row == column:
                continue
            factor = augmented[row][column]
            augmented[row] = [
                current - factor * pivot_value
                for current, pivot_value in zip(augmented[row], augmented[column])
            ]
    return [augmented[row][-1] for row in range(size)]


def select_contextual_bandit_arm(
    observations: Mapping[str, Sequence[tuple[Sequence[float], float]]],
    *,
    context: Sequence[float],
    alpha: float = 1.0,
    ridge: float = 1.0,
) -> str:
    """Select a banner/action using disjoint LinUCB with deterministic tie-breaking."""
    candidate = [float(value) for value in context]
    if not candidate or any(not math.isfinite(value) for value in candidate):
        raise ValueError("context must contain finite features")
    if not observations or alpha < 0 or ridge <= 0:
        raise ValueError("arms are required; alpha must be non-negative and ridge positive")
    scores = {}
    for arm, history in observations.items():
        matrix = [[ridge if i == j else 0.0 for j in range(len(candidate))] for i in range(len(candidate))]
        target = [0.0] * len(candidate)
        for feature_values, reward in history:
            feature = [float(value) for value in feature_values]
            reward = float(reward)
            if len(feature) != len(candidate) or not math.isfinite(reward) or not 0 <= reward <= 1:
                raise ValueError("observations must match context width and rewards must be in [0, 1]")
            if any(not math.isfinite(value) for value in feature):
                raise ValueError("observation features must be finite")
            for i in range(len(candidate)):
                target[i] += feature[i] * reward
                for j in range(len(candidate)):
                    matrix[i][j] += feature[i] * feature[j]
        weights = _solve(matrix, target)
        inverse_context = _solve(matrix, candidate)
        uncertainty = math.sqrt(max(0.0, sum(a * b for a, b in zip(candidate, inverse_context))))
        scores[arm] = sum(a * b for a, b in zip(candidate, weights)) + alpha * uncertainty
    return min(scores, key=lambda arm: (-scores[arm], arm))


def fit_logistic_regression(
    features: Sequence[Sequence[float]],
    labels: Sequence[int],
    *,
    learning_rate: float = 0.05,
    iterations: int = 1000,
    l2: float = 0.01,
) -> dict[str, Any]:
    """Fit binary logistic regression using batch gradient descent and L2 regularization."""
    rows = _matrix(features)
    if len(rows) != len(labels) or any(label not in (0, 1) for label in labels) or len(set(labels)) != 2:
        raise ValueError("each feature row needs a binary label")
    if not 0 < learning_rate <= 1 or iterations < 1 or l2 < 0:
        raise ValueError("invalid optimizer settings")
    weights = [0.0] * (len(rows[0]) + 1)
    for _ in range(iterations):
        gradient = [0.0] * len(weights)
        for row, label in zip(rows, labels):
            augmented = [1.0, *row]
            linear = max(-35.0, min(35.0, sum(a * b for a, b in zip(augmented, weights))))
            error = 1 / (1 + math.exp(-linear)) - label
            for index, value in enumerate(augmented):
                gradient[index] += error * value
        scale = 1 / len(rows)
        weights[0] -= learning_rate * gradient[0] * scale
        for index in range(1, len(weights)):
            weights[index] -= learning_rate * (gradient[index] * scale + l2 * weights[index])
    return {"intercept": weights[0], "coefficients": weights[1:], "algorithm": "logistic-regression-v1"}


def predict_propensity(model: Mapping[str, Any], features: Sequence[float]) -> float:
    values = [float(value) for value in features]
    coefficients = model.get("coefficients")
    if not isinstance(coefficients, Sequence) or len(coefficients) != len(values):
        raise ValueError("feature width must match model coefficients")
    linear = float(model["intercept"]) + sum(float(a) * b for a, b in zip(coefficients, values))
    if not math.isfinite(linear):
        raise ValueError("model inputs must be finite")
    linear = max(-35.0, min(35.0, linear))
    return 1 / (1 + math.exp(-linear))


def fit_cox_ph(
    features: Sequence[Sequence[float]],
    durations: Sequence[float],
    events: Sequence[int],
    *,
    iterations: int = 500,
    learning_rate: float = 0.05,
    l2: float = 0.01,
) -> dict[str, Any]:
    """Fit a regularized Cox proportional-hazards model with Breslow ties."""
    rows = _matrix(features)
    times = [float(value) for value in durations]
    if len(rows) != len(times) or len(rows) != len(events) or not any(events):
        raise ValueError("features, durations, and events must align and contain an observed event")
    if any(not math.isfinite(time) or time <= 0 for time in times) or any(event not in (0, 1) for event in events):
        raise ValueError("durations must be positive finite values and events binary")
    if iterations < 1 or not 0 < learning_rate <= 1 or l2 < 0:
        raise ValueError("invalid optimizer settings")
    coefficients = [0.0] * len(rows[0])
    event_count = sum(events)
    ordered_event_times = sorted({times[i] for i, event in enumerate(events) if event})
    for _ in range(iterations):
        gradient = [0.0] * len(coefficients)
        for index, (row, event) in enumerate(zip(rows, events)):
            if not event:
                continue
            risk_set = [candidate for candidate, duration in zip(rows, times) if duration >= times[index]]
            etas = [max(-35.0, min(35.0, sum(a * b for a, b in zip(candidate, coefficients)))) for candidate in risk_set]
            exp_etas = [math.exp(eta) for eta in etas]
            denominator = sum(exp_etas)
            gradient = [
                current + row[column] - sum(weight * candidate[column] for weight, candidate in zip(exp_etas, risk_set)) / denominator
                for column, current in enumerate(gradient)
            ]
        for index in range(len(coefficients)):
            coefficients[index] += learning_rate * (
                gradient[index] / event_count - l2 * coefficients[index]
            )
    risk_scores = [
        math.exp(max(-35.0, min(35.0, sum(a * b for a, b in zip(row, coefficients)))))
        for row in rows
    ]
    baseline_hazard = []
    for event_time in ordered_event_times:
        risk = sum(
            math.exp(max(-35.0, min(35.0, sum(a * b for a, b in zip(row, coefficients)))))
            for row, duration in zip(rows, times)
            if duration >= event_time
        )
        tied_events = sum(1 for duration, event in zip(times, events) if duration == event_time and event)
        baseline_hazard.append({"time": event_time, "hazard": tied_events / risk})
    return {
        "coefficients": coefficients,
        "risk_scores": risk_scores,
        "baseline_hazard": baseline_hazard,
        "algorithm": "cox-ph-breslow-v1",
    }


def predict_cox_survival(model: Mapping[str, Any], features: Sequence[float], *, horizon: float) -> float:
    """Estimate survival through a horizon from a fitted Cox model and Breslow baseline."""
    values = [float(value) for value in features]
    coefficients = model.get("coefficients")
    if not isinstance(coefficients, Sequence) or len(values) != len(coefficients):
        raise ValueError("feature width must match model coefficients")
    if not math.isfinite(horizon) or horizon < 0:
        raise ValueError("horizon must be finite and non-negative")
    risk = math.exp(max(-35.0, min(35.0, sum(float(a) * b for a, b in zip(coefficients, values)))))
    cumulative_hazard = sum(
        float(point["hazard"])
        for point in model.get("baseline_hazard", [])
        if float(point["time"]) <= horizon
    )
    return math.exp(-cumulative_hazard * risk)


def _conversion_probability(paths: Sequence[Sequence[str]], removed: str | None) -> float:
    transitions: defaultdict[str, defaultdict[str, int]] = defaultdict(lambda: defaultdict(int))
    for path in paths:
        normalized = ["START"]
        for state in path:
            if state == removed:
                normalized.append("NULL")
                break
            normalized.append(state)
            if state in {"CONVERSION", "NULL"}:
                break
        if normalized[-1] not in {"CONVERSION", "NULL"}:
            normalized.append("NULL")
        for source, target in zip(normalized, normalized[1:]):
            transitions[source][target] += 1
    outgoing = {
        source: {target: count / sum(destinations.values()) for target, count in destinations.items()}
        for source, destinations in transitions.items()
    }
    states = sorted(set(outgoing) - {"START", "CONVERSION", "NULL"})
    state_indexes = {state: index for index, state in enumerate(states)}
    system = [
        [1.0 if row == column else 0.0 for column in range(len(states))]
        for row in range(len(states))
    ]
    conversion_probabilities = [0.0] * len(states)
    for state, row in state_indexes.items():
        for target, probability in outgoing.get(state, {}).items():
            if target == "CONVERSION":
                conversion_probabilities[row] += probability
            elif target in state_indexes:
                system[row][state_indexes[target]] -= probability
    probabilities = (
        _solve(system, conversion_probabilities)
        if states
        else []
    )
    return sum(
        probability
        * (
            1.0
            if target == "CONVERSION"
            else probabilities[state_indexes[target]]
            if target in state_indexes
            else 0.0
        )
        for target, probability in outgoing.get("START", {}).items()
    )


def markov_attribution(paths: Sequence[Sequence[str]]) -> dict[str, float]:
    """Assign conversion credit by normalized first-order Markov removal effects."""
    valid_paths = [list(path) for path in paths if path]
    if not valid_paths:
        return {}
    if any(any(not isinstance(state, str) or not state for state in path) for path in valid_paths):
        raise ValueError("journey states must be non-empty strings")
    channels = sorted({state for path in valid_paths for state in path if state not in {"START", "CONVERSION", "NULL"}})
    baseline = _conversion_probability(valid_paths, None)
    effects = {channel: max(0.0, baseline - _conversion_probability(valid_paths, channel)) for channel in channels}
    total = sum(effects.values())
    if total <= 0:
        return {}
    return {channel: effect / total for channel, effect in effects.items()}


def ab_test_z_test(
    *,
    control_successes: int,
    control_trials: int,
    treatment_successes: int,
    treatment_trials: int,
) -> dict[str, float]:
    """Two-sided pooled two-proportion z-test with explicit sample validation."""
    values = (control_successes, control_trials, treatment_successes, treatment_trials)
    if any(not isinstance(value, int) for value in values):
        raise ValueError("experiment counts must be integers")
    if control_trials < 1 or treatment_trials < 1:
        raise ValueError("each experiment arm requires at least one observation")
    if not 0 <= control_successes <= control_trials or not 0 <= treatment_successes <= treatment_trials:
        raise ValueError("success counts must be between zero and trials")
    control_rate = control_successes / control_trials
    treatment_rate = treatment_successes / treatment_trials
    pooled = (control_successes + treatment_successes) / (control_trials + treatment_trials)
    standard_error = math.sqrt(pooled * (1 - pooled) * (1 / control_trials + 1 / treatment_trials))
    z_score = (treatment_rate - control_rate) / standard_error if standard_error else 0.0
    p_value = math.erfc(abs(z_score) / math.sqrt(2))
    return {
        "control_rate": control_rate,
        "treatment_rate": treatment_rate,
        "difference": treatment_rate - control_rate,
        "z_score": z_score,
        "p_value_two_sided": p_value,
    }


def bayesian_ab_test(
    *,
    control_successes: int,
    control_trials: int,
    treatment_successes: int,
    treatment_trials: int,
    samples: int = 20_000,
    seed: int = 0,
) -> dict[str, float]:
    """Estimate posterior conversion rates and P(treatment > control), Beta(1,1) prior."""
    ab_test_z_test(
        control_successes=control_successes,
        control_trials=control_trials,
        treatment_successes=treatment_successes,
        treatment_trials=treatment_trials,
    )
    if samples < 100:
        raise ValueError("at least 100 posterior samples are required")
    rng = random.Random(seed)
    control_a = control_successes + 1
    control_b = control_trials - control_successes + 1
    treatment_a = treatment_successes + 1
    treatment_b = treatment_trials - treatment_successes + 1
    wins = 0
    for _ in range(samples):
        control = rng.betavariate(control_a, control_b)
        treatment = rng.betavariate(treatment_a, treatment_b)
        wins += treatment > control
    return {
        "control_posterior_mean": control_a / (control_a + control_b),
        "treatment_posterior_mean": treatment_a / (treatment_a + treatment_b),
        "probability_treatment_better": wins / samples,
        "samples": float(samples),
    }


def evaluate_lifecycle_triggers(
    snapshot: Mapping[str, Any],
    *,
    now: datetime,
    feature_propensity: float | None = None,
    high_value_threshold: float = 0.7,
) -> list[dict[str, Any]]:
    """Create deterministic lifecycle email intents; delivery still enforces consent."""
    current = _timestamp(now)
    if not math.isfinite(high_value_threshold) or not 0 <= high_value_threshold <= 1:
        raise ValueError("high_value_threshold must be in [0, 1]")
    tenant_id = snapshot.get("tenant_id")
    workspace_id = snapshot.get("workspace_id")
    if not isinstance(tenant_id, str) or not tenant_id.strip():
        raise ValueError("tenant_id is required")
    if not isinstance(workspace_id, str) or not workspace_id.strip():
        raise ValueError("workspace_id is required")
    propensity = (
        feature_propensity
        if feature_propensity is not None
        else snapshot.get("feature_propensity")
    )
    propensity_score = (
        _finite_number(propensity, "feature_propensity")
        if propensity is not None
        else None
    )
    if propensity_score is not None and not 0 <= propensity_score <= 1:
        raise ValueError("feature_propensity must be in [0, 1]")
    steady_activity_days = _finite_number(
        snapshot.get("steady_activity_days", 0),
        "steady_activity_days",
    )
    if steady_activity_days < 0:
        raise ValueError("steady_activity_days must be non-negative")

    triggers: list[dict[str, Any]] = []

    def add(kind: str, identity: str, details: Mapping[str, Any] | None = None) -> None:
        triggers.append({
            "type": kind,
            "tenant_id": tenant_id,
            "workspace_id": workspace_id,
            "idempotency_key": f"growth:{kind}:{workspace_id}:{identity}",
            "eligible_at": current.isoformat(),
            "details": dict(details or {}),
        })

    events = snapshot.get("events", [])
    if not isinstance(events, Sequence):
        raise ValueError("events must be a sequence")
    for event in events:
        if not isinstance(event, Mapping):
            raise ValueError("events must be objects")
        if event.get("type") == "USER_REGISTERED":
            event_id = event.get("id")
            occurred_at = _timestamp(event.get("occurred_at"))
            if (
                timedelta(0) <= current - occurred_at <= timedelta(hours=24)
                and isinstance(event_id, str)
                and event_id
            ):
                add("welcome", event_id)

    configuration_started = snapshot.get("configuration_started_at")
    if configuration_started is not None and not snapshot.get("configuration_complete", False):
        started = _timestamp(configuration_started)
        if current - started >= timedelta(hours=24):
            add("configuration_abandonment", started.isoformat())

    first_reconciliation = snapshot.get("first_reconciliation_at")
    propensity = feature_propensity
    if propensity is None:
        propensity = snapshot.get("feature_propensity")
    if (
        first_reconciliation is not None
        and snapshot.get("advanced_feature_adopted") is False
        and snapshot.get("first_reconciliation_source_count") == 1
        and snapshot.get("high_value_workspace") is True
    ):
        first = _timestamp(first_reconciliation)
        if first <= current and steady_activity_days >= 7:
            if propensity_score is not None and propensity_score >= high_value_threshold:
                add("secondary_feature_discovery", first.isoformat(), {"propensity": propensity_score})

    weekly_match_rate = snapshot.get("weekly_match_rate")
    if weekly_match_rate is not None:
        weekly_match_rate = _finite_number(weekly_match_rate, "weekly_match_rate")
        if not 0 <= weekly_match_rate <= 1:
            raise ValueError("weekly_match_rate must be in [0, 1]")
    if (
        current.weekday() == 0
        and (current.hour, current.minute) >= (8, 0)
        and weekly_match_rate is not None
        and snapshot.get("churned_at") is None
    ):
        iso_year, iso_week, _ = current.isocalendar()
        add("weekly_digest", f"{iso_year}-W{iso_week:02d}", {"match_rate": weekly_match_rate})

    usage = snapshot.get("monthly_usage_ratio")
    period = snapshot.get("monthly_usage_period")
    if usage is not None:
        usage = _finite_number(usage, "monthly_usage_ratio")
        if usage < 0:
            raise ValueError("monthly usage ratio must be finite and non-negative")
        previous_usage_value = snapshot.get("previous_monthly_usage_ratio")
        if previous_usage_value is not None:
            previous_usage = _finite_number(
                previous_usage_value,
                "previous_monthly_usage_ratio",
            )
            if previous_usage < 0:
                raise ValueError("previous monthly usage ratio must be non-negative")
            if not isinstance(period, str) or not period:
                raise ValueError("monthly usage period is required when usage is provided")
            for threshold in (0.8, 0.95):
                if previous_usage < threshold <= usage:
                    add("usage_threshold", f"{period}:{int(threshold * 100)}", {"threshold": threshold, "usage_ratio": usage})

    reconciled_count_value = snapshot.get("reconciled_transaction_count")
    previous_reconciled_count_value = snapshot.get("previous_reconciled_transaction_count")
    if reconciled_count_value is not None and previous_reconciled_count_value is not None:
        if (
            isinstance(reconciled_count_value, bool)
            or not isinstance(reconciled_count_value, int)
            or isinstance(previous_reconciled_count_value, bool)
            or not isinstance(previous_reconciled_count_value, int)
            or reconciled_count_value < 0
            or previous_reconciled_count_value < 0
        ):
            raise ValueError("reconciliation counts must be non-negative integers")
        if previous_reconciled_count_value < 10_000 <= reconciled_count_value:
            add(
                "milestone",
                "reconciled-10000",
                {"reconciled_transaction_count": reconciled_count_value},
            )
    created_at = snapshot.get("workspace_created_at")
    if created_at is not None:
        created = _timestamp(created_at)
        anniversary_year = current.year - created.year
        if anniversary_year >= 1:
            try:
                anniversary = created.replace(year=current.year)
            except ValueError:
                anniversary = created.replace(year=current.year, day=28)
            if anniversary <= current and anniversary.date() == current.date():
                add(
                    "milestone",
                    f"anniversary-{anniversary.date().isoformat()}",
                    {"anniversary_years": anniversary_year},
                )

    churned_at = snapshot.get("churned_at")
    if churned_at is not None:
        churn = _timestamp(churned_at)
        if current - churn >= timedelta(days=30):
            add("win_back", churn.isoformat())
    else:
        activity_dates = [
            _timestamp(snapshot[key])
            for key in ("last_active_at", "last_ingestion_at")
            if snapshot.get(key) is not None
        ]
        if any(value > current for value in activity_dates):
            raise ValueError("activity timestamps cannot be in the future")
        if activity_dates and current - max(activity_dates) >= timedelta(days=14):
            add("at_risk_check_in", max(activity_dates).isoformat())

    unique: dict[str, dict[str, Any]] = {}
    for trigger in triggers:
        unique.setdefault(trigger["idempotency_key"], trigger)
    return list(unique.values())
