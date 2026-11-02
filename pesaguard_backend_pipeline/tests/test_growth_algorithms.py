from datetime import datetime, timedelta, timezone

import pytest

from pesaguard_backend_pipeline.analytics.growth_algorithms import (
    ab_test_z_test,
    assign_experiment_variant,
    bayesian_ab_test,
    collaborative_recommendations,
    content_recommendations,
    dbscan,
    evaluate_lifecycle_triggers,
    fit_cox_ph,
    fit_logistic_regression,
    kmeans,
    markov_attribution,
    predict_clv,
    predict_propensity,
    rfm_segments,
    select_contextual_bandit_arm,
    standardize_features,
    _conversion_probability,
)


def test_rfm_segments_score_recency_frequency_and_monetary_value():
    as_of = datetime(2026, 10, 24, tzinfo=timezone.utc)
    transactions = [
        {"tenant_id": "tenant-a", "workspace_id": "recent", "occurred_at": as_of - timedelta(days=1), "amount": 100},
        {"tenant_id": "tenant-a", "workspace_id": "recent", "occurred_at": as_of - timedelta(days=3), "amount": 200},
        {"tenant_id": "tenant-a", "workspace_id": "stale", "occurred_at": as_of - timedelta(days=80), "amount": 20},
    ]

    result = rfm_segments(transactions, tenant_id="tenant-a", as_of=as_of)

    assert result["recent"]["frequency"] == 2
    assert result["recent"]["monetary"] == 300
    assert result["recent"]["recency_days"] == 1
    assert result["recent"]["segment"] == "active_high_value"
    assert result["stale"]["segment"] == "lapsed"


def test_rfm_rejects_invalid_amounts_and_timestamps():
    as_of = datetime(2026, 10, 24, tzinfo=timezone.utc)
    with pytest.raises(ValueError):
        rfm_segments(
            [{"tenant_id": "tenant-a", "workspace_id": "w", "occurred_at": "yesterday", "amount": -1}],
            tenant_id="tenant-a",
            as_of=as_of,
        )


def test_kmeans_and_dbscan_find_expected_clusters_deterministically():
    points = [(0.0, 0.0), (0.1, 0.0), (10.0, 10.0), (10.1, 10.0), (50.0, 50.0)]

    first = kmeans(points, clusters=3, seed=7)
    second = kmeans(points, clusters=3, seed=7)
    density = dbscan(points, epsilon=0.25, min_samples=2)

    assert first == second
    assert first[0] == first[1]
    assert first[2] == first[3]
    assert first[0] != first[2]
    assert density[:4][0] == density[:4][1]
    assert density[:4][2] == density[:4][3]
    assert density[4] == -1
    scaled = standardize_features([(0.0, 0.0), (10.0, 1.0), (20.0, 2.0)])
    assert [row[0] for row in scaled] == pytest.approx([row[1] for row in scaled])


def test_clv_uses_discounted_expected_contribution_not_transaction_volume():
    value = predict_clv(
        monthly_frequency=2,
        average_contribution=10,
        monthly_retention=0.5,
        monthly_discount_rate=0,
        horizon_months=2,
    )

    assert value == pytest.approx(30)


def test_recommendation_algorithms_exclude_already_used_items():
    collaborative = collaborative_recommendations(
        {
            "tenant-a": {
                "workspace-a": {"reconciliation": 5, "imports": 2},
                "workspace-b": {"reconciliation": 5, "multi_source": 4},
                "workspace-c": {"reconciliation": 1, "exports": 5},
            },
            "tenant-b": {
                "workspace-d": {"reconciliation": 5, "unrelated": 10},
            },
        },
        tenant_id="tenant-a",
        workspace_id="workspace-a",
    )
    content = content_recommendations(
        {"retail": 1.0, "high_volume": 1.0},
        {
            "multi_source": {"retail": 0.8, "high_volume": 0.9},
            "events": {"retail": 0.1, "low_volume": 1.0},
        },
    )

    assert collaborative[0]["item"] == "multi_source"
    assert all(item["item"] not in {"reconciliation", "imports"} for item in collaborative)
    assert content[0]["item"] == "multi_source"


def test_contextual_bandit_exploits_best_supported_arm_and_validates_dimensions():
    observations = {
        "banner-a": [((1.0, 0.0), 1), ((1.0, 1.0), 1)],
        "banner-b": [((1.0, 0.0), 0), ((1.0, 1.0), 0)],
    }

    assert select_contextual_bandit_arm(observations, context=(1.0, 0.0), alpha=0) == "banner-a"
    with pytest.raises(ValueError):
        select_contextual_bandit_arm(observations, context=(1.0,), alpha=0)


def test_logistic_propensity_model_fits_and_predicts_probabilities():
    features = [(-2.0,), (-1.0,), (1.0,), (2.0,)]
    model = fit_logistic_regression(features, [0, 0, 1, 1], iterations=500)

    assert predict_propensity(model, (2.0,)) > 0.8
    assert predict_propensity(model, (-2.0,)) < 0.2


def test_cox_ph_model_ranks_early_events_as_higher_risk():
    model = fit_cox_ph(
        features=[(2.0,), (1.0,), (-1.0,), (-2.0,)],
        durations=[1.0, 2.0, 4.0, 5.0],
        events=[1, 1, 1, 0],
        iterations=300,
    )

    assert model["coefficients"][0] > 0
    assert model["risk_scores"][0] > model["risk_scores"][-1]


def test_markov_attribution_uses_removal_effect_and_normalizes_credit():
    result = markov_attribution(
        [
            ["search", "email", "CONVERSION"],
            ["search", "social", "CONVERSION"],
            ["social", "NULL"],
        ]
    )

    assert result["search"] > result["social"] == result["email"] > 0
    assert sum(result.values()) == pytest.approx(1.0)


def test_markov_attribution_solves_highly_recurrent_paths_without_iteration_bias():
    path = ["repeat"] * 100 + ["CONVERSION"]

    assert _conversion_probability([path], None) == pytest.approx(1.0)


def test_ab_experiment_inference_has_defined_no_data_and_effect_results():
    first = assign_experiment_variant(
        tenant_id="tenant-a",
        experiment_id="onboarding-v1",
        subject_id="workspace-a",
        variants=("control", "treatment"),
        secret="s" * 32,
    )
    assert assign_experiment_variant(
        tenant_id="tenant-a",
        experiment_id="onboarding-v1",
        subject_id="workspace-a",
        variants=("control", "treatment"),
        secret="s" * 32,
    ) == first

    z_result = ab_test_z_test(
        control_successes=50,
        control_trials=100,
        treatment_successes=70,
        treatment_trials=100,
    )
    posterior = bayesian_ab_test(
        control_successes=50,
        control_trials=100,
        treatment_successes=70,
        treatment_trials=100,
        samples=5000,
        seed=1,
    )

    assert z_result["p_value_two_sided"] < 0.01
    assert z_result["treatment_rate"] > z_result["control_rate"]
    assert posterior["probability_treatment_better"] > 0.95
    with pytest.raises(ValueError):
        ab_test_z_test(control_successes=1, control_trials=0, treatment_successes=0, treatment_trials=0)


def test_lifecycle_triggers_enforce_time_windows_and_idempotency_keys():
    now = datetime(2026, 10, 26, 8, 0, tzinfo=timezone.utc)
    triggers = evaluate_lifecycle_triggers(
        {
            "tenant_id": "tenant-a",
            "workspace_id": "workspace-a",
            "events": [{"type": "USER_REGISTERED", "id": "reg-1", "occurred_at": now}],
            "configuration_started_at": now - timedelta(hours=25),
            "configuration_complete": False,
            "first_reconciliation_at": now - timedelta(days=8),
            "first_reconciliation_source_count": 1,
            "high_value_workspace": True,
            "feature_propensity": 0.8,
            "steady_activity_days": 7,
            "advanced_feature_adopted": False,
            "weekly_match_rate": 0.95,
            "monthly_usage_ratio": 0.81,
            "previous_monthly_usage_ratio": 0.79,
            "monthly_usage_period": "2026-10",
            "reconciled_transaction_count": 10_000,
            "previous_reconciled_transaction_count": 9_999,
            "workspace_created_at": now - timedelta(days=365),
            "last_active_at": now - timedelta(days=15),
            "last_ingestion_at": now - timedelta(days=15),
        },
        now=now,
    )

    types = {trigger["type"] for trigger in triggers}
    assert {
        "welcome",
        "configuration_abandonment",
        "secondary_feature_discovery",
        "weekly_digest",
        "usage_threshold",
        "milestone",
        "at_risk_check_in",
    } <= types
    assert len({trigger["idempotency_key"] for trigger in triggers}) == len(triggers)
    assert all(trigger["tenant_id"] == "tenant-a" for trigger in triggers)
    churn_triggers = evaluate_lifecycle_triggers(
        {
            "tenant_id": "tenant-a",
            "workspace_id": "workspace-a",
            "churned_at": now - timedelta(days=31),
        },
        now=now,
    )
    assert [trigger["type"] for trigger in churn_triggers] == ["win_back"]


def test_campaign_triggers_do_not_fire_for_missing_identity_or_future_events():
    now = datetime(2026, 10, 26, tzinfo=timezone.utc)
    with pytest.raises(ValueError):
        evaluate_lifecycle_triggers({"events": []}, now=now)

    assert evaluate_lifecycle_triggers(
        {
            "tenant_id": "tenant-a",
            "workspace_id": "workspace-a",
            "events": [{"type": "USER_REGISTERED", "id": "future", "occurred_at": now + timedelta(minutes=1)}],
        },
        now=now,
    ) == []
    assert evaluate_lifecycle_triggers(
        {
            "tenant_id": "tenant-a",
            "workspace_id": "workspace-a",
            "events": [{
                "type": "USER_REGISTERED",
                "id": "stale",
                "occurred_at": now - timedelta(days=2),
            }],
        },
        now=now,
    ) == []


def test_lifecycle_trigger_requires_all_activity_signals_to_be_stale():
    now = datetime(2026, 10, 26, 8, 0, tzinfo=timezone.utc)
    triggers = evaluate_lifecycle_triggers(
        {
            "tenant_id": "tenant-a",
            "workspace_id": "workspace-a",
            "last_active_at": now - timedelta(days=20),
            "last_ingestion_at": now - timedelta(days=2),
        },
        now=now,
    )

    assert "at_risk_check_in" not in {trigger["type"] for trigger in triggers}


def test_lifecycle_threshold_emails_require_observed_baselines():
    now = datetime(2026, 10, 26, 8, 0, tzinfo=timezone.utc)
    triggers = evaluate_lifecycle_triggers(
        {
            "tenant_id": "tenant-a",
            "workspace_id": "workspace-a",
            "monthly_usage_ratio": 0.99,
            "monthly_usage_period": "2026-10",
            "reconciled_transaction_count": 10_001,
        },
        now=now,
    )

    assert not {
        "usage_threshold",
        "milestone",
    } & {trigger["type"] for trigger in triggers}


def test_lifecycle_rejects_invalid_model_scores_and_match_rates():
    now = datetime(2026, 10, 26, 8, 0, tzinfo=timezone.utc)
    with pytest.raises(ValueError):
        evaluate_lifecycle_triggers(
            {
                "tenant_id": "tenant-a",
                "workspace_id": "workspace-a",
                "weekly_match_rate": 1.5,
            },
            now=now,
        )
    with pytest.raises(ValueError):
        evaluate_lifecycle_triggers(
            {
                "tenant_id": "tenant-a",
                "workspace_id": "workspace-a",
                "feature_propensity": float("nan"),
                "high_value_threshold": 0.5,
                "first_reconciliation_at": now - timedelta(days=8),
                "first_reconciliation_source_count": 1,
                "high_value_workspace": True,
                "steady_activity_days": 7,
            },
            now=now,
        )
