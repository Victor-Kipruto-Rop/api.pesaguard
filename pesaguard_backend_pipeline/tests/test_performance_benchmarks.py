from __future__ import annotations

import json

import pytest
from operations import run_endpoint_load_test, run_postgres_load_test

from performance.benchmarks import fraud, reconciliation
from performance.benchmarks import redis as redis_benchmark
from performance.benchmarks.report import write_report


def test_synthetic_reconciliation_benchmark_reports_only_measured_decisions():
    result = reconciliation.run(count=25, tenant_count=5)

    assert result["synthetic_transactions"] == 25
    assert result["synthetic_tenants"] == 5
    assert sum(result["statuses"].values()) == 25
    assert result["statuses"] == {"matched": 25}
    assert result["matched_decisions_per_second"] > 0
    assert result["transactions_per_second"] > 0
    assert result["decision_latency_ms"]["p95"] is not None
    assert result["resources"]["database"] is None


def test_synthetic_fraud_benchmark_uses_tenant_partitioned_history():
    result = fraud.run(count=30, tenant_count=3)

    assert result["synthetic_transactions"] == 30
    assert result["synthetic_tenants"] == 3
    assert sum(result["risk_levels"].values()) == 30
    assert result["assessments_per_second"] > 0


def test_benchmark_html_escapes_report_data_and_json_is_machine_readable(tmp_path):
    json_path, html_path = write_report(
        {"scenario": "<script>alert(1)</script>", "value": "measured"},
        str(tmp_path / "report.json"),
    )

    assert json.loads(json_path.read_text())["value"] == "measured"
    assert "<script>" not in html_path.read_text()
    assert "&lt;script&gt;" in html_path.read_text()


def test_redis_benchmark_rejects_non_loopback_targets_before_connecting():
    with pytest.raises(ValueError, match="loopback"):
        redis_benchmark.run("redis://redis.example.invalid:6379/0", count=1)


@pytest.mark.parametrize(
    ("database_url", "count", "concurrency", "confirmed", "message"),
    [
        ("sqlite:///dev.db", 1, 1, True, "requires PostgreSQL"),
        ("postgresql://user:pass@db.example.invalid/pesaguard_test", 1, 1, True, "loopback"),
        ("postgresql://user:pass@localhost/pesaguard", 1, 1, True, "database name"),
        ("postgresql://user:pass@localhost/pesaguard_test", 1, 1, False, "confirm"),
        ("postgresql://user:pass@localhost/pesaguard_test", 100_001, 1, True, "count"),
    ],
)
def test_postgres_benchmark_rejects_unsafe_targets_before_connecting(
    database_url,
    count,
    concurrency,
    confirmed,
    message,
):
    with pytest.raises(ValueError, match=message):
        run_postgres_load_test.run(
            database_url,
            count,
            concurrency,
            confirm_isolated_test_db=confirmed,
        )


def test_http_load_runner_blocks_production_domain():
    with pytest.raises(ValueError, match="production"):
        run_endpoint_load_test.validate_target("https://api.pesaguard.co.ke/livez", True)
