"""Sample loopback Prometheus metrics while a separate load test is running."""

from __future__ import annotations

import argparse
import json
import math
import statistics
import time
from datetime import UTC, datetime
from urllib.error import URLError
from urllib.parse import urlencode, urlparse
from urllib.request import urlopen

try:
    from .report import write_report
except ImportError:
    from report import write_report


QUERIES = {
    "api_requests_per_second": "pesaguard_requests_per_second",
    "api_error_rate": "pesaguard_error_rate",
    "api_p50_latency_ms": "pesaguard_request_p50_ms",
    "api_p95_latency_ms": "pesaguard_request_p95_ms",
    "api_p99_latency_ms": "pesaguard_request_p99_ms",
    "host_cpu_percent": "pesaguard_cpu_percent",
    "host_ram_percent": "pesaguard_ram_percent",
    "database_active_connections": "pesaguard_db_connections",
    "database_pool_usage": "pesaguard_db_pool_usage",
    "database_query_p95_ms": "pesaguard_db_query_p95_ms",
    "database_locks": "pesaguard_db_locks",
    "kafka_max_consumer_lag": "pesaguard_kafka_consumer_lag_max",
    "transaction_outbox_pending": "pesaguard_transaction_outbox_pending",
    "reconciliation_outbox_pending": "pesaguard_reconciliation_outbox_pending",
    "reconciliation_processing": "pesaguard_reconciliation_processing",
    "reconciliation_p95_seconds": "pesaguard_reconciliation_latency_p95_seconds",
    "postgres_active_sessions": "sum(pg_stat_activity_count)",
    "postgres_commits_per_second": "sum(rate(pg_stat_database_xact_commit[1m]))",
    "postgres_rollbacks_per_second": "sum(rate(pg_stat_database_xact_rollback[1m]))",
    "redis_memory_bytes": "redis_memory_used_bytes",
    "redis_commands_per_second": "rate(redis_commands_processed_total[1m])",
    "redis_cache_hit_ratio": (
        "sum(rate(redis_keyspace_hits_total[5m])) / "
        "clamp_min(sum(rate(redis_keyspace_hits_total[5m]) + "
        "rate(redis_keyspace_misses_total[5m])), 1)"
    ),
}


def _validate_target(base_url: str) -> str:
    parsed = urlparse(base_url)
    if (
        parsed.scheme not in {"http", "https"}
        or parsed.hostname not in {"localhost", "127.0.0.1", "::1"}
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("Prometheus sampling is restricted to a loopback URL without credentials")
    return base_url.rstrip("/")


def _query(base_url: str, expression: str) -> float | None:
    url = f"{base_url}/api/v1/query?{urlencode({'query': expression})}"
    with urlopen(url, timeout=3) as response:
        payload = json.load(response)
    if payload.get("status") != "success":
        raise RuntimeError("Prometheus returned a failed metric query")
    result = payload.get("data", {}).get("result", [])
    if not result:
        return None
    try:
        return float(result[0]["value"][1])
    except (KeyError, IndexError, TypeError, ValueError) as error:
        raise RuntimeError("Prometheus returned an invalid metric value") from error


def run(base_url: str, duration_seconds: int, interval_seconds: int) -> dict[str, object]:
    base_url = _validate_target(base_url)
    if not 10 <= duration_seconds <= 21_600:
        raise ValueError("duration must be between 10 seconds and 6 hours")
    if not 5 <= interval_seconds <= 60:
        raise ValueError("sampling interval must be between 5 and 60 seconds")

    samples: dict[str, list[float]] = {name: [] for name in QUERIES}
    unavailable: set[str] = set()
    started_at = datetime.now(UTC)
    deadline = time.monotonic() + duration_seconds
    while True:
        for name, expression in QUERIES.items():
            try:
                value = _query(base_url, expression)
            except (OSError, URLError) as error:
                raise RuntimeError(
                    f"Prometheus query failed for {name} ({type(error).__name__})"
                ) from error
            if value is None or not math.isfinite(value):
                unavailable.add(name)
            else:
                samples[name].append(value)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(interval_seconds, remaining))

    summary: dict[str, dict[str, float | int | None]] = {}
    for name, values in samples.items():
        summary[name] = {
            "samples": len(values),
            "minimum": round(min(values), 4) if values else None,
            "average": round(statistics.fmean(values), 4) if values else None,
            "maximum": round(max(values), 4) if values else None,
        }
    return {
        "generated_at": datetime.now(UTC).isoformat(),
        "started_at": started_at.isoformat(),
        "environment": "local-prometheus",
        "scenario": "loopback service telemetry sample during a separately executed load test",
        "sample_interval_seconds": interval_seconds,
        "requested_duration_seconds": duration_seconds,
        "sampled_metrics": summary,
        "unavailable_metrics": sorted(unavailable),
        "evidence_class": "MEASURED",
        "note": "The sampler observes exported values; it does not generate application load.",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prometheus-url", default="http://127.0.0.1:9090")
    parser.add_argument("--duration-seconds", type=int, default=60)
    parser.add_argument("--interval-seconds", type=int, default=5)
    parser.add_argument("--json-path", default="performance/reports/prometheus.json")
    args = parser.parse_args()
    try:
        result = run(args.prometheus_url, args.duration_seconds, args.interval_seconds)
    except (ValueError, RuntimeError) as error:
        raise SystemExit(str(error)) from error
    write_report(result, args.json_path)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
