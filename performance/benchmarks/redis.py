"""Run a bounded Redis GET/SET latency probe using an isolated key namespace."""

from __future__ import annotations

import argparse
import json
import math
import os
import statistics
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from urllib.parse import urlparse

try:
    import redis
except ImportError as exc:  # pragma: no cover - dependency installation
    raise SystemExit("Install the API requirements before running the Redis benchmark") from exc


def _percentile(samples: list[float], percentile: float) -> float | None:
    if not samples:
        return None
    values = sorted(samples)
    index = max(0, math.ceil(len(values) * percentile) - 1)
    return round(values[index], 3)


def run(
    redis_url: str,
    count: int,
    concurrency: int = 1,
    confirm_isolated_redis: bool = False,
) -> dict[str, object]:
    parsed = urlparse(redis_url)
    if parsed.scheme not in {"redis", "rediss"} or not parsed.hostname:
        raise ValueError("REDIS_URL must be a Redis connection URL")
    if parsed.hostname.lower() not in {"localhost", "127.0.0.1", "::1"}:
        raise ValueError("Redis benchmarks are restricted to loopback Redis instances")
    if not 1 <= count <= 10_000:
        raise ValueError("count must be between 1 and 10000 operations")
    if not 1 <= concurrency <= 32:
        raise ValueError("concurrency must be between 1 and 32")
    if not confirm_isolated_redis:
        raise ValueError("pass --confirm-isolated-redis for a disposable Redis instance")

    client = redis.Redis.from_url(
        redis_url,
        socket_connect_timeout=2,
        socket_timeout=2,
        max_connections=concurrency,
        decode_responses=True,
    )
    client.ping()
    stats_before = client.info("stats")
    run_prefix = f"pesaguard:perf:{uuid.uuid4().hex}:"
    def exercise(index: int) -> tuple[float, float, bool]:
        key = f"{run_prefix}{index}"
        operation_started = time.perf_counter()
        client.set(key, str(index), ex=300)
        write_ms = (time.perf_counter() - operation_started) * 1000
        operation_started = time.perf_counter()
        value = client.get(key)
        read_ms = (time.perf_counter() - operation_started) * 1000
        return write_ms, read_ms, value == str(index)

    started = time.perf_counter()
    try:
        with ThreadPoolExecutor(max_workers=concurrency) as executor:
            results = list(executor.map(exercise, range(count)))
        write_samples = [result[0] for result in results]
        read_samples = [result[1] for result in results]
        succeeded = sum(result[2] for result in results)
        if succeeded != count:
            raise RuntimeError("Redis benchmark read-after-write verification failed")
        stats_after = client.info("stats")
        memory_after = client.info("memory")
    finally:
        try:
            cursor = 0
            while True:
                cursor, keys = client.scan(cursor=cursor, match=f"{run_prefix}*", count=500)
                if keys:
                    client.delete(*keys)
                if cursor == 0:
                    break
        finally:
            client.close()
    elapsed = time.perf_counter() - started
    hits_delta = int(stats_after.get("keyspace_hits", 0)) - int(stats_before.get("keyspace_hits", 0))
    misses_delta = int(stats_after.get("keyspace_misses", 0)) - int(stats_before.get("keyspace_misses", 0))
    cache_lookups = hits_delta + misses_delta
    return {
        "generated_at": datetime.now(UTC).isoformat(),
        "environment": "local-synthetic",
        "scenario": "loopback Redis concurrent SET/GET with temporary expiring keys",
        "operations_requested": count * 2,
        "verified_round_trips": succeeded,
        "concurrency": concurrency,
        "elapsed_seconds": round(elapsed, 6),
        "operations_per_second": round(count * 2 / elapsed, 2) if elapsed else 0,
        "set_latency_ms": {
            "average": round(statistics.fmean(write_samples), 3) if write_samples else None,
            "p50": _percentile(write_samples, 0.50),
            "p95": _percentile(write_samples, 0.95),
            "p99": _percentile(write_samples, 0.99),
            "maximum": round(max(write_samples), 3) if write_samples else None,
        },
        "get_latency_ms": {
            "average": round(statistics.fmean(read_samples), 3) if read_samples else None,
            "p50": _percentile(read_samples, 0.50),
            "p95": _percentile(read_samples, 0.95),
            "p99": _percentile(read_samples, 0.99),
            "maximum": round(max(read_samples), 3) if read_samples else None,
        },
        "redis_memory_bytes": int(memory_after["used_memory"]),
        "cache_hit_ratio": round(hits_delta / cache_lookups, 5) if cache_lookups else None,
        "evidence_class": "MEASURED",
        "limitations": ["Sequential single-client probe; it does not estimate concurrent Redis capacity."],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--count", type=int, default=500)
    parser.add_argument("--concurrency", type=int, default=1)
    parser.add_argument("--confirm-isolated-redis", action="store_true")
    parser.add_argument("--json-path", default="performance/reports/redis.json")
    args = parser.parse_args()
    redis_url = os.getenv("PESAGUARD_PERF_REDIS_URL", "")
    if not redis_url:
        raise SystemExit("Set PESAGUARD_PERF_REDIS_URL to an isolated loopback Redis instance")
    try:
        result = run(
            redis_url,
            args.count,
            args.concurrency,
            confirm_isolated_redis=args.confirm_isolated_redis,
        )
    except (ValueError, redis.RedisError) as exc:
        raise SystemExit(str(exc)) from exc
    from report import write_report

    write_report(result, args.json_path)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
