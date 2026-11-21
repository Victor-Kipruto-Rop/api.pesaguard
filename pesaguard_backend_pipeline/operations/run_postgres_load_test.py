"""Run a bounded benchmark against a disposable loopback PostgreSQL test database."""

from __future__ import annotations

import argparse
import json
import math
import os
import platform
import resource
import sys
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any
from urllib.parse import urlparse

try:
    import psycopg
    from psycopg import sql
except ImportError:
    import psycopg2 as psycopg
    from psycopg2 import sql


def _validate_target(database_url: str, count: int, concurrency: int, confirmed: bool) -> None:
    parsed = urlparse(database_url)
    if parsed.scheme not in {"postgres", "postgresql"}:
        raise ValueError("PostgreSQL load validation requires PostgreSQL")
    if parsed.hostname not in {"localhost", "127.0.0.1", "::1"}:
        raise ValueError("PostgreSQL load validation is restricted to loopback databases")
    if not any(marker in parsed.path.lstrip("/").lower() for marker in ("test", "perf")):
        raise ValueError("database name must include 'test' or 'perf' to guard production data")
    if not confirmed:
        raise ValueError("pass --confirm-isolated-test-db for the disposable benchmark database")
    if not 1 <= count <= 100_000:
        raise ValueError("count must be between 1 and 100000 synthetic rows")
    if not 1 <= concurrency <= 32:
        raise ValueError("concurrency must be between 1 and 32")


def _connect(database_url: str):
    return psycopg.connect(database_url)


def _read_probe(
    database_url: str,
    table_name: str,
    tenant_id: str,
    bucket: int,
) -> tuple[int, float]:
    connection = _connect(database_url)
    try:
        with connection.cursor() as cursor:
            started = time.perf_counter()
            cursor.execute(
                sql.SQL(
                    "SELECT count(*) FROM {} WHERE tenant_id = %s "
                    "AND trans_id >= %s AND trans_id < %s"
                ).format(sql.Identifier(table_name)),
                (tenant_id, bucket * 1000, (bucket + 1) * 1000),
            )
            return int(cursor.fetchone()[0]), (time.perf_counter() - started) * 1000
    finally:
        connection.close()


def run(
    database_url: str,
    count: int,
    concurrency: int,
    confirm_isolated_test_db: bool = False,
) -> dict[str, Any]:
    _validate_target(database_url, count, concurrency, confirm_isolated_test_db)
    table_name = f"pesaguard_pg_perf_{uuid.uuid4().hex[:12]}"
    connection = _connect(database_url)
    started = time.perf_counter()
    cpu_started = time.process_time()
    table_created = False
    try:
        with connection, connection.cursor() as cursor:
            cursor.execute(
                sql.SQL(
                    "CREATE UNLOGGED TABLE {} ("
                    "id bigint PRIMARY KEY, tenant_id varchar(64) NOT NULL, "
                    "trans_id bigint NOT NULL, amount numeric(18, 2) NOT NULL, "
                    "created_at timestamptz NOT NULL)"
                ).format(sql.Identifier(table_name))
            )
            table_created = True
            write_started = time.perf_counter()
            cursor.execute(
                sql.SQL(
                    "INSERT INTO {} (id, tenant_id, trans_id, amount, created_at) "
                    "SELECT n, 'tenant-' || (n %% 100), n, "
                    "(100 + (n %% 5000))::numeric(18, 2), now() - (n %% 86400) * interval '1 second' "
                    "FROM generate_series(1, %s) AS n"
                ).format(sql.Identifier(table_name)),
                (count,),
            )
            cursor.execute(
                sql.SQL("CREATE INDEX {} ON {} (tenant_id, trans_id)").format(
                    sql.Identifier(f"{table_name}_tenant_trans"), sql.Identifier(table_name)
                )
            )
            cursor.execute(sql.SQL("ANALYZE {}").format(sql.Identifier(table_name)))
            cursor.execute(
                sql.SQL("SELECT count(*), count(DISTINCT tenant_id) FROM {}").format(
                    sql.Identifier(table_name)
                )
            )
            row_count, tenant_count = cursor.fetchone()
            write_seconds = time.perf_counter() - write_started

        probe_started = time.perf_counter()
        with ThreadPoolExecutor(max_workers=concurrency) as executor:
            futures = [
                executor.submit(
                    _read_probe,
                    database_url,
                    table_name,
                    f"tenant-{index % 100}",
                    index % max(1, count // 1000),
                )
                for index in range(concurrency * 4)
            ]
            probe_results = [future.result() for future in as_completed(futures)]
        probe_seconds = time.perf_counter() - probe_started
        read_latencies = sorted(duration for _, duration in probe_results)

        def percentile(value: float) -> float | None:
            if not read_latencies:
                return None
            return round(read_latencies[max(0, math.ceil(len(read_latencies) * value) - 1)], 3)

        peak_rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        peak_rss_bytes = int(peak_rss if sys.platform == "darwin" else peak_rss * 1024)
        elapsed = time.perf_counter() - started
        return {
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "environment": "local-isolated-test-database",
            "scenario": "synthetic PostgreSQL tenant-scoped insert, index, and read probe",
            "runtime": {"python": platform.python_version(), "platform": platform.platform()},
            "requested_rows": count,
            "actual_rows": int(row_count),
            "tenant_count": int(tenant_count),
            "elapsed_seconds": round(elapsed, 3),
            "write_seconds": round(write_seconds, 3),
            "write_rows_per_second": round(count / write_seconds, 2) if write_seconds else 0,
            "read_probe_count": len(probe_results),
            "read_probe_seconds": round(probe_seconds, 3),
            "read_probe_rows": sum(rows for rows, _ in probe_results),
            "read_probe_rows_per_second": (
                round(sum(rows for rows, _ in probe_results) / probe_seconds, 2)
                if probe_seconds
                else 0
            ),
            "read_probe_latency_ms": {
                "p50": percentile(0.50),
                "p95": percentile(0.95),
                "p99": percentile(0.99),
                "maximum": round(max(read_latencies), 3) if read_latencies else None,
            },
            "concurrency": concurrency,
            "resources": {
                "process_cpu_seconds": round(time.process_time() - cpu_started, 6),
                "peak_process_rss_bytes": peak_rss_bytes,
                "database_server_metrics": None,
            },
            "evidence_class": "MEASURED",
            "passed": int(row_count) == count and int(tenant_count) == min(count, 100),
        }
    finally:
        try:
            if table_created:
                with connection, connection.cursor() as cursor:
                    cursor.execute(sql.SQL("DROP TABLE IF EXISTS {}").format(sql.Identifier(table_name)))
        finally:
            connection.close()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-n", "--count", type=int, default=10_000)
    parser.add_argument("-c", "--concurrency", type=int, default=8)
    parser.add_argument("--confirm-isolated-test-db", action="store_true")
    parser.add_argument("--json-path", default="performance/reports/postgres.json")
    args = parser.parse_args()
    database_url = os.getenv("PESAGUARD_PERF_DATABASE_URL", "").strip()
    if not database_url:
        raise SystemExit("Set PESAGUARD_PERF_DATABASE_URL to a disposable loopback test database")
    try:
        result = run(
            database_url,
            args.count,
            args.concurrency,
            confirm_isolated_test_db=args.confirm_isolated_test_db,
        )
    except ValueError as error:
        raise SystemExit(str(error)) from error

    try:
        from performance.benchmarks.report import write_report
    except ImportError:
        from report import write_report
    write_report(result, args.json_path)
    print(json.dumps(result, indent=2))
    if not result["passed"]:
        raise SystemExit("PostgreSQL load validation failed")


if __name__ == "__main__":
    main()
