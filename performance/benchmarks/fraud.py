"""Benchmark PesaGuard fraud scoring against bounded, tenant-isolated synthetic history."""

from __future__ import annotations

import argparse
import json
import math
import platform
import resource
import statistics
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

BACKEND_ROOT = Path(__file__).resolve().parents[2] / "pesaguard_backend_pipeline"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from fraud_risk_engine import assess_transaction

try:
    from .report import write_report
except ImportError:
    from report import write_report


def _percentile(samples: list[float], percentile: float) -> float | None:
    if not samples:
        return None
    ordered = sorted(samples)
    return round(ordered[max(0, math.ceil(len(ordered) * percentile) - 1)], 3)


def run(count: int, tenant_count: int) -> dict[str, Any]:
    histories: dict[str, list[dict[str, str]]] = {
        f"perf-tenant-{tenant:03d}": [] for tenant in range(tenant_count)
    }
    decisions: dict[str, int] = {}
    latencies: list[float] = []
    now = datetime.now(UTC)
    local_now = now.astimezone(ZoneInfo("Africa/Nairobi"))
    started = time.perf_counter()
    cpu_started = time.process_time()

    for index in range(count):
        tenant = f"perf-tenant-{index % tenant_count:03d}"
        customer = f"2547{index % 100_000_000:08d}"
        transaction = {
            "TransID": f"FRAUD-PERF-{index:09d}",
            "TransAmount": str(1_000 + (index % 250_000)),
            "MSISDN": customer,
            "BusinessShortCode": f"PERF-{index % tenant_count:03d}",
            "TransTime": local_now.strftime("%Y%m%d%H%M%S"),
            "tenant_id": tenant,
        }
        history = histories[tenant]
        operation_started = time.perf_counter()
        decision = assess_transaction(transaction, history)
        latencies.append((time.perf_counter() - operation_started) * 1000)
        decisions[decision.risk_level] = decisions.get(decision.risk_level, 0) + 1
        history.append(transaction)
        if len(history) > 20:
            del history[0]

    elapsed = time.perf_counter() - started
    peak_rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    peak_rss_bytes = int(peak_rss if sys.platform == "darwin" else peak_rss * 1024)
    return {
        "generated_at": datetime.now(UTC).isoformat(),
        "environment": "local-synthetic",
        "scenario": "in-process fraud scoring with tenant-partitioned synthetic history",
        "runtime": {"python": platform.python_version(), "platform": platform.platform()},
        "synthetic_transactions": count,
        "synthetic_tenants": tenant_count,
        "history_limit_per_tenant": 20,
        "elapsed_seconds": round(elapsed, 6),
        "assessments_per_second": round(count / elapsed, 2) if elapsed else 0,
        "decision_latency_ms": {
            "average": round(statistics.fmean(latencies), 3) if latencies else None,
            "p50": _percentile(latencies, 0.50),
            "p90": _percentile(latencies, 0.90),
            "p95": _percentile(latencies, 0.95),
            "p99": _percentile(latencies, 0.99),
            "maximum": round(max(latencies), 3) if latencies else None,
        },
        "risk_levels": decisions,
        "resources": {
            "process_cpu_seconds": round(time.process_time() - cpu_started, 6),
            "peak_process_rss_bytes": peak_rss_bytes,
            "host_cpu_percent": None,
            "database": None,
            "redis": None,
            "workers": None,
        },
        "evidence_class": "MEASURED",
        "limitations": [
            "In-process scoring only; no persistence, queue, or customer data was used.",
            "Peak RSS is process high-water mark, not a host-wide memory sample.",
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--count", type=int, default=1000)
    parser.add_argument("--tenants", type=int, default=10)
    parser.add_argument("--json-path", default="performance/reports/fraud.json")
    args = parser.parse_args()
    if not 1 <= args.count <= 100_000:
        raise SystemExit("--count must be between 1 and 100000 synthetic transactions")
    if not 1 <= args.tenants <= 100:
        raise SystemExit("--tenants must be between 1 and 100")
    result = run(args.count, args.tenants)
    write_report(result, args.json_path)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
