"""Benchmark PesaGuard's in-process reconciliation decision path on synthetic data."""

from __future__ import annotations

import argparse
import json
import math
import platform
import statistics
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

try:
    import resource
except ImportError:  # pragma: no cover - Windows
    resource = None

ROOT = Path(__file__).resolve().parents[2]
for import_root in (ROOT, ROOT / "src", ROOT / "pesaguard_backend_pipeline"):
    if str(import_root) not in sys.path:
        sys.path.insert(0, str(import_root))

from reconciliation_engine import evaluate_transaction

try:
    from .report import write_report
except ImportError:
    from report import write_report


def _transaction(index: int, tenant_index: int) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    transaction_id = f"PERF-{index:09d}"
    amount_minor = 10_000 + (index % 500_000)
    amount = f"{amount_minor // 100}.{amount_minor % 100:02d}"
    now_utc = datetime.now(UTC)
    timestamp = now_utc.astimezone(ZoneInfo("Africa/Nairobi")).strftime("%Y%m%d%H%M%S")
    phone = f"2547{(index % 100_000_000):08d}"
    event = {
        "TransID": transaction_id,
        "TransAmount": amount,
        "MSISDN": phone,
        "TransTime": timestamp,
        "BusinessShortCode": "600000",
    }
    candidates = [{
        "internal_ref": f"ORD-{index:09d}",
        "amount": amount,
        "phone_number": phone,
        "timestamp": now_utc.isoformat(),
        "status": "pending",
        "tenant_id": f"perf-tenant-{tenant_index:03d}",
    }]
    return event, candidates


def _percentile(samples: list[float], percentile: float) -> float | None:
    if not samples:
        return None
    ordered = sorted(samples)
    return round(ordered[max(0, math.ceil(len(ordered) * percentile) - 1)], 3)


def run(count: int, tenant_count: int) -> dict[str, Any]:
    seen_by_tenant: dict[str, set[str]] = {}
    latencies_ms: list[float] = []
    statuses: dict[str, int] = {}
    started = time.perf_counter()
    cpu_started = time.process_time()

    for index in range(count):
        tenant = f"perf-tenant-{index % tenant_count:03d}"
        seen = seen_by_tenant.setdefault(tenant, set())
        event, candidates = _transaction(index, index % tenant_count)
        operation_started = time.perf_counter()
        outcome = evaluate_transaction(
            event,
            candidates,
            seen,
            tenant_settings={"tenant_id": tenant},
        )
        latencies_ms.append((time.perf_counter() - operation_started) * 1000)
        status = str(outcome.get("status", "unknown"))
        statuses[status] = statuses.get(status, 0) + 1
        seen.add(event["TransID"])

    elapsed = time.perf_counter() - started
    process_cpu_seconds = time.process_time() - cpu_started
    peak_rss_bytes = None
    if resource is not None:
        peak_rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        peak_rss_bytes = int(peak_rss if sys.platform == "darwin" else peak_rss * 1024)
    return {
        "generated_at": datetime.now(UTC).isoformat(),
        "environment": "local-synthetic",
        "scenario": "in-process reconciliation evaluation (no persistence or financial side effects)",
        "runtime": {"python": platform.python_version(), "platform": platform.platform()},
        "synthetic_transactions": count,
        "synthetic_tenants": tenant_count,
        "elapsed_seconds": round(elapsed, 6),
        "transactions_per_second": round(count / elapsed, 2) if elapsed else 0,
        "decisions_per_second": round(count / elapsed, 2) if elapsed else 0,
        "matched_decisions": statuses.get("matched", 0),
        "matched_decisions_per_second": (
            round(statuses.get("matched", 0) / elapsed, 2) if elapsed else 0
        ),
        "decision_latency_ms": {
            "average": round(statistics.fmean(latencies_ms), 3) if latencies_ms else None,
            "p50": _percentile(latencies_ms, 0.50),
            "p90": _percentile(latencies_ms, 0.90),
            "p95": _percentile(latencies_ms, 0.95),
            "p99": _percentile(latencies_ms, 0.99),
            "maximum": round(max(latencies_ms), 3) if latencies_ms else None,
        },
        "statuses": statuses,
        "resources": {
            "process_cpu_seconds": round(process_cpu_seconds, 6),
            "peak_process_rss_bytes": peak_rss_bytes,
            "host_cpu_percent": None,
            "database": None,
            "redis": None,
            "workers": None,
        },
        "evidence_class": "MEASURED",
        "limitations": [
            "In-process decision logic only; no HTTP, database, queue, fraud, or M-Pesa provider was exercised.",
            "Peak RSS is process high-water mark, not a host-wide memory sample.",
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--count", type=int, default=1000)
    parser.add_argument("--tenants", type=int, default=10)
    parser.add_argument("--json-path", default="performance/reports/reconciliation.json")
    parser.add_argument("--baseline-json")
    parser.add_argument("--max-regression-percent", type=float, default=10)
    args = parser.parse_args()
    if not 1 <= args.count <= 100_000:
        raise SystemExit("--count must be between 1 and 100000 synthetic transactions")
    if not 1 <= args.tenants <= 100:
        raise SystemExit("--tenants must be between 1 and 100")
    if not math.isfinite(args.max_regression_percent) or not 0 <= args.max_regression_percent <= 100:
        raise SystemExit("--max-regression-percent must be between 0 and 100")

    result = run(args.count, args.tenants)
    if args.baseline_json:
        try:
            baseline = json.loads(Path(args.baseline_json).read_text(encoding="utf-8"))
            baseline_rate = float(baseline["transactions_per_second"])
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise SystemExit("Baseline report must contain transactions_per_second") from exc
        if not math.isfinite(baseline_rate) or baseline_rate <= 0:
            raise SystemExit("Baseline transactions_per_second must be positive and finite")
        change_percent = (result["transactions_per_second"] - baseline_rate) / baseline_rate * 100
        result["baseline_comparison"] = {
            "baseline_transactions_per_second": baseline_rate,
            "change_percent": round(change_percent, 2),
            "maximum_regression_percent": args.max_regression_percent,
            "passed": change_percent >= -args.max_regression_percent,
        }
        result["evidence_class"] = "FAILED" if not result["baseline_comparison"]["passed"] else "MEASURED"

    write_report(result, args.json_path)
    print(json.dumps(result, indent=2))
    if result.get("baseline_comparison", {}).get("passed") is False:
        raise SystemExit("Reconciliation performance regression exceeded the configured limit")


if __name__ == "__main__":
    main()
