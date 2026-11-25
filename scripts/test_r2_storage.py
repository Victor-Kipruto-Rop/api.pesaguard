#!/usr/bin/env python3
"""Opt-in live Cloudflare R2 round-trip smoke test."""

from __future__ import annotations

import os
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

def main() -> int:
    if os.getenv("PESAGUARD_RUN_LIVE_R2_TEST") != "1":
        print(
            "R2 live test skipped: set PESAGUARD_RUN_LIVE_R2_TEST=1 only in authorized staging.",
            file=sys.stderr,
        )
        return 2

    from pesaguard_backend_pipeline.r2_storage import R2ObjectStore
    os.environ.setdefault("PESAGUARD_DOCUMENT_STORAGE", "r2")
    key = f"r2-smoke/tenant=phase12-verification/source=health/year=2026/month=11/day=24/{uuid.uuid4().hex}/health.txt"
    payload = b"PesaGuard R2 document-storage smoke test"
    store = R2ObjectStore()
    store.put(key, payload, "text/plain")
    try:
        received = store.get(key)
        if received != payload:
            raise RuntimeError("R2 readback payload mismatch")
        print("R2 smoke test passed: put, get, and readback")
        return 0
    finally:
        store.delete(key)


if __name__ == "__main__":
    raise SystemExit(main())
