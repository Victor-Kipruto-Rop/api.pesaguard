#!/usr/bin/env python3
"""Opt-in live Cloudflare R2 round-trip smoke test."""

from __future__ import annotations

import os
import uuid

from pesaguard_backend_pipeline.r2_storage import R2ObjectStore


def main() -> int:
    os.environ.setdefault("PESAGUARD_DOCUMENT_STORAGE", "r2")
    key = f"r2-smoke/{uuid.uuid4().hex}/health.txt"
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
