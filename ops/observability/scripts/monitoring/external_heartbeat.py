#!/usr/bin/env python3
"""Ping an off-VPS dead-man switch only while the alerting pipeline works."""

from __future__ import annotations

import json
import os
import time
from urllib.parse import quote, urlsplit
from urllib.request import Request, urlopen

PROMETHEUS = "http://prometheus:9090/api/v1/query?query="
JOBS = {"prometheus", "alertmanager", "blackbox-exporter"}


def _read_json(url: str) -> dict:
    with urlopen(url, timeout=5) as response:
        if response.status != 200:
            raise RuntimeError("Monitoring query failed")
        return json.load(response)


def pipeline_healthy() -> bool:
    query = 'up{job=~"prometheus|alertmanager|blackbox-exporter"}'
    result = _read_json(PROMETHEUS + quote(query, safe=""))
    if result.get("status") != "success":
        return False
    targets = result.get("data", {}).get("result", [])
    healthy = {
        row.get("metric", {}).get("job")
        for row in targets
        if row.get("value", [None, None])[1] == "1"
    }
    if not JOBS <= healthy:
        return False
    failures = _read_json(PROMETHEUS + quote("sum(increase(alertmanager_notifications_failed_total[5m]))", safe=""))
    rows = failures.get("data", {}).get("result", [])
    return failures.get("status") == "success" and (not rows or float(rows[0]["value"][1]) == 0)


def ping(url: str) -> None:
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
        raise ValueError("External heartbeat URL must be an HTTPS URL without userinfo or fragment")
    with urlopen(Request(url, headers={"User-Agent": "PesaGuard-Monitoring/1"}), timeout=5) as response:
        if response.status != 200:
            raise RuntimeError("External heartbeat rejected")


def main() -> None:
    url = os.environ.get("MONITORING_EXTERNAL_HEARTBEAT_URL", "")
    if not url:
        raise SystemExit("MONITORING_EXTERNAL_HEARTBEAT_URL is required")
    # Validate before entering the loop. Never print the secret URL or urllib
    # exceptions, which can contain it.
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
        raise SystemExit("MONITORING_EXTERNAL_HEARTBEAT_URL must be a valid HTTPS URL")
    while True:
        try:
            if pipeline_healthy():
                ping(url)
            else:
                print("Monitoring pipeline unhealthy; external heartbeat withheld.", flush=True)
        except Exception as exc:
            print(f"External monitoring check failed: {type(exc).__name__}.", flush=True)
        time.sleep(60)


if __name__ == "__main__":
    main()
