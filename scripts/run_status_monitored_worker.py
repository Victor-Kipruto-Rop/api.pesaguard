#!/usr/bin/env python3
"""Run a long-lived PesaGuard worker while reporting authenticated heartbeats."""

from __future__ import annotations

import argparse
import logging
import os
import signal
import socket
import subprocess
import sys
import threading
import time
from urllib.parse import urlsplit

import requests

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logger = logging.getLogger("pesaguard.status_worker")
SERVICE_IDS = {
    "transaction-ingestion", "transaction-processing", "reconciliation",
    "notifications-email", "background-processing", "workflow-scheduler", "webhooks",
}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--service-id", action="append", required=True)
    parser.add_argument("--interval-seconds", type=int, default=30)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        parser.error("A worker command must follow --.")
    if not set(args.service_id) <= SERVICE_IDS or len(set(args.service_id)) != len(args.service_id):
        parser.error("Service IDs must be unique canonical heartbeat IDs.")

    api_url = os.getenv("PESAGUARD_API_URL", "https://api.pesaguard.co.ke").rstrip("/")
    parsed_api = urlsplit(api_url)
    if (parsed_api.scheme != "https" or not parsed_api.hostname
            or parsed_api.hostname not in {
                "api.pesaguard.co.ke", "pesaguard-staging-api.onrender.com",
            }
            or parsed_api.username or parsed_api.password or parsed_api.query
            or parsed_api.fragment or parsed_api.path):
        parser.error("PESAGUARD_API_URL must be an HTTPS PesaGuard API origin.")
    token = os.getenv("PESAGUARD_STATUS_HEARTBEAT_TOKEN", "")
    instance_id = os.getenv("RENDER_INSTANCE_ID") or socket.gethostname()
    environment = os.getenv("PESAGUARD_ENVIRONMENT", "production")
    stop = threading.Event()
    child: subprocess.Popen | None = None

    def report() -> None:
        if len(token) < 32:
            logger.warning("Status heartbeat is disabled: heartbeat token is not configured.")
            return
        while not stop.is_set():
            started = time.monotonic()
            try:
                for service_id in args.service_id:
                    response = requests.post(
                        f"{api_url}/internal/status/heartbeat",
                        json={
                            "serviceId": service_id,
                            "instanceId": instance_id,
                            "status": "operational",
                            "environment": environment,
                        },
                        headers={"Authorization": f"Bearer {token}"},
                        timeout=(3, 5),
                    )
                    response.raise_for_status()
                    if response.status_code != 202:
                        logger.warning("Status heartbeat for %s returned HTTP %s.", service_id, response.status_code)
            except requests.RequestException as exc:
                logger.warning("Status heartbeat could not be delivered: %s", type(exc).__name__)
            elapsed = time.monotonic() - started
            stop.wait(max(5, args.interval_seconds - elapsed))

    def forward_signal(signum, _frame) -> None:
        stop.set()
        if child is not None and child.poll() is None:
            child.send_signal(signum)

    signal.signal(signal.SIGTERM, forward_signal)
    signal.signal(signal.SIGINT, forward_signal)

    heartbeat_thread = threading.Thread(target=report, name="status-heartbeat", daemon=True)
    try:
        child = subprocess.Popen(command)
        heartbeat_thread.start()
        return_code = child.wait()
        return int(return_code or 0)
    finally:
        stop.set()
        heartbeat_thread.join(timeout=6)
        if child is not None and child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=20)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()


if __name__ == "__main__":
    raise SystemExit(main())
