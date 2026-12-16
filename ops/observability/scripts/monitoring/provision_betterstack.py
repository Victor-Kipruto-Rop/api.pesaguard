#!/usr/bin/env python3
"""Idempotently create off-VPS checks and store their secret URLs privately."""

from __future__ import annotations

import json
import os
import shlex
import tempfile
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[2]
SECRETS = ROOT / "monitoring" / ".env.external"
BASE = "https://incidents.betterstack.com"
MONITORS = {
    "PesaGuard API readiness": "https://api.pesaguard.co.ke/readyz",
    "PesaGuard application": "https://app.pesaguard.co.ke/",
    "PesaGuard public website": "https://www.pesaguard.co.ke/",
    "PesaGuard documentation": "https://docs.pesaguard.co.ke/",
    "PesaGuard Status homepage": "https://status.pesaguard.co.ke/",
}
HEARTBEATS = {
    "MONITORING_EXTERNAL_HEARTBEAT_URL": ("PesaGuard monitoring pipeline", 60, 120),
    "STATUS_EXTERNAL_HEARTBEAT_URL": ("PesaGuard Status worker", 60, 120),
    "STATUS_BACKUP_HEARTBEAT_URL": ("PesaGuard Status backup", 86400, 7200),
}
ORDER = (
    "BETTERSTACK_API_TOKEN", "BETTERSTACK_TEAM_ID", "BETTERSTACK_TEAM_NAME",
    "BETTERSTACK_ALERTMANAGER_WEBHOOK_URL", *HEARTBEATS,
    "RESEND_SMTP_PASSWORD", "ALERT_EMAIL_FROM", "ALERT_EMAIL_TO",
)


def read_secrets() -> dict[str, str]:
    if not SECRETS.exists():
        raise RuntimeError("Copy monitoring/.env.external.example to monitoring/.env.external first")
    if SECRETS.stat().st_mode & 0o077:
        raise RuntimeError("monitoring/.env.external must have mode 0600")
    values: dict[str, str] = {}
    for raw in SECRETS.read_text().splitlines():
        line = raw.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            parsed = shlex.split(value, comments=False)
            values[key.strip()] = parsed[0] if parsed else ""
    return values


def write_secrets(values: dict[str, str]) -> None:
    fd, name = tempfile.mkstemp(prefix=".env.external.", dir=SECRETS.parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w") as stream:
            stream.write("# Secret Better Stack credentials and heartbeat URLs. Never commit.\n")
            for key in ORDER:
                stream.write(f"{key}={shlex.quote(values.get(key, ''))}\n")
        os.replace(name, SECRETS)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def api(token: str, method: str, path: str, body: dict | None = None) -> dict:
    url = BASE + path
    request = Request(
        url,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        method=method,
    )
    try:
        with urlopen(request, timeout=10) as response:
            return json.load(response)
    except HTTPError as exc:
        # Never print response bodies: providers can echo secret URLs or tokens.
        raise RuntimeError(f"Better Stack {method} {path.split('?')[0]} returned HTTP {exc.code}") from None
    except URLError as exc:
        raise RuntimeError(f"Better Stack request failed: {type(exc.reason).__name__}") from None


def list_all(token: str, path: str, query: dict[str, str]) -> list[dict]:
    items: list[dict] = []
    next_path = path + "?" + urlencode({**query, "per_page": "250"})
    while next_path:
        page = api(token, "GET", next_path)
        items.extend(page.get("data", []))
        next_url = page.get("pagination", {}).get("next")
        if next_url:
            parsed = urlsplit(next_url)
            if parsed.scheme != "https" or parsed.netloc != "incidents.betterstack.com":
                raise RuntimeError("Better Stack returned an unexpected pagination host")
            next_path = parsed.path + ("?" + parsed.query if parsed.query else "")
        else:
            next_path = ""
    return items


def provision(values: dict[str, str]) -> dict[str, str]:
    token = values.get("BETTERSTACK_API_TOKEN", "")
    if not token:
        raise RuntimeError("Set BETTERSTACK_API_TOKEN in monitoring/.env.external")
    team_id = values.get("BETTERSTACK_TEAM_ID", "")
    team_name = values.get("BETTERSTACK_TEAM_NAME", "")
    team_query = {"team_id": team_id} if team_id else {}
    query_suffix = "?" + urlencode(team_query) if team_query else ""

    monitors = list_all(token, "/api/v6/monitors", team_query)
    by_name = {item.get("attributes", {}).get("pronounceable_name"): item for item in monitors}
    by_url = {item.get("attributes", {}).get("url"): item for item in monitors}
    for name, url in MONITORS.items():
        existing = by_name.get(name)
        if existing:
            if existing.get("attributes", {}).get("url") != url:
                raise RuntimeError(f"Existing monitor {name!r} has a different URL")
            print(f"Monitor already exists: {name}")
            continue
        if url in by_url:
            print(f"Monitor already covers: {name}")
            continue
        api(token, "POST", "/api/v6/monitors" + query_suffix, {
            "url": url, "monitor_type": "status", "pronounceable_name": name,
            "check_frequency": 180, "request_timeout": 10,
            "confirmation_period": 60, "recovery_period": 60,
        })
        print(f"Created monitor: {name}")

    heartbeats = list_all(token, "/api/v5/heartbeats", team_query)
    by_name = {item.get("attributes", {}).get("name"): item for item in heartbeats}
    for key, (name, period, grace) in HEARTBEATS.items():
        existing = by_name.get(name)
        if existing:
            attrs = existing.get("attributes", {})
            if attrs.get("period") != period or attrs.get("grace") != grace:
                raise RuntimeError(f"Existing heartbeat {name!r} has different timing")
            item = existing
            print(f"Heartbeat already exists: {name}")
        else:
            item = api(token, "POST", "/api/v5/heartbeats" + query_suffix, {
                "name": name, "period": period, "grace": grace,
            }).get("data", {})
            print(f"Created heartbeat: {name}")
        url = item.get("attributes", {}).get("url", "")
        if not url.startswith("https://"):
            raise RuntimeError(f"Better Stack did not return a valid URL for {name}")
        values[key] = url

    integrations = list_all(token, "/api/v2/prometheus-integrations", {"team_name": team_name} if team_name else {})
    name = "PesaGuard Prometheus alerts"
    existing = next((item for item in integrations if item.get("attributes", {}).get("name") == name), None)
    if existing:
        item = existing
        print("Prometheus integration already exists")
    else:
        payload = {"name": name, "email": True}
        if team_name:
            payload["team_name"] = team_name
        try:
            item = api(token, "POST", "/api/v2/prometheus-integrations", payload).get("data", {})
        except RuntimeError as exc:
            if "returned HTTP 403" in str(exc):
                print("Prometheus integration is unavailable on this Better Stack plan; configure Alertmanager SMTP separately.")
                return values
            raise
        print("Created Prometheus integration")
    webhook = item.get("attributes", {}).get("webhook_url", "")
    if not webhook.startswith("https://incidents.betterstack.com/api/v1/prometheus/webhook/"):
        raise RuntimeError("Better Stack did not return a valid Prometheus webhook URL")
    values["BETTERSTACK_ALERTMANAGER_WEBHOOK_URL"] = webhook
    return values


def main() -> int:
    try:
        values = provision(read_secrets())
        write_secrets(values)
    except RuntimeError as exc:
        print(f"Provisioning stopped: {exc}")
        return 1
    print("Secret URLs saved to monitoring/.env.external with mode 0600. Configure on-call contacts and test delivery.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
