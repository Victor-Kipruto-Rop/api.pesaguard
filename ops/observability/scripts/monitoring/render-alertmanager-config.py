#!/usr/bin/env python3
"""Render Alertmanager configuration without committing credentials."""

from __future__ import annotations

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MONITORING = ROOT / "monitoring"
ENV_FILE = MONITORING / ".env"
EXTERNAL_ENV_FILE = MONITORING / ".env.external"
OUTPUT = MONITORING / "alertmanager" / "alertmanager.yml"


def read_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.exists():
        return values
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip().strip("'").strip('"')
    return values


def yaml_single_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def main() -> int:
    values = read_env_file(ENV_FILE)
    values.update(read_env_file(EXTERNAL_ENV_FILE))
    values.update({k: v for k, v in os.environ.items() if k in {
        "RESEND_SMTP_PASSWORD", "ALERT_EMAIL_FROM", "ALERT_EMAIL_TO", "BETTERSTACK_ALERTMANAGER_WEBHOOK_URL"
    }})
    password = values.get("RESEND_SMTP_PASSWORD", "")
    sender = values.get("ALERT_EMAIL_FROM", "")
    recipient = values.get("ALERT_EMAIL_TO", "")
    webhook = values.get("BETTERSTACK_ALERTMANAGER_WEBHOOK_URL", "")

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    # The parent directory is owned by the deploy user. Unlinking lets the
    # next deployment regenerate a file after the previous file was chowned
    # to Alertmanager's non-root UID.
    if not password and not sender and not recipient and not webhook:
        OUTPUT.unlink(missing_ok=True)
        content = """global:
  resolve_timeout: 5m
route:
  receiver: disabled
receivers:
  - name: disabled
"""
        OUTPUT.write_text(content, encoding="utf-8")
        OUTPUT.chmod(0o600)
        print("Alertmanager email notifications are disabled; no Resend SMTP values were supplied.")
        return 0

    if any((password, sender, recipient)) and not all((password, sender, recipient)):
        raise SystemExit(
            "Set RESEND_SMTP_PASSWORD, ALERT_EMAIL_FROM and ALERT_EMAIL_TO together in monitoring/.env."
        )
    if "\n" in password or "\r" in password:
        raise SystemExit("RESEND_SMTP_PASSWORD must be a single-line value.")
    if webhook and (not webhook.startswith("https://incidents.betterstack.com/api/v1/prometheus/webhook/")
                    or any(ord(ch) < 33 for ch in webhook)):
        raise SystemExit("BETTERSTACK_ALERTMANAGER_WEBHOOK_URL must be a valid Better Stack integration URL.")

    global_config = "global:\n  resolve_timeout: 5m\n"
    if password:
        global_config += f"""  smtp_smarthost: smtp.resend.com:587
  smtp_from: {yaml_single_quote(sender)}
  smtp_auth_username: resend
  smtp_auth_password: {yaml_single_quote(password)}
  smtp_require_tls: true
"""

    content = global_config + """
route:
  receiver: pesaguard-notifications
  group_by: [alertname, service, severity]
  group_wait: 30s
  group_interval: 5m
  repeat_interval: 4h
  routes:
    - matchers:
        - severity="critical"
      receiver: pesaguard-notifications
      repeat_interval: 1h

receivers:
  - name: pesaguard-notifications
"""
    if password:
        content += f"""    email_configs:
      - to: {yaml_single_quote(recipient)}
        send_resolved: true
"""
    if webhook:
        content += f"""    webhook_configs:
      - url: {yaml_single_quote(webhook)}
        send_resolved: true
"""
    OUTPUT.unlink(missing_ok=True)
    OUTPUT.write_text(content, encoding="utf-8")
    OUTPUT.chmod(0o600)
    print(f"Rendered private Alertmanager configuration at {OUTPUT.relative_to(ROOT)}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
