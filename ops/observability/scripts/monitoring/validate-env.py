#!/usr/bin/env python3
"""Fail closed on weak Grafana secrets and incomplete alert email settings."""
import re
import stat
from pathlib import Path

path = Path(__file__).resolve().parents[2] / "monitoring" / ".env"
if not path.is_file():
    raise SystemExit("Missing monitoring/.env. Copy monitoring/.env.example first.")

values = {}
for raw in path.read_text(encoding="utf-8").splitlines():
    line = raw.strip()
    if line and not line.startswith("#") and "=" in line:
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip().strip("'").strip('"')

external_path = path.parent / ".env.external"
if external_path.exists():
    external_mode = stat.S_IMODE(external_path.stat().st_mode)
    if external_mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise SystemExit("monitoring/.env.external is accessible by group/other users. Run: chmod 600 monitoring/.env.external")
    for raw in external_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip().strip("'").strip('"')

admin_user = values.get("GRAFANA_ADMIN_USER", "")
if (len(admin_user) < 4 or len(admin_user) > 64
        or admin_user.lower() in {"admin", "pesaguard-admin"}
        or "REPLACE" in admin_user.upper()):
    raise SystemExit("GRAFANA_ADMIN_USER must be a unique, operator-selected username between 4 and 64 characters.")

for key in ("GRAFANA_ADMIN_PASSWORD", "GRAFANA_SECRET_KEY"):
    value = values.get(key, "")
    if len(value) < 32 or "REPLACE" in value.upper() or "\n" in value or "\r" in value:
        raise SystemExit(f"{key} must be a unique random value of at least 32 characters; placeholders are rejected.")

if values.get("GRAFANA_ADMIN_PASSWORD") == values.get("GRAFANA_SECRET_KEY"):
    raise SystemExit("GRAFANA_ADMIN_PASSWORD and GRAFANA_SECRET_KEY must be different secrets.")

profiles = {
    item.strip()
    for item in values.get("COMPOSE_PROFILES", "").split(",")
    if item.strip()
}
if "external-heartbeat" in profiles:
    from urllib.parse import urlsplit

    heartbeat_url = values.get("MONITORING_EXTERNAL_HEARTBEAT_URL", "")
    parsed = urlsplit(heartbeat_url)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username
            or parsed.password or parsed.fragment or "REPLACE" in heartbeat_url.upper()):
        raise SystemExit("external-heartbeat profile requires a secret HTTPS MONITORING_EXTERNAL_HEARTBEAT_URL.")
if "data-services" in profiles:
    postgres_uri = values.get("POSTGRES_EXPORTER_DATA_SOURCE_URI", "")
    postgres_user = values.get("POSTGRES_EXPORTER_USER", "")
    postgres_password = values.get("POSTGRES_EXPORTER_PASSWORD", "")
    redis_addr = values.get("REDIS_EXPORTER_REDIS_ADDR", "")
    if (not postgres_uri or "REPLACE" in postgres_uri.upper()
            or ":" not in postgres_uri or "/" not in postgres_uri or "@" in postgres_uri):
        raise SystemExit("data-services profile requires a host:port/database PostgreSQL URI without embedded credentials.")
    if not postgres_user or "REPLACE" in postgres_user.upper():
        raise SystemExit("data-services profile requires a dedicated PostgreSQL monitoring username.")
    if len(postgres_password) < 16 or "REPLACE" in postgres_password.upper():
        raise SystemExit("data-services profile requires a PostgreSQL monitoring password of at least 16 characters.")
    if not redis_addr or "REPLACE" in redis_addr.upper() or not redis_addr.startswith(("redis://", "rediss://")):
        raise SystemExit("data-services profile requires a verified REDIS_EXPORTER_REDIS_ADDR using redis:// or rediss://.")

sender = values.get("ALERT_EMAIL_FROM", "")
recipient = values.get("ALERT_EMAIL_TO", "")
smtp_password = values.get("RESEND_SMTP_PASSWORD", "")
betterstack_webhook = values.get("BETTERSTACK_ALERTMANAGER_WEBHOOK_URL", "")
if any((sender, recipient, smtp_password)) and not all((sender, recipient, smtp_password)):
    raise SystemExit("Set RESEND_SMTP_PASSWORD, ALERT_EMAIL_FROM and ALERT_EMAIL_TO together, or leave all empty.")
if "external-heartbeat" in profiles and not (all((sender, recipient, smtp_password)) or betterstack_webhook):
    raise SystemExit("external-heartbeat profile requires an Alertmanager email or Better Stack receiver.")
if betterstack_webhook and (not betterstack_webhook.startswith("https://incidents.betterstack.com/api/v1/prometheus/webhook/")
        or any(ord(ch) < 33 for ch in betterstack_webhook)):
    raise SystemExit("BETTERSTACK_ALERTMANAGER_WEBHOOK_URL must be a secret Better Stack HTTPS Prometheus integration URL.")
if smtp_password and (len(smtp_password) < 16 or "REPLACE" in smtp_password.upper() or any(ord(ch) < 32 for ch in smtp_password)):
    raise SystemExit("RESEND_SMTP_PASSWORD must be a valid single-line SMTP API key of at least 16 characters.")
for key, value in (("ALERT_EMAIL_FROM", sender), ("ALERT_EMAIL_TO", recipient)):
    if value and (len(value) > 254 or "\n" in value or "\r" in value or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", value)):
        raise SystemExit(f"{key} must contain one valid email address.")

mode = stat.S_IMODE(path.stat().st_mode)
if mode & (stat.S_IRWXG | stat.S_IRWXO):
    raise SystemExit("monitoring/.env is accessible by group/other users. Run: chmod 600 monitoring/.env")

print("Monitoring environment secrets and permissions: valid.")
