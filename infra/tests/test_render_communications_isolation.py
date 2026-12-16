"""Static Render staging isolation regressions; must never sync a Blueprint."""

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]


def _staging():
    stack = yaml.safe_load((ROOT / "render.yaml").read_text(encoding="utf-8"))
    project = next(item for item in stack["projects"] if item["name"] == "PesaGuard")
    return next(item for item in project["environments"] if item["name"] == "staging")


def test_render_communications_worker_only_has_allowed_delivery_and_runtime_values():
    staging = _staging()
    worker = next(item for item in staging["services"] if item["name"] == "pesaguard-staging-communications")
    entries = worker["envVars"]
    assert all("key" in entry and "fromGroup" not in entry for entry in entries)
    env = {entry["key"]: entry for entry in entries}
    assert len(env) == len(entries)
    sensitive_delivery = {
        "RESEND_API_KEY", "SMTP_HOST", "SMTP_USERNAME", "SMTP_PASSWORD",
        "PESAGUARD_STATUS_HEARTBEAT_TOKEN",
    }
    allowed_settings = {
        "PESAGUARD_ENVIRONMENT", "PYTHON_DOTENV_DISABLED", "PESAGUARD_SHARED_METRICS",
        "PESAGUARD_HEALTH_REQUIRE_KAFKA", "PESAGUARD_HEALTH_REQUIRE_REDIS", "PESAGUARD_EMAIL_PROVIDER",
        "RESEND_FROM_EMAIL", "RESEND_FROM_OTP", "RESEND_FROM_WELCOME", "RESEND_FROM_SECURITY",
        "RESEND_FROM_ONBOARDING", "RESEND_FROM_ALERTS", "RESEND_FROM_BILLING", "RESEND_FROM_SUPPORT",
        "RESEND_REPLY_TO", "SMTP_PORT", "SMTP_FROM_NAME", "SMTP_FROM_EMAIL", "SMTP_USE_TLS",
        "SMTP_USE_SSL", "SMTP_REPLY_TO", "SMTP_TIMEOUT_SECONDS", "PESAGUARD_EVENT_STATE_PREFIX",
        "PESAGUARD_NOTIFICATION_TOPIC", "OTEL_SERVICE_VERSION", "OTEL_DEPLOYMENT_ENVIRONMENT",
        "OTEL_EXPORTER_OTLP_PROTOCOL", "OTEL_EXPORTER_OTLP_TIMEOUT", "OTEL_TRACES_SAMPLER",
        "OTEL_TRACES_SAMPLER_ARG", "SENTRY_ENVIRONMENT", "SENTRY_SEND_DEFAULT_PII",
        "DEPLOYMENT_REGION", "BACKUP_REGION", "LOG_REGION", "OTEL_SERVICE_NAME",
        "PESAGUARD_COMMUNICATIONS_WORKER_ONLY", "PESAGUARD_LIFECYCLE_REMINDERS_ENABLED",
    }
    dependencies = {
        "DATABASE_URL": ("fromDatabase", "pesaguard-staging-postgres", "property", "connectionString"),
        "REDIS_URL": ("fromService", "pesaguard-staging-redis", "property", "connectionString"),
        "PESAGUARD_EVENT_STATE_REDIS_URL": ("fromService", "pesaguard-staging-redis", "property", "connectionString"),
        "KAFKA_BOOTSTRAP_SERVERS": ("fromService", "pesaguard-staging-redpanda", "property", "hostport"),
        "PESAGUARD_LIFECYCLE_UNSUBSCRIBE_KEY": (
            "fromService", "pesaguard-staging-api", "envVarKey", "PESAGUARD_LIFECYCLE_UNSUBSCRIBE_KEY",
        ),
        "PESAGUARD_API_URL": ("fromService", "pesaguard-staging-api", "envVarKey", "PESAGUARD_API_URL"),
    }
    assert set(env) == sensitive_delivery | allowed_settings | set(dependencies)
    for key in sensitive_delivery:
        assert env[key] == {"key": key, "sync": False}
    assert all(isinstance(env[key].get("value"), str) for key in allowed_settings)
    for key, (ref, name, property_key, property_value) in dependencies.items():
        assert env[key][ref]["name"] == name
        assert env[key][ref][property_key] == property_value
    assert env["PESAGUARD_LIFECYCLE_REMINDERS_ENABLED"]["value"] == "false"
    assert env["PESAGUARD_COMMUNICATIONS_WORKER_ONLY"]["value"] == "1"
    assert env["PESAGUARD_ENVIRONMENT"]["value"] == "staging"


def test_render_api_keeps_its_existing_auth_group():
    staging = _staging()
    api = next(item for item in staging["services"] if item["name"] == "pesaguard-staging-api")
    runtime = next(item for item in staging["envVarGroups"] if item["name"] == "pesaguard-staging-runtime")
    assert {"fromGroup": runtime["name"]} in api["envVars"]
    assert {"JWT_SECRET_KEY", "OTP_HMAC_SECRET", "PESAGUARD_ADMIN_API_TOKEN"} <= {
        entry["key"] for entry in runtime["envVars"]
    }


def test_render_unsubscribe_key_is_shared_only_by_two_staging_services():
    key = "PESAGUARD_LIFECYCLE_UNSUBSCRIBE_KEY"
    staging = _staging()
    assert not any(key == item.get("key") for group in staging["envVarGroups"] for item in group["envVars"])
    direct = {
        service["name"]: variable
        for service in staging["services"]
        for variable in service.get("envVars", [])
        if variable.get("key") == key
    }
    assert direct == {
        "pesaguard-staging-api": {"key": key, "generateValue": True},
        "pesaguard-staging-communications": {
            "key": key,
            "fromService": {"type": "web", "name": "pesaguard-staging-api", "envVarKey": key},
        },
    }
