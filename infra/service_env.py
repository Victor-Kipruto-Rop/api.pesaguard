"""Build temporary, service-scoped Compose environment files."""
from __future__ import annotations

import os
import tempfile
from pathlib import Path

from dotenv import dotenv_values

RUNTIME_PREFIXES = (
    "PESAGUARD_",
    "JWT_",
    "OTP_",
    "GOOGLE_",
    "DARAJA_",
    "MPESA_",
    "PROVIDER_",
    "RESEND_",
    "SMTP_",
    "SENTRY_",
    "OTEL_",
    "WEBHOOK_",
    "KAFKA_",
    "REDIS_",
    "DB_",
    "CORS_",
    "FORWARDED_",
    "CLOUDFLARE_",
    "DEPLOYMENT_",
    "BACKUP_",
    "LOG_",
    "ANOMALY_",
    "DATA_",
    "OUTBOX_",
    "QUEUE_",
    "INTERNAL_LEDGER_",
)

LEDGER_CONNECTOR_NAMES = {
    "PESAGUARD_LEDGER_CONNECTORS_JSON",
    "INTERNAL_LEDGER_DATABASE_URL",
    "INTERNAL_LEDGER_TENANT_ID",
    "INTERNAL_LEDGER_RECORDS_TABLE",
    "INTERNAL_LEDGER_POSTGRES_MAPPING",
}

AUDIT_SIGNING_NAMES = {"PESAGUARD_AUDIT_SIGNING_KEY", "PESAGUARD_AUDIT_SIGNING_KEY_ID"}

EMAIL_DELIVERY_KEYRING_NAMES = {
    "PESAGUARD_EMAIL_DELIVERY_ENCRYPTION_KEY",
    "PESAGUARD_EMAIL_DELIVERY_KEY_VERSION",
    "PESAGUARD_EMAIL_DELIVERY_ENCRYPTION_KEY_PREVIOUS",
    "PESAGUARD_EMAIL_DELIVERY_KEY_PREVIOUS_VERSION",
}

EXCLUDED_NAMES = {
    "DATABASE_URL",
    "DATABASE_URL_DOCKER",
    "DATABASE_URL_MIGRATIONS",
    "FORWARDED_ALLOW_IPS",
    "PESAGUARD_API_URL",
    "PESAGUARD_API_URL_DOCKER",
    "REDIS_URL",
    "REDIS_URL_DOCKER",
    "PESAGUARD_EVENT_STATE_REDIS_URL",
    "PESAGUARD_EVENT_STATE_REDIS_URL_DOCKER",
    "KAFKA_BOOTSTRAP_SERVERS",
    "KAFKA_BOOTSTRAP_SERVERS_DOCKER",
    "POSTGRES_DB",
    "POSTGRES_USER",
    "POSTGRES_PASSWORD",
    "PESAGUARD_API_DB",
    "PESAGUARD_API_DB_USER",
    "PESAGUARD_API_DB_PASSWORD",
    "PESAGUARD_STATUS_DB",
    "PESAGUARD_STATUS_DB_USER",
    "PESAGUARD_STATUS_DB_PASSWORD",
    "PESAGUARD_METRICS_DB_USER",
    "PESAGUARD_METRICS_DB_PASSWORD",
    "STATUS_DATABASE_URL",
    "STATUS_SMTP_FROM_EMAIL",
    "REDIS_PASSWORD",
    "APP_ENV",
    "CORE_API_BASE_URL",
    "SESSION_SIGNING_KEY",
    "MFA_ENCRYPTION_KEY",
    "ADMIN_BOOTSTRAP_EMAIL",
    "ADMIN_BOOTSTRAP_PASSWORD",
    "RESEND_FROM_STATUS",
}

PHONE_OWNERSHIP_WHATSAPP_NAMES = {
    "PESAGUARD_REAWAP_PHONE_VERIFICATION_ENABLED",
    "PESAGUARD_REAWAP_PHONE_VERIFICATION_PRODUCTION_APPROVED",
    "PESAGUARD_REAWAP_PHONE_NUMBER_ID",
    "PESAGUARD_REAWAP_PHONE_API_KEY",
}

PLATFORM_SETUP_NAMES = {
    "PESAGUARD_FIRST_OPERATOR_ENABLED",
    "PESAGUARD_FIRST_OPERATOR_EMAIL",
}

BASE_NAMES = {
    "PESAGUARD_ENVIRONMENT",
    "PESAGUARD_CORS_ALLOWED_ORIGINS",
    "DB_POOL_SIZE",
    "SENTRY_DSN",
    "SENTRY_ENVIRONMENT",
    "SENTRY_RELEASE",
    "SENTRY_TRACES_SAMPLE_RATE",
    "SENTRY_PROFILES_SAMPLE_RATE",
    "SENTRY_SEND_DEFAULT_PII",
    "OTEL_EXPORTER_OTLP_ENDPOINT",
    "OTEL_EXPORTER_OTLP_PROTOCOL",
    "OTEL_EXPORTER_OTLP_TIMEOUT",
    "OTEL_SERVICE_NAME",
    "OTEL_SERVICE_VERSION",
    "OTEL_DEPLOYMENT_ENVIRONMENT",
    "OTEL_TRACES_SAMPLER",
    "OTEL_TRACES_SAMPLER_ARG",
    "OTEL_PYTHON_FASTAPI_EXCLUDED_URLS",
    "PESAGUARD_SHARED_METRICS",
    "PROMETHEUS_MULTIPROC_DIR",
    "DEPLOYMENT_REGION",
    "BACKUP_REGION",
    "LOG_REGION",
    "GIT_SHA",
    "OUTBOX_MAX_ATTEMPTS",
    "QUEUE_BACKLOG_THRESHOLD",
    "DATA_SCHEMA_VERSION",
    "DATA_PIPELINE_VERSION",
    "DATA_SUPPORTED_SCHEMA_VERSIONS",
    "ANOMALY_LARGE_AMOUNT_KES",
    "ANOMALY_CALLBACK_DELAY_MIN",
    "ANOMALY_SCORE_THRESHOLD",
    "ANOMALY_OFF_HOURS_START",
    "ANOMALY_OFF_HOURS_END",
    "ANOMALY_OFF_HOURS_PENALTY",
}

SERVICE_NAMES = (
    "migrate",
    "webhook_receiver",
    "reconciliation_job",
    "dashboard_api",
    "workflow_scheduler",
    "rq_worker",
    "communications_worker",
)


def _is_api_runtime_name(name: str) -> bool:
    if name in EXCLUDED_NAMES or name.startswith(
        ("PESAGUARD_STATUS_", "NEXT_PUBLIC_", "VITE_", "MONITOR_", "STATUS_")
    ):
        return False
    return name in BASE_NAMES or name in PLATFORM_SETUP_NAMES or name.startswith(RUNTIME_PREFIXES)


def service_values(service: str, values: dict[str, str | None]) -> dict[str, str]:
    if service not in SERVICE_NAMES:
        raise ValueError(f"Unknown Compose service scope: {service}")
    selected = {
        name: value
        for name, value in values.items()
        if value is not None
        and _is_api_runtime_name(name)
        and (service == "dashboard_api" or name not in (PHONE_OWNERSHIP_WHATSAPP_NAMES | PLATFORM_SETUP_NAMES))
    }

    if service == "migrate":
        # Alembic needs table metadata, not application authentication runtime.
        # Keep signing credentials out of the migration container.
        selected["PESAGUARD_MIGRATION_METADATA_ONLY"] = "1"
        allowed = {
            "PESAGUARD_ENVIRONMENT",
            "DB_POOL_SIZE",
            "PESAGUARD_PAYLOAD_ENCRYPTION_KEY",
            "PROVIDER_ENCRYPTION_KEY",
            "PESAGUARD_MIGRATION_METADATA_ONLY",
        }
    elif service == "webhook_receiver":
        allowed = BASE_NAMES | {
            "JWT_SECRET_KEY",
            "WEBHOOK_SECRET_KEY",
            "PESAGUARD_TRUSTED_PROXY_COUNT",
            "PESAGUARD_TRUSTED_PROXY_CIDRS",
            "PESAGUARD_TRUSTED_FORWARDED_PROXY_CIDRS",
            "DARAJA_BASE_URL",
            "DARAJA_SHARED_SECRET",
            "DARAJA_ALLOWED_IPS",
            "PESAGUARD_PAYLOAD_ENCRYPTION_KEY",
            "PESAGUARD_PAYLOAD_ENCRYPTION_KEY_PREVIOUS",
            "MPESA_CREDENTIALS_ENCRYPTION_KEY",
            "MPESA_CREDENTIALS_ENCRYPTION_KEY_VERSION",
            "MPESA_CREDENTIALS_ENCRYPTION_KEY_PREVIOUS",
            "MPESA_CREDENTIALS_ENCRYPTION_KEY_PREVIOUS_VERSION",
            "PESAGUARD_ALERTMANAGER_WEBHOOK_SECRET",
        }
    elif service == "reconciliation_job":
        allowed = BASE_NAMES | LEDGER_CONNECTOR_NAMES | {
            "PESAGUARD_PAYLOAD_ENCRYPTION_KEY",
            "PESAGUARD_PAYLOAD_ENCRYPTION_KEY_PREVIOUS",
        }
    elif service == "workflow_scheduler":
        allowed = BASE_NAMES | LEDGER_CONNECTOR_NAMES | EMAIL_DELIVERY_KEYRING_NAMES | {
            "PESAGUARD_WORKFLOW_SCHEDULER_INTERVAL_SECONDS",
            "PESAGUARD_WORKFLOW_SCHEDULER_BATCH",
            "PESAGUARD_STATUS_MONITOR_INTERVAL_SECONDS",
        }
    elif service == "communications_worker":
        allowed = BASE_NAMES | EMAIL_DELIVERY_KEYRING_NAMES | {
            name for name in selected
            if name.startswith(("RESEND_", "SMTP_", "PESAGUARD_FLAG_"))
        } | {
            "PESAGUARD_EMAIL_PROVIDER",
            "PESAGUARD_NOTIFICATION_TOPIC",
        }
    elif service == "rq_worker":
        allowed = BASE_NAMES | LEDGER_CONNECTOR_NAMES | {
            "JWT_SECRET_KEY",
            "WEBHOOK_SECRET_KEY",
            "PESAGUARD_IMPORT_STORAGE_BACKEND",
            "PESAGUARD_IMPORT_MAX_BYTES",
            "PESAGUARD_IMPORT_MAX_RECORDS",
            "PESAGUARD_PAYLOAD_ENCRYPTION_KEY",
            "PESAGUARD_PAYLOAD_ENCRYPTION_KEY_PREVIOUS",
            "CLOUDFLARE_R2_ACCOUNT_ID",
            "CLOUDFLARE_R2_ACCESS_KEY_ID",
            "CLOUDFLARE_R2_SECRET_ACCESS_KEY",
            "CLOUDFLARE_R2_BUCKET",
            "CLOUDFLARE_R2_REGION",
            "CLOUDFLARE_R2_ENDPOINT",
            "DARAJA_BASE_URL",
            "DARAJA_CONSUMER_KEY",
            "DARAJA_CONSUMER_SECRET",
            "DARAJA_SHARED_SECRET",
            "DARAJA_ALLOWED_IPS",
            "MPESA_CONSUMER_KEY",
            "MPESA_CONSUMER_SECRET",
            "MPESA_CREDENTIALS_ENCRYPTION_KEY",
            "MPESA_CREDENTIALS_ENCRYPTION_KEY_VERSION",
            "MPESA_CREDENTIALS_ENCRYPTION_KEY_PREVIOUS",
            "MPESA_CREDENTIALS_ENCRYPTION_KEY_PREVIOUS_VERSION",
        }
    elif service == "dashboard_api":
        allowed = set(selected) - LEDGER_CONNECTOR_NAMES
    else:
        allowed = set(selected)

    whatsapp_scopes = {
        "PESAGUARD_REAWAP_ENABLED", "PESAGUARD_REAWAP_PRODUCTION_APPROVED",
        "PESAGUARD_REAWAP_PILOT_TENANT_ID", "PESAGUARD_REAWAP_PILOT_ORGANIZATION_ID",
        "PESAGUARD_REAWAP_NUMBER_ID",
    }
    allowed -= {"PESAGUARD_REAWAP_API_KEY", "PESAGUARD_REAWAP_WEBHOOK_SECRET"}
    if service in {"dashboard_api", "reconciliation_job", "workflow_scheduler", "communications_worker", "rq_worker", "webhook_receiver"}:
        allowed |= whatsapp_scopes
    if service == "dashboard_api":
        allowed.add("PESAGUARD_REAWAP_WEBHOOK_SECRET")
    elif service == "communications_worker":
        allowed.add("PESAGUARD_REAWAP_API_KEY")

    if service in {"dashboard_api", "webhook_receiver", "reconciliation_job", "workflow_scheduler", "rq_worker"}:
        allowed |= AUDIT_SIGNING_NAMES

    return {name: value for name, value in selected.items() if name in allowed}


def _quote_env_value(value: str) -> str:
    return "'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'"


def create_scoped_environment_files(
    source: Path,
    output_directory: Path,
) -> list[Path]:
    values = dotenv_values(source, interpolate=False)
    scoped_values = {
        service: service_values(service, values)
        for service in SERVICE_NAMES
    }
    if any(
        "\n" in value or "\r" in value
        for service_values_map in scoped_values.values()
        for value in service_values_map.values()
    ):
        raise ValueError("Production environment values must be single-line.")
    output_directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(output_directory, 0o700)
    created: list[Path] = []
    try:
        for service, entries in scoped_values.items():
            target = output_directory / f"{service}.env"
            contents = "".join(
                f"{name}={_quote_env_value(value)}\n"
                for name, value in sorted(entries.items())
            )
            temporary_path = None
            try:
                with tempfile.NamedTemporaryFile(
                    mode="w",
                    encoding="utf-8",
                    dir=output_directory,
                    prefix=f".{service}.",
                    delete=False,
                ) as temporary:
                    temporary.write(contents)
                    temporary.flush()
                    os.fchmod(temporary.fileno(), 0o600)
                    temporary_path = Path(temporary.name)
                os.replace(temporary_path, target)
                created.append(target)
            finally:
                if temporary_path is not None:
                    temporary_path.unlink(missing_ok=True)
    except OSError:
        remove_scoped_environment_files(created)
        raise
    return created


def remove_scoped_environment_files(paths: list[Path]) -> None:
    for path in paths:
        path.unlink(missing_ok=True)
