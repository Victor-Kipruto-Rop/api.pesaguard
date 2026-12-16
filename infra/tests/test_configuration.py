"""Isolated infrastructure checks: no deployment secrets or service startup."""
import getpass
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
LAUNCHER = ROOT / "infra/configure.py"
COMPOSE = ROOT / "infra/docker"


def test_environment_templates_define_each_variable_once():
    templates = (
        ROOT / ".env.example",
        ROOT / ".env.staging.example",
        ROOT / ".env.production.example",
    )
    for template in templates:
        keys = [
            line.partition("=")[0]
            for line in template.read_text(encoding="utf-8").splitlines()
            if line and not line.startswith("#") and "=" in line
        ]
        duplicates = sorted({key for key in keys if keys.count(key) > 1})
        assert not duplicates, f"{template.name} contains duplicate keys: {duplicates}"


def test_runtime_image_defaults_to_production_health_gates():
    dockerfile = (COMPOSE / "Dockerfile").read_text(encoding="utf-8")
    assert "PESAGUARD_ENVIRONMENT=production" in dockerfile
    assert "/readyz" in dockerfile
    assert "--no-proxy-headers" in dockerfile
    assert '"--proxy-headers"' not in dockerfile


def test_python_uvicorn_entrypoint_disables_proxy_header_rewriting():
    source = (ROOT / "pesaguard_backend_pipeline/canonical_app.py").read_text(
        encoding="utf-8"
    )
    assert "proxy_headers=False" in source


def test_nginx_proxy_template_trusts_one_configured_peer_and_sanitizes_forwarding():
    source = (COMPOSE / "nginx.conf").read_text(encoding="utf-8")
    assert "set_real_ip_from ${NGINX_TRUSTED_UPSTREAM_IP};" in source
    assert "real_ip_header ${NGINX_REAL_IP_HEADER};" in source
    assert "real_ip_recursive off;" in source
    assert "proxy_set_header X-Forwarded-For $remote_addr;" in source
    assert "$proxy_add_x_forwarded_for" not in source


def test_vps_nginx_proxy_template_sanitizes_forwarding_and_guards_cloudflare_origin():
    source = (ROOT / "infra/nginx/pesaguard-api.conf").read_text(encoding="utf-8")
    cloudflare_ranges = (
        ROOT / "infra/nginx/pesaguard-cloudflare-realip.conf"
    ).read_text(encoding="utf-8")
    assert "if ($pesaguard_cloudflare_edge = 0)" in source
    assert source.count("proxy_set_header X-Forwarded-For $remote_addr;") == 5
    assert "real_ip_header CF-Connecting-IP;" in cloudflare_ranges
    assert "geo $realip_remote_addr $pesaguard_cloudflare_edge" in cloudflare_ranges
    assert "set_real_ip_from 173.245.48.0/20;" in cloudflare_ranges
    assert "set_real_ip_from 2400:cb00::/32;" in cloudflare_ranges


@pytest.mark.skipif(not shutil.which("docker"), reason="Docker CLI unavailable")
def test_api_container_healthcheck_tracks_readiness(deployment):
    result = invoke(
        deployment,
        "compose",
        "--",
        "-f",
        str(COMPOSE / "docker-compose.yml"),
        "config",
        "--format",
        "json",
    )
    assert result.returncode == 0, result.stderr
    healthcheck = json.loads(result.stdout)["services"]["dashboard_api"]["healthcheck"]
    assert "/readyz" in " ".join(healthcheck["test"])
    assert "/livez" not in " ".join(healthcheck["test"])


def test_alembic_has_no_fallback_database_credentials():
    config = (ROOT / "alembic.ini").read_text(encoding="utf-8")
    assert "sqlalchemy.url =" in config
    assert "postgresql://pesaguard:pesaguard@" not in config


def test_jwt_signing_key_is_limited_to_api_request_and_job_services():
    sys.path.insert(0, str(ROOT))
    from infra.service_env import service_values

    values = {"JWT_SECRET_KEY": "isolated-test-signing-key"}

    assert service_values("dashboard_api", values)["JWT_SECRET_KEY"]
    assert service_values("webhook_receiver", values)["JWT_SECRET_KEY"]
    assert service_values("rq_worker", values)["JWT_SECRET_KEY"]
    assert "JWT_SECRET_KEY" not in service_values("reconciliation_job", values)
    assert "JWT_SECRET_KEY" not in service_values("workflow_scheduler", values)
    assert "JWT_SECRET_KEY" not in service_values("communications_worker", values)
    migrate_values = service_values("migrate", values)
    assert "JWT_SECRET_KEY" not in migrate_values
    assert migrate_values["PESAGUARD_MIGRATION_METADATA_ONLY"] == "1"


def test_mpesa_encryption_key_is_scoped_to_services_that_decrypt_credentials():
    sys.path.insert(0, str(ROOT))
    from infra.service_env import service_values

    values = {
        "MPESA_CREDENTIALS_ENCRYPTION_KEY": "test-key-not-a-secret",
        "MPESA_CREDENTIALS_ENCRYPTION_KEY_VERSION": "1",
        "MPESA_CREDENTIALS_ENCRYPTION_KEY_PREVIOUS": "previous-test-key",
        "MPESA_CREDENTIALS_ENCRYPTION_KEY_PREVIOUS_VERSION": "0",
    }

    assert set(service_values("dashboard_api", values)) == set(values)
    assert set(service_values("webhook_receiver", values)) == set(values)
    assert set(service_values("rq_worker", values)) == set(values)
    for service in ("reconciliation_job", "workflow_scheduler", "communications_worker"):
        assert not service_values(service, values)
    assert service_values("migrate", values) == {"PESAGUARD_MIGRATION_METADATA_ONLY": "1"}


def test_email_delivery_keyring_reaches_only_issuance_and_reminder_services():
    from infra.service_env import SERVICE_NAMES, service_values

    keyring = {
        "PESAGUARD_EMAIL_DELIVERY_ENCRYPTION_KEY": "synthetic-current",
        "PESAGUARD_EMAIL_DELIVERY_KEY_VERSION": "2",
        "PESAGUARD_EMAIL_DELIVERY_ENCRYPTION_KEY_PREVIOUS": "synthetic-previous",
        "PESAGUARD_EMAIL_DELIVERY_KEY_PREVIOUS_VERSION": "1",
    }
    unrelated_name = "PESAGUARD_EMAIL_DELIVERY_UNRELATED"
    values = {**keyring, unrelated_name: "must not propagate to workers"}
    authorized = {"dashboard_api", "workflow_scheduler", "communications_worker"}
    for service in SERVICE_NAMES:
        scoped = service_values(service, values)
        keyring_values = {name: scoped[name] for name in keyring if name in scoped}
        assert keyring_values == (keyring if service in authorized else {})
        if service != "dashboard_api":
            assert unrelated_name not in scoped


def test_payload_encryption_keys_reach_only_services_that_encrypt_or_decrypt_payloads():
    sys.path.insert(0, str(ROOT))
    from infra.service_env import service_values

    values = {
        "PESAGUARD_PAYLOAD_ENCRYPTION_KEY": "payload-encryption-test-key",
        "PESAGUARD_PAYLOAD_ENCRYPTION_KEY_PREVIOUS": "previous-payload-test-key",
    }

    for service in (
        "dashboard_api",
        "webhook_receiver",
        "reconciliation_job",
        "rq_worker",
    ):
        assert service_values(service, values) == values
    assert service_values("migrate", values) == {
        "PESAGUARD_PAYLOAD_ENCRYPTION_KEY": "payload-encryption-test-key",
        "PESAGUARD_MIGRATION_METADATA_ONLY": "1",
    }
    for service in ("workflow_scheduler", "communications_worker"):
        assert not service_values(service, values)


def test_provider_encryption_keys_reach_only_api_and_migration_services():
    sys.path.insert(0, str(ROOT))
    from infra.service_env import service_values

    values = {
        "PESAGUARD_ENVIRONMENT": "production",
        "PESAGUARD_PAYLOAD_ENCRYPTION_KEY": "payload-encryption-test-key",
        "PROVIDER_ENCRYPTION_KEY": "provider-encryption-test-key",
        "PROVIDER_ENCRYPTION_KEY_VERSION": "2",
        "PROVIDER_ENCRYPTION_KEY_PREVIOUS": "previous-provider-key",
        "PROVIDER_ENCRYPTION_KEY_PREVIOUS_VERSION": "1",
    }

    assert service_values("dashboard_api", values) == values
    assert service_values("migrate", values) == {
        "PESAGUARD_ENVIRONMENT": "production",
        "PESAGUARD_PAYLOAD_ENCRYPTION_KEY": "payload-encryption-test-key",
        "PROVIDER_ENCRYPTION_KEY": "provider-encryption-test-key",
        "PESAGUARD_MIGRATION_METADATA_ONLY": "1",
    }
    for service in (
        "webhook_receiver",
        "reconciliation_job",
        "workflow_scheduler",
        "rq_worker",
        "communications_worker",
    ):
        assert not any(
            name.startswith("PROVIDER_")
            for name in service_values(service, values)
        )


def test_trusted_proxy_settings_reach_only_request_runtimes():
    sys.path.insert(0, str(ROOT))
    from infra.service_env import service_values

    values = {
        "PESAGUARD_TRUSTED_PROXY_COUNT": "1",
        "PESAGUARD_TRUSTED_PROXY_CIDRS": "127.0.0.1/32",
        "PESAGUARD_TRUSTED_FORWARDED_PROXY_CIDRS": "",
    }
    legacy_uvicorn_setting = {"FORWARDED_ALLOW_IPS": "127.0.0.1"}

    assert set(service_values("webhook_receiver", values)) == set(values)
    assert set(service_values("dashboard_api", values)) == set(values)
    assert not service_values("webhook_receiver", legacy_uvicorn_setting)
    assert not service_values("dashboard_api", legacy_uvicorn_setting)
    for service in ("reconciliation_job", "workflow_scheduler", "communications_worker"):
        assert not service_values(service, values)
    assert service_values("migrate", values) == {"PESAGUARD_MIGRATION_METADATA_ONLY": "1"}


def test_runtime_tuning_and_provenance_settings_are_available_to_workers():
    sys.path.insert(0, str(ROOT))
    from infra.service_env import service_values

    values = {
        "ANOMALY_LARGE_AMOUNT_KES": "150000",
        "DATA_SCHEMA_VERSION": "1.0",
        "OUTBOX_MAX_ATTEMPTS": "5",
        "QUEUE_BACKLOG_THRESHOLD": "1000",
        "PESAGUARD_LEDGER_CONNECTORS_JSON": '{"tenant-a":{"type":"rest","endpoint":"https://ledger.invalid","auth_value":"isolated-connector-test-secret"}}',
        "INTERNAL_LEDGER_DATABASE_URL": "postgresql://ledger:secret@ledger.invalid/db",
        "RESTORE_DATABASE_URL": "postgresql://restore:secret@restore/db",
    }

    selected = service_values("dashboard_api", values)
    assert selected["ANOMALY_LARGE_AMOUNT_KES"] == "150000"
    assert selected["DATA_SCHEMA_VERSION"] == "1.0"
    assert selected["OUTBOX_MAX_ATTEMPTS"] == "5"
    assert selected["QUEUE_BACKLOG_THRESHOLD"] == "1000"
    assert "PESAGUARD_LEDGER_CONNECTORS_JSON" not in selected
    assert "INTERNAL_LEDGER_DATABASE_URL" not in selected
    assert "RESTORE_DATABASE_URL" not in selected
    assert "PESAGUARD_LEDGER_CONNECTORS_JSON" not in service_values("communications_worker", values)


def test_tenant_ledger_connector_credentials_reach_only_reconciliation_workers():
    sys.path.insert(0, str(ROOT))
    from infra.service_env import service_values

    values = {
        "PESAGUARD_LEDGER_CONNECTORS_JSON": '{"tenant-a":{"type":"rest","endpoint":"https://ledger.invalid","auth_value":"test-secret"}}',
        "INTERNAL_LEDGER_DATABASE_URL": "postgresql://ledger:secret@ledger.invalid/db",
    }

    for service in ("reconciliation_job", "workflow_scheduler", "rq_worker"):
        assert service_values(service, values) == values
    for service in ("webhook_receiver", "dashboard_api", "communications_worker"):
        assert not service_values(service, values)
    assert service_values("migrate", values) == {"PESAGUARD_MIGRATION_METADATA_ONLY": "1"}


def test_import_storage_credentials_reach_only_api_and_import_worker():
    sys.path.insert(0, str(ROOT))
    from infra.service_env import service_values

    values = {
        "PESAGUARD_IMPORT_STORAGE_BACKEND": "r2",
        "PESAGUARD_IMPORT_MAX_BYTES": "52428800",
        "CLOUDFLARE_R2_ACCOUNT_ID": "account-id",
        "CLOUDFLARE_R2_ACCESS_KEY_ID": "access-key",
        "CLOUDFLARE_R2_SECRET_ACCESS_KEY": "secret-key",
        "CLOUDFLARE_R2_BUCKET": "private-imports",
    }

    assert service_values("dashboard_api", values) == values
    assert service_values("rq_worker", values) == values
    for service in ("webhook_receiver", "reconciliation_job", "workflow_scheduler", "communications_worker"):
        assert not service_values(service, values)
    assert service_values("migrate", values) == {"PESAGUARD_MIGRATION_METADATA_ONLY": "1"}


def test_generated_service_environment_files_are_private_and_scoped(tmp_path):
    sys.path.insert(0, str(ROOT))
    from infra.service_env import (
        create_scoped_environment_files,
        remove_scoped_environment_files,
    )

    source = tmp_path / ".env.production"
    source.write_text(
        "JWT_SECRET_KEY=isolated-test-signing-key\n"
        "PESAGUARD_STATUS_DB_PASSWORD=isolated-test-status-password\n"
        "PESAGUARD_METRICS_DB_PASSWORD=isolated-test-metrics-password\n",
        encoding="utf-8",
    )
    output = tmp_path / "runtime"
    paths = create_scoped_environment_files(source, output)

    try:
        contents = {path.name: path.read_text(encoding="utf-8") for path in paths}
        assert all(path.stat().st_mode & 0o777 == 0o600 for path in paths)
        assert "JWT_SECRET_KEY=" in contents["dashboard_api.env"]
        assert "JWT_SECRET_KEY=" not in contents["communications_worker.env"]
        assert all("PESAGUARD_STATUS_DB_PASSWORD=" not in text for text in contents.values())
        assert all(
            "PESAGUARD_METRICS_DB_PASSWORD=" not in text
            for text in contents.values()
        )
    finally:
        remove_scoped_environment_files(paths)


def test_prepare_runtime_env_command_creates_private_service_files(deployment, tmp_path):
    deployment.chmod(0o600)
    output_directory = tmp_path / "runtime" / "service-env"

    result = invoke(
        deployment,
        "prepare-runtime-env",
        "--output-directory",
        str(output_directory),
    )

    assert result.returncode == 0, result.stderr
    assert output_directory.stat().st_mode & 0o777 == 0o700
    assert all(path.stat().st_mode & 0o777 == 0o600 for path in output_directory.iterdir())
    dashboard = (output_directory / "dashboard_api.env").read_text(encoding="utf-8")
    communications = (output_directory / "communications_worker.env").read_text(encoding="utf-8")
    assert "JWT_SECRET_KEY=" in dashboard
    assert "JWT_SECRET_KEY=" not in communications
    assert "PESAGUARD_STATUS_DB_PASSWORD=" not in dashboard
    assert "isolated-config-test-only" not in result.stdout + result.stderr


def test_prepare_runtime_env_rejects_insecure_source_and_symlink(tmp_path, deployment):
    output_directory = tmp_path / "runtime"
    deployment.chmod(0o644)
    insecure = invoke(
        deployment,
        "prepare-runtime-env",
        "--output-directory",
        str(output_directory),
    )
    assert insecure.returncode == 2
    assert "permissions must be 0600" in insecure.stderr
    assert not output_directory.exists()

    deployment.chmod(0o600)
    symlink = tmp_path / "api.env"
    symlink.symlink_to(deployment)
    linked = invoke(
        symlink,
        "prepare-runtime-env",
        "--output-directory",
        str(output_directory),
    )
    assert linked.returncode == 2
    assert "must not be a symbolic link" in linked.stderr
    assert not output_directory.exists()


def test_prepare_runtime_env_rejects_root_as_service_owner(deployment, tmp_path):
    deployment.chmod(0o600)
    result = invoke(
        deployment,
        "prepare-runtime-env",
        "--output-directory",
        str(tmp_path / "runtime"),
        service_user="root",
    )

    assert result.returncode == 2
    assert "dedicated non-root service account" in result.stderr


def test_systemd_prepares_runtime_environment_and_checks_compose_before_start():
    unit = (ROOT / "infra/systemd/pesaguard-api.service").read_text(encoding="utf-8")
    assert "prepare-runtime-env" in unit
    assert "config --quiet" in unit
    assert unit.count("docker-compose.vps.yml") == 3
    assert unit.index("prepare-runtime-env") < unit.index("config --quiet") < unit.index(" up -d ")


def test_systemd_backup_timer_uses_encrypted_offsite_backup_script():
    service = (ROOT / "infra/systemd/pesaguard-backup.service").read_text(encoding="utf-8")
    timer = (ROOT / "infra/systemd/pesaguard-backup.timer").read_text(encoding="utf-8")
    assert "EnvironmentFile=/opt/pesaguard/runtime/backup.env" in service
    assert "scripts/backup_postgres_production.sh" in service
    assert "OnCalendar=*-*-* 02:15:00" in timer
    assert "Persistent=true" in timer


@pytest.fixture
def deployment(tmp_path):
    values = {
        "POSTGRES_USER": "config_test",
        "POSTGRES_DB": "config_test",
        "POSTGRES_PASSWORD": "isolated-config-test-only",
        "PESAGUARD_API_DB": "config_test",
        "PESAGUARD_API_DB_USER": "config_test_api",
        "PESAGUARD_API_DB_PASSWORD": "isolated-config-test-api-only",
        "PESAGUARD_STATUS_DB": "config_test_status",
        "PESAGUARD_STATUS_DB_USER": "config_test_status",
        "PESAGUARD_STATUS_DB_PASSWORD": "isolated-config-test-status-only",
        "PESAGUARD_METRICS_DB_USER": "config_test_metrics",
        "PESAGUARD_METRICS_DB_PASSWORD": "isolated-config-test-metrics-only",
        "WEB_CONCURRENCY": "3",
        "STAGING_POSTGRES_DB": "config_test_staging",
        "DATABASE_URL_DOCKER": "postgresql://config_test_api:isolated-config-test-api-only@postgres:5432/config_test",
        "DATABASE_URL_MIGRATIONS": "postgresql://config_test:isolated-config-test-only@postgres:5432/config_test",
        "JWT_SECRET_KEY": "isolated-configuration-test-only-not-production",
        "PESAGUARD_API_URL": "https://api.example.invalid",
        "KAFKA_BOOTSTRAP_SERVERS_DOCKER": "redpanda:9092",
        "REDIS_PASSWORD": "isolated-config-test-redis-password",
        "REDIS_URL_DOCKER": "redis://:isolated-config-test-redis-password@redis:6379/0",
        "PESAGUARD_EVENT_STATE_REDIS_URL_DOCKER": "redis://:isolated-config-test-redis-password@redis:6379/1",
        "PESAGUARD_BIND_HOST_DOCKER": "0.0.0.0",  # nosec B104: container binds internally; published host ports use loopback
        "KAFKA_BOOTSTRAP_SERVERS_FULL": "kafka:29092",
        "KAFKA_ADVERTISED_LISTENERS_FULL": "PLAINTEXT://kafka:29092",
        "STAGING_KAFKA_ADVERTISED_LISTENERS": "PLAINTEXT://localhost:9092",
        "API_SERVER_NAME": "api.example.invalid",
        "PESAGUARD_TRUSTED_PROXY_COUNT": "1",
        "PESAGUARD_TRUSTED_PROXY_CIDRS": "192.0.2.2/32",
        "PESAGUARD_TRUSTED_FORWARDED_PROXY_CIDRS": "",
        "PESAGUARD_PROXY_BACKEND_SUBNET": "192.0.2.0/29",
        "PESAGUARD_NGINX_BACKEND_IP": "192.0.2.2",
        "PESAGUARD_AWS_NGINX_UPSTREAM_IP": "192.0.2.1",
        "PESAGUARD_TUNNEL_INGRESS_SUBNET": "198.51.100.0/29",
        "PESAGUARD_NGINX_TUNNEL_IP": "198.51.100.2",
        "PESAGUARD_CLOUDFLARED_INGRESS_IP": "198.51.100.3",
        "PESAGUARD_NGINX_RATE_LIMIT_PER_MINUTE": "120",
        "CLOUDFLARE_TUNNEL_TOKEN": "isolated-config-test-only",
        "CONFIG_TEST_MARKER": "alternate-file-was-loaded",
    }
    path = tmp_path / ".env"
    path.write_text("".join(f"{key}={value}\n" for key, value in values.items()))
    path.chmod(0o600)
    return path


def invoke(deployment, *args, service_user=None):
    # Explicit allowlist: never inherit database/provider credentials or Compose overrides.
    allowed = {
        "PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "USERPROFILE", "HOME",
        "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "PROGRAMFILES", "PROGRAMFILES(X86)",
    }
    env = {key: value for key, value in os.environ.items() if key.upper() in allowed}
    return subprocess.run(
        [
            sys.executable,
            str(LAUNCHER),
            "--env-file",
            str(deployment),
            "--service-user",
            service_user or getpass.getuser(),
            *args,
        ],
        env=env, cwd=deployment.parent, capture_output=True, text=True, timeout=60, check=False,
    )


@pytest.mark.skipif(not shutil.which("docker"), reason="Docker CLI unavailable")
@pytest.mark.parametrize("files,backend", [
    (["docker-compose.yml"], "webhook_receiver"),
    (["docker-compose.full.yml"], "backend"),
    (["docker-compose.staging.yml"], None),
    (["docker-compose.yml", "docker-compose.aws.yml"], "webhook_receiver"),
    (["docker-compose.yml", "docker-compose.tunnel.yml"], "webhook_receiver"),
])
def test_alternate_file_supplies_interpolation_and_service_env(deployment, files, backend):
    args = ["compose", "--"]
    for file in files:
        args += ["-f", str(COMPOSE / file)]
    result = invoke(deployment, *args, "config", "--format", "json")
    assert result.returncode == 0, result.stderr
    services = json.loads(result.stdout)["services"]
    postgres = services.get("postgres", services.get("postgres-staging"))
    assert postgres["environment"]["POSTGRES_USER"] == "config_test"
    assert "CONFIG_TEST_MARKER" not in postgres["environment"]
    if backend:
        assert services[backend]["environment"]["PORT"] == "5000"
        for service in services.values():
            if "build" in service:
                assert service["environment"]["CONFIG_TEST_MARKER"] == "alternate-file-was-loaded"
                assert service["environment"]["DATABASE_URL"].endswith("/config_test")
            else:
                assert "CONFIG_TEST_MARKER" not in service.get("environment", {})
    for worker in ("reconciliation_job", "workflow_scheduler", "rq_worker", "communications_worker"):
        if worker in services:
            assert "test" in services[worker]["healthcheck"]
            assert services[worker]["healthcheck"]["retries"] == 3
    if "redpanda" in services:
        for service_name in (
            "webhook_receiver",
            "reconciliation_job",
            "dashboard_api",
            "rq_worker",
            "communications_worker",
        ):
            dependencies = services[service_name]["depends_on"]
            assert set(dependencies) == {"redpanda", "postgres", "redis", "migrate"}
            assert all(
                dependencies[name]["condition"] == "service_healthy"
                for name in ("redpanda", "postgres", "redis")
            )
            assert dependencies["migrate"]["condition"] == "service_completed_successfully"
    if "nginx" in services:
        assert services["nginx"]["environment"]["NGINX_ENVSUBST_FILTER"] == (
            r"^(API_SERVER_NAME|NGINX_TRUSTED_UPSTREAM_IP|NGINX_REAL_IP_HEADER)\b"
        )
    for service in services.values():
        for port in service.get("ports", []):
            assert port.get("host_ip") == "127.0.0.1"
    if "docker-compose.aws.yml" in files:
        assert services["webhook_receiver"].get("ports", []) == []
        assert services["dashboard_api"].get("ports", []) == []


@pytest.mark.skipif(not shutil.which("docker"), reason="Docker CLI unavailable")
def test_missing_required_database_identity_fails(deployment):
    deployment.write_text(deployment.read_text().replace("POSTGRES_USER=config_test\n", ""))
    result = invoke(deployment, "compose", "--", "-f", str(COMPOSE / "docker-compose.full.yml"), "config", "--quiet")
    assert result.returncode != 0
    assert "POSTGRES_USER" in result.stderr


@pytest.mark.skipif(not shutil.which("docker"), reason="Docker CLI unavailable")
def test_aws_compose_merge_removes_direct_api_publishing(deployment):
    result = invoke(
        deployment,
        "compose",
        "--",
        "-f",
        str(COMPOSE / "docker-compose.yml"),
        "-f",
        str(COMPOSE / "docker-compose.aws.yml"),
        "config",
        "--format",
        "json",
    )
    assert result.returncode == 0, result.stderr
    services = json.loads(result.stdout)["services"]
    assert services["webhook_receiver"].get("ports", []) == []
    assert services["dashboard_api"].get("ports", []) == []
    assert all(
        port.get("host_ip") == "127.0.0.1"
        for service in services.values()
        for port in service.get("ports", [])
    )


@pytest.mark.skipif(not shutil.which("docker"), reason="Docker CLI unavailable")
def test_production_compose_scopes_secrets_authenticates_redis_and_persists_imports(deployment):
    deployment.chmod(0o600)
    result = invoke(
        deployment,
        "compose",
        "--",
        "-f",
        str(COMPOSE / "docker-compose.yml"),
        "-f",
        str(COMPOSE / "docker-compose.production.yml"),
        "config",
        "--format",
        "json",
    )
    assert result.returncode == 0, result.stderr
    services = json.loads(result.stdout)["services"]
    assert "/readyz" in " ".join(services["dashboard_api"]["healthcheck"]["test"])
    redis = services["redis"]
    assert redis.get("ports", []) == []
    assert "--requirepass" in " ".join(redis["command"])
    assert redis["environment"]["REDIS_PASSWORD"] == "isolated-config-test-redis-password"
    assert services["dashboard_api"]["environment"]["PESAGUARD_EVENT_STATE_REDIS_URL"].endswith(
        "@redis:6379/1"
    )
    assert services["postgres"].get("ports", []) == []
    assert services["dashboard_api"]["environment"]["JWT_SECRET_KEY"]
    assert "POSTGRES_PASSWORD" not in services["dashboard_api"]["environment"]
    assert "DATABASE_URL_MIGRATIONS" not in services["dashboard_api"]["environment"]
    assert "PESAGUARD_STATUS_DB_PASSWORD" not in services["dashboard_api"]["environment"]
    assert "CONFIG_TEST_MARKER" not in services["dashboard_api"]["environment"]
    assert "JWT_SECRET_KEY" not in services["communications_worker"]["environment"]
    assert "JWT_SECRET_KEY" not in services["reconciliation_job"]["environment"]
    assert services["provision_service_roles"]["environment"]["PESAGUARD_STATUS_DB"] == "config_test_status"
    assert services["postgres_exporter"]["environment"]["DATA_SOURCE_USER"] == "config_test_metrics"
    assert services["postgres_exporter"]["environment"]["DATA_SOURCE_PASS"] == "isolated-config-test-metrics-only"
    assert services["postgres_exporter"]["environment"]["DATA_SOURCE_USER"] != "config_test"
    assert services["redis_exporter"]["environment"]["REDIS_PASSWORD"] == "isolated-config-test-redis-password"
    api_command = services["dashboard_api"]["command"]
    assert api_command[api_command.index("--workers") + 1] == "3"
    assert api_command[-1] == "--no-proxy-headers"
    assert all(
        any(volume.get("target") == "/var/lib/pesaguard/imports" for volume in services[name]["volumes"])
        for name in ("dashboard_api", "rq_worker")
    )
    assert not list((ROOT / "infra/docker/runtime-env").glob("run-*"))


@pytest.mark.skipif(not shutil.which("docker"), reason="Docker CLI unavailable")
def test_opt_in_vps_observability_uses_separate_telemetry_network(deployment):
    result = invoke(
        deployment,
        "compose",
        "--",
        "-f",
        str(COMPOSE / "docker-compose.yml"),
        "-f",
        str(COMPOSE / "docker-compose.production.yml"),
        "-f",
        str(COMPOSE / "docker-compose.vps.yml"),
        "-f",
        str(COMPOSE / "docker-compose.vps-observability.yml"),
        "--profile",
        "full-stack",
        "config",
        "--format",
        "json",
    )
    assert result.returncode == 0, result.stderr
    services = json.loads(result.stdout)["services"]
    for name in ("dashboard_api", "reconciliation_job", "workflow_scheduler",
                 "rq_worker", "communications_worker"):
        service = services[name]
        assert service["environment"]["OTEL_EXPORTER_OTLP_ENDPOINT"] == "http://alloy:4317"
        assert set(service["networks"]) == {"default", "pesaguard-telemetry"}
    for name in ("prometheus", "alertmanager", "grafana", "jaeger", "otel_collector"):
        assert services[name]["profiles"] == ["full-stack"]


@pytest.mark.skipif(not shutil.which("docker"), reason="Docker CLI unavailable")
def test_lean_vps_compose_disables_local_broker_and_observability(deployment):
    result = invoke(
        deployment,
        "compose",
        "--",
        "-f",
        str(COMPOSE / "docker-compose.yml"),
        "-f",
        str(COMPOSE / "docker-compose.production.yml"),
        "-f",
        str(COMPOSE / "docker-compose.vps.yml"),
        "--profile",
        "full-stack",
        "config",
        "--format",
        "json",
    )
    assert result.returncode == 0, result.stderr
    services = json.loads(result.stdout)["services"]

    # The API mounts the Daraja Flask gateway; do not run a duplicate server.
    assert services["webhook_receiver"]["profiles"] == ["full-stack"]
    assert services["redpanda"]["profiles"] == ["full-stack"]
    for name in ("prometheus", "alertmanager", "grafana", "jaeger", "otel_collector",
                 "postgres_exporter", "redis_exporter"):
        assert services[name]["profiles"] == ["full-stack"]

    assert services["postgres"].get("ports", []) == []
    assert services["redis"].get("ports", []) == []
    assert "--maxmemory" in services["redis"]["command"]
    assert "96mb" in services["redis"]["command"]
    assert "--requirepass" in services["redis"]["command"]

    api = services["dashboard_api"]
    assert api["command"][api["command"].index("--workers") + 1] == "1"
    assert api["environment"]["DB_POOL_SIZE"] == "2"
    assert api["environment"]["DB_MAX_OVERFLOW"] == "0"
    assert api["environment"]["PESAGUARD_HEALTH_REQUIRE_KAFKA"] == "1"
    assert api["environment"]["PESAGUARD_HEALTH_REQUIRE_REDIS"] == "1"
    assert api["environment"]["PESAGUARD_IMPORT_OBJECT_STORAGE"] == "/var/lib/pesaguard/imports"

    for name in ("dashboard_api", "reconciliation_job", "workflow_scheduler",
                 "rq_worker", "communications_worker"):
        assert "redpanda" not in services[name].get("depends_on", {})
        assert services[name].get("mem_limit")
    assert str(services["dashboard_api"]["mem_limit"]).lower() in {"384m", "402653184"}
    assert str(services["postgres"]["mem_limit"]).lower() in {"384m", "402653184"}
    assert str(services["redis"]["mem_limit"]).lower() in {"128m", "134217728"}

    for service in services.values():
        for port in service.get("ports", []):
            assert port.get("host_ip") == "127.0.0.1"


@pytest.mark.skipif(not shutil.which("docker"), reason="Docker CLI unavailable")
def test_vps_compose_includes_all_services_from_the_unified_environment(tmp_path):
    values = {
        "POSTGRES_DB": "pesaguard_api",
        "POSTGRES_USER": "test_admin",
        "POSTGRES_PASSWORD": "test-admin-database-password",
        "PESAGUARD_API_DB": "pesaguard_api",
        "PESAGUARD_API_DB_USER": "test_api",
        "PESAGUARD_API_DB_PASSWORD": "test-api-database-password",
        "PESAGUARD_STATUS_DB": "pesaguard_status",
        "PESAGUARD_STATUS_DB_USER": "test_status",
        "PESAGUARD_STATUS_DB_PASSWORD": "test-status-database-password",
        "PESAGUARD_METRICS_DB_USER": "test_metrics",
        "PESAGUARD_METRICS_DB_PASSWORD": "test-metrics-database-password",
        "DATABASE_URL_DOCKER": "postgresql://test_api:test-api-database-password@postgres:5432/pesaguard_api",
        "DATABASE_URL_MIGRATIONS": "postgresql://test_admin:test-admin-database-password@postgres:5432/pesaguard_api",
        "STATUS_DATABASE_URL": "postgresql://test_status:test-status-database-password@postgres:5432/pesaguard_status",
        "REDIS_PASSWORD": "test-redis-password",
        "REDIS_URL_DOCKER": "redis://:test-redis-password@redis:6379/0",
        "PESAGUARD_EVENT_STATE_REDIS_URL_DOCKER": "redis://:test-redis-password@redis:6379/1",
        "PESAGUARD_API_URL": "https://api.pesaguard.co.ke",
        "PESAGUARD_API_URL_DOCKER": "http://dashboard_api:5001",
        "PESAGUARD_BIND_HOST_DOCKER": "0.0.0.0",
        "KAFKA_BOOTSTRAP_SERVERS_DOCKER": "redpanda:9092",
        "JWT_SECRET_KEY": "test-jwt-secret",
        "APP_ENV": "production",
        "CORE_API_BASE_URL": "https://api.pesaguard.co.ke",
        "CORS_ALLOWED_ORIGINS": "https://status.pesaguard.co.ke",
        "SESSION_SIGNING_KEY": "test-status-session-signing-key",
        "MFA_ENCRYPTION_KEY": "test-status-mfa-encryption-key",
        "ADMIN_BOOTSTRAP_EMAIL": "admin@pesaguard.co.ke",
        "ADMIN_BOOTSTRAP_PASSWORD": "test-status-admin-password",
        "RESEND_API_KEY": "test-resend-key",
        "RESEND_FROM_STATUS": "PesaGuard Status <status@pesaguard.co.ke>",
        "RESEND_REPLY_TO": "support@pesaguard.co.ke",
        "SMTP_HOST": "smtp.gmail.com",
        "SMTP_PORT": "587",
        "SMTP_USERNAME": "test@pesaguard.co.ke",
        "SMTP_PASSWORD": "test-google-app-password",
        "STATUS_SMTP_FROM_EMAIL": "PesaGuard Status <status@pesaguard.co.ke>",
        "STATUS_SITE_URL": "https://status.pesaguard.co.ke",
        "PESAGUARD_STATUS_API_BASE_URL": "https://status.pesaguard.co.ke",
        "PESAGUARD_ENVIRONMENT": "production",
        "PESAGUARD_APP_URL": "https://app.pesaguard.co.ke",
        "PESAGUARD_CORS_ALLOWED_ORIGINS": "https://www.pesaguard.co.ke,https://app.pesaguard.co.ke,https://api.pesaguard.co.ke,https://docs.pesaguard.co.ke,https://status.pesaguard.co.ke",
        "PESAGUARD_COOKIE_DOMAIN": ".pesaguard.co.ke",
        "NEXT_PUBLIC_SITE_URL": "https://www.pesaguard.co.ke",
        "NEXT_PUBLIC_API_URL": "https://api.pesaguard.co.ke",
        "NEXT_PUBLIC_TENANT_APP_URL": "https://app.pesaguard.co.ke",
        "VITE_PESAGUARD_API_BASE_URL": "https://api.pesaguard.co.ke",
        "VITE_PESAGUARD_AUTH_SAME_ORIGIN": "true",
        "PESAGUARD_EMAIL_PROVIDER": "resend",
    }
    env_file = tmp_path / ".env.production"
    env_file.write_text("".join(f"{key}={value}\n" for key, value in values.items()))
    env_file.chmod(0o600)
    compose_file = ROOT.parent / "operations.pesaguard/production/docker-compose.yml"

    result = invoke(
        env_file,
        "compose",
        "--",
        "-f",
        str(compose_file),
        "config",
        "--quiet",
    )

    assert result.returncode == 0, result.stderr
    assert not list((ROOT / "infra/docker/runtime-env").glob("run-*"))


def test_host_nginx_preserves_runtime_variables(deployment):
    result = invoke(deployment, "render-nginx")
    assert result.returncode == 0, result.stderr
    assert "server_name api.example.invalid;" in result.stdout
    assert "rate=120r/m;" in result.stdout
    assert "${API_SERVER_NAME}" not in result.stdout
    assert "${PESAGUARD_NGINX_RATE_LIMIT_PER_MINUTE}" not in result.stdout
    for variable in ("$host", "$remote_addr", "$scheme", "$server_port"):
        assert variable in result.stdout
    assert "isolated-config-test-only" not in result.stdout


def test_invalid_hostname_rejected(deployment):
    deployment.write_text("API_SERVER_NAME=https://api.example.invalid\n")
    result = invoke(deployment, "render-nginx")
    assert result.returncode == 2
    assert result.stdout == ""


def test_invalid_nginx_rate_limit_rejected(deployment):
    deployment.write_text("API_SERVER_NAME=api.example.invalid\nPESAGUARD_NGINX_RATE_LIMIT_PER_MINUTE=0\n")
    result = invoke(deployment, "render-nginx")
    assert result.returncode == 2
    assert result.stdout == ""
    assert "PESAGUARD_NGINX_RATE_LIMIT_PER_MINUTE" in result.stderr


def test_missing_file_fails_without_values(tmp_path):
    result = invoke(tmp_path / "missing.env", "render-nginx")
    assert result.returncode == 2
    assert "Deployment environment file is missing" in result.stderr


def test_second_env_file_cannot_desynchronize_compose(deployment):
    result = invoke(deployment, "compose", "--", "--env-file=other.env", "config", "--quiet")
    assert result.returncode == 2
    assert "Select --env-file before" in result.stderr


def test_migration_metadata_import_does_not_require_jwt_secret():
    import os
    import subprocess

    environment = os.environ.copy()
    environment.pop("JWT_SECRET_KEY", None)
    environment["PESAGUARD_MIGRATION_METADATA_ONLY"] = "1"
    script = (
        "import sys; "
        "from pesaguard_backend_pipeline.alembic.migration_metadata "
        "import build_migration_metadata; "
        "metadata = build_migration_metadata(); "
        "assert 'revoked_tokens' in metadata.tables; "
        "assert 'refresh_token_records' in metadata.tables; "
        "assert 'pesaguard_backend_pipeline.auth_rbac' not in sys.modules"
    )
    result = subprocess.run(
        [sys.executable, "-c", script],
        cwd=ROOT,
        env=environment,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr


def test_auth_runtime_still_requires_jwt_secret():
    import os
    import subprocess

    environment = os.environ.copy()
    environment.pop("JWT_SECRET_KEY", None)
    environment.pop("PESAGUARD_MIGRATION_METADATA_ONLY", None)
    result = subprocess.run(
        [sys.executable, "-c", "import pesaguard_backend_pipeline.auth_rbac"],
        cwd=ROOT,
        env=environment,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode != 0
    assert "JWT_SECRET_KEY environment variable is required" in result.stderr
