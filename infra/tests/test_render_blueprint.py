"""Structural safety checks for the Render staging Blueprint."""
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[2]
BLUEPRINT = ROOT / "render.yaml"


def test_render_blueprint_is_staging_only_and_has_explicit_resource_plans():
    data = yaml.safe_load(BLUEPRINT.read_text(encoding="utf-8"))
    assert data["version"] == "1"
    assert data["previews"]["generation"] == "off"
    assert len(data["projects"]) == 1

    project = data["projects"][0]
    assert project["name"] == "PesaGuard"
    assert len(project["environments"]) == 1

    environment = project["environments"][0]
    assert environment["name"] == "staging"
    assert environment.get("networking", {}).get("isolation", "disabled") == "disabled"
    assert environment.get("permissions", {}).get("protection", "disabled") == "disabled"

    names = {service["name"]: service for service in environment["services"]}
    expected = {
        "pesaguard-staging-api",
        "pesaguard-staging-reconciliation",
        "pesaguard-staging-rq",
        "pesaguard-staging-communications",
        "pesaguard-staging-scheduler",
        "pesaguard-staging-redpanda",
        "pesaguard-staging-redis",
    }
    assert set(names) == expected
    assert all("production" not in name for name in names)
    assert all(service.get("runtime") == "image" for name, service in names.items()
               if name in expected - {"pesaguard-staging-redpanda", "pesaguard-staging-redis"})

    api = names["pesaguard-staging-api"]
    assert api["healthCheckPath"] == "/livez"
    assert api["image"]["url"] == "ghcr.io/victor-kipruto-rop/api.pesaguard:staging"

    workers = {
        "pesaguard-staging-reconciliation",
        "pesaguard-staging-rq",
        "pesaguard-staging-communications",
        "pesaguard-staging-scheduler",
    }
    for name in workers:
        assert names[name]["type"] == "worker"
        assert names[name]["plan"] == "starter"
        assert names[name]["image"]["url"] == api["image"]["url"]
        assert names[name]["dockerCommand"]

    redpanda = names["pesaguard-staging-redpanda"]
    assert redpanda["type"] == "pserv"
    redpanda_env = {item.get("key"): item for item in redpanda["envVars"]}
    assert redpanda_env["KAFKA_ADVERTISED_HOST"]["fromService"]["property"] == "host"
    assert redpanda["disk"]["mountPath"] == "/var/lib/redpanda/data"
    assert redpanda["disk"]["sizeGB"] >= 20
    assert redpanda["branch"] == "staging"

    redis = names["pesaguard-staging-redis"]
    assert redis["type"] == "keyvalue"
    assert redis["ipAllowList"] == []
    assert redis["persistenceMode"] == "journal-snapshot"

    databases = environment["databases"]
    assert len(databases) == 1
    assert databases[0]["name"] == "pesaguard-staging-postgres"
    assert databases[0]["postgresMajorVersion"] == "16"
    assert databases[0]["databaseName"] == "pesaguard_staging"
    assert databases[0]["plan"] == "basic-1gb"
    assert "ipAllowList" not in databases[0]
    assert names["pesaguard-staging-api"]["plan"] == "starter"
    api_env = {item.get("key"): item for item in names["pesaguard-staging-api"]["envVars"]}
    assert api_env["WEB_CONCURRENCY"]["value"] == "1"
    assert names["pesaguard-staging-redpanda"]["plan"] == "standard"
    assert names["pesaguard-staging-redis"]["plan"] == "starter"
    assert names["pesaguard-staging-redpanda"]["autoDeployTrigger"] == "off"

    runtime_group = environment["envVarGroups"][0]
    runtime_values = {item["key"]: item for item in runtime_group["envVars"]}
    assert runtime_values["PESAGUARD_ENVIRONMENT"]["value"] == "staging"
    assert runtime_values["JWT_SECRET_KEY"]["generateValue"] is True
    assert runtime_values["PESAGUARD_PAYLOAD_ENCRYPTION_KEY"]["generateValue"] is True
    assert runtime_values["PESAGUARD_HEALTH_MONITOR_TOKEN"]["generateValue"] is True
    assert runtime_values["PESAGUARD_DATABASE_SSLMODE"]["value"] == "require"


def test_render_blueprint_uses_internal_references_for_runtime_dependencies():
    data = yaml.safe_load(BLUEPRINT.read_text(encoding="utf-8"))
    environment = data["projects"][0]["environments"][0]
    services = {service["name"]: service for service in environment["services"]}

    api_env = {item.get("key"): item for item in services["pesaguard-staging-api"]["envVars"]}
    assert api_env["DATABASE_URL"]["fromDatabase"]["name"] == "pesaguard-staging-postgres"
    assert api_env["REDIS_URL"]["fromService"]["name"] == "pesaguard-staging-redis"
    assert api_env["KAFKA_BOOTSTRAP_SERVERS"]["fromService"]["name"] == "pesaguard-staging-redpanda"
    assert api_env["PESAGUARD_API_URL"]["fromService"]["envVarKey"] == "RENDER_EXTERNAL_URL"

    for name, service in services.items():
        if service["type"] != "worker":
            continue
        env = {item.get("key"): item for item in service["envVars"]}
        assert env["DATABASE_URL"]["fromDatabase"]["name"] == "pesaguard-staging-postgres"
        assert env["REDIS_URL"]["fromService"]["name"] == "pesaguard-staging-redis"
        assert env["KAFKA_BOOTSTRAP_SERVERS"]["fromService"]["name"] == "pesaguard-staging-redpanda"
        assert env["PESAGUARD_API_URL"]["fromService"]["name"] == "pesaguard-staging-api"


def test_render_worker_commands_use_registered_heartbeat_ids_and_image_paths():
    data = yaml.safe_load(BLUEPRINT.read_text(encoding="utf-8"))
    services = {
        service["name"]: service
        for service in data["projects"][0]["environments"][0]["services"]
    }

    rq_command = services["pesaguard-staging-rq"]["dockerCommand"]
    communications_command = services["pesaguard-staging-communications"]["dockerCommand"]

    assert "--service-id webhooks" in rq_command
    assert "webhook-ingestion" not in rq_command
    assert "--service-id notifications-email" in communications_command
    assert "python scripts/run_status_monitored_worker.py" in communications_command
