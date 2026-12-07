import json
import re
from pathlib import Path

from api.dashboard_app import app
from app_4_advanced_features import app as auth_app


def test_authoritative_openapi_contract_covers_required_domains():
    spec = json.loads((Path(__file__).parents[2] / "docs" / "api" / "openapi.json").read_text(encoding="utf-8"))

    assert spec["openapi"] == "3.0.3"
    assert spec["info"]["version"] == "1.0.0"
    for path in (
        "/transactions",
        "/transactions/{transaction_id}",
        "/transactions/search",
        "/transactions/export",
        "/analytics/data-quality-trends",
        "/catalog/datasets",
        "/catalog/datasets/{dataset_name}",
        "/lineage/transactions/{transaction_id}",
        "/operations/outbox",
        "/imports/options",
        "/imports/summary",
        "/imports/source-activity",
        "/imports",
        "/reconciliation/requests",
        "/reconciliation/{transaction_id}",
        "/reconciliation/matches",
        "/reconciliation/matches/export",
        "/reconciliation/matches/{match_id}",
        "/reconciliation-runs",
        "/reconciliation-runs/{record_id}",
        "/reconciliation-runs/{record_id}/results",
        "/manual-matching/candidates",
        "/manual-match-proposals",
        "/manual-match-proposals/{record_id}",
        "/column-mappings",
        "/column-mappings/{record_id}",
        "/validation-rules",
        "/validation-rules/{record_id}",
        "/validation-rules/preview",
        "/approvals",
        "/expected-ledger/preview",
        "/expected-ledger/imports",
        "/expected-ledger/imports/{import_id}",
        "/imports/{import_id}",
        "/fraud/analyse",
        "/fraud/{transaction_id}",
        "/auth/login",
        "/auth/refresh",
    ):
        assert path in spec["paths"]
    transaction_export = spec["paths"]["/transactions/export"]["get"]
    assert transaction_export["x-required-permission"] == "read:transactions"
    assert spec["paths"]["/expected-ledger/preview"]["post"]["x-required-permission"] == "manage:expected_payments"
    assert "text/csv" in transaction_export["responses"]["200"]["content"]
    assert "IdempotencyKey" in spec["components"]["parameters"]
    assert "Retry-After" in spec["components"]["responses"]["RateLimited"]["headers"]
    assert "Error" in spec["components"]["schemas"]
    source_activity_get = spec["paths"]["/imports/source-activity"]["get"]
    assert source_activity_get["x-required-permission"] == "read:transactions"
    assert "does not evaluate source freshness" in source_activity_get["description"]
    assert source_activity_get["responses"]["200"]["content"]["application/json"]["schema"]["$ref"] == "#/components/schemas/ImportSourceActivity"
    reconciliation_matches_get = spec["paths"]["/reconciliation/matches"]["get"]
    reconciliation_match_parameters = {
        parameter["name"]: parameter
        for parameter in reconciliation_matches_get["parameters"]
        if "name" in parameter
    }
    assert reconciliation_match_parameters["status"]["explode"] is False
    assert reconciliation_match_parameters["provider"]["schema"]["maxLength"] == 64
    assert reconciliation_match_parameters["age_min_days"]["schema"]["maximum"] == 3650
    assert "age" in reconciliation_match_parameters["sort"]["schema"]["enum"]
    reconciliation_match_response = spec["components"]["schemas"]["ReconciliationMatchesResponse"]
    assert "organization_time_zone" in reconciliation_match_response["required"]
    assert "providers" in reconciliation_match_response["properties"]["filters"]["required"]
    match_summary = spec["components"]["schemas"]["ReconciliationMatchSummary"]
    assert {
        "unmatched_count",
        "unmatched_value_kes",
        "oldest_unmatched_at",
        "unmatched_rate",
    }.issubset(match_summary["required"])
    match_record = spec["components"]["schemas"]["ReconciliationMatchRecord"]
    assert "investigations" in match_record["required"]
    assert match_record["properties"]["investigations"]["items"]["required"] == ["id", "title"]
    candidate_description = spec["paths"]["/manual-matching/candidates"]["get"]["description"]
    assert "limited to imports assigned to that organization" in candidate_description
    assert "Organization-scoped principals are rejected" not in candidate_description
    manual_match_patch = spec["paths"]["/manual-match-proposals/{record_id}"]["patch"]
    assert "one-to-one tenant association" in manual_match_patch["description"]
    assert "rewrite the automated reconciliation outcome" in manual_match_patch["description"]
    column_mapping_post = spec["paths"]["/column-mappings"]["post"]
    assert column_mapping_post["x-required-permission"] == "write:settings"
    assert column_mapping_post["x-idempotency-required"] is False
    assert "does not activate the mapping" in column_mapping_post["description"]
    assert "each job pins the submitted mapping version and snapshot" in spec["paths"]["/column-mappings/{record_id}"]["patch"]["description"]
    mapping_preview = spec["paths"]["/column-mappings/preview"]["post"]
    assert mapping_preview["x-required-permission"] == "read:settings"
    assert mapping_preview["requestBody"]["content"]["application/json"]["schema"]["properties"]["rows"]["maxItems"] == 10
    assert "not persisted" in mapping_preview["description"]
    mapped_import_post = spec["paths"]["/imports"]["post"]
    assert mapped_import_post["x-required-permission"] == "write:imports"
    assert mapped_import_post["security"] == [{"bearerAuth": []}]
    assert "pins immutable versioned snapshots" in mapped_import_post["description"]
    assert mapped_import_post["requestBody"]["content"]["multipart/form-data"]["schema"]["properties"]["column_mapping_id"]["type"] == "string"
    assert mapped_import_post["requestBody"]["content"]["multipart/form-data"]["schema"]["properties"]["validation_rule_ids"]["maxItems"] == 10
    assert "column_mapping_version" in spec["paths"]["/imports/{import_id}"]["get"]["responses"]["200"]["content"]["application/json"]["schema"]["properties"]
    assert "validation_rules" in spec["paths"]["/imports/{import_id}"]["get"]["responses"]["200"]["content"]["application/json"]["schema"]["properties"]
    assert "submission_correlation_id" in spec["paths"]["/imports/{import_id}"]["get"]["responses"]["200"]["content"]["application/json"]["schema"]["properties"]
    validation_rule_post = spec["paths"]["/validation-rules"]["post"]
    assert validation_rule_post["x-required-permission"] == "write:settings"
    assert validation_rule_post["x-idempotency-required"] is False
    assert "does not activate the rule" in validation_rule_post["description"]
    assert "not supported" in spec["paths"]["/validation-rules/{record_id}"]["patch"]["description"]
    validation_rule_preview = spec["paths"]["/validation-rules/preview"]["post"]
    assert validation_rule_preview["x-required-permission"] == "read:settings"
    assert validation_rule_preview["requestBody"]["content"]["application/json"]["schema"]["properties"]["sample_values"]["maxItems"] == 10
    assert "not persisted" in validation_rule_preview["description"]
    source_health = spec["paths"]["/sources/health"]["get"]
    assert source_health["x-required-permission"] == "read:providers"
    source_health_item = source_health["responses"]["200"]["content"]["application/json"]["schema"]["properties"]["items"]["items"]
    assert "health_details" not in source_health_item["properties"]
    assert "do not establish freshness or an SLA" in source_health["description"]
    outcome_item = spec["paths"]["/reconciliation/results"]["get"]["responses"]["200"]["content"]["application/json"]["schema"]["$ref"]
    outcome_schema = spec["components"]["schemas"][outcome_item.rsplit("/", 1)[-1]]["properties"]["items"]["items"]["properties"]
    assert outcome_schema["transaction_record_id"]["type"] == ["string", "null"]
    reconciliation_runs = spec["paths"]["/reconciliation-runs"]
    assert reconciliation_runs["get"]["x-required-permission"] == "read:transactions"
    assert reconciliation_runs["post"]["x-required-permission"] == "execute:reconciliation"
    assert reconciliation_runs["post"]["x-idempotency-required"] is True
    assert reconciliation_runs["get"]["responses"]["200"]["content"]["application/json"]["schema"]["$ref"] == "#/components/schemas/ReconciliationRunList"
    assert spec["paths"]["/reconciliation-runs/{record_id}/results"]["get"]["x-required-permission"] == "read:transactions"
    assert spec["paths"]["/reconciliation/matches"]["get"]["x-required-permission"] == "read:transactions"
    assert spec["paths"]["/reconciliation/matches/{match_id}"]["get"]["x-required-permission"] == "read:transactions"
    assert "text/csv" in spec["paths"]["/reconciliation/matches/export"]["get"]["responses"]["200"]["content"]
    login_request = spec["components"]["schemas"]["LoginRequest"]
    assert login_request["required"] == ["email", "password"]
    assert login_request["properties"]["email"]["format"] == "email"
    assert "username" not in login_request["properties"]
    import_details = spec["paths"]["/imports/{import_id}"]["get"]["responses"]["200"]["content"]["application/json"]["schema"]
    assert {"file_format", "created_at", "submitted_by"} <= set(import_details["properties"])
    import_options = spec["paths"]["/imports/options"]["get"]
    assert import_options["x-required-permission"] == "read:transactions"
    import_summary = spec["paths"]["/imports/summary"]["get"]
    assert import_summary["x-required-permission"] == "read:transactions"
    assert "error_summary_count" in import_details["required"]
    assert import_details["properties"]["errors"]["maxItems"] == 20
    assert "error" not in import_details["properties"]["errors"]["items"]["properties"]
    assert import_details["properties"]["pipeline_stages"]["maxItems"] == 8
    assert {"current_stage", "pipeline_stages"} <= set(import_details["required"])
    assert "coarse worker phases" in spec["paths"]["/imports/{import_id}"]["get"]["description"]


def test_authoritative_contract_operations_match_registered_routes():
    spec = json.loads((Path(__file__).parents[2] / "docs" / "api" / "openapi.json").read_text(encoding="utf-8"))
    dashboard_routes = {
        (rule.rule, method.lower()): app.view_functions[rule.endpoint]
        for rule in app.url_map.iter_rules()
        for method in rule.methods
        if method not in {"HEAD", "OPTIONS"}
    }
    auth_routes = {
        (rule.rule, method.lower()): auth_app.view_functions[rule.endpoint]
        for rule in auth_app.url_map.iter_rules()
        for method in rule.methods
        if method not in {"HEAD", "OPTIONS"}
    }

    for path, path_item in spec["paths"].items():
        is_auth_route = path.startswith("/auth/")
        route_path = re.sub(
            r"\{([^}]+)\}",
            r"<\1>",
            path if is_auth_route else f"/api/v1{path}",
        )
        registered_routes = auth_routes if is_auth_route else dashboard_routes
        for method, operation in path_item.items():
            if method in {"get", "post", "put", "patch", "delete"}:
                route_key = (route_path, method)
                assert route_key in registered_routes, f"Unregistered OpenAPI operation: {method.upper()} {route_path}"
                if is_auth_route:
                    assert operation["security"] == []
                    continue

                view = registered_routes[route_key]
                assert operation["x-required-permission"] == getattr(
                    view, "required_permission", None
                ), f"Permission contract mismatch: {method.upper()} {route_path}"
                expected_security = (
                    [{"bearerAuth": []}]
                    if operation["x-required-permission"] == "write:imports"
                    else [{"bearerAuth": []}, {"apiKeyAuth": []}]
                )
                assert operation["security"] == expected_security
                tenantless_shared_metadata_routes = {
                    "/api/v1/catalog/datasets",
                    "/api/v1/catalog/datasets/<dataset_name>",
                }
                if route_path not in tenantless_shared_metadata_routes:
                    assert {
                        parameter.get("$ref")
                        for parameter in operation.get("parameters", [])
                    } >= {"#/components/parameters/TenantHeader"}
                if method == "post" and operation.get("x-idempotency-required", True):
                    assert "#/components/parameters/IdempotencyKey" in {
                        parameter.get("$ref")
                        for parameter in operation["parameters"]
                    }


def test_dashboard_http_errors_include_contract_request_id():
    app.config["TESTING"] = True

    response = app.test_client().get("/route-that-does-not-exist")

    assert response.status_code == 404
    payload = response.get_json()
    assert payload["request_id"] == response.headers["X-Request-ID"]


def test_runtime_contract_uses_root_server_for_legacy_dashboard_routes(monkeypatch):
    monkeypatch.setenv("PESAGUARD_PUBLIC_API_DOCS", "1")
    response = app.test_client().get("/openapi.json")

    assert response.status_code == 200
    spec = response.get_json()
    assert spec["paths"]["/providers"]["servers"] == [{"url": "/"}]
    assert spec["servers"] == [{"url": "/api/v1"}]
    export = spec["paths"]["/transactions/export"]["get"]
    assert export["x-required-permission"] == "read:transactions"
    assert "text/csv" in export["responses"]["200"]["content"]


def test_root_server_contract_operations_match_registered_dashboard_routes(monkeypatch):
    monkeypatch.setenv("PESAGUARD_PUBLIC_API_DOCS", "1")
    spec = app.test_client().get("/openapi.json").get_json()
    registered = {
        (rule.rule, method.lower())
        for rule in app.url_map.iter_rules()
        for method in rule.methods
        if method not in {"HEAD", "OPTIONS"}
    }

    dashboard_operations = (
        (re.sub(r"\{([^}]+)\}", r"<\1>", path), method)
        for path, path_item in spec["paths"].items()
        if path_item.get("servers") == [{"url": "/"}]
        for method in path_item
        if method in {"get", "post", "put", "patch", "delete"}
    )

    assert all(operation in registered for operation in dashboard_operations)
