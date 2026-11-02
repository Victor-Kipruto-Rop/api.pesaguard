"""Route-level integration tests for the /api/v1/transformation blueprint.

Covers the transformation engine, resource registry, stage store, and trace
endpoints. All routes are authenticated and tenant-scoped; tests bypass auth
via PESAGUARD_API_AUTH_REQUIRED=0 (matching existing route test conventions)
and exercise tenant isolation directly through X-Tenant-ID headers.

Each test provisions its own ephemeral SQLite database so tests are fully
isolated and never touch production data.
"""

from __future__ import annotations

import os

import pytest
from flask import Flask
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from models import Base
from transformation_routes import create_transformation_blueprint


@pytest.fixture()
def transformation_app(tmp_path, monkeypatch):
    """Flask test client backed by an ephemeral SQLite database."""
    database_url = f"sqlite:///{tmp_path / 'transformation.db'}"
    monkeypatch.setenv("DATABASE_URL", database_url)
    monkeypatch.setenv("PESAGUARD_API_AUTH_REQUIRED", "0")
    monkeypatch.setenv("JWT_SECRET_KEY", "transformation-route-test-secret-0123456789abcdef")
    monkeypatch.setenv("PESAGUARD_TRANSFORMATION_RATE_LIMIT_PER_MINUTE", "100000")

    engine = create_engine(
        database_url, connect_args={"check_same_thread": False}
    )
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, expire_on_commit=False)

    app = Flask(__name__)
    app.register_blueprint(create_transformation_blueprint(session_factory))
    client = app.test_client()

    yield client, engine, session_factory

    engine.dispose()


def _headers(tenant_id: str, idempotency_key: str | None = None) -> dict[str, str]:
    headers = {"X-Tenant-ID": tenant_id, "Content-Type": "application/json"}
    if idempotency_key is not None:
        headers["Idempotency-Key"] = idempotency_key
    return headers


# ----------------------------------------------------------------------
# Execute
# ----------------------------------------------------------------------


def test_execute_valid_definition_returns_output(transformation_app):
    client, _, _ = transformation_app
    definition = {
        "inputs": ["records"],
        "steps": [
            {
                "op": "filter",
                "input": "records",
                "output": "kept",
                "formula": "amount > 10",
            }
        ],
        "output": "kept",
    }
    inputs = {"records": [{"amount": "25.00", "status": "COMPLETED"}]}
    response = client.post(
        "/api/v1/transformation/execute",
        headers=_headers("tenant-exec"),
        json={"definition": definition, "inputs": inputs, "tenant_id": "tenant-exec"},
    )
    assert response.status_code == 200
    body = response.get_json()
    assert body["row_count"] == 1
    assert body["output"] == "kept"
    assert len(body["steps"]) == 1


def test_execute_invalid_definition_is_rejected(transformation_app):
    client, _, _ = transformation_app
    response = client.post(
        "/api/v1/transformation/execute",
        headers=_headers("tenant-exec"),
        json={
            "definition": {"inputs": ["records"], "steps": [], "output": "phantom"},
            "inputs": {"records": [{"amount": "1"}]},
            "tenant_id": "tenant-exec",
        },
    )
    assert response.status_code == 400
    assert response.get_json()["error"] == "invalid_request"


def test_execute_missing_tenant_is_rejected(transformation_app):
    client, _, _ = transformation_app
    response = client.post(
        "/api/v1/transformation/execute",
        headers=_headers(""),
        json={
            "definition": {"inputs": ["records"], "steps": [], "output": "records"},
            "inputs": {"records": [{"amount": "1"}]},
        },
    )
    assert response.status_code in {400, 403}


# ----------------------------------------------------------------------
# Validate
# ----------------------------------------------------------------------


def test_validate_valid_definition(transformation_app):
    client, _, _ = transformation_app
    definition = {
        "inputs": ["records"],
        "steps": [
            {
                "op": "column_mapping",
                "input": "records",
                "output": "mapped",
                "mapping": {"amt": "amount"},
            }
        ],
        "output": "mapped",
    }
    response = client.post(
        "/api/v1/transformation/validate",
        headers=_headers("tenant-validate"),
        json={
            "definition": definition,
            "samples": {"records": ["amt", "currency"]},
            "tenant_id": "tenant-validate",
        },
    )
    assert response.status_code == 200
    body = response.get_json()
    assert body["valid"] is True


def test_validate_invalid_definition_reports_issues(transformation_app):
    client, _, _ = transformation_app
    response = client.post(
        "/api/v1/transformation/validate",
        headers=_headers("tenant-validate"),
        json={
            "definition": {
                "inputs": ["records"],
                "steps": [{"op": "nope", "input": "records", "output": "x"}],
                "output": "x",
            },
            "samples": {"records": ["amt"]},
            "tenant_id": "tenant-validate",
        },
    )
    assert response.status_code == 200
    body = response.get_json()
    assert body["valid"] is False
    assert len(body["issues"]) > 0


# ----------------------------------------------------------------------
# Registry
# ----------------------------------------------------------------------


def test_registry_create_and_get_roundtrip(transformation_app):
    client, _, _ = transformation_app
    create_resp = client.post(
        "/api/v1/transformation/registry/resources",
        headers=_headers("tenant-registry", "reg-key-1"),
        json={
            "tenant_id": "tenant-registry",
            "resource_type": "dataset",
            "name": "daily_statement",
            "definition": {"inputs": ["statement"], "steps": [], "output": "statement"},
            "description": "daily bank statement prep",
            "tags": ["daily", "bank"],
        },
    )
    assert create_resp.status_code == 201
    assert create_resp.get_json()["version"] == 1

    get_resp = client.get(
        "/api/v1/transformation/registry/resources/daily_statement",
        headers=_headers("tenant-registry"),
        query_string={"tenant_id": "tenant-registry", "resource_type": "dataset"},
    )
    assert get_resp.status_code == 200
    assert get_resp.get_json()["definition"]["output"] == "statement"


def test_registry_duplicate_create_is_rejected(transformation_app):
    client, _, _ = transformation_app
    payload = {
        "tenant_id": "tenant-registry",
        "resource_type": "component",
        "name": "dedupe",
        "definition": {"steps": []},
    }
    first = client.post(
        "/api/v1/transformation/registry/resources",
        headers=_headers("tenant-registry", "reg-key-dup-1"),
        json=payload,
    )
    assert first.status_code == 201
    replay = client.post(
        "/api/v1/transformation/registry/resources",
        headers=_headers("tenant-registry", "reg-key-dup-2"),
        json=payload,
    )
    assert replay.status_code == 400
    assert "already exists" in replay.get_json()["message"]


def test_registry_search_is_tenant_isolated(transformation_app):
    client, _, _ = transformation_app
    client.post(
        "/api/v1/transformation/registry/resources",
        headers=_headers("tenant-a", "reg-key-search-a"),
        json={
            "tenant_id": "tenant-a",
            "resource_type": "dataset",
            "name": "equity_statement",
            "definition": {"steps": []},
            "tags": ["daily"],
        },
    )
    client.post(
        "/api/v1/transformation/registry/resources",
        headers=_headers("tenant-b", "reg-key-search-b"),
        json={
            "tenant_id": "tenant-b",
            "resource_type": "dataset",
            "name": "equity_statement",
            "definition": {"steps": []},
        },
    )

    results = client.get(
        "/api/v1/transformation/registry/search",
        headers=_headers("tenant-a"),
        query_string={
            "tenant_id": "tenant-a",
            "resource_type": "dataset",
            "tags": ["daily"],
        },
    )
    assert results.status_code == 200
    names = [item["name"] for item in results.get_json()["items"]]
    assert names == ["equity_statement"]

    cross = client.get(
        "/api/v1/transformation/registry/search",
        headers=_headers("tenant-b"),
        query_string={"tenant_id": "tenant-b"},
    )
    assert cross.status_code == 200
    assert len(cross.get_json()["items"]) == 1


# ----------------------------------------------------------------------
# Stages
# ----------------------------------------------------------------------


def test_record_stage_route_appends_and_replays_safely(transformation_app):
    client, _, _ = transformation_app
    first = client.post(
        "/api/v1/transformation/stages",
        headers=_headers("tenant-stage", "stage-key-1"),
        json={
            "tenant_id": "tenant-stage",
            "transaction_id": "txn-1",
            "event_id": "evt-raw",
            "stage": "RAW",
            "payload": {"amount": "1,500"},
        },
    )
    assert first.status_code == 201
    record_id = first.get_json()["id"]

    replay = client.post(
        "/api/v1/transformation/stages",
        headers=_headers("tenant-stage", "stage-key-replay"),
        json={
            "tenant_id": "tenant-stage",
            "transaction_id": "txn-1",
            "event_id": "evt-raw",
            "stage": "RAW",
            "payload": {"amount": "corrupted"},
        },
    )
    assert replay.status_code == 201
    assert replay.get_json()["id"] == record_id


# ----------------------------------------------------------------------
# Trace
# ----------------------------------------------------------------------


def test_trace_route_returns_full_trail(transformation_app):
    client, _, session_factory = transformation_app
    stage_resp = client.post(
        "/api/v1/transformation/stages",
        headers=_headers("tenant-trace", "trace-stage-key"),
        json={
            "tenant_id": "tenant-trace",
            "transaction_id": "TRACE-001",
            "event_id": "evt-trace-001",
            "stage": "RAW",
            "payload": {"trans_id": "TRACE-001", "msisdn": "254700000000"},
        },
    )
    assert stage_resp.status_code == 201

    trace_resp = client.get(
        "/api/v1/transformation/trace/TRACE-001",
        headers=_headers("tenant-trace"),
        query_string={"tenant_id": "tenant-trace"},
    )
    assert trace_resp.status_code == 200
    body = trace_resp.get_json()
    assert body["tenant_id"] == "tenant-trace"
    assert body["transaction_id"] == "TRACE-001"
    assert [s["stage"] for s in body["stages"]] == ["RAW"]
    assert "254700000000" not in str(body)


def test_trace_route_is_tenant_scoped(transformation_app):
    client, _, _ = transformation_app
    client.post(
        "/api/v1/transformation/stages",
        headers=_headers("tenant-trace-a", "trace-iso-key-a"),
        json={
            "tenant_id": "tenant-trace-a",
            "transaction_id": "TRACE-ISO",
            "event_id": "evt-iso",
            "stage": "RAW",
            "payload": {"amount": "100"},
        },
    )

    trace_resp = client.get(
        "/api/v1/transformation/trace/TRACE-ISO",
        headers=_headers("tenant-trace-b"),
        query_string={"tenant_id": "tenant-trace-b"},
    )
    assert trace_resp.status_code == 200
    body = trace_resp.get_json()
    assert body["stages"] == []
    assert body["lineage"] == []


# ----------------------------------------------------------------------
# Cross-tenant access denial
# ----------------------------------------------------------------------


def test_cross_tenant_access_is_denied(transformation_app):
    client, _, _ = transformation_app
    client.post(
        "/api/v1/transformation/stages",
        headers=_headers("tenant-owner", "x-tenant-key-1"),
        json={
            "tenant_id": "tenant-owner",
            "transaction_id": "txn-x",
            "event_id": "evt-x",
            "stage": "RAW",
            "payload": {"amount": "500"},
        },
    )

    trace_resp = client.get(
        "/api/v1/transformation/trace/txn-x",
        headers=_headers("tenant-attacker"),
        query_string={"tenant_id": "tenant-attacker"},
    )
    assert trace_resp.status_code == 200
    assert trace_resp.get_json()["stages"] == []


def test_transformation_routes_register_all_expected_endpoints(transformation_app):
    client, _, _ = transformation_app
    checks = [
        ("post", "/api/v1/transformation/execute"),
        ("post", "/api/v1/transformation/validate"),
        ("post", "/api/v1/transformation/registry/resources"),
        ("get", "/api/v1/transformation/registry/search"),
        ("get", "/api/v1/transformation/registry/resources/anything"),
        ("post", "/api/v1/transformation/stages"),
        ("get", "/api/v1/transformation/trace/anything"),
    ]
    adapter = client.application.url_map.bind("localhost")
    for method, path in checks:
        adapter.match(path, method=method.upper())