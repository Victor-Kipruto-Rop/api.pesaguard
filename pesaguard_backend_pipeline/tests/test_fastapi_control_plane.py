"""The ASGI control plane that production starts with uvicorn.

The dashboard Flask app is replaced by a stub so these tests exercise only the
wrapper (documentation, probes and the WSGI mount) and never load a second copy
of the real dashboard module, which registers Prometheus metrics at import time.
"""

import importlib
import sys
import types

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402
from flask import Flask  # noqa: E402

MODULE = "pesaguard_backend_pipeline.fastapi_app"
DASHBOARD = "pesaguard_backend_pipeline.api.dashboard_app"


@pytest.fixture()
def control_plane(monkeypatch):
    stub_flask = Flask("stub-dashboard")

    @stub_flask.route("/discrepancies")
    def discrepancies():
        return {"error": "unauthorized"}, 401

    stub = types.ModuleType(DASHBOARD)
    stub.create_app = lambda: stub_flask
    monkeypatch.setitem(sys.modules, DASHBOARD, stub)
    monkeypatch.delitem(sys.modules, MODULE, raising=False)

    module = importlib.import_module(MODULE)
    yield module
    sys.modules.pop(MODULE, None)


def _payload(status):
    return {"status": status, "service": "pesaguard", "checks": {}}


def test_livez_checks_no_dependencies(control_plane, monkeypatch):
    def boom():
        raise AssertionError("livez must not call build_health_payload")

    monkeypatch.setattr(control_plane, "build_health_payload", boom)
    response = TestClient(control_plane.app).get("/livez")
    assert response.status_code == 200
    assert response.json() == {"status": "alive"}


@pytest.mark.parametrize(
    "status, expected",
    [("ok", 200), ("degraded", 503), ("failed", 503), ("unknown", 503)],
)
def test_health_status_code_follows_readiness(control_plane, monkeypatch, status, expected):
    monkeypatch.setattr(control_plane, "build_health_payload", lambda: _payload(status))
    response = TestClient(control_plane.app).get("/health")
    assert response.status_code == expected
    assert response.json()["status"] == status


def test_openapi_documentation_routes_are_enabled(control_plane):
    client = TestClient(control_plane.app)

    swagger = client.get("/docs")
    redoc = client.get("/redoc")
    schema = client.get("/openapi.json")

    assert swagger.status_code == 200
    assert "Swagger UI" in swagger.text
    assert redoc.status_code == 200
    assert "ReDoc" in redoc.text
    assert schema.status_code == 200

    document = schema.json()
    assert document["info"]["title"] == "PesaGuard API"
    assert "/livez" in document["paths"]
    assert "/health" in document["paths"]
    assert "/" in document["paths"]


def test_health_openapi_documents_readiness_responses(control_plane):
    document = TestClient(control_plane.app).get("/openapi.json").json()
    responses = document["paths"]["/health"]["get"]["responses"]
    assert "200" in responses
    assert "503" in responses


def test_flask_routes_are_still_mounted_behind_the_control_plane(control_plane):
    # Anything FastAPI does not own must reach Flask (401 from the stub), not FastAPI's 404.
    assert TestClient(control_plane.app).get("/discrepancies").status_code == 401


def test_root_returns_service_information(control_plane):
    response = TestClient(control_plane.app).get("/")
    assert response.status_code == 200
    assert response.json() == {
        "service": "PesaGuard API",
        "status": "running",
        "message": "The API process is running. Dependency readiness is reported by /health.",
        "health": "/health",
        "liveness": "/livez",
        "documentation": "/docs",
        "openapi": "/openapi.json",
    }


def test_root_head_returns_success_without_a_response_body(control_plane):
    response = TestClient(control_plane.app).head("/")
    assert response.status_code == 200
    assert response.content == b""
