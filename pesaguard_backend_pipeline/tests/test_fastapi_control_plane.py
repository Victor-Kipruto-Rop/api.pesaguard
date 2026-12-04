"""Contract tests for the ASGI bootstrap and legacy WSGI mounts."""


import pytest

pytest.importorskip("fastapi")
from fastapi import APIRouter
from fastapi.testclient import TestClient
from flask import Flask

from pesaguard.bootstrap import ApplicationDependencies, create_app


@pytest.fixture()
def control_plane():
    dashboard = Flask("stub-dashboard")
    authentication = Flask("stub-authentication")
    webhook = Flask("stub-webhook")

    @dashboard.route("/discrepancies")
    def discrepancies():
        return {"error": "unauthorized"}, 401

    @authentication.route("/auth/probe")
    def authentication_probe():
        return {"application": "authentication"}

    @webhook.route("/webhook/probe")
    def webhook_probe():
        return {"application": "webhook"}

    app = create_app(
        ApplicationDependencies(
            authentication_app=authentication,
            webhook_app=webhook,
            dashboard_app=dashboard,
            admin_router=APIRouter(),
            build_health_payload=lambda: _payload("ok"),
            sanitize_health_payload=lambda payload: payload,
            build_mail_config_diagnostics=lambda **_kwargs: {},
            runtime_environment=lambda: "development",
            init_opentelemetry=lambda **_kwargs: None,
            cors_allowed_origins=("https://admin.pesaguard.co.ke",),
        )
    )
    return app


def _payload(status):
    return {"status": status, "service": "pesaguard", "checks": {}}


def test_livez_checks_no_dependencies(control_plane, monkeypatch):
    def boom():
        raise AssertionError("livez must not call build_health_payload")

    monkeypatch.setattr(control_plane.state, "build_health_payload", boom)
    response = TestClient(control_plane).get("/livez")
    assert response.status_code == 200
    assert response.json() == {"status": "alive"}


@pytest.mark.parametrize(
    "status, expected",
    [("ok", 200), ("degraded", 503), ("failed", 503), ("unknown", 503)],
)
def test_health_status_code_follows_readiness(
    control_plane, monkeypatch, status, expected
):
    monkeypatch.setattr(
        control_plane.state, "build_health_payload", lambda: _payload(status)
    )
    response = TestClient(control_plane).get("/health")
    assert response.status_code == expected
    assert response.json()["status"] == status


def test_openapi_documentation_routes_are_enabled(control_plane):
    client = TestClient(control_plane)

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
    assert "/health/mail-config" in document["paths"]
    assert "/" in document["paths"]


def test_admin_origin_credentialed_cors_preflight_is_supported(control_plane):
    response = TestClient(control_plane).options(
        "/health",
        headers={
            "Origin": "https://admin.pesaguard.co.ke",
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "authorization,content-type",
        },
    )

    assert response.status_code == 200
    assert response.headers["Access-Control-Allow-Origin"] == "https://admin.pesaguard.co.ke"
    assert response.headers["Access-Control-Allow-Credentials"] == "true"
    assert "authorization" in response.headers["Access-Control-Allow-Headers"].lower()


def test_health_openapi_documents_readiness_responses(control_plane):
    document = TestClient(control_plane).get("/openapi.json").json()
    responses = document["paths"]["/health"]["get"]["responses"]
    assert "200" in responses
    assert "503" in responses


def test_flask_routes_are_still_mounted_behind_the_control_plane(control_plane):
    assert TestClient(control_plane).get("/discrepancies").status_code == 401


def test_legacy_mount_prefixes_are_restored(control_plane):
    client = TestClient(control_plane)
    assert client.get("/auth/probe").json() == {"application": "authentication"}
    assert client.get("/api/v1/auth/probe").json() == {"application": "authentication"}
    assert client.get("/api/auth/probe").json() == {"application": "authentication"}
    assert client.get("/webhook/probe").json() == {"application": "webhook"}


def test_root_returns_service_information(control_plane):
    response = TestClient(control_plane).get("/")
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
    response = TestClient(control_plane).head("/")
    assert response.status_code == 200
    assert response.content == b""


def test_mail_config_diagnostics_are_available_in_development(
    control_plane, monkeypatch
):
    monkeypatch.delenv("PESAGUARD_MAIL_DIAGNOSTICS_TOKEN", raising=False)
    calls = []
    report = {"hasResendApiKey": True, "lastProviderErrors": {"resend": None, "smtp": None}}
    monkeypatch.setattr(
        control_plane.state,
        "build_mail_config_diagnostics",
        lambda **kwargs: calls.append(kwargs) or report,
    )

    response = TestClient(control_plane).get("/health/mail-config")

    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.json() == report
    assert calls == [{"verify_smtp": True}]


def test_mail_config_diagnostics_require_token_outside_development(
    control_plane, monkeypatch
):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    monkeypatch.setenv("PESAGUARD_MAIL_DIAGNOSTICS_TOKEN", "local-test-diagnostic-token")
    monkeypatch.setattr(
        control_plane.state, "runtime_environment", lambda: "production"
    )
    monkeypatch.setattr(
        control_plane.state,
        "build_mail_config_diagnostics",
        lambda **_kwargs: {"hasResendApiKey": True},
    )
    client = TestClient(control_plane)

    assert client.get("/health/mail-config").status_code == 404
    assert client.get(
        "/health/mail-config",
        headers={"X-PesaGuard-Mail-Diagnostics-Token": "wrong-token"},
    ).status_code == 404
    response = client.get(
        "/health/mail-config",
        headers={"X-PesaGuard-Mail-Diagnostics-Token": "local-test-diagnostic-token"},
    )

    assert response.status_code == 200
    assert "local-test-diagnostic-token" not in response.text
