"""Canonical ASGI routing contract tests."""

from fastapi.testclient import TestClient

from pesaguard.main import app
from pesaguard_backend_pipeline.api.dashboard_app import app as dashboard_app
from pesaguard_backend_pipeline.app import app as webhook_app
from pesaguard_backend_pipeline.fastapi_app import app as compatibility_app


def test_legacy_entry_point_exports_the_canonical_application():
    assert compatibility_app is app


def test_canonical_asgi_app_mounts_daraja_webhook_gateway():
    mounts = {
        route.path
        for route in app.routes
        if getattr(route, "path", None) is not None
    }
    assert {"/webhook", "/auth", "/api/v1/auth", "/api/auth", "/"} <= mounts


def test_mpesa_operation_callback_is_registered_once_per_wsgi_application():
    endpoint = "mpesa_operation_webhooks.mpesa_operation_callback"
    for application in (webhook_app, dashboard_app):
        matching_routes = [
            rule
            for rule in application.url_map.iter_rules()
            if rule.endpoint == endpoint
        ]
        assert len(matching_routes) == 1


def test_assisted_request_routes_are_reachable_with_public_site_cors(monkeypatch):
    monkeypatch.setenv(
        "PESAGUARD_CORS_ALLOWED_ORIGINS",
        "https://www.pesaguard.co.ke,https://app.pesaguard.co.ke",
    )
    client = TestClient(app)
    for path in (
        "/auth/onboarding/public/assisted-requests",
        "/auth/onboarding/public/assisted-requests/status",
        "/auth/onboarding/public/assisted-requests/additional-information",
    ):
        response = client.options(
            path,
            headers={
                "Origin": "https://www.pesaguard.co.ke",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "content-type,idempotency-key",
            },
        )
        assert response.status_code == 200
        assert response.headers["Access-Control-Allow-Origin"] == "https://www.pesaguard.co.ke"
        assert "POST" in response.headers["Access-Control-Allow-Methods"]
        assert "Idempotency-Key" in response.headers["Access-Control-Allow-Headers"]


