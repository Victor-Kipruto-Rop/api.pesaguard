"""Canonical ASGI routing contract tests."""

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
