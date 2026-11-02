"""Canonical ASGI routing contract tests."""

from pesaguard_backend_pipeline.fastapi_app import app


def test_canonical_asgi_app_mounts_daraja_webhook_gateway():
    mounts = {
        route.path
        for route in app.routes
        if getattr(route, "path", None) is not None
    }
    assert "/webhook" in mounts
