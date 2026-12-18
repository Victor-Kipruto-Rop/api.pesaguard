"""Canonical PesaGuard ASGI application and production composition root."""

from __future__ import annotations

from pesaguard.modules.identity.phone_ownership_routes import create_phone_ownership_blueprint
from pesaguard.modules.platform_admin.api import router as admin_router
from pesaguard_backend_pipeline import app as _webhook_gateway
from pesaguard_backend_pipeline import app_4_advanced_features as _advanced_features
from pesaguard_backend_pipeline.api.dashboard_app import (
    create_app as create_dashboard_app,
    _cors_allowed_origins,
)
from pesaguard_backend_pipeline.communications.diagnostics import (
    build_mail_config_diagnostics,
)
from pesaguard_backend_pipeline.environment import runtime_environment
from pesaguard_backend_pipeline.health import (
    build_health_payload,
    sanitize_health_payload,
)

try:
    from pesaguard_backend_pipeline.observability import init_opentelemetry
except ImportError:  # pragma: no cover - package-only import environments
    from pesaguard_backend_pipeline.observability import init_opentelemetry

from .bootstrap import ApplicationDependencies, create_app

if "notification_phone_ownership" not in _advanced_features.app.blueprints:
    _advanced_features.app.register_blueprint(
        create_phone_ownership_blueprint(_advanced_features.SessionLocal)
    )

app = create_app(
    ApplicationDependencies(
        authentication_app=_advanced_features.app,
        webhook_app=_webhook_gateway.app,
        dashboard_app=create_dashboard_app(),
        admin_router=admin_router,
        build_health_payload=build_health_payload,
        sanitize_health_payload=sanitize_health_payload,
        build_mail_config_diagnostics=build_mail_config_diagnostics,
        runtime_environment=runtime_environment,
        init_opentelemetry=init_opentelemetry,
        cors_allowed_origins=tuple(sorted(_cors_allowed_origins())),
    )
)

__all__ = ["app"]
