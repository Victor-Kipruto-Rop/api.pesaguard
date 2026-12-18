"""Framework-level composition for the PesaGuard ASGI application."""

from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .modules.platform_admin.first_operator_web import router as first_operator_router
from .modules.support.public_partners import router as public_partners_router

try:
    from a2wsgi import WSGIMiddleware
    from fastapi import APIRouter, FastAPI, Header, HTTPException
    from fastapi.middleware.cors import CORSMiddleware
    from fastapi.responses import JSONResponse, Response
except ImportError as exc:  # pragma: no cover - exercised in dependency installation
    raise RuntimeError(
        "FastAPI control plane requires fastapi, uvicorn, and a2wsgi dependencies"
    ) from exc


@dataclass(frozen=True)
class ApplicationDependencies:
    authentication_app: Any
    webhook_app: Any
    dashboard_app: Any
    admin_router: APIRouter
    build_health_payload: Callable[[], dict[str, Any]]
    sanitize_health_payload: Callable[[dict[str, Any]], dict[str, Any]]
    build_mail_config_diagnostics: Callable[..., dict[str, Any]]
    runtime_environment: Callable[[], str]
    init_opentelemetry: Callable[..., Any]
    cors_allowed_origins: tuple[str, ...] = ()


class _RestoreMountPrefix:
    """Preserve the mounted prefix for legacy Flask routes that include it."""

    def __init__(self, app: Any, prefix: str) -> None:
        self.app = app
        self.prefix = prefix

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] == "http":
            scope = dict(scope)
            path = scope.get("path", "/")
            root_path = scope.get("root_path", "").rstrip("/")
            if root_path and path.startswith(root_path):
                path = path[len(root_path):] or "/"
            path = f"{self.prefix.rstrip('/')}/{path.lstrip('/')}"
            scope["path"] = path
            scope["root_path"] = ""
            scope["raw_path"] = scope["path"].encode("utf-8")
        await self.app(scope, receive, send)


def create_app(dependencies: ApplicationDependencies) -> FastAPI:
    """Compose the ASGI routes and the existing WSGI applications."""
    app = FastAPI(
        title="PesaGuard API",
        summary="M-Pesa transaction ingestion, reconciliation and operational control plane.",
        description=(
            "PesaGuard provides tenant-aware financial transaction ingestion, "
            "reconciliation, operational monitoring and M-Pesa Daraja integration. "
            "The interactive OpenAPI schema documents routes registered directly "
            "on the FastAPI control plane. Legacy Flask applications are mounted "
            "under this ASGI application and are not automatically included in "
            "the generated OpenAPI schema; consult the repository API reference "
            "and the route inventory for those operations. Never place live "
            "credentials or real financial data in documentation examples."
        ),
        version=os.getenv("PESAGUARD_RELEASE", "1"),
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
        openapi_tags=[
            {
                "name": "System",
                "description": "Service metadata, liveness and dependency readiness probes.",
            }
        ],
        contact={"name": "PesaGuard API Support", "url": "https://www.pesaguard.co.ke"},
    )
    app.state.build_health_payload = dependencies.build_health_payload
    app.state.sanitize_health_payload = dependencies.sanitize_health_payload
    app.state.build_mail_config_diagnostics = dependencies.build_mail_config_diagnostics
    app.state.runtime_environment = dependencies.runtime_environment
    dependencies.init_opentelemetry(app=app)

    if dependencies.cors_allowed_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=list(dependencies.cors_allowed_origins),
            allow_credentials=True,
            allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
            allow_headers=[
                "Authorization",
                "Content-Type",
                "Idempotency-Key",
                "traceparent",
                "X-Correlation-ID",
                "X-Request-ID",
            ],
        )

    @app.middleware("http")
    async def add_security_headers(request, call_next):
        response = await call_next(request)
        if request.url.path.startswith("/api/v1/admin/"):
            response.headers["Cache-Control"] = "private, no-store"
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
        )
        response.headers.setdefault(
            "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
        )
        response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        response.headers.setdefault("X-XSS-Protection", "1; mode=block")
        return response

    @app.head("/")
    def root_head() -> Response:
        """Return a successful, bodyless response for hosting HEAD probes."""
        return Response(status_code=200, headers={"Cache-Control": "no-store"})

    @app.get(
        "/",
        tags=["System"],
        summary="API service information",
        description="Returns the service identity and links to its operational probes.",
    )
    def root() -> dict[str, str]:
        """Return service information at the public API base URL."""
        return {
            "service": "PesaGuard API",
            "status": "running",
            "message": "The API process is running. Dependency readiness is reported by /health.",
            "health": "/health",
            "liveness": "/livez",
            "documentation": "/docs",
            "openapi": "/openapi.json",
        }

    @app.get(
        "/livez",
        tags=["System"],
        summary="Liveness probe",
        description=(
            "Confirms that the API process is running. This probe intentionally "
            "does not check PostgreSQL, Redis, Kafka/Redpanda or Daraja."
        ),
        responses={200: {"description": "The API process is alive."}},
    )
    def livez() -> dict[str, str]:
        """Confirm the process is serving without checking dependencies."""
        return {"status": "alive"}

    @app.get(
        "/readyz",
        tags=["System"],
        summary="Readiness probe",
        description="Alias for /health for dependency readiness.",
    )
    def readyz() -> JSONResponse:
        payload = app.state.sanitize_health_payload(
            app.state.build_health_payload()
        )
        return JSONResponse(
            payload, status_code=200 if payload.get("status") == "ok" else 503
        )

    @app.get(
        "/health",
        tags=["System"],
        summary="Dependency readiness probe",
        description=(
            "Checks PostgreSQL, Redis, Kafka/Redpanda and Safaricom Daraja "
            "connectivity. The response intentionally exposes only each "
            "dependency's status, not connection strings, hostnames or error "
            "details. HTTP 200 means ready; HTTP 503 means degraded or not ready."
        ),
        responses={
            200: {"description": "All required dependencies are healthy."},
            503: {"description": "A required dependency is unavailable or degraded."},
        },
    )
    def health() -> JSONResponse:
        payload = app.state.sanitize_health_payload(
            app.state.build_health_payload()
        )
        return JSONResponse(
            payload, status_code=200 if payload.get("status") == "ok" else 503
        )

    @app.get(
        "/health/mail-config",
        tags=["System"],
        summary="Sanitized mail configuration diagnostics",
        description=(
            "Reports mail-provider configuration and recent sanitized verification-email failures. "
            "Available only in development/test unless a diagnostic token is configured."
        ),
    )
    def mail_config_health(
        diagnostics_token: str | None = Header(
            default=None,
            alias="X-PesaGuard-Mail-Diagnostics-Token",
        ),
    ) -> JSONResponse:
        expected_token = os.getenv("PESAGUARD_MAIL_DIAGNOSTICS_TOKEN", "").strip()
        if expected_token:
            import hmac

            authorized = bool(
                diagnostics_token
                and hmac.compare_digest(diagnostics_token, expected_token)
            )
        else:
            authorized = app.state.runtime_environment() in {"development", "test"}
        if not authorized:
            raise HTTPException(status_code=404, detail="Not found")
        return JSONResponse(
            app.state.build_mail_config_diagnostics(verify_smtp=True),
            headers={"Cache-Control": "no-store"},
        )

    app.mount(
        "/auth",
        _RestoreMountPrefix(WSGIMiddleware(dependencies.authentication_app), "/auth"),
    )
    app.mount(
        "/api/v1/auth",
        _RestoreMountPrefix(WSGIMiddleware(dependencies.authentication_app), "/auth"),
    )
    app.mount(
        "/api/auth",
        _RestoreMountPrefix(WSGIMiddleware(dependencies.authentication_app), "/auth"),
    )
    app.include_router(dependencies.admin_router)
    app.include_router(first_operator_router)
    app.include_router(public_partners_router)
    app.mount(
        "/webhook",
        _RestoreMountPrefix(WSGIMiddleware(dependencies.webhook_app), "/webhook"),
    )
    app.mount("/", WSGIMiddleware(dependencies.dashboard_app))
    return app
