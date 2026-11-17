"""FastAPI control plane with the existing Flask API mounted below it."""

from __future__ import annotations

import hmac
import os
from typing import Any, Dict

try:
    from fastapi import FastAPI, Header
    from a2wsgi import WSGIMiddleware
    from fastapi.responses import JSONResponse, Response
except ImportError as exc:  # pragma: no cover - exercised in dependency installation
    raise RuntimeError("FastAPI control plane requires fastapi, uvicorn, and a2wsgi dependencies") from exc

from .api.dashboard_app import create_app as create_dashboard_app
from .health import build_health_payload, sanitize_health_payload
try:
    # Shared top-level module used by legacy Flask entry points in Docker.
    from observability import init_opentelemetry
except ImportError:  # pragma: no cover - package-only import environments
    from .observability import init_opentelemetry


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
    contact={"name": "PesaGuard API Support", "url": "https://pesaguard.co.ke"},
)
app.openapi_version = "3.0.3"

# Instrument the production ASGI entry point, not only the legacy Flask webhook.
# Export is enabled only when OTEL_EXPORTER_OTLP_ENDPOINT is configured.
init_opentelemetry(app=app)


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
def root() -> Dict[str, str]:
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
    include_in_schema=True,
    tags=["System"],
    summary="Liveness probe",
    description=(
        "Confirms that the API process is running. This probe intentionally "
        "does not check PostgreSQL, Redis, Kafka/Redpanda or Daraja."
    ),
    responses={200: {"description": "The API process is alive."}},
)
@app.get(
    "/health/live",
    include_in_schema=True,
    tags=["System"],
    summary="Liveness probe alias",
    description="Alias for /livez. Checks only whether the API process is serving.",
    responses={200: {"description": "The API process is alive."}},
)
def livez() -> JSONResponse:
    """Liveness probe: the process is up and serving. Checks no dependencies.

    Used by the container HEALTHCHECK, which runs often and must not depend on
    Kafka, Redis or Safaricom being reachable.
    """
    return JSONResponse({"status": "alive"}, headers={"Cache-Control": "no-store"})


@app.get(
    "/health",
    include_in_schema=True,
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
@app.get(
    "/readyz",
    include_in_schema=True,
    tags=["System"],
    summary="Readiness probe alias",
    description="Alias for /health. Checks required service dependencies.",
    responses={
        200: {"description": "All required dependencies are healthy."},
        503: {"description": "A required dependency is unavailable or degraded."},
    },
)
@app.get(
    "/health/ready",
    include_in_schema=True,
    tags=["System"],
    summary="Readiness probe alias",
    description="Alias for /health. Checks required service dependencies.",
    responses={
        200: {"description": "All required dependencies are healthy."},
        503: {"description": "A required dependency is unavailable or degraded."},
    },
)
def health() -> JSONResponse:
    """Expose sanitized dependency states and signal non-ready states to probes."""
    payload = sanitize_health_payload(build_health_payload())
    return JSONResponse(
        payload,
        status_code=200 if payload.get("ready") is True else 503,
        headers={"Cache-Control": "no-store"},
    )


@app.get(
    "/internal/health",
    tags=["System"],
    summary="Authenticated monitoring diagnostics",
    description=(
        "Read-only dependency diagnostics for approved monitoring services. "
        "Requires a dedicated PESAGUARD_HEALTH_MONITOR_TOKEN bearer token; "
        "never returns connection strings, credentials, or raw exception text."
    ),
    responses={
        200: {"description": "Required dependencies are ready."},
        401: {"description": "The monitoring token is missing or invalid."},
        503: {"description": "Monitoring is not configured or a required dependency is unavailable."},
    },
)
def internal_health(authorization: str | None = Header(default=None)) -> JSONResponse:
    """Return bounded internal diagnostics only to a dedicated read-only monitor."""
    expected = (os.getenv("PESAGUARD_HEALTH_MONITOR_TOKEN") or "").strip()
    if len(expected) < 32:
        return JSONResponse(
            {"error": "monitoring_not_configured"},
            status_code=503,
            headers={"Cache-Control": "no-store"},
        )
    supplied = authorization or ""
    scheme, separator, token = supplied.partition(" ")
    if (
        not separator
        or scheme.lower() != "bearer"
        or not hmac.compare_digest(token.strip(), expected)
    ):
        return JSONResponse(
            {"error": "unauthorized"},
            status_code=401,
            headers={
                "Cache-Control": "no-store",
                "WWW-Authenticate": "Bearer",
            },
        )

    payload = build_health_payload()
    return JSONResponse(
        payload,
        status_code=200 if payload.get("ready") is True else 503,
        headers={"Cache-Control": "no-store"},
    )


class _RestoreMountPrefix:
    """Preserve the mounted prefix for legacy Flask routes that include it."""

    def __init__(self, app, prefix: str) -> None:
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


# Authentication routes remain in their legacy Flask module; mount only their
# path prefix so their existing request hooks and security decorators execute.
from . import app_4_advanced_features as _advanced_features  # noqa: E402

app.mount(
    "/auth",
    _RestoreMountPrefix(WSGIMiddleware(_advanced_features.app), "/auth"),
)
app.mount(
    "/api/v1/auth",
    _RestoreMountPrefix(WSGIMiddleware(_advanced_features.app), "/auth"),
)
# The canonical webhook gateway owns Daraja C2B validation and confirmation
# routes. Mount it explicitly: the dashboard Flask application does not define
# the C2B callback handlers, and an unmounted gateway would silently make the
# documented webhook URL unavailable in the canonical container.
from . import app as _webhook_gateway  # noqa: E402

app.mount(
    "/webhook",
    _RestoreMountPrefix(WSGIMiddleware(_webhook_gateway.app), "/webhook"),
)

# The dashboard Flask application owns the remaining dashboard API routes.
app.mount("/", WSGIMiddleware(create_dashboard_app()))
