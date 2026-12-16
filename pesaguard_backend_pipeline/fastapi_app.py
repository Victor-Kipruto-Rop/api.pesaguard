"""FastAPI control plane with the existing Flask API mounted below it."""

from __future__ import annotations

import hmac
import os

try:
    from a2wsgi import WSGIMiddleware
    from fastapi import FastAPI, Header, HTTPException
    from fastapi.responses import JSONResponse, Response
except ImportError as exc:  # pragma: no cover - exercised in dependency installation
    raise RuntimeError("FastAPI control plane requires fastapi, uvicorn, and a2wsgi dependencies") from exc

from .api.dashboard_app import create_app as create_dashboard_app
from .communications.diagnostics import build_mail_config_diagnostics
from .environment import runtime_environment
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
    contact={"name": "PesaGuard API Support", "url": "https://www.pesaguard.co.ke"},
)

# Instrument the production ASGI entry point, not only the legacy Flask webhook.
# Export is enabled only when OTEL_EXPORTER_OTLP_ENDPOINT is configured.
init_opentelemetry(app=app)


@app.middleware("http")
async def add_security_headers(request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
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
    """Liveness probe: the process is up and serving. Checks no dependencies.

    Used by the container HEALTHCHECK, which runs often and must not depend on
    Kafka, Redis or Safaricom being reachable.
    """
    return {"status": "alive"}


@app.get(
    "/readyz",
    tags=["System"],
    summary="Readiness probe",
    description="Alias for /health for dependency readiness.",
)
def readyz() -> JSONResponse:
    """Readiness probe with the same dependency gate as /health."""
    payload = sanitize_health_payload(build_health_payload())
    return JSONResponse(payload, status_code=200 if payload.get("status") == "ok" else 503)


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
    """Expose sanitized dependency states and signal non-ready states to probes."""
    payload = sanitize_health_payload(build_health_payload())
    return JSONResponse(payload, status_code=200 if payload.get("status") == "ok" else 503)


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
    """Expose mail diagnostics only in local/test environments or with a token."""
    expected_token = os.getenv("PESAGUARD_MAIL_DIAGNOSTICS_TOKEN", "").strip()
    if expected_token:
        authorized = bool(
            diagnostics_token
            and hmac.compare_digest(diagnostics_token, expected_token)
        )
    else:
        authorized = runtime_environment() in {"development", "test"}
    if not authorized:
        raise HTTPException(status_code=404, detail="Not found")
    return JSONResponse(
        build_mail_config_diagnostics(verify_smtp=True),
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
from . import app_4_advanced_features as _advanced_features

app.mount(
    "/auth",
    _RestoreMountPrefix(WSGIMiddleware(_advanced_features.app), "/auth"),
)
app.mount(
    "/api/v1/auth",
    _RestoreMountPrefix(WSGIMiddleware(_advanced_features.app), "/auth"),
)
app.mount(
    "/api/auth",
    _RestoreMountPrefix(WSGIMiddleware(_advanced_features.app), "/auth"),
)
# The canonical webhook gateway owns Daraja C2B validation and confirmation
# routes. Mount it explicitly: the dashboard Flask application does not define
# the C2B callback handlers, and an unmounted gateway would silently make the
# documented webhook URL unavailable in the canonical container.
from . import app as _webhook_gateway

app.mount(
    "/webhook",
    _RestoreMountPrefix(WSGIMiddleware(_webhook_gateway.app), "/webhook"),
)

@app.get("/status-probes/webhook", include_in_schema=False)
def webhook_status_probe():
    """Non-mutating proof that the actual gateway handlers are registered."""
    required = {"/webhook/mpesa/confirmation", "/webhook/mpesa/validation"}
    registered = {rule.rule for rule in _webhook_gateway.app.url_map.iter_rules()
                  if "POST" in rule.methods}
    state = required <= registered and _webhook_gateway.ingestion_service is not None
    return JSONResponse({"status": "ok" if state else "unavailable"},
                        status_code=200 if state else 503,
                        headers={"Cache-Control": "no-store"})


# The dashboard Flask application owns the remaining dashboard API routes.
app.mount("/", WSGIMiddleware(create_dashboard_app()))
