# Canonical application entry point

**Status:** Proposed implementation decision; runtime verification pending  
**Date:** 2026-11-02

## Decision

The container entry point remains the FastAPI ASGI application:

- Docker command: `uvicorn pesaguard_backend_pipeline.fastapi_app:app`
- Canonical process: `pesaguard_backend_pipeline.fastapi_app:app`
- Dashboard/control-plane routes: Flask application returned by `api.dashboard_app.create_app()`, mounted at `/`.
- Authentication routes: legacy authentication Flask app mounted at `/auth` and `/api/v1/auth`.
- Daraja callbacks: webhook Flask gateway in `pesaguard_backend_pipeline.app`, mounted at `/webhook` by the ASGI application.

## Why the webhook mount is explicit

The canonical ASGI application previously mounted the authentication and dashboard Flask applications but did not mount the dedicated webhook gateway. The dedicated gateway defines `/webhook/mpesa/confirmation` and `/webhook/mpesa/validation`. Without an explicit mount, the documented callback route could be unavailable when running the canonical Docker command even though it existed in the legacy Flask module.

The ASGI app now mounts the webhook gateway under `/webhook` and restores the prefix before dispatching to Flask, preserving the gateway's existing route definitions and request hooks.

## Operational contract

- Run only the ASGI entry point in the API container.
- Do not start `app.py`, `app_1.py`, or the dashboard Flask module as separate production web servers unless a future ADR explicitly changes the topology.
- Keep the webhook gateway's request-size limits, source controls, tenant routing and ingestion behavior intact.
- Keep dashboard authentication and authorization middleware separate from provider callback handling.
- Use `/livez` for process liveness and `/health` for dependency readiness.
- Do not use this document as proof that routes work in a deployed environment; route integration, proxy-prefix behavior and callback smoke tests must pass in CI/staging first.

## Required verification

1. Import the canonical ASGI app under the same package path used by Uvicorn.
2. Assert that the app mounts `/webhook`, `/auth`, `/api/v1/auth` and the dashboard application.
3. Exercise `POST /webhook/mpesa/confirmation` and validation callback paths through ASGI TestClient with isolated test configuration.
4. Confirm the reverse proxy forwards the original path and source IP safely.
5. Confirm health checks and shutdown behavior with PostgreSQL, Redis and Kafka independently unavailable.
