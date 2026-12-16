# Canonical application entry point

**Status:** Canonical ASGI composition implemented; production runtime verification pending
**Date:** 2026-12-01

## Decision

The canonical ASGI app is composed in `src/pesaguard/main.py` and the
framework-level mounts live in `src/pesaguard/bootstrap.py`. The established
container import remains a compatibility interface:

- Docker command: `uvicorn pesaguard_backend_pipeline.fastapi_app:app`
- Canonical app: `pesaguard.main:app`
- Compatibility app: `pesaguard_backend_pipeline.fastapi_app:app`
- Dashboard/control-plane routes: Flask application returned by `api.dashboard_app.create_app()`, mounted at `/`.
- Authentication routes: legacy authentication Flask app mounted at `/auth` and `/api/v1/auth`.
- Daraja callbacks: webhook Flask gateway in `pesaguard_backend_pipeline.app`, mounted at `/webhook` by the ASGI application.

## Why the webhook mount is explicit

The canonical ASGI application previously mounted the authentication and dashboard Flask applications but did not mount the dedicated webhook gateway. The dedicated gateway defines `/webhook/mpesa/confirmation` and `/webhook/mpesa/validation`. Without an explicit mount, the documented callback route could be unavailable when running the canonical Docker command even though it existed in the legacy Flask module.

The ASGI app mounts the webhook gateway under `/webhook` and restores the
prefix before dispatching to Flask, preserving the gateway's existing route
definitions and request hooks.

## Operational contract

- The checked-in default Compose topology starts `app.py` as the standalone
  `webhook_receiver` and `fastapi_app:app` as `dashboard_api`. The ASGI process
  also mounts the webhook gateway at `/webhook`; this refactor does not remove
  either configured process.
- `app_1.py` is not referenced by the inspected deployment commands. Keep it
  until external use is ruled out and its functionality is confirmed obsolete.
- Keep the webhook gateway's request-size limits, source controls, tenant routing and ingestion behavior intact.
- Keep dashboard authentication and authorization middleware separate from provider callback handling.
- Use `/livez` for process liveness and `/health` for dependency readiness.
- Do not use this document as proof that routes work in a deployed environment; route integration, proxy-prefix behavior and callback smoke tests must pass in CI/staging first.

## Required verification

1. Import the canonical and compatibility ASGI app paths and assert they export
   the same application object.
2. Assert that the app mounts `/webhook`, `/auth`, `/api/v1/auth`, `/api/auth`,
   and the dashboard application.
3. Exercise callback routes through both configured webhook paths in isolated
   tests/staging before changing the deployment topology.
4. Confirm the reverse proxy forwards the original path and source IP safely.
5. Confirm health checks and shutdown behavior with PostgreSQL, Redis, and
   Kafka independently unavailable.

The full inventory and verification limitations are recorded in
[`API_ARCHITECTURE_AUDIT.md`](API_ARCHITECTURE_AUDIT.md).
