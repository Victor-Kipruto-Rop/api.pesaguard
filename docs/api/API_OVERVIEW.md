# PesaGuard API: implemented routes and target contract

## Purpose and source of truth

PesaGuard has two different OpenAPI artifacts; they must not be confused:

- **Implemented route snapshot:** [`openapi.implemented.json`](openapi.implemented.json) is intended to be generated from the canonical FastAPI app and its mounted Flask WSGI applications. The checked-in artifact was last generated from backend commit `8c50cad38e5176aec2513a6ef4584493364a1d42` and is stale pending a successful regeneration against current `main`; it may omit newer routes.
- **Target contract:** [`openapi.json`](openapi.json) is a hand-maintained design contract for planned tenant-scoped transaction, reconciliation, fraud, and authentication operations. A route appearing only there must not be presented as implemented.
- **Deployed contract:** the running service's `/openapi.json` is authoritative for the deployed revision. Compare it with the checked-in generated snapshot before relying on any endpoint.

The repository's current README states that M-Pesa/Daraja is the active payment scope. Airtel Money and bank integration documents are design references unless a working adapter, tests, configuration, and deployment evidence demonstrate otherwise.

The public `POST /api/v1/transactions` request contract accepts only the canonical provider value `mpesa`. Non-M-Pesa connector classes and schema files retained in the repository are not supported public payment-provider integrations.

## Interactive API documentation

The canonical FastAPI control plane exposes:

- `GET /docs` — Swagger UI, with interactive request and response exploration.
- `GET /redoc` — ReDoc reference view.
- `GET /openapi.json` — machine-readable OpenAPI schema.

These documentation routes are public and must never contain live credentials, access tokens, customer data, or real financial records in examples.

**Important coverage limitation:** FastAPI generates this schema from routes registered directly on the ASGI application. The legacy Flask applications mounted under `/auth`, `/api/v1/auth`, `/webhook`, and `/` are WSGI mounts and are not automatically expanded into the FastAPI schema. Therefore, Swagger UI is not yet a complete inventory of every PesaGuard endpoint. Use the repository's route-derived inventory and API guides for mounted Flask routes, and do not infer that an operation is unavailable merely because it is absent from `/openapi.json`.

## Runtime and URL conventions

The canonical entry point is FastAPI (`canonical_app:app`, importing `fastapi_app:app`). It directly registers service metadata, liveness and readiness routes, mounts the authentication Flask app at `/auth` and `/api/v1/auth`, mounts the Daraja webhook gateway at `/webhook`, and mounts the dashboard Flask app at `/`. The canonical public API origin configured in the repository is `https://api.pesaguard.co.ke`. Do not assume every endpoint uses the same prefix: the route-derived snapshot includes paths with and without `/api/v1`, so use the exact path and server definition in the deployed OpenAPI document.

## Health and liveness endpoints

- `GET /livez` — process liveness only. Returns `200` with `{"status":"alive"}` when the API process is serving. It deliberately does not depend on PostgreSQL, Redis, Kafka/Redpanda, or Daraja.
- `GET /health` — dependency readiness. Checks PostgreSQL, Redis, Kafka/Redpanda, and Safaricom Daraja connectivity. Returns sanitized dependency statuses only; it does not expose connection strings, hostnames, or raw dependency errors.
  - `200` with `status: "ok"` means the configured required dependencies are healthy.
  - `503` with `status: "degraded"` or `status: "failed"` means the service is not ready to accept normal traffic.

Example healthy response:

```json
{
  "status": "ok",
  "service": "pesaguard",
  "release": "release-id",
  "checks": {
    "database": {"status": "ok"},
    "kafka": {"status": "ok"},
    "redis": {"status": "ok"},
    "daraja": {"status": "ok"}
  }
}
```

The exact checks and readiness requirements depend on the runtime environment and health configuration. A successful liveness response is not proof that dependencies are healthy. Configure Render's process liveness probe to use `/livez` and use `/health` for readiness monitoring.

## Authentication

The checked-in route-derived contract defines bearer JWT authentication and an API-key scheme using `X-API-Key`. The backend API-key verifier accepts `pk_` and `pgk_` prefixes. A key prefix does not prove environment, tenant, permissions, or provisioning status. Credentials are tenant-scoped and must be provisioned through the authorized workflow.

The current route-derived OpenAPI snapshot is incomplete: it was generated before the canonical FastAPI entry point's authentication WSGI mounts and recent lifecycle routes were incorporated. The backend source and tests include `/auth/login`, `/auth/refresh`, `/auth/logout`, `/auth/sessions`, password-reset, MFA, WebAuthn, and OIDC routes, with versioned aliases under `/api/v1/auth`. The docs generator is being updated to include these mounts. Do not infer that a route is absent just because it is missing from the stale snapshot; verify the deployed `/openapi.json` after regeneration.

## Permission identifiers

The route-derived snapshot contains these `x-required-permission` values:

- `bulk:operations`
- `export:communications`
- `manage:communications`
- `manage:organizations`
- `manage:providers`
- `read:analytics`
- `read:communications`
- `read:discrepancies`
- `read:metrics`
- `read:providers`
- `read:settings`
- `read:usage`
- `resolve:discrepancies`
- `send:communications`
- `write:discrepancies`
- `write:settings`

This is the set present in the checked-in snapshot, which is currently incomplete for mounted authentication routes. It is not a complete permission inventory and is not a promise that every credential has any of these permissions. Some handlers apply additional conditional permission checks; read the operation description and backend handler before assuming a single permission is sufficient.

## Examples of routes in the checked-in implementation snapshot

The following paths are present in the checked-in route-derived contract. They still need to be checked against the live deployed specification before production use:

- `GET /tenant/current` — current tenant context; documented with `read:settings`.
- `GET /api/v1/customers/{tenant_id}/transactions` — tenant transaction listing; documented with `read:discrepancies`.
- `GET /api/v1/customers/{tenant_id}/transactions/{trans_id}` — transaction detail; documented with `read:discrepancies`.
- `POST /api/v1/transactions` — transaction-creation route registered in the current dashboard Flask app and exercised by backend tests; it is missing from the stale generated OpenAPI snapshot and must be included by the route/OpenAPI regeneration.
- `GET /incidents/filters/presets` — built-in and tenant-persisted discrepancy filter presets.
- `POST /incidents/filters/presets` — persists a named filter preset; the handler applies both the route-level read permission and a conditional write-permission check when API authentication is required.

Use the operation's request schema, responses, parameters, and security requirements rather than assuming examples are complete.

## Errors, pagination, and idempotency

Do not assume a universal error envelope, pagination shape, or idempotency behavior unless the specific operation documents it. The hand-maintained target contract includes proposed examples; the route-derived and deployed contracts take precedence for implemented behavior.

## Release and verification

Before calling the API production-ready, verify:

1. The backend CI workflow passes tests, migrations, and the breaking-contract gate.
2. The route-derived OpenAPI and route snapshot are regenerated from the current backend commit.
3. The documentation CI checks strict drift between HTML guides, OpenAPI, and registered routes.
4. The deployed `/docs`, `/redoc`, `/openapi.json`, `/health`, and `/livez` endpoints pass staging smoke tests.
5. Authentication, tenant isolation, and critical reconciliation flows pass staging smoke tests.
6. The live integration status for each payment rail is explicitly confirmed.

A repository file or successful documentation build alone is not evidence of a successful production deployment.
