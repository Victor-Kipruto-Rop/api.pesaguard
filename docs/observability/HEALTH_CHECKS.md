# Health Checks

> Design and operating reference for **Observability / Health Checks**.

## Purpose

This document defines the role of **Health Checks** within PesaGuard. It provides a durable reference for signals, telemetry, health, service-level objectives, and actionable alerting, with enough detail for implementation, review, operations, and future change.

## Current position

PesaGuard currently runs a Flask and SQLAlchemy backend with PostgreSQL as the production store, Redis and RQ for asynchronous work, Kafka for event transport, and Alembic for schema migration. M-Pesa/Daraja is the active payment scope. Capabilities described here must be marked as implemented, in progress, or planned rather than implied.

## Design principles

- **Tenant isolation:** every query, mutation, export, cache key, event, audit record, and replay operation carries an authorized tenant and provider-account scope.
- **Durability first:** acknowledge work only after the required durable state or idempotency record is written.
- **Explicit contracts:** validate input, normalize provider data, return stable error shapes, and version public interfaces.
- **Safe failure:** retry transient failures with bounded backoff; dead-letter malformed or exhausted work; never silently discard financial events.
- **Evidence by default:** correlation IDs, structured logs, metrics, append-only audit events, and operator actions must explain what happened.
- **Migration discipline:** use Alembic revisions, backfill safely, and keep compatibility paths deliberate.

## Scope

### Included

- The responsibilities and interfaces implied by this document.
- PostgreSQL persistence and tenant-aware data access.
- Authentication, authorization, validation, observability, and recovery controls.
- Focused tests for normal paths, boundary conditions, isolation, retries, and failure recovery.

### Excluded

- Unscoped cross-tenant access or undocumented administrative bypasses.
- Production schema creation through `Base.metadata.create_all()`.
- Storing plaintext credentials, API keys, tokens, or provider secrets.
- Expanding payment rails beyond the approved product scope without a separate decision.

## Reference workflow

1. Authenticate the caller or verify the provider signature.
2. Resolve tenant and provider-account identity from trusted context.
3. Validate and normalize the request or event.
4. Enforce idempotency before performing a side effect.
5. Persist the durable record and audit event in a transaction.
6. Publish or enqueue work through the outbox or worker boundary.
7. Reconcile, notify, measure, and expose a traceable result.

## Interfaces and invariants

- Public API routes belong under `/api/v1` unless a documented compatibility alias exists.
- IDs are not globally trusted: detail lookups must include tenant and account predicates.
- A retry must be safe to run more than once.
- A successful response must not claim durable processing when the required persistence step failed.
- Audit entries are append-only and must not contain secret material.

## Security and privacy

Use least privilege, short-lived credentials, hashed API keys, explicit scopes, expiry, revocation, rotation, and last-used metadata. Redact sensitive fields at logging boundaries. Apply retention and archival policies by tenant, legal hold, and residency requirements.

## Operations

Monitor request success and latency, reconciliation health, database pool health, Kafka and outbox lag, retry and dead-letter rates, provider errors, audit delivery, and backup freshness. Every alert should identify an owner, a runbook, a severity, and a recovery target.

## Health endpoint contract

`GET /health` returns the current dependency summary in `checks` and the 60 requested granular checks in `healthChecks`. `/live`, `/startup`, and `/ready` remain separate control-plane probes. The health response is not cached; `/health` and `/ready` return HTTP 503 when the API readiness result is not `ok`.

Health-check statuses use `operational`, `degraded`, `outage`, or `unknown`. A check is `operational` only when its own signal succeeds: PostgreSQL is identified by the connected SQLAlchemy dialect, Redis and Kafka are probed directly, Daraja uses its OAuth check, and inbound transaction ingestion validates its signing and source-authentication configuration plus an active tenant-registry entry through the restricted registry role. A missing, inactive, or unverifiable tenant fails webhook readiness; a registry lookup failure is reported separately from a missing tenant. Request latency, error rate, timeouts, database-query latency, and health aggregation duration are reported only when measured samples exist. Request/error/timeout/query telemetry is process-local and resets when that process restarts; it is not presented as a cluster-wide measurement. Metrics without a defined threshold can include a measured value while retaining `unknown` status.

The reconciliation worker refreshes an expiring Redis heartbeat while its consumer loop is running. Compose enables this probe for the API; a missing heartbeat or Redis error reports reconciliation as failed and degrades readiness. Outside Compose, enable it explicitly with `PESAGUARD_RECONCILIATION_HEALTH_ENABLED=1` in both the API and reconciliation worker, and use the same `PESAGUARD_RECONCILIATION_HEARTBEAT_STALE_SECONDS` value for both.

In Compose, queue health reads the configured RQ queue depth from Redis, background-worker health checks for a live RQ worker registered on the configured queue, scheduled-job health reads the scheduler's expiring Redis heartbeat, notification-service health reads the communications worker heartbeat, and callback-processing health probes the webhook receiver's `/live` endpoint. The scheduler and communications heartbeats use `PESAGUARD_RUNTIME_WORKER_HEARTBEAT_TTL_SECONDS`; Compose configures 120 seconds. These checks confirm queue access and worker liveness, not successful job completion or end-to-end email delivery. Email delivery remains unknown until the configured provider has an end-to-end delivery probe.

`unknown` means no direct check or usable measurement is connected; it is deliberately not treated as a zero or as healthy. In particular, Redis connectivity does not prove queue or worker health, database connectivity does not prove reconciliation or pool health, and API readiness does not prove authentication, risk, reporting, notification, or other application capabilities. History, uptime, throughput, resource utilization, and other unsupported measurements remain unknown until their own telemetry is connected. The public status payload sets `verified` to false while any listed service or granular check is unknown.

## Validation

At minimum, validate syntax and imports, focused unit behavior, cross-tenant isolation, migration compatibility, API contract behavior, and failure/retry paths. For integration changes, run the PostgreSQL, Redis, and Kafka checks when those services are available and record unavailable dependencies explicitly.

## Open work

- Replace this design baseline with implementation-specific diagrams, schemas, examples, and measured SLOs as the capability matures.
- Link the final implementation, migration revision, tests, dashboards, and runbook from this document.
- Review this document whenever the public contract, ownership boundary, or recovery behavior changes.
