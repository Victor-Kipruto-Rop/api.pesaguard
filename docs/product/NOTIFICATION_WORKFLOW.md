# Notification Workflow

> Design and operating reference for **Product / Notification Workflow**.

## Purpose

This document defines the role of **Notification Workflow** within PesaGuard. It provides a durable reference for customer outcomes, scope boundaries, workflows, roles, and product decisions, with enough detail for implementation, review, operations, and future change.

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

## Validation

At minimum, validate syntax and imports, focused unit behavior, cross-tenant isolation, migration compatibility, API contract behavior, and failure/retry paths. For integration changes, run the PostgreSQL, Redis, and Kafka checks when those services are available and record unavailable dependencies explicitly.

## Open work

- Replace this design baseline with implementation-specific diagrams, schemas, examples, and measured SLOs as the capability matures.
- Link the final implementation, migration revision, tests, dashboards, and runbook from this document.
- Review this document whenever the public contract, ownership boundary, or recovery behavior changes.

## Firebase Cloud Messaging implementation (Android push)

The backend now has an Android device-token registration contract:
- `POST /auth/devices/{device_id}/push-token` accepts an FCM token for the authenticated user's active device.
- `DELETE /auth/devices/{device_id}/push-token` revokes the current user's device token.
- Tokens are encrypted at rest in `user_devices.fcm_token_encrypted` using the existing payload-encryption key. Tokens are never returned by the device-list API.
- Alembic revision `20261104_add_device_fcm_tokens` adds the encrypted token and update timestamp columns.
- `PESAGUARD_FIREBASE_SERVICE_ACCOUNT_JSON` is a server-only secret. It must be configured in the runtime secret manager; do not commit service-account files.
- `pesaguard_backend_pipeline.communications.firebase_push.send_user_push` sends tenant- and user-scoped data-only FCM messages. It accepts a strict allowlist of event types and clears unregistered tokens.

The Android app stores its current FCM token in encrypted preferences, registers it after authentication and on token rotation, and accepts only the supported event types. The server sender is a delivery primitive; domain-event/outbox producers must call it after the corresponding business event commits. The sender chooses fixed, privacy-safe title/body templates by event type rather than accepting caller-provided message text. Wiring each reconciliation, M-Pesa, report and security event to this sender, deploying the migration and Firebase service-account secret, and completing real-device delivery tests remain required before production push delivery is considered active.

