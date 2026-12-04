# Webhooks

> Design and operating reference for **Integrations / Mpesa / Webhooks**.

## Purpose

This document defines the role of **Webhooks** within PesaGuard. It provides a durable reference for provider boundaries, credentials, callbacks, normalization, and failure handling, with enough detail for implementation, review, operations, and future change.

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

1. Authenticate environment-specific C2B callbacks with the high-entropy integration token registered in the callback URL; do not assume Daraja supplies a cryptographic signature unless Safaricom documents one.
2. Resolve tenant and provider-account identity from trusted context.
3. Validate and normalize the request or event.
4. Enforce idempotency before performing a side effect.
5. Persist the durable record and audit event in a transaction.
6. Publish or enqueue work through the outbox or worker boundary.
7. Reconcile, notify, measure, and expose a traceable result.

## C2B callback authentication

- Configuration creates a 256-bit random callback token and stores it only as an AES-256-GCM encrypted credential. The token is included in the environment-specific Confirmation and Validation URLs sent to Daraja.
- Confirmation and Validation requests must use the exact tenant, organization, integration, and environment mapping plus the callback token. Missing, invalid, oversized, and cross-integration tokens are rejected before transaction ingestion or callback-status updates.
- The dashboard/API does not return the callback token. Callback URL values displayed in status responses omit the query token. Never copy a token into support tickets, logs, analytics, or screenshots.
- `DARAJA_ALLOWED_IPS` must be configured and enforced at the webhook boundary. The URL token supplements source-IP controls; it is not evidence that Safaricom authenticates callback origin.
- Integrations created before this callback-token rollout remain in the legacy IP-allowlist mode until a successful connection check registers their tokenized URLs. Re-test each existing integration before treating token authentication as active.
- Legacy unversioned `/webhook/mpesa/confirmation` and `/validation` aliases require `DARAJA_SHARED_SECRET` in `X-Daraja-Shared-Secret` and are for controlled internal compatibility only. They are not native Daraja callback URLs.
- Reverse-proxy/access logs must redact query strings for the environment-specific callback paths. Verify Daraja's current callback authentication and retry contract with Safaricom before production enablement.
- A registered callback is not a received callback, a settled payment, or proof of final provider delivery.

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
