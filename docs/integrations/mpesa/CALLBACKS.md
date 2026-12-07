# Callbacks

> Design and operating reference for **Integrations / Mpesa / Callbacks**.

## Purpose

This document defines the role of **Callbacks** within PesaGuard. It provides a durable reference for provider boundaries, credentials, callbacks, normalization, and failure handling, with enough detail for implementation, review, operations, and future change.

## Current position

The supported callback flow is C2B Confirmation and Validation. Environment-specific endpoints are authenticated with a tenant/organization-bound callback token; they fail closed if token authentication is absent or invalid. New setup registers HTTPS environment-specific URLs. In local development and tests only, the no-environment compatibility path requires `DARAJA_SHARED_SECRET` and resolves the shortcode to exactly one active organization/environment integration. It fails closed when the source is missing or ambiguous; staging and production return `410` for this path. Confirmation callbacks are durably encrypted before acknowledgement and processed asynchronously; see [IMPLEMENTATION_STATUS.md](./IMPLEMENTATION_STATUS.md) for the observed flow and limitations.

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

1. Authenticate the provider callback and resolve tenant, organization, environment, and provider-account identity from stored configuration. Environment-specific routes use their bound callback token; the local compatibility route uses the configured shared secret and requires one unambiguous active source.
2. Validate the callback envelope and encrypt the raw confirmation payload into the durable callback inbox. Acknowledge only after this transaction commits.
3. Enqueue a payload-free inbox-drain job. The periodic scheduler re-wakes pending or retryable callbacks and callbacks with expired processing leases if the initial queue operation is unavailable or lost.
4. The worker applies the account identity from the resolved route context, validates and normalizes provider data, and enforces transaction idempotency.
5. Commit accepted transactions and transaction-outbox records atomically. Quarantine malformed or conflicting events; retry transient failures with bounded backoff and dead-letter exhausted work.
6. Publish downstream events through the transaction outbox. Reclaim expired processing leases and let the scheduler re-wake due outbox work.
7. Reconcile, notify, measure, and expose a traceable result.

## Interfaces and invariants

- Public API routes belong under `/api/v1` unless a documented compatibility alias exists.
- IDs are not globally trusted: detail lookups must include tenant and account predicates.
- A retry must be safe to run more than once.
- A successful response must not claim durable processing when the required persistence step failed.
- Audit entries are append-only and must not contain secret material.

## Security and privacy

Use least privilege, short-lived credentials, hashed API keys, explicit scopes, expiry, revocation, rotation, and last-used metadata. Callback IP allowlisting is an additional boundary; do not treat an undocumented Daraja signature as an authentication contract. Redact sensitive fields, callback tokens, and query parameters at logging boundaries. Apply retention and archival policies by tenant, legal hold, and residency requirements.

## Operations

Monitor request success and latency, reconciliation health, database pool health, Kafka and outbox lag, retry and dead-letter rates, provider errors, audit delivery, and backup freshness. Every alert should identify an owner, a runbook, a severity, and a recovery target.

## Validation

At minimum, validate syntax and imports, focused unit behavior, cross-tenant isolation, migration compatibility, API contract behavior, and failure/retry paths. For integration changes, run the PostgreSQL, Redis, and Kafka checks when those services are available and record unavailable dependencies explicitly.

## Open work

- Replace this design baseline with implementation-specific diagrams, schemas, examples, and measured SLOs as the capability matures.
- Link the final implementation, migration revision, tests, dashboards, and runbook from this document.
- Review this document whenever the public contract, ownership boundary, or recovery behavior changes.
