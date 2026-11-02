# Organizations

> Design and operating reference for **Domains / Identity / Organizations**.

## Purpose

This document defines the role of **Organizations** within PesaGuard. It provides a durable reference for business behavior, invariants, state transitions, and tenant-scoped workflows, with enough detail for implementation, review, operations, and future change.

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

## Onboarding organization verification

The onboarding verification submission persists a tenant- and user-scoped job keyed by an HMAC of the saved profile and evidence manifest before dispatching the job to the configured RQ queue. Repeated submissions of an unchanged profile and evidence set reuse the same job identity. The authenticated status endpoint exposes the persisted state so a later session can resume polling. Progress beyond verification and final workspace provisioning require a persisted `verified` decision; changes to verification profile fields or evidence invalidate a prior approval.

The worker retrieves private R2 objects by tenant-scoped database reference, verifies signatures and SHA-256 digests, then runs local OCR, metadata/timestamp indicators, tenant-scoped duplicate checks, entity/registration fuzzy matching, and the existing KRA PIN checksum. Automated results are persisted as review signals: they do not establish authenticity, query a government registry, or approve an organization. Missing OCR or suspicious/mismatching signals route to `review_required`. Users with the existing `manage:security` permission can review tenant-scoped submissions through the `/organization-verification-reviews` dashboard page and authorized review APIs. Approval is allowed only when the saved profile and evidence still match the submitted manifest and integrity checks pass; decisions require an idempotency key and reason and create an append-only audit record. No applicant-facing or operator notification is emitted on completion at this stage.

The `20261023_onboarding_evidence` migration adds the evidence and verification-job tables with tenant row-level security. The `20261024_onboarding_r2_checks` migration adds R2 references, storage state, and persisted check results. Apply migrations only with a least-privilege `PESAGUARD_APPLICATION_DB_ROLE`; migrations are not applied automatically by application startup.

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
