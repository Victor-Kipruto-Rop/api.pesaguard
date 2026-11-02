# Secrets

> Design and operating reference for **Infrastructure / Secrets**.

## Purpose

This document defines the role of **Secrets** within PesaGuard. It provides a durable reference for runtime environments, platform dependencies, networking, deployment, and capacity, with enough detail for implementation, review, operations, and future change.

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

Supply production values from the deployment's external secret manager (for example, AWS Secrets Manager via the workload's secret injection); do not commit populated environment files. Set `JWT_SECRET_KEY` and `PESAGUARD_PAYLOAD_ENCRYPTION_KEY` independently. Configure `JWT_KEYS_JSON` with the active and retiring JWT key IDs and select the active key with `JWT_ACTIVE_KID` during signing-key rotation. Retain retiring JWT keys until all access and refresh tokens signed with them have expired or been revoked.

For payload/MFA encryption-key rotation, deploy the new `PESAGUARD_PAYLOAD_ENCRYPTION_KEY` together with the old value in `PESAGUARD_PAYLOAD_ENCRYPTION_KEY_PREVIOUS`. Run `python -m pesaguard_backend_pipeline.operations.rotate_encryption_keys` once against the production database; it rewraps encrypted user attributes, OIDC client secrets, and provider configuration with the active keys. New writes use authenticated AES-256-GCM `enc:v2:` envelopes; existing Fernet `enc:v1:` values remain readable and are upgraded during rotation. Verify values decrypt with only the new keys configured, then remove previous keys from the external secret manager. Provider credentials use the analogous `PROVIDER_ENCRYPTION_KEY` and `PROVIDER_ENCRYPTION_KEY_PREVIOUS` rotation path. The `20261002_encrypt_oidc_client_secrets` migration encrypts existing OIDC client secrets; configure the active payload-encryption key before applying it.

## Operations

Monitor request success and latency, reconciliation health, database pool health, Kafka and outbox lag, retry and dead-letter rates, provider errors, audit delivery, and backup freshness. Every alert should identify an owner, a runbook, a severity, and a recovery target.

## Validation

At minimum, validate syntax and imports, focused unit behavior, cross-tenant isolation, migration compatibility, API contract behavior, and failure/retry paths. For integration changes, run the PostgreSQL, Redis, and Kafka checks when those services are available and record unavailable dependencies explicitly.

## Open work

- Replace this design baseline with implementation-specific diagrams, schemas, examples, and measured SLOs as the capability matures.
- Link the final implementation, migration revision, tests, dashboards, and runbook from this document.
- Review this document whenever the public contract, ownership boundary, or recovery behavior changes.
