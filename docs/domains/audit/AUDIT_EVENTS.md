# Audit Events

> Design and operating reference for **Domains / Audit / Audit Events**.

## Purpose

This document defines the role of **Audit Events** within PesaGuard. It provides a durable reference for business behavior, invariants, state transitions, and tenant-scoped workflows, with enough detail for implementation, review, operations, and future change.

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

## Action event lifecycle

`ActionAuditEntry` is the canonical record for security-relevant human, service,
and worker actions. Each entry belongs to one tenant and records its actor,
action, resource, timestamp, outcome, reason, and available request/correlation
IDs. Entry details are sanitized and bounded; raw credentials and provider
payloads do not belong in audit details.

The writer appends a per-tenant sequence and hash-chain link, then inserts the
matching `AuditOutboxEntry` in the same database transaction. A business
mutation must roll back or return an error if its audit write fails. ORM direct
inserts are protected by a flush listener so they cannot create unchained
entries or omit outbox delivery records. Production and staging writes also
require an Ed25519 signature; see
[`AUDIT_LOGGING.md`](../../security/AUDIT_LOGGING.md) for key configuration and
operational verification requirements.

Current event families include:

- Organization creation, profile updates, approval requests/reviews, team and
  department creation, and membership grants.
- Onboarding invitations, membership/role changes, IAM credential lifecycle,
  and role-binding changes.
- Webhook/provider configuration, transaction-review decisions, and
  reconciliation requests.
- Import creation, retries, worker claims, terminal outcomes, and stale-worker
  recovery; report and transaction exports.
- Investigation/evidence access, changes, and exports; Super Admin test-send
  requests and support-request management decisions. Support rationale text is
  represented by a digest in audit metadata and remains on the linked request.
- Audit-ledger searches and legacy business-audit feed reads, which create
  their own access events; immutable audit-ledger exports record request and
  completion events with the content hash.

`GET /api/v1/action-audit` is the searchable action-ledger API and enforces
authenticated tenant scope. `GET /api/v1/audit-events` remains a separate
legacy business-event feed. Do not treat the latter as a complete action
history.

## Security and privacy

Use least privilege, short-lived credentials, hashed API keys, explicit scopes, expiry, revocation, rotation, and last-used metadata. Redact sensitive fields at logging boundaries. Apply retention and archival policies by tenant, legal hold, and residency requirements.

## Operations

Monitor request success and latency, reconciliation health, database pool health, Kafka and outbox lag, retry and dead-letter rates, provider errors, audit delivery, and backup freshness. Every alert should identify an owner, a runbook, a severity, and a recovery target.

## Validation

At minimum, validate syntax and imports, focused unit behavior, cross-tenant isolation, migration compatibility, API contract behavior, and failure/retry paths. For integration changes, run the PostgreSQL, Redis, and Kafka checks when those services are available and record unavailable dependencies explicitly.

## Open work

- Complete the administrative-write inventory and close any remaining paths
  that mutate sensitive state without an action-ledger event.
- Verify database append-only triggers, signing-key rotation, concurrent
  sequencing, and external immutable archive delivery against PostgreSQL and
  the deployed environment before making production-readiness claims.
- Review this document whenever the public contract, ownership boundary, or
  recovery behavior changes.
