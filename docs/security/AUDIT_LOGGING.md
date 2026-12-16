# Audit Logging

> Design and operating reference for **Security / Audit Logging**.

## Purpose

This document defines the role of **Audit Logging** within PesaGuard. It provides a durable reference for identity, authorization, confidentiality, integrity, threat reduction, and evidence, with enough detail for implementation, review, operations, and future change.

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

## Implemented action ledger

The canonical action ledger is `ActionAuditEntry`, with a corresponding
`AuditOutboxEntry` written in the same SQLAlchemy transaction. Entries are
tenant-scoped, sequenced, hash-chained, and append-only. PostgreSQL migrations
install database guards against update and delete; SQLite test databases use
equivalent triggers. Direct ORM inserts are normalized, hashed, signed when
configured, and paired with an outbox entry by the session flush hook.

Ed25519 signatures are required for audit writes in staging and production.
Configure `PESAGUARD_AUDIT_SIGNING_KEY` (PEM or base64 Ed25519 private key) and
`PESAGUARD_AUDIT_SIGNING_KEY_ID` before enabling audit writes in those
environments. Development and test may use unsigned entries. A missing or
invalid production/staging signing key fails the audit write, so the enclosing
business transaction must not report success.

Sensitive action records include actor, action, resource, timestamp, outcome,
reason, and request/correlation identifiers when available. Details are
bounded and sanitized; callers must record changed-field summaries rather than
raw credentials, webhook URLs, email addresses, or business payloads. When a
caller has no specific rationale, the ledger supplies a descriptive
action-based reason; that fallback is not a substitute for an operator's
documented justification on a true override.

The `/api/v1/action-audit` endpoint provides tenant-scoped, paginated filters
for action, reason, category, outcome, severity, actor, resource, request,
trace, correlation, and time range. Successful searches themselves generate
an access event. The legacy `/api/v1/audit-events` endpoint reads the separate
business-event table and logs its own access to the action ledger; it is not a
substitute for the action ledger. Immutable audit-ledger exports record both
the export request and its successful completion, including the record count
and content hash.

Audited mutation paths include organization creation/profile/approval and
membership changes, IAM/onboarding role and invitation changes, webhook and
provider configuration, transaction review, reconciliation requests, import
creation/retry/processing outcomes, report and transaction exports, evidence
access and workflow review, Super Admin request-management decisions, and
email test-send requests. Super Admin organization lifecycle changes require a
reason and explicit confirmation phrase, and their action-ledger row is
committed in the same transaction as the lifecycle change. The Super Admin
activity feed merges this action ledger with legacy business audit events so
administrative actions are not omitted. Rationale text in public-support
requests is hashed in audit metadata rather than copied there. These records
are committed with their database mutation where the operation uses a database transaction;
external queue or object-store work must still be verified against its durable
outbox and failure behavior.

## Security and privacy

Use least privilege, short-lived credentials, hashed API keys, explicit scopes, expiry, revocation, rotation, and last-used metadata. Redact sensitive fields at logging boundaries. Apply retention and archival policies by tenant, legal hold, and residency requirements.

## Operations

Monitor request success and latency, reconciliation health, database pool health, Kafka and outbox lag, retry and dead-letter rates, provider errors, audit delivery, and backup freshness. Every alert should identify an owner, a runbook, a severity, and a recovery target.

## Validation

At minimum, validate syntax and imports, focused unit behavior, cross-tenant isolation, migration compatibility, API contract behavior, and failure/retry paths. For integration changes, run the PostgreSQL, Redis, and Kafka checks when those services are available and record unavailable dependencies explicitly.

## Open work

- Verify PostgreSQL append-only behavior, concurrent tenant sequencing, signing
  key provisioning/rotation, and immutable archive delivery in the deployed
  environment; repository tests do not establish production readiness.
- Continue mapping every administrative write path and confirm its audit row is
  committed atomically before claiming complete coverage.
- Review this document whenever the public contract, ownership boundary, or
  recovery behavior changes.
