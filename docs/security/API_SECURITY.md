# Api Security

> Design and operating reference for **Security / Api Security**.

## Purpose

This document defines the role of **Api Security** within PesaGuard. It provides a durable reference for identity, authorization, confidentiality, integrity, threat reduction, and evidence, with enough detail for implementation, review, operations, and future change.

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

### Global enforcement contracts

These controls apply at the shared identity, persistence, audit, and worker
seams, with domain-specific checks at each operation. A generic request
middleware cannot replace state-transition rules such as approval, transaction
evidence, or organization eligibility.

- **Deny by default and least privilege:** unknown routes and scopes are denied;
  customer-facing API keys cannot receive internal or platform-wide permissions.
  Route mappings are checked against the runtime permission registry.
- **Tenant isolation and backend authority:** tenant and organization scope come
  from authenticated identity or verified provider context, never solely from
  caller-supplied IDs. Detail reads and writes constrain both resource and scope.
  Frontend visibility is not an authorization check.
- **Integrity, approval, and evidence:** financial facts are represented
  immutably or through separate correction/allocation records. Approval-required
  transitions validate the persisted current state and preserve the original
  evidence and actor history.
- **Idempotency and concurrency:** externally retried operations use persisted
  idempotency identities and database uniqueness; state transitions that can
  race lock the owning record or claim it atomically.
- **Traceability and consistent state:** sensitive mutations stage an immutable
  action record in the same transaction as the state change. External work is
  dispatched through durable outboxes/queues only after the required state is
  committed; workers retain retries and failed/dead-letter states.
- **Fail safely:** unavailable authentication, authorization, audit-signing,
  tenant state, or required persistence fails closed; no success response is
  emitted before the durable operation succeeds.

Focused executable contracts live in
[`test_least_privilege_authorization.py`](../../pesaguard_backend_pipeline/tests/test_least_privilege_authorization.py),
[`test_phase1_full_integrity.py`](../../pesaguard_backend_pipeline/tests/test_phase1_full_integrity.py),
[`test_action_audit.py`](../../pesaguard_backend_pipeline/tests/test_action_audit.py),
[`test_api_idempotency_contract.py`](../../pesaguard_backend_pipeline/tests/test_api_idempotency_contract.py),
and [`test_workflow_scheduler.py`](../../pesaguard_backend_pipeline/tests/test_workflow_scheduler.py).
These suites do not replace PostgreSQL/Redis/Kafka integration checks or
route-by-route object authorization and production verification.

### Versioning and compatibility

- `/api/v1` is the canonical public API prefix. Any unversioned or legacy route is a compatibility alias and must be documented and covered by contract tests.
- Changes within a version must remain backward compatible. Breaking request, response, or authorization changes require a new major API version.
- Before removing an alias or version, publish migration guidance and a sunset date; return deprecation metadata during the transition.
- Keep the implementation-derived OpenAPI contract and compatibility tests aligned with the routes actually registered by the application.

### Repository implementation status

The shared request boundary now enforces a bounded read for bodies without a declared
`Content-Length`; production and staging rate limiters fail closed when distributed
Redis limiting is unavailable; the transaction-create contract rejects undeclared
fields; machine API keys and service/API-client identities bind to an active
organization stored in trusted credentials; and webhook/on-call processing failures
return or retain sanitized errors. Focused regression tests cover these controls.

This is not a security certification. The full route-to-permission and object-level
authorization inventory, PostgreSQL/Redis concurrency checks, provider-specific
integration tests, and production/staging verification remain release gates. See
the [security implementation tracker](./IMPLEMENTATION_TRACKER.md).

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
