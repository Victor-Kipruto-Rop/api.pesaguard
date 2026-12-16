# Reconciliation Workflow

> Design and operating reference for **Product / Reconciliation Workflow**.

## Purpose

This document defines the role of **Reconciliation Workflow** within PesaGuard. It provides a durable reference for customer outcomes, scope boundaries, workflows, roles, and product decisions, with enough detail for implementation, review, operations, and future change.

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

## Expected-ledger CSV contract (schema version 1)

Expected payment records are stored in `expected_ledger_entries`; they are not
provider transactions and do not create or alter M-Pesa callback records.
Tenant identity comes only from the authenticated principal.

The CSV header must contain exactly these columns:

```csv
expected_reference,amount,currency,payer_phone,expected_at
```

- `expected_reference`: non-empty merchant/invoice reference, at most 128 characters.
- `amount`: positive decimal with no more than two fractional digits; stored as
  `NUMERIC(18,2)`, never binary floating point.
- `currency`: three-letter ISO currency; no currency conversion is performed.
- `payer_phone`: Kenyan mobile number, accepting local `07…`/`01…` or `+254…`
  notation and storing only normalized digits.
- `expected_at`: ISO-8601 timestamp with an explicit UTC offset.

`POST /api/v1/expected-ledger/preview` validates a bounded upload without
persisting rows. `POST /api/v1/expected-ledger/imports` requires an
`Idempotency-Key` header and queues the immutable source object. The same key and
same file returns the existing job; reuse with different content returns HTTP
409. `GET /api/v1/expected-ledger/imports` and
`GET /api/v1/expected-ledger/imports/{import_id}` expose only the authenticated
tenant's jobs and, for organization-scoped principals, only jobs assigned to
their active organization membership. Idempotency keys are independently
scoped to each organization. Row rejection details contain row numbers and
stable error codes, not source row contents. A completed job can include
rejected rows; inspect its accepted/rejected counters and bounded error list
before relying on its data.

The queued worker uses the same durable object storage as the API and writes
accepted rows in bounded batches. Database uniqueness scopes rows and references
to the tenant and import. Reconciliation source discovery and selection
validation apply organization ownership to expected-ledger imports and linked
M-Pesa accounts. Reconciliation uses a tenant-scoped expected-ledger
connector only when no explicit tenant connector is configured. Candidate
queries are bounded by amount, payer phone and the event-time window; final
matching remains subject to the configured reconciliation policy.

This schema is a conservative engineering contract pending product and finance
approval of reference, currency, phone and correction semantics. Apply migration
`20261225_expected_ledger_imports` and the organization ownership migration
`20261261_scope_workflows_and_imports` before enabling these routes. Production and
staging must set `PESAGUARD_IMPORT_STORAGE_BACKEND=r2` and provide private R2
credentials to both API and RQ worker. Before switching an existing deployment,
drain or explicitly migrate any queued objects held in the legacy local volume;
do not remove that volume as part of this code change.

## Exception investigation and recovery

Connector outages and invalid connector responses are persisted as review
exceptions with stable reason codes; they are not classified as missing
payments. Reconciliation-created discrepancy records retain tenant-scoped
source context, and their creation event is stored in the same transaction as
the discrepancy and reconciliation outbox record.

Operators with `write:discrepancies` may use
`POST /discrepancies/{discrepancy_id}/review` with a required reason, add notes,
assign a reviewer, and resolve a discrepancy. State changes and operator
actions append tenant-scoped `DiscrepancyEvent` records. Read the paginated
history through `GET /discrepancies/{discrepancy_id}/events`; cross-tenant
requests return not-found. Resolving a `needs_review` item records the review
transition before resolution. Repeated resolution and review actions are
no-ops; note submissions can use `Idempotency-Key` to make request retries
safe. Bulk resolution is limited to 100 IDs per request.

On PostgreSQL, migration `20261226_discrepancy_event_immutability` prevents
event updates, deletes, and truncation. Apply it before deploying these writes;
the application also rejects ORM-level updates and deletes on all supported
test databases.

These review actions update discrepancy workflow state only. They do not
initiate payments, create provider transactions, or mutate the ledger. The
tenant-scoped dead-letter replay endpoint is separately permissioned and limits
each entry to three replay attempts. Reversal lifecycle assessment is
review-only (`can_auto_post` is always false); any future posting flow must
independently enforce provider confirmation, tenant/account scope, idempotency,
and cumulative amount limits atomically.

Event history is not backfilled for discrepancies created before this change;
existing `timeline` content remains legacy mutable display data and is not
proof of a complete immutable state history.

## Unmatched transaction review

The tenant application’s Unmatched Transactions page reads the authenticated
`GET /api/v1/reconciliation/matches` contract. The endpoint returns the latest
persisted reconciliation outcome for each unambiguous transaction, scoped to
the tenant and active organization. It supports comma-separated outcome
statuses, provider, recorded rule, reconciliation run, source shortcode,
transaction type, date and amount ranges, minimum outcome age, sorting, and
bounded pagination. Provider filter options are derived from the same
tenant/organization-scoped transaction records. The response includes the
active organization's configured `time_zone` when an organization is selected;
the client uses it only to render exact timestamps, while elapsed transaction
age remains timezone-independent. Age sorting orders by the inverse of the
persisted detection timestamp. CSV export uses the same filters and existing
row/size limits.

The page shows persisted status, rule, run, transaction details, comparison
fields, and recorded outcome history. Summary values are derived from the
filtered server-side records; unmatched KES value includes only KES rows and
does not convert other currencies. The page does not infer a match category or
expose discrepancy-resolution actions. An existing investigation is linked
only when its persisted transaction ID matches the outcome's transaction record
within the same tenant and organization. The API returns those links only to
users with `read:discrepancies` and active membership in the investigation's
organization; the page never infers or creates investigation state.

Expected-ledger candidates are retrieved through
`GET /api/v1/manual-matching/candidates` for completed imports within the
supported 24-hour window. The endpoint scopes results to the active
organization, excludes already-associated entries, and returns no confidence
score or payer phone. A user with `write:discrepancies` may submit an
idempotent `POST /api/v1/manual-match-proposals` request with a reason.
Submission creates a `pending_review` proposal only; duplicate pending
transaction/candidate pairs are rejected, and an independent reviewer must
approve a valid proposal before a manual association is recorded. Neither
proposal submission nor approval rewrites the automated reconciliation
outcome, posts funds, or settles a payment.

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
