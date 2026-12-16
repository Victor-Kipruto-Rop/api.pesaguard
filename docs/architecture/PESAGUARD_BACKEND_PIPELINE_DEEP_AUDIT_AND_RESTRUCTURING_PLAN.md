# PesaGuard Backend Pipeline: Deep Structural and Architectural Audit

**Status:** Audit complete from repository and implementation evidence  
**Scope:** `api.pesaguard/pesaguard_backend_pipeline/`, related `api.pesaguard/src/pesaguard/`, routes, migrations, workers, configuration and tests  
**Application-source changes:** None at the original audit snapshot; later
verified implementation updates are recorded below
**Runtime/provider checks:** Not performed; this document does not claim staging or production verification  
**Classification rule:** `VERIFIED` = confirmed by implementation or repository evidence; `LIKELY` = strong evidence requiring targeted verification; `UNVERIFIED` = not established; `NOT APPLICABLE` = no evidence or relevance

## Current implementation addendum (2026-12-02)

Since the original audit snapshot, health checks, metrics, structured logging,
and tracing/Sentry helpers have moved to `src/pesaguard/infrastructure/observability/`;
their pipeline import paths remain compatibility adapters. Onboarding workflow routes
now receive their session factory from the host Flask application's extension
registry instead of importing the legacy auth application. Five operational
scripts now use the shared database engine/session constructors and dispose
their owned engines. Runtime Redis client construction now uses the shared
cache factory, but client ownership, retries, queue construction, and shutdown
remain distributed.

The latest complete local suite after Support/risk model and R2 adapter extraction
completed with **1533 passed, 24 skipped, 2 warnings, and 2 subtests passed**.
Staging, production, provider, and live-host verification remain unperformed.

The current extraction pass moved 18 Support ORM models under
`src/pesaguard/modules/support/models.py`, established the shared SQLAlchemy
base at `src/pesaguard/infrastructure/database/base.py`, and moved the R2
adapter to `src/pesaguard/infrastructure/storage/r2.py`. Legacy imports retain
the same model and adapter identities; no Alembic revision was changed.
The generated `API_SOURCE_INVENTORY.json` and
`API_ROUTE_DEPLOYMENT_INVENTORY.json` are the current source/deployment
inventories. File-level rows below are from the earlier audit snapshot and
should not be treated as current line counts or ownership for moved modules.

## 1. Executive assessment

The backend is a large, transitionary monolith whose runtime behavior is not represented by a single coherent package boundary. The active ASGI composition in `src/pesaguard/main.py` mounts three Flask/WSGI applications, while newer modular implementations coexist with a compatibility layer of top-level aliases and intentionally re-export modules. Persistence is concentrated in `models.py`, orchestration is split across Flask applications and worker entry points, and communication, reconciliation, import, and tenant lifecycle responsibilities have both current and legacy surfaces.

Overall ratings:

| Area | Rating | Assessment |
|---|---|---|
| Runtime traceability | B- | A canonical ASGI root exists, but mounted legacy apps and top-level aliases make ownership and route precedence harder to reason about. |
| Domain separation | C+ | A useful modern `src/pesaguard/modules/*` split exists; legacy modules still contain overlapping domain and infrastructure behavior. |
| Ingestion | B | Durable import lifecycle and transaction ingestion are implemented, but some legacy entry points and local import parsing patterns need consolidation. |
| Reconciliation | B- | Reconciliation engine, idempotency, state transitions and atomic persistence are substantial and tested, but worker and engine responsibilities overlap. |
| Data engineering | C+ | Quality, lineage, provenance, transformation, catalog and schema modules exist, but ownership is dispersed and some are feature-layer utilities rather than a unified pipeline. |
| Persistence | C+ | SQLAlchemy/Alembic provide broad coverage, but `models.py` is large, migration history is long, and several modules own direct database sessions. |
| Messaging and events | C+ | Kafka/Redpanda, outboxes and communication workers exist, but delivery, retrigger and provider fallback ownership are distributed. |
| Maintainability | C | The package has a compatibility burden, large modules, circular-import risk, and dual module naming conventions. |
| Testability | B | 181 package tests and broad contract coverage provide a strong regression surface, although some tests depend heavily on legacy imports and global app initialization. |
| Production readiness | C+ | Strong guardrails and integrity tests are visible, but deployment evidence for every external integration and migration state is UNVERIFIED. |

## 2. Scope and method

Inspected:

- Every Python source file and subdirectory under `pesaguard_backend_pipeline/`
- Package-specific tests
- Alembic revisions and migration metadata
- Related `src/pesaguard/` implementation modules
- Canonical and compatibility application entry points
- Worker and deployment references
- SQL/R2/Kafka/Redis/Resend/SMTP/M-Pesa integration references

No application source was modified. The package inventory and findings below are generated from repository files; no staging database, M-Pesa callback, Kafka broker, Redis instance, SMTP/Resend account or production deployment was exercised.

## 3. What the backend pipeline contains

The repository contains five overlapping architecture generations:

1. **Canonical ASGI control plane:** `pesaguard.main` and `pesaguard.bootstrap`.
2. **Mounted Flask applications:** authentication/advanced features, M-Pesa webhook gateway, and dashboard API.
3. **Modern domain modules:** `src/pesaguard/modules/*`.
4. **Compatibility package:** top-level modules in `pesaguard_backend_pipeline/` that re-export current implementations.
5. **Operational/financial pipeline:** ingestion, enrichment, validation, normalization, reconciliation, discrepancy, workflow and alert workers.

The real-time path is:

```text
Daraja callback / API / import
  -> Flask webhook or transaction routes
  -> IngestionService / BatchImportService
  -> canonical transaction payload
  -> raw Kafka/Redpanda event
  -> validate -> normalize -> enrich -> process stages
  -> reconciliation worker
  -> idempotency/evaluation/persistence/outbox
  -> matched/discrepancy outputs
  -> communications, workflows, scheduled reports or operational APIs
```

The staged event topics are:

- `pesaguard.transactions.raw`
- `pesaguard.transactions.validated`
- `pesaguard.transactions.normalized`
- `pesaguard.transactions.enriched`
- reconciliation completed/exceptions topics
- communication and audit outboxes

## 4. Package inventory

### 4.1 Counts

| Metric | Count |
|---|---:|
| Files under package excluding caches | 598 |
| Python files | 548 |
| Top-level Python modules | 146 |
| Package test Python files | 181 |
| Alembic Python files | 134 |
| Communications Python files | 43 |
| Operations Python files | 20 |
| Package subdirectories | 41 |
| Python lines of code, total | 131,787 |
| Python lines outside Alembic/tests | 76,442 |
| Related `src/pesaguard` Python files | 58 |
| Related `src/pesaguard` classes | 47 |
| Related `src/pesaguard` functions | 488 |
| Package and tests: AST classes | 504 |
| Package and tests: AST functions | 4357 |

Count methodology: AST-derived counts include nested classes/functions and test helpers where practical. These numbers are an implementation footprint, not unique externally callable functions.

### 4.2 Subdirectory map

```text
pesaguard_backend_pipeline/
  alembic/
    versions/
  api/
  communications/
    application/
    core/
    providers/
  connectors/
    airtel/
    banks/
    files/
    mpesa/
    pos/
  dashboard/
    api/models/
    api/routes/
    frontend/
  docs/
    api/
    architecture/
    security/
  infra/
    docker/
    nginx/
    redpanda/
    redpanda/schemas/
    tests/
  migrations/
  monitoring/
  operations/
  scripts/
  shared/daraja/
  sql/migrations/
  tests/
  utils/
```

### 4.3 Major dependencies

**Framework and runtime:** Flask, FastAPI, Uvicorn, a2wsgi, SQLAlchemy, Werkzeug, Redis, RQ, Kafka Python, Pydantic-style contracts.  
**Database:** PostgreSQL primarily; SQLite used for tests/local compatibility.  
**Messaging:** Kafka/Redpanda consumer and producer, application outboxes, FCM outbox.  
**Storage:** R2/S3-compatible object storage, local temporary files, database-backed import state.  
**External providers:** M-Pesa Daraja for callbacks/STK/operations; Resend primary email, SMTP fallback; Firebase/FCM and in-app communications.  
**Security:** Cryptography, JWT/PyJWT, Argon2, WebAuthn, Redis-backed limits, Sentry/OTel.  
**Data:** JSONSchema, CSV/JSON, OpenPyXL, PyArrow, RapidFuzz, gspread, Decimal.  
**Operational:** Alembic, Prometheus, Sentry, OpenTelemetry, backup/restore scripts.

## 5. Canonical architecture and execution flows

### 5.1 Application composition

`pesaguard.main:app` is the canonical ASGI entry point (`VERIFIED`). It creates:

- FastAPI system routes and control plane
- Mounted authentication Flask app: `app_4_advanced_features.app`
- Mounted webhook Flask app: `app.app`
- Mounted dashboard Flask app: `api.dashboard_app.create_app()`
- FastAPI platform-admin router

Legacy prefixes are restored in a middleware wrapper to preserve mounted Flask route behavior. This is a compatibility architecture, not a fully native ASGI decomposition (`VERIFIED`).

### 5.2 M-Pesa ingestion

The Flask webhook app validates configuration, callbacks and payload shape, resolves tenant/provider routing, constructs canonical transactions and writes through `IngestionService`/`EventStore` (`VERIFIED`). It also supports STK and operation webhooks through dedicated services.

Assessment:

- Tenant resolution and callback verification are real boundary concerns.
- Provider-neutral `IngestionService` exists and should remain the canonical boundary.
- Several Daraja-specific helpers exist at both top-level and `shared/daraja`, creating migration risk.
- Daraja callback processing should not move into reconciliation workers without retaining immutable raw evidence.

### 5.3 Batch ingestion

`src/pesaguard/modules/transactions/application/batch_ingestion.py` implements the durable import lifecycle (`VERIFIED`):

- column mapping and validation-rule snapshots
- idempotency keys
- size/record limits
- CSV/JSON parsing
- row-level outcomes
- import job state
- audit/outbox integration
- object storage and bounded temporary parsing

The top-level `batch_ingestion.py` is a compatibility alias to this implementation (`VERIFIED`). This is a good migration pattern.

### 5.4 Reconciliation

`src/pesaguard/modules/reconciliation/application/engine.py` normalizes events and ledger records, validates quality, evaluates tenant/provider/account/currency scope, detects duplicates, matches exact/partial/candidate records and emits deterministic reason codes (`VERIFIED`).

`src/pesaguard/workers/reconciliation/job.py` is a Kafka worker that:

- consumes raw reconciliation events
- loads tenant policy
- runs reconciliation and anomaly/fraud evaluation
- persists atomically with idempotency
- emits completed/discrepancy/audit/outbox effects
- commits Kafka offsets
- applies bounded in-flight tenant concurrency

This split is coherent but the worker is still too coupled to legacy top-level modules and SQLAlchemy models.

### 5.5 Real-time staged processing

The real-time pipeline validates, normalizes and enriches event envelopes (`VERIFIED`). The worker independently consumes stages and commits offsets after publication. This is a valid staged architecture, but:

- PostgreSQL remains authoritative while Kafka stages publish derived events.
- Stage processing can be difficult to reconcile with direct ingestion/reconciliation paths.
- No single end-to-end durable state machine is visible from all entry points (`LIKELY`).
- Downstream reconciliation consumption should be contract-verified against canonical event schemas.

### 5.6 Workflows and scheduling

The workflow API and scheduler manage tenant workflow records and reconciliation runs. The workflow worker polls schedules and queued reconciliation work. This is appropriate for reports and exception workflow orchestration, but not for financial settlement or movement (`VERIFIED`).

## 6. Module responsibility audit

### 6.1 Application and composition modules

| Module | Actual responsibility | Assessment | Recommendation |
|---|---|---|---|
| `pesaguard/main.py` | Canonical FastAPI composition and mounted WSGI integration | Coherent composition root | KEEP; gradually migrate mounts |
| `pesaguard/bootstrap.py` | Dependency-container-style ASGI app assembly and mount prefixes | Useful but framework-centric | KEEP; extract mount policy later |
| `pesaguard_backend_pipeline/canonical_app.py` | Compatibility entry exporting canonical FastAPI app | Thin compatibility | KEEP temporarily |
| `pesaguard_backend_pipeline/fastapi_app.py` | Compatibility entry exporting canonical app | Thin compatibility | KEEP temporarily |
| `pesaguard_backend_pipeline/app.py` | M-Pesa webhook gateway and Flask route composition | Large integration boundary with significant route logic | SPLIT by route/provider concerns |
| `pesaguard_backend_pipeline/app_1.py` | Compatibility alias to dashboard app | Thin compatibility | REMOVE after callers migrate |
| `pesaguard_backend_pipeline/app_2.py` | Compatibility alias to dashboard app | Thin compatibility | REMOVE after callers migrate |
| `pesaguard_backend_pipeline/app_3_features.py` | Static-user/legacy Flask feature surface | Legacy, narrow and separate from canonical auth | INVESTIGATE then DEPRECATE |
| `pesaguard_backend_pipeline/app_4_advanced_features.py` | Authentication, onboarding, IAM, sessions and many application routes | 15,413-line monolith, mixed domain/presentation/persistence | SPLIT and migrate |
| `pesaguard_backend_pipeline/api/dashboard_app.py` | Dashboard routes, exports and operational APIs | 3000+ lines and mixed SQL/presentation | SPLIT route modules and repositories |

### 6.2 Transaction and data pipeline modules

| Module | Actual responsibility | Assessment | Recommendation |
|---|---|---|---|
| `src/pesaguard/modules/transactions/application/ingestion.py` | Canonical transaction normalization and database/outbox ingestion | Core canonical module | KEEP |
| `src/pesaguard/modules/transactions/application/batch_ingestion.py` | Durable batch import lifecycle and file parsing | Core domain/application module | KEEP; refine storage streaming boundaries |
| `src/pesaguard/modules/transactions/application/validation_rules.py` | Import validation-rule contract and matching | Coherent small module | KEEP |
| `src/pesaguard/modules/transactions/presentation/routes.py` | Transaction HTTP routes | Presentation boundary | KEEP |
| `src/pesaguard/modules/transactions/mpesa_webhooks.py` | M-Pesa operation webhook shape | Small integration surface | KEEP |
| `pesaguard_backend_pipeline/etl_pipeline.py` | ETL/ELT raw dataset examples and in-memory orchestration | Small but top-level, depends on batch helpers | MOVE under data-engineering service |
| `pesaguard_backend_pipeline/ingestion.py` | Compatibility alias to canonical ingestion | Good migration shim | KEEP temporarily |
| `pesaguard_backend_pipeline/batch_ingestion.py` | Compatibility alias to canonical batch ingestion | Good migration shim | KEEP temporarily |
| `pesaguard_backend_pipeline/normalization.py` | Canonical normalization helpers | Reusable utility but possibly split with engine | KEEP; audit duplicate parsing |
| `pesaguard_backend_pipeline/enrichment_service.py` | Transaction enrichment | Coherent service | KEEP |
| `pesaguard_backend_pipeline/transformation_store.py` | Persisted transformation records | Data-engineering persistence boundary | KEEP |
| `pesaguard_backend_pipeline/provenance.py` | Provenance tracking | Cross-cutting lineage concern | KEEP but centralize API |
| `pesaguard_backend_pipeline/partitioning.py` | Raw-object partitions and paths | Storage policy | KEEP |

### 6.3 Reconciliation and exception modules

| Module | Actual responsibility | Assessment | Recommendation |
|---|---|---|---|
| `src/pesaguard/modules/reconciliation/application/engine.py` | Matching engine and result contracts | Core, large enough to split internals later | KEEP and split internal stages |
| `src/pesaguard/workers/reconciliation/job.py` | Kafka reconcile, persistence and publication worker | High responsibility but bounded and tested | SPLIT persistence policy from consumer loop |
| `pesaguard_backend_pipeline/reconciliation_engine.py` | Compatibility alias | Thin compatibility | KEEP temporarily |
| `pesaguard_backend_pipeline/reconciliation_job.py` | Compatibility alias to worker | Thin compatibility | KEEP temporarily |
| `pesaguard_backend_pipeline/reconciliation_evaluation.py` | Evaluation mapping and outcome logic | Domain support | KEEP; verify no duplicated engine logic |
| `pesaguard_backend_pipeline/reconciliation_scoring.py` | Compatibility alias to matching scoring | Thin compatibility | KEEP temporarily |
| `pesaguard_backend_pipeline/advanced_reconciliation_algorithms.py` | Advanced/rule modules | Requires use analysis | MERGE where overlapping or isolate under matching |
| `pesaguard_backend_pipeline/smart_reconciliation_algorithms.py` | Compatibility alias to matching algorithms | Thin compatibility | KEEP temporarily |
| `pesaguard_backend_pipeline/settlement_arrival_algorithms.py` | Settlement-arrival analysis | Domain intelligence, no money movement | KEEP if production-used |
| `pesaguard_backend_pipeline/discrepancy_dao.py` | Discrepancy persistence queries | Proper repository-style candidate | KEEP; rename and consolidate |
| `pesaguard_backend_pipeline/reconciliation_release_gate.py` | Reconciliation release policy | Release control, not runtime core | MOVE to ops/release tooling |
| `pesaguard_backend_pipeline/reversal_lifecycle_integration.py` | Reversal lifecycle classification/integration | Distinct lifecycle concern | KEEP |

### 6.4 Data quality, lineage and schema modules

| Module | Actual responsibility | Assessment | Recommendation |
|---|---|---|---|
| `data_quality.py` | Quality definitions and checks | Valuable domain support | KEEP; expose through single service |
| `data_profiling.py` | Profiling utilities | Data engineering support | KEEP |
| `data_catalog.py` | Catalog metadata | Data engineering support | KEEP |
| `data_dictionary.py` | Source/schema dictionary | Data engineering support | KEEP |
| `data_lineage.py`, `lineage.py` | Duplicate-looking lineage responsibilities | Investigate overlap and consolidate | MERGE after caller analysis |
| `provenance.py` | Object/transaction provenance | Keep distinct from lineage | KEEP |
| `dq_rules.py` | Rule definitions | Candidate for data-quality package | MERGE into data-quality domain |
| `schema_validation.py` | Schema validation | Separate from compatibility and contract tools | KEEP |
| `schema_evolution.py`, `schema_compatibility.py`, `contract_*` | Schema and API contract tooling | Useful release gates | CONSOLIDATE under contracts/tooling |
| `source_contracts.py` | Provider/source contract definitions | Canonical boundary | KEEP |
| `transformation_store.py` | Transformation records | Persistence adapter | KEEP |

### 6.5 Communications

The communication package is structurally better than the legacy package root: `application`, `core`, `providers`, outbox, workers and routes are separated, but domain aliases and provider implementations remain in a broad package (`VERIFIED`).

`communications/providers/africas_talking.py` is present. PesaGuard's explicit product boundary in this exercise supports email and in-app notifications; the existing SMS implementation must not be expanded or introduced as a new capability (`VERIFIED/NOT APPLICABLE` to requested implementation).

Resend primary, SMTP fallback, Firebase/FCM and in-app delivery are represented. Provider failover and exact content/idempotency should remain centralized in the mailer/outbox paths.

### 6.6 Persistence, eventing and operations

| Module | Responsibility | Assessment | Recommendation |
|---|---|---|---|
| `models.py` | Central SQLAlchemy model registry, 3844 lines | Broad, foundational, high coupling | SPLIT models by bounded context while preserving shared metadata |
| `event_store.py` | Idempotent event/transaction persistence | Core infrastructure | SPLIT repository methods behind service interfaces |
| `event_bus.py`, `producer.py`, `topics.py` | Event envelopes, publication and topics | Mixed infrastructure/contracts | CONSOLIDATE into infrastructure.messaging |
| `event_consumer.py`, `alerting_consumer.py` | Generic and alert Kafka consumers | Verify duplicate consumer helpers | MERGE shared loop primitives |
| `batch_events.py` | Batch import event compatibility/context | Thin or transitional | INVESTIGATE |
| `idempotency.py` | Idempotency key derivation | Cross-cutting utility | KEEP centralized |
| `partitioning.py` | Partition/object key rules | Storage utility | KEEP |
| `r2_storage.py` | R2 object storage | Infrastructure adapter | KEEP |
| `backup_postgres.py`, `archival.py`, `retention_*` | Backup and retention operations | Operational domain | KEEP under operations |
| `workflow_*` | Tenant workflow persistence and scheduling | Distinct operational domain | KEEP |
| `action_audit.py` | Append-oriented audit/outbox and integrity | Critical cross-cutting module | SPLIT immutable store/model vs policy |
| `health.py`, `observability.py`, `otel_tracing.py`, `metrics.py` | Health, tracing and metrics | Cross-cutting but broad | CONSOLIDATE entry points |

## 7. Duplicate and competing implementations

The following findings are `VERIFIED` unless otherwise stated:

| Finding | Evidence | Classification | Recommendation |
|---|---|---|---|
| Legacy/top-level module aliases | Many modules assign `sys.modules[__name__]` to `src/pesaguard` implementations | VERIFIED | Keep only during migration; publish deprecation and remove |
| Modern and legacy app composition | FastAPI mounts Flask apps; Flask apps still contain route composition | VERIFIED | Keep as transitional boundary; migrate route ownership |
| `app_1.py` and `app_2.py` | Both compatibility aliases to dashboard app | VERIFIED | Consolidate callers, remove aliases |
| `app_3_features.py` and `app_4_advanced_features.py` | Separate Flask feature generations coexist | VERIFIED | Route one canonical auth composition |
| `batch_ingestion.py` alias and modern implementation | Alias vs src implementation | VERIFIED | Canonical implementation already exists; alias may remain |
| `reconciliation_engine.py` alias and modern engine | Alias vs src implementation | VERIFIED | Canonical implementation already exists; alias may remain |
| `reconciliation_job.py` alias and modern worker | Alias vs src worker | VERIFIED | Canonical implementation already exists; alias may remain |
| `lifecycle.py`, reversal lifecycle, reconciliation lifecycle | Lifecycle behavior is spread across modules | LIKELY | Build a shared lifecycle domain policy |
| `lineage.py` and `data_lineage.py` | Two lineage-oriented modules | LIKELY | Inspect callers and consolidate into one lineage package |
| Event infrastructure modules | `event_bus`, `event_store`, `producer`, `event_consumer`, `topics`, `batch_events` overlap transport/state concerns | LIKELY | Separate contracts, transport, repositories and orchestration |
| Dashboard route modules | Dashboard logic appears in app and route packages | VERIFIED | Keep route package as target; migrate legacy blueprints |
| Tenant settings implementations | Store, service and route modules coexist | LIKELY | Consolidate into one tenant-settings service/repository |
| Daraja adapters | Shared Daraja package plus legacy root services/configuration | VERIFIED | Keep one canonical integration; compatibility aliases only |
| Multiple database engines/session factories | App, worker and service modules create or receive sessions separately | LIKELY | Centralize engine/session lifecycle in infrastructure |

## 8. Architecture issues and risk register

| ID | Severity | Finding | Classification | Impact | Resolution |
|---|---|---|---|---|---|
| A-01 | Critical | `app_4_advanced_features.py` is 15,413 lines and combines auth, onboarding, identity, session, route and persistence behavior | VERIFIED | High change blast radius and import-time coupling | Split into identity, onboarding, session, organization and presentation modules |
| A-02 | Critical | `models.py` is 3844 lines and centralizes many bounded contexts | VERIFIED | Schema and import coupling, difficult migration ownership | Split ORM models by domain behind shared Base |
| A-03 | High | FastAPI/Flask/WSGI coexistence is mandatory at runtime | VERIFIED | Framework coupling and duplicate OpenAPI behavior | Complete migration of Flask routes to native ASGI or document mount boundary |
| A-04 | High | Top-level module aliases expose both package and bare imports | VERIFIED | Name ambiguity and import-cycle risk | Restrict canonical imports to `pesaguard.*`; deprecate bare names |
| A-05 | High | Worker entry points import legacy top-level modules heavily | VERIFIED | Canonical worker module still depends on compatibility namespace | Replace imports with domain/infrastructure packages |
| A-06 | High | 134 Alembic revisions represent a dense migration lineage | VERIFIED | Merge/revision complexity and deployment risk | Verify heads and production state; retain append-only revisions |
| A-07 | High | Airtel/banks/POS connector directories contain no implementation (from inventory) | VERIFIED | Misleading source surface | Document as reserved/not implemented or remove empty packages |
| A-08 | High | Communications package includes an Africa's Talking provider while product boundary excludes SMS | VERIFIED | Future accidental expansion risk | Keep disabled/unsupported; do not add SMS flows |
| A-09 | High | Import/transaction and reconciliation both own canonicalization-adjacent logic | LIKELY | Different normalization semantics may diverge | Introduce one canonical transaction codec and validator |
| A-10 | Medium | Large test suite uses legacy import names heavily | VERIFIED | Refactoring aliases can break tests/callers | Update tests in migration waves, retain aliases temporarily |
| A-11 | Medium | Multiple direct SQLAlchemy session/engine factories exist | LIKELY | Pool ownership, lifecycle and test behavior diverge | One infrastructure engine/session factory |
| A-12 | Medium | Observability code is fragmented across logging, metrics, OTel and Sentry modules | LIKELY | Instrumentation inconsistency | One observability bootstrap and context API |
| A-13 | Medium | Contract, schema and migration tooling are spread across the root and package subdirectories | VERIFIED | Release gates and runtime contracts may diverge | Consolidate into contracts/tooling namespace |
| A-14 | Medium | Batch import local parsing and object storage boundaries should be tested with true 50 MB/250k limits | UNVERIFIED | Resource or deadlock risk | Validate production-like streaming and bounded memory |
| A-15 | Medium | Circular imports are suspected by broad top-level import aliases and fallback imports | LIKELY | Startup fragility and import-order-only behavior | Build and inspect import graph; remove fallback and bare imports |
| A-16 | Medium | Reconciliation shadow/advanced algorithms can coexist with canonical decision logic | VERIFIED | Rules and behavior may drift | Define shadow-only and authority layers; canonicalize rule catalog |
| A-17 | Medium | Production broker delivery is UNVERIFIED | UNVERIFIED | Offset loss or replay behavior unknown | Execute staging replay/duplicate tests |
| A-18 | Medium | Provider failover final delivery is UNVERIFIED | UNVERIFIED | Mail acceptance may not prove delivery | Use outbox/acceptance/delivery evidence tests |

## 9. Missing or under-specified stages

The following are based on implementation tracing, not assumptions:

- A single canonical application bootstrap from HTTP callback through reconciliation and notification (`VERIFIED` partially; composition exists but spans multiple frameworks).
- End-to-end schema registry enforcement for every stage (`LIKELY` absent for direct callback and batch paths).
- One persistent import-to-reconciliation lineage record (`UNVERIFIED`; lineage modules exist but full end-to-end linkage requires execution/evidence).
- One canonical tenant/provider/account/currency scope policy reused across batch import and reconciliation (`LIKELY` distributed).
- A uniform data-quality dimension status at source, ingestion and reconciliation stages (`VERIFIED` some semantics/migration support; end-to-end consistency UNVERIFIED).
- A dedicated raw provider callback replay service (`UNVERIFIED`; event/outbox replay support exists in pieces).
- A native ASGI implementation for authentication and dashboard routes (`VERIFIED` not complete).

## 10. Data contracts and lifecycle consistency

### 10.1 Transaction contract

The provider-neutral transaction shape includes transaction ID, amount, currency, provider, provider account, account, type, status, time, phone and source. Data contracts exist in ingestion, real-time pipeline and schema modules, but direct callbacks and batch imports use field aliases and legacy parsing (`VERIFIED`).

Required recommendation: one canonical codec with explicit Daraja adapter and import adapter; never permit provider-specific fields to become reconciliation state without normalization.

### 10.2 Reconciliation contract

Reconciliation outcomes include status, candidate, reason codes, score, evidence and quality findings. Lifecycle transitions are represented, and duplicate/idempotency effects are persisted (`VERIFIED`). Manual match and exception workflows exist in migrations/models/routes. Atomic persistence is visibly tested.

### 10.3 Financial invariants

Money is represented using Decimal/quantized values in matching and numeric database migrations (`VERIFIED`). The platform performs reconciliation and exception management, not settlement or fund movement (`VERIFIED`). Reversal handling classifies lifecycle events rather than executing financial movement.

### 10.4 Required cross-context invariants

- Tenant, provider account and currency scope must survive every stage.
- External transaction identity and import idempotency must remain unique.
- Raw payload evidence must remain immutable.
- Reconciliation state transitions must be monotonic.
- Kafka and database effects must use idempotent/outbox boundaries.
- `emailVerified` and `onboardingCompleted` must remain authorization/navigation gates.

## 11. Circular dependency and coupling analysis

No definitive circular dependency was established by static evidence alone (`UNVERIFIED`). Strong indicators include:

- Package `__init__.py` dynamically imports and aliases legacy modules.
- Legacy modules insert `src/pesaguard` onto `sys.path`.
- Several modules use local imports inside routes/workers to avoid startup cycles.
- Many modules import both top-level legacy and modern package symbols.

Recommended gate: generate a Python import graph in CI and fail on application-level cycles, especially `main -> flask app -> src module -> legacy alias -> flask app`.

## 12. Ideal target architecture

```text
api.pesaguard/
  src/pesaguard/
    main.py
    bootstrap.py
    core/
      config/
      contracts/
      observability/
      security/
    infrastructure/
      database/
      messaging/
      storage/
      cache/
      mail/
      push/
    modules/
      identity/
      onboarding/
      organizations/
      transactions/
        domain/
        application/
        infrastructure/
        presentation/
      imports/
        domain/
        application/
        infrastructure/
        presentation/
      reconciliation/
        domain/
        application/
        infrastructure/
        presentation/
      matching/
      exceptions/
      data_quality/
      lineage/
      provenance/
      workflows/
      communications/
      platform_admin/
    workers/
      ingestion/
      reconciliation/
      notifications/
      workflows/
      retention/
  migrations/
  tests/
```

### 12.1 Boundary rules

- HTTP routes depend on application services, not SQLAlchemy models.
- Application services depend on repository interfaces and contracts.
- Infrastructure implements repositories, providers and event transport.
- Domain reconciliation code does not import Flask, FastAPI or Kafka.
- Workers contain loops/retries/offset handling, not financial matching policy.
- A batch importer publishes canonical transaction records only after mapping and validation.
- A provider adapter emits canonical provider-neutral records and retains immutable raw evidence.
- Communications consume outbox events and do not perform reconciliation.
- Only M-Pesa Daraja is an external transaction provider in scope.

## 13. File mapping and migration plan

| Existing area | Target | Action |
|---|---|---|
| `app_4_advanced_features.py` | identity/onboarding/organizations modules | SPLIT |
| `models.py` | domain-specific ORM model packages | SPLIT |
| `app.py` | M-Pesa transaction adapter + native presentation routes | SPLIT |
| `app_1.py`, `app_2.py` | remove | REMOVE after caller migration |
| `canonical_app.py`, `fastapi_app.py` | one canonical app entry | CONSOLIDATE |
| `ingestion.py`, `batch_ingestion.py`, `reconciliation_engine.py`, `reconciliation_job.py`, `auth_rbac.py` | src canonical modules | KEEP aliases temporarily |
| `data_quality.py`, `dq_rules.py`, `data_profiling.py` | data-quality bounded context | MERGE |
| `lineage.py`, `data_lineage.py`, `provenance.py` | lineage/provenance bounded context | CONSOLIDATE |
| `event_bus.py`, `producer.py`, `topics.py` | infrastructure.messaging | MERGE |
| `event_store.py`, `discrepancy_dao.py` | persistence repositories | SPLIT |
| `action_audit.py` | audit domain + repository/outbox | SPLIT |
| `communications/*` | canonical communications context | KEEP; consolidate provider router |
| `app_3_features.py` | auth deprecation candidate | INVESTIGATE/REMOVE |
| Empty Airtel/banks/POS connectors | no implementation | REMOVE or retain explicit reserved package |
| `settlement_arrival_algorithms.py` | reconciliation intelligence | KEEP, if actually invoked |
| `reconciliation_release_gate.py` | release tooling | MOVE |
| `operations/*` | operations package/scripts | KEEP |
| `alembic/versions/*` | migration history | RETAIN append-only |

## 14. Implementation plan

### Phase 0 - Baseline and safeguards

1. Generate import graph, dependency graph and route inventory.
2. Verify all Alembic heads and migration state in a disposable PostgreSQL database.
3. Inventory every runtime entry point and external process.
4. Mark compatibility aliases with explicit deprecation metadata.
5. Capture baseline contract tests and OpenAPI/route diffs.

### Phase 1 - Canonical boundaries

1. Make `src/pesaguard/modules/transactions/application/ingestion.py` the only ingestion implementation.
2. Make `batch_ingestion.py` canonical for all file imports.
3. Make `reconciliation_engine.py` canonical for one match decision.
4. Make `reconciliation_job.py` canonical for the reconciliation worker loop.
5. Replace direct imports of top-level aliases in source and deployment entry points.

### Phase 2 - Decompose application monoliths

1. Split auth/onboarding/session routes from `app_4_advanced_features.py`.
2. Split dashboard route modules and repositories from `api/dashboard_app.py`.
3. Move provider callback parsing into M-Pesa adapter modules.
4. Preserve all mounted legacy prefixes during migration.

### Phase 3 - Persistence and messaging

1. Split model definitions by bounded context.
2. Consolidate database engine/session ownership.
3. Separate event contracts, transport and repositories.
4. Introduce replay-safe outbox drain APIs.
5. Verify Kafka offset commit and database/outbox atomicity with integration tests.

### Phase 4 - Data engineering

1. Consolidate normalization, quality, validation and enrichment contracts.
2. Centralize lineage and provenance API.
3. Add end-to-end import-to-reconciliation lineage assertions.
4. Define retained raw-object lifecycle and quarantine behavior.
5. Remove or clearly mark unimplemented connector placeholders.

### Phase 5 - Compatibility removal

1. Search all bare imports and top-level aliases.
2. Update tests and scripts to canonical imports.
3. Remove `app_1.py`, `app_2.py`, and obsolete compatibility modules.
4. Collapse Flask mounts only after OpenAPI and route contract parity is proven.
5. Run migration, replay, duplicate, tenant-scope and provider-failover tests.

## 15. Explicit release blockers and verification gaps

- No migration upgrade/downgrade or multi-head state was executed (`UNVERIFIED`).
- No Kafka duplicate/replay/lag test was executed (`UNVERIFIED`).
- No 50 MB/250k-record import stress test was executed (`UNVERIFIED`).
- No production R2 durability/shareability evidence was inspected (`UNVERIFIED`).
- No Resend/SMTP failover delivery test was executed (`UNVERIFIED`).
- No Daraja staging callback was exercised (`UNVERIFIED`).
- No production Redis/PostgreSQL pool behavior was executed (`UNVERIFIED`).
- No deploy-service route/runtime process was started for this audit (`UNVERIFIED`).

These are unresolved verification gaps, not evidence that the implementation is failing.


## 16. Complete Python module inventory

The following inventory covers every Python file under `pesaguard_backend_pipeline/` and the canonical `src/pesaguard/` implementation. `LOC` and AST counts are implementation evidence. `Caller` values are direct textual imports found in the repository where practical. This inventory does not claim runtime invocation.

### `pesaguard_backend_pipeline/`

| File | Main responsibility | Main classes/functions | Imports | Callers | Data access | Tests | Assessment | Recommendation | LOC |
|---|---|---|---|---|---|---|---|---|---:|
| `api.pesaguard/pesaguard_backend_pipeline/__init__.py` | Application or supporting implementation; responsibility assessed from name and package context. | None | , importlib, os, sys | No direct textual caller found | In-memory/contracts or indirect dependencies | 56 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 75 |
| `api.pesaguard/pesaguard_backend_pipeline/action_audit.py` | Identity-preserving compatibility adapter for `src/pesaguard/modules/audit/action_audit.py` | Legacy imports resolve to the canonical module object; metadata and Alembic aggregation remain unchanged | 40 focused audit/retention tests; full suite: 1560 passed, 24 skipped | SQLAlchemy/PostgreSQL | Audit, integrity, retention and migration contracts | Ownership migration complete; canonical implementation remains oversized and requires follow-up decomposition | ADAPTER | 13 |
| `api.pesaguard/pesaguard_backend_pipeline/admin_api.py` | Application or supporting implementation; responsibility assessed from name and package context. | None | pesaguard.modules.platform_admin, sys | No direct textual caller found | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Compatibility/transition surface; not a permanent implementation owner. | KEEP temporary / MOVE callers / REMOVE shim. | 7 |
| `api.pesaguard/pesaguard_backend_pipeline/advanced_reconciliation_algorithms.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: _aware_datetime, _finite_decimal, detect_distribution_shift, parse, seasonal_amount_assessment | __future__, datetime, decimal, math, statistics, typing, zoneinfo | No direct textual caller found | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 204 |
| `api.pesaguard/pesaguard_backend_pipeline/aggregation_service.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: MerchantAggregate<br>F: _bucket_start, _parse_time, _value, aggregate_transactions, anomaly_rate (+4) | __future__, dataclasses, datetime, decimal, models, typing, uuid | api.pesaguard/pesaguard_backend_pipeline/tests/test_aggregation_service.py | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 117 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/env.py` | Alembic migration environment or metadata. | C: PesaGuardPostgresqlImpl<br>F: get_database_url, run_migrations_offline, run_migrations_online, version_table_impl | __future__, alembic, alembic.ddl.impl, alembic.ddl.postgresql, logging.config, migration_metadata, os, pathlib | api.pesaguard/.venv/lib/python3.12/site-packages/attr/converters.py, api.pesaguard/.venv/lib/python3.12/site-packages/botocore/configprovider.py, api.pesaguard/.venv/lib/python3.12/site-packages/botocore/session.py, api.pesaguard/.venv/lib/python3.12/site-packages/botocore/tokens.py, api.pesaguard/.venv/lib/python3.12/site-packages/click/core.py; +132 more | SQLAlchemy/PostgreSQL | 98 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 121 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/migration_metadata.py` | Alembic migration environment or metadata. | F: build_migration_metadata | __future__, pesaguard_backend_pipeline, pesaguard_backend_pipeline.communications, sqlalchemy | api.pesaguard/pesaguard_backend_pipeline/alembic/env.py | SQLAlchemy/PostgreSQL | No direct name reference found | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 29 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260719_add_deadletters_reports_audit.py` | Alembic schema migration/revision. | F: downgrade, upgrade | __future__, alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 60 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260722_add_transaction_constraints.py` | Alembic schema migration/revision. | F: downgrade, upgrade | __future__, alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 104 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260725_add_webhook_signing_secret.py` | Alembic schema migration/revision. | F: downgrade, upgrade | __future__, alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 53 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260726_add_payment_providers.py` | Alembic schema migration/revision. | F: downgrade, upgrade | __future__, alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 42 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260907_add_refresh_token_records.py` | Alembic schema migration/revision. | F: downgrade, upgrade | __future__, alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 47 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260908_add_audit_operations_controls.py` | Alembic schema migration/revision. | F: downgrade, upgrade | __future__, alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 63 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260908_add_audit_outbox.py` | Alembic schema migration/revision. | F: downgrade, upgrade | __future__, alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 78 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260908_add_communication_outbox.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 41 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260908_add_communication_product_capabilities.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 28 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260908_add_communication_resilience.py` | Alembic schema migration/revision. | F: downgrade, upgrade | __future__, alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 139 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260908_add_communications_foundation.py` | Alembic schema migration/revision. | F: downgrade, upgrade | __future__, alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 135 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260908_add_revoked_tokens.py` | Alembic schema migration/revision. | F: downgrade, upgrade | __future__, alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 54 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260908_add_structured_audit_fields.py` | Alembic schema migration/revision. | F: downgrade, upgrade | __future__, alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 73 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260908_encrypt_provider_configuration.py` | Alembic schema migration/revision. | F: _cipher, _encrypt, _encrypt_credentials, _encrypt_scalar, _protect_nested (+2) | __future__, alembic, base64, cryptography.fernet, hashlib, json, os, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | 1 test file name/reference(s) | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 96 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260908_harden_audit_integrity_controls.py` | Alembic schema migration/revision. | F: _add_column, downgrade, upgrade | __future__, alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 157 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260908_make_action_audit_append_only.py` | Alembic schema migration/revision. | F: _configured_role, downgrade, upgrade | __future__, alembic, os, re, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 68 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260909_harden_tenant_api_keys.py` | Alembic schema migration/revision. | F: _columns, _has_table, downgrade, upgrade | __future__, alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 87 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260909_scope_transaction_identity.py` | Alembic schema migration/revision. | F: downgrade, upgrade | __future__, alembic, hashlib, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 103 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260912_add_reconciliation_state.py` | Alembic schema migration/revision. | F: downgrade, upgrade | __future__, alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 44 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260912_add_transaction_outbox.py` | Alembic schema migration/revision. | F: downgrade, upgrade | __future__, alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 39 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260912_convert_money_to_numeric.py` | Alembic schema migration/revision. | F: downgrade, upgrade | __future__, alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 80 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260912_harden_mfa_challenges.py` | Alembic schema migration/revision. | F: downgrade, upgrade | __future__, alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 63 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260912_harden_passwordless_challenges.py` | Alembic schema migration/revision. | F: downgrade, upgrade | __future__, alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 56 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260913_add_immutable_financial_history.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 95 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260913_add_reconciliation_matches.py` | Alembic schema migration/revision. | F: downgrade, upgrade | __future__, alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 47 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260913_add_tenant_scope_constraints.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 121 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260913_add_webhook_delivery_tenant_scope.py` | Alembic schema migration/revision. | F: downgrade, upgrade | __future__, alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 59 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260913_harden_dead_letter_replay.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 38 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260913_phase1_foreign_keys.py` | Alembic schema migration/revision. | F: downgrade, upgrade | __future__, alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 74 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260913_phase1_integrity_idempotency.py` | Alembic schema migration/revision. | F: downgrade, upgrade | __future__, alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 125 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260913_require_positive_transaction_amounts.py` | Alembic schema migration/revision. | F: downgrade, upgrade | __future__, alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 47 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260914_add_fraud_risk_assessments.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 38 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260914_add_ground_truth_approval.py` | Alembic schema migration/revision. | F: downgrade, upgrade | __future__, alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 46 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260914_add_reconciliation_ground_truth.py` | Alembic schema migration/revision. | F: downgrade, upgrade | __future__, alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 42 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260914_repair_dead_letter_created_at.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 53 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260917_add_webhook_delivery_tenant_webhook_index.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 33 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260923_add_deletion_requests.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 35 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260923_add_import_jobs.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 43 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260923_add_lineage_records.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 40 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260923_add_merchant_metrics.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 37 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260923_add_transaction_lifecycle.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 31 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260923_add_transformation_records.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 36 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260923_merge_fraud_and_lineage_heads.py` | Alembic schema migration/revision. | F: downgrade, upgrade | __future__, alembic | No direct textual caller found | SQL migration DDL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 32 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260925_add_iam_foundation.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 165 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260925_add_password_credentials.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 71 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260925_add_password_policies.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 37 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260925_add_user_identity.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 45 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260925_create_user_sessions.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | 1 test file name/reference(s) | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 35 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260925_harden_user_sessions.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | 1 test file name/reference(s) | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 40 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260928_add_discrepancy_filter_presets.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 40 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261001_add_user_devices.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy, uuid | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 133 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261002_create_oidc_providers.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | 1 test file name/reference(s) | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 43 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261002_encrypt_oidc_client_secrets.py` | Alembic schema migration/revision. | F: _cipher, downgrade, upgrade | __future__, alembic, base64, cryptography.fernet, hashlib, json, os, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | 1 test file name/reference(s) | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 57 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261003_add_public_status_subscriptions.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 40 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261003_merge_auth_public_status_heads.py` | Alembic schema migration/revision. | F: downgrade, upgrade | None | No direct textual caller found | SQL migration DDL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 17 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261003_mfa_factor_architecture.py` | Alembic schema migration/revision. | F: _create_tables, _encrypt_legacy_secret, downgrade, upgrade | __future__, alembic, data_protection, datetime, pathlib, sqlalchemy, sys, uuid | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 249 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261004_sync_developer_api_keys.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 21 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261007_add_api_key_lifecycle_idempotency.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 50 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261007_extend_api_key_idempotency_for_sync.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 42 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261018_create_transaction_provenances.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | 1 test file name/reference(s) | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 58 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261018_tenant_workflow_records.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 58 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261102_dq_measurement_semantics.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | 1 test file name/reference(s) | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 97 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261104_add_device_fcm_tokens.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 25 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261104_add_fcm_push_outbox.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 41 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261106_public_status_history.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 31 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261106_status_heartbeats.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 35 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261106_status_incidents_maintenance.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 67 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261106_status_ops_audit.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 25 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261106_status_resend_events.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL, HTTP/provider API | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 37 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261106_status_subscription_preferences.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 31 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261118_add_public_contact_enquiries.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 60 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261118_add_sales_support_metadata.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 107 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261119_add_contact_reference_number.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, datetime, sqlalchemy, uuid | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 79 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261120_add_active_otp_uniqueness.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic | No direct textual caller found | SQL migration DDL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 23 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261120_add_contact_conversations.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 241 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261121_contact_idempotency_identity.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 20 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261122_add_sales_support_workflows.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 106 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261122_post_onboarding_lifecycle.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | 1 test file name/reference(s) | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 141 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261123_complete_customer_lifecycle.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL, HTTP/provider API | 1 test file name/reference(s) | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 133 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261123_expand_public_contact_subject.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 50 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261124_add_email_notification_audit.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 114 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261125_add_otp_last_sent_at.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 33 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261126_add_onboarding_evidence_documents.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 58 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261127_merge_migration_heads.py` | Alembic schema migration/revision. | F: downgrade, upgrade | None | No direct textual caller found | HTTP/provider API | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 19 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261128_google_oidc_sign_in.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 37 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261129_add_document_object_keys.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 30 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261129_add_org_onboarding_tables.py` | Alembic schema migration/revision. | F: _create_index_if_missing, _create_table_if_missing, downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 184 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261130_add_password_reset_request_limits.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 27 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261201_merge_document_and_password_heads.py` | Alembic schema migration/revision. | F: downgrade, upgrade | None | No direct textual caller found | SQL migration DDL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 18 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261202_expand_onboarding_evidence_types.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 73 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261203_add_optional_onboarding_evidence_types.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 79 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261204_onboarding_workspace_persistence.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 106 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261205_mpesa_service_management.py` | Alembic schema migration/revision. | F: _json_value, downgrade, upgrade | __future__, alembic, datetime, hashlib, json, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 252 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261206_mpesa_organization_stk_correlation.py` | Alembic schema migration/revision. | F: _batch, downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 339 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261207_mpesa_operations.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | 1 test file name/reference(s) | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 105 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261208_expand_audit_outbox_id.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | 1 test file name/reference(s) | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 25 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261209_onboarding_application_submissions.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 110 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261210_session_policy_trust_expiry.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 21 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261211_centralize_onboarding_application_lifecycle.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 64 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261212_multi_method_onboarding.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 282 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261213_assisted_onboarding_requests.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL, HTTP/provider API | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 111 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261214_onboarding_invitation_revocation.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 21 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261215_two_onboarding_methods.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic | No direct textual caller found | SQL migration DDL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 65 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261216_expand_assisted_case_states.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic | No direct textual caller found | SQL migration DDL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 42 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261216_remove_partner_acquisition.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic | No direct textual caller found | SQL migration DDL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 29 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261217_merge_unified_onboarding.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic | No direct textual caller found | SQL migration DDL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 20 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261218_onboarding_submission_revisions.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 75 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261219_onboarding_evidence_review.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 75 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261220_assisted_case_evidence.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | 1 test file name/reference(s) | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 89 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261221_onboarding_provisioning_steps.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | 1 test file name/reference(s) | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 67 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261222_restore_invitation_onboarding_method.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic | No direct textual caller found | SQL migration DDL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 56 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261223_assisted_engagement.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 151 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261224_onboarding_information_requests.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 69 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261225_expected_ledger_imports.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | 1 test file name/reference(s) | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 128 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261226_discrepancy_event_immutability.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | 1 test file name/reference(s) | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 55 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261227_add_missing_runtime_tables.py` | Alembic schema migration/revision. | F: _has_table, downgrade, upgrade | __future__, alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | 1 test file name/reference(s) | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 234 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261228_public_request_tracking_sessions.py` | Alembic schema migration/revision. | F: downgrade, upgrade | __future__, alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 53 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261229_public_contact_status_history.py` | Alembic schema migration/revision. | F: _install_immutability, _remove_immutability, _replace_status_check, _status_check, downgrade (+1) | __future__, alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | 1 test file name/reference(s) | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 189 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261230_request_management_foundation.py` | Alembic schema migration/revision. | F: downgrade, upgrade | __future__, alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 269 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261231_assisted_request_decisions.py` | Alembic schema migration/revision. | F: _replace_status_check, downgrade, upgrade | alembic | No direct textual caller found | HTTP/provider API | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 46 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261232_public_request_notification_reads.py` | Alembic schema migration/revision. | F: downgrade, upgrade | __future__, alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 51 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261233_request_attachment_review.py` | Alembic schema migration/revision. | F: downgrade, upgrade | __future__, alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | 1 test file name/reference(s) | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 99 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261234_auth_email_delivery_tracking.py` | Alembic schema migration/revision. | F: downgrade, upgrade | __future__, alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL, HTTP/provider API | 1 test file name/reference(s) | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 79 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261235_access_request_duplicate_review.py` | Alembic schema migration/revision. | F: downgrade, upgrade | __future__, alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 102 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261236_manual_match_proposals.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | 1 test file name/reference(s) | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 42 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261237_manual_match_associations.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | 1 test file name/reference(s) | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 108 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261238_column_mapping_drafts.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | 1 test file name/reference(s) | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 43 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261239_validation_rule_drafts.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | 1 test file name/reference(s) | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 43 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261240_import_pipeline_stages.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | 1 test file name/reference(s) | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 38 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261241_import_column_mapping_snapshot.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | 1 test file name/reference(s) | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 39 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261242_import_validation_rule_snapshots.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | 1 test file name/reference(s) | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 29 |
| `api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261243_import_submission_correlation.py` | Alembic schema migration/revision. | F: downgrade, upgrade | alembic, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | 1 test file name/reference(s) | Migration evidence; append-only database history. | KEEP; immutable append-only migration history. | 29 |
| `api.pesaguard/pesaguard_backend_pipeline/alert_template_loader.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: _parse_frontmatter, _read_template_file, _replacer, _template_body, load_alert_fields (+1) | __future__, localization_utils, logging, pathlib, re, threading, typing | api.pesaguard/pesaguard_backend_pipeline/notifier.py | In-memory/contracts or indirect dependencies | No direct name reference found | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 128 |
| `api.pesaguard/pesaguard_backend_pipeline/alerting_consumer.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: AlertingConsumer<br>F: __init__, _apply_tenant_context, process_messages | __future__, logging, typing | api.pesaguard/pesaguard_backend_pipeline/tests/test_alerting_monitoring.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_phase6_e2e_traceability.py | In-memory/contracts or indirect dependencies | 2 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 77 |
| `api.pesaguard/pesaguard_backend_pipeline/alerting_service.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: AlertingService<br>F: __init__, _resolve_channels, _resolve_delivery_mode, _resolve_locale, _store_delivery_log (+2) | __future__, datetime, json, logging, metrics, models, notifier, sqlalchemy.orm | api.pesaguard/pesaguard_backend_pipeline/background_tasks.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_alert_delivery_routing.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_alerting_monitoring.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_phase6_e2e_traceability.py | SQLAlchemy/PostgreSQL, Redis | 3 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 174 |
| `api.pesaguard/pesaguard_backend_pipeline/algorithmic_intelligence.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: _canonical_phone, _canonical_reference, _canonical_timestamp, _is_finite, _parse_datetime (+22) | __future__, datetime, decimal, hashlib, json, re, statistics, typing | api.pesaguard/pesaguard_backend_pipeline/algorithmic_safeguards.py, api.pesaguard/pesaguard_backend_pipeline/event_store.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_algorithmic_intelligence.py, api.pesaguard/src/pesaguard/modules/risk/engine.py | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 797 |
| `api.pesaguard/pesaguard_backend_pipeline/algorithmic_safeguards.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: _parse_datetime, assess_event_time, classify_replay, profile_data_quality | __future__, algorithmic_intelligence, datetime, decimal, typing | api.pesaguard/pesaguard_backend_pipeline/tests/test_algorithmic_safeguards.py | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 132 |
| `api.pesaguard/pesaguard_backend_pipeline/anomaly_rules.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: _decimal_amount, _has_invalid_amount, _is_duplicate, _is_unusually_large, _transaction_hour_eat (+3) | __future__, datetime, decimal, logging, os, statistics, typing, zoneinfo | api.pesaguard/pesaguard_backend_pipeline/tests/test_anomaly_rules.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_anomaly_scoring.py, api.pesaguard/src/pesaguard/workers/reconciliation/job.py | In-memory/contracts or indirect dependencies | 2 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 239 |
| `api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: _InvalidDeveloperApiKeySyncPayload, _ReadOnlySession, _ReplicaFallbackSession, _ReplicaHealth, _SessionLocalCompat<br>F: __call__, __init__, _api_auth_required, _append_discrepancy_event, _apply_developer_api_key_lifecycle (+161) | __future__, action_audit, auth_rbac, background_tasks, batch_ingestion, collections, csv, data_catalog | api.pesaguard/pesaguard_backend_pipeline/app_2.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_readiness_hardening.py | SQLAlchemy/PostgreSQL, Redis, HTTP/provider API, Files/serialized data | 10 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 6919 |
| `api.pesaguard/pesaguard_backend_pipeline/api_core_jobs.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: process_onboarding_submission, process_reconciliation_request, verify_mpesa_integration | __future__, base_connector, communications.application.notification_service, communications.core.enums, communications.core.interfaces, communications.mailer, communications.models, communications.providers.email | api.pesaguard/pesaguard_backend_pipeline/tests/test_auth_lifecycle.py | SQLAlchemy/PostgreSQL | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 250 |
| `api.pesaguard/pesaguard_backend_pipeline/api_validation.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: ApiContractError<br>F: _validate, validate_transaction_create, validate_transaction_response | __future__, jsonschema, normalization, typing | api.pesaguard/pesaguard_backend_pipeline/tests/test_api_schema_validation.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_backward_compatibility.py, api.pesaguard/src/pesaguard/modules/transactions/presentation/routes.py | In-memory/contracts or indirect dependencies | 2 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 64 |
| `api.pesaguard/pesaguard_backend_pipeline/app.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: _authenticated_metrics, _mpesa_session_factory, _require_admin, _transaction_read_session, _verify_daraja_signature (+26) | __future__, auth_rbac, background_tasks, daraja_tenant_routing, environment, event_store, flask, health | api.pesaguard/.venv/lib/python3.12/site-packages/_pytest/_code/code.py, api.pesaguard/.venv/lib/python3.12/site-packages/_pytest/doctest.py, api.pesaguard/.venv/lib/python3.12/site-packages/_pytest/python_api.py, api.pesaguard/.venv/lib/python3.12/site-packages/_pytest/warnings.py, api.pesaguard/.venv/lib/python3.12/site-packages/asgiref/server.py; +90 more | SQLAlchemy/PostgreSQL, Redis | 170 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 772 |
| `api.pesaguard/pesaguard_backend_pipeline/app_1.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: _enforce_security_and_auth, _inject_security_headers, _require_dashboard_auth, handle_http_exception, handle_unexpected_error (+3) | __future__, datetime, environment, flask, logging, metrics, models, os | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Compatibility/transition surface; not a permanent implementation owner. | KEEP temporary / MOVE callers / REMOVE shim. | 273 |
| `api.pesaguard/pesaguard_backend_pipeline/app_2.py` | Application or supporting implementation; responsibility assessed from name and package context. | None | __future__, pesaguard_backend_pipeline.api, sys | api.pesaguard/pesaguard_backend_pipeline/export_routes.py, api.pesaguard/pesaguard_backend_pipeline/producer.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_audit_hardening.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_backend_features.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_dashboard_api.py; +8 more | In-memory/contracts or indirect dependencies | 10 test file name/reference(s) | Compatibility/transition surface; not a permanent implementation owner. | KEEP temporary / MOVE callers / REMOVE shim. | 9 |
| `api.pesaguard/pesaguard_backend_pipeline/app_3_features.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: _hash_password, _incident_belongs_to_tenant, _inject_security_headers, _load_auth_users, _record_action_audit (+29) | __future__, action_audit, auth_rbac, communications.mailer, datetime, email_service, environment, escalation_engine | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Coherent or supporting module; verify callers before moving. | INVESTIGATE then REMOVE | 912 |
| `api.pesaguard/pesaguard_backend_pipeline/app_4_advanced_features.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: GoogleOIDCError, _AssistedCaseEvidenceConflict, _OnboardingDocumentRequirementsConfigurationError<br>F: __init__, _account_login_retry_after, _active_password_credential, _add_mfa_challenge, _add_onboarding_audit (+315) | __future__, argon2, argon2.exceptions, background_tasks, base64, datetime, environment, flask | api.pesaguard/pesaguard_backend_pipeline/tests/conftest.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_advanced_features.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_auth_lifecycle.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_dev_auth_bypass.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_device_risk_auth.py; +15 more | SQLAlchemy/PostgreSQL, Redis, R2/object storage, HTTP/provider API, Files/serialized data | 20 test file name/reference(s) | Oversized or cross-cutting module; split needed. | SPLIT | 15403 |
| `api.pesaguard/pesaguard_backend_pipeline/archival.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: ArchivalPolicyError, ArchiveManager, ArchiveManifest, ArchiveObjectStore, RetentionPolicy<br>F: __init__, __post_init__, archive, get, put (+1) | __future__, dataclasses, datetime, hashlib, json, pathlib, typing | api.pesaguard/pesaguard_backend_pipeline/tests/test_archival.py | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 86 |
| `api.pesaguard/pesaguard_backend_pipeline/assisted_onboarding_intake.py` | Application or supporting implementation; responsibility assessed from name and package context. | None | pathlib, pesaguard.modules.onboarding, sys | api.pesaguard/pesaguard_backend_pipeline/tests/test_public_contact.py | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Compatibility/transition surface; not a permanent implementation owner. | KEEP temporary / MOVE callers / REMOVE shim. | 12 |
| `api.pesaguard/pesaguard_backend_pipeline/audit_events.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: deliver_audit_events_to_kafka, dispatch, kafka_audit_dispatcher | __future__, action_audit, event_bus, logging, producer, typing | No direct textual caller found | Kafka/Redpanda | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 63 |
| `api.pesaguard/pesaguard_backend_pipeline/auth_rbac.py` | Application or supporting implementation; responsibility assessed from name and package context. | None | pathlib, pesaguard.modules.identity, sys | api.pesaguard/pesaguard_backend_pipeline/alembic/migration_metadata.py, api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py, api.pesaguard/pesaguard_backend_pipeline/app.py, api.pesaguard/pesaguard_backend_pipeline/app_3_features.py, api.pesaguard/pesaguard_backend_pipeline/communications/routes.py; +31 more | In-memory/contracts or indirect dependencies | 25 test file name/reference(s) | Compatibility/transition surface; not a permanent implementation owner. | KEEP temporary / MOVE callers / REMOVE shim. | 12 |
| `api.pesaguard/pesaguard_backend_pipeline/authorization_policy.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: PermissionDefinition<br>F: is_forbidden_customer_scope, is_internal_scope, required_permission_for, safe_public_error, validate_customer_scopes (+1) | __future__, dataclasses, typing | api.pesaguard/pesaguard_backend_pipeline/operations/generate_endpoint_map.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_least_privilege_authorization.py, api.pesaguard/src/pesaguard/modules/identity/auth_rbac.py | HTTP/provider API, Files/serialized data | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 585 |
| `api.pesaguard/pesaguard_backend_pipeline/background_tasks.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: _list_tenant_ids, _process_notification_event, _publish_transaction_event, _record_outbox_failure, drain_transaction_outbox (+11) | __future__, alerting_service, batch_ingestion, data_protection, datetime, environment, event_store, hashlib | api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py, api.pesaguard/pesaguard_backend_pipeline/app.py, api.pesaguard/pesaguard_backend_pipeline/app_4_advanced_features.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_auth_lifecycle.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_dashboard_api.py; +5 more | SQLAlchemy/PostgreSQL, Kafka/Redpanda, Redis | 5 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 613 |
| `api.pesaguard/pesaguard_backend_pipeline/backup_postgres.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: _backup_artifacts, _cleanup_old_backups, _decrypted_stream, _manifest_path, _sha256 (+11) | __future__, argparse, datetime, environment, gzip, hashlib, json, logging | api.pesaguard/pesaguard_backend_pipeline/operations/backup_postgres.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_backup_integrity.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_disaster_recovery.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_phase8_backup_dr.py | In-memory/contracts or indirect dependencies | 5 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 519 |
| `api.pesaguard/pesaguard_backend_pipeline/base_connector.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: BaseConnector, ConnectorConfigurationError, ConnectorError, ConnectorRegistry, ConnectorResponseError (+4)<br>F: __init__, _build_http_session, _decimal_amount, _from_config, _get_client (+7) | __future__, abc, datetime, decimal, expected_ledger, google.oauth2.service_account, gspread, json | api.pesaguard/pesaguard_backend_pipeline/api_core_jobs.py, api.pesaguard/pesaguard_backend_pipeline/expected_ledger.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_connectors.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_expected_ledger.py, api.pesaguard/src/pesaguard/workers/reconciliation/job.py | SQLAlchemy/PostgreSQL, HTTP/provider API | 2 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 537 |
| `api.pesaguard/pesaguard_backend_pipeline/batch_events.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: _job_snapshot, _publish, _rejected_records, iter_rejected_record_details, publish_batch_import_outcome (+2) | __future__, event_bus, logging, producer, typing | No direct textual caller found | In-memory/contracts or indirect dependencies | No direct name reference found | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 147 |
| `api.pesaguard/pesaguard_backend_pipeline/batch_ingestion.py` | Application or supporting implementation; responsibility assessed from name and package context. | None | pathlib, pesaguard.modules.transactions.application, pesaguard.modules.transactions.application.batch_ingestion, sys | api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py, api.pesaguard/pesaguard_backend_pipeline/background_tasks.py, api.pesaguard/pesaguard_backend_pipeline/etl_pipeline.py, api.pesaguard/pesaguard_backend_pipeline/expected_ledger.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_batch_ingestion.py; +3 more | In-memory/contracts or indirect dependencies | 5 test file name/reference(s) | Compatibility/transition surface; not a permanent implementation owner. | KEEP temporary / MOVE callers / REMOVE shim. | 16 |
| `api.pesaguard/pesaguard_backend_pipeline/batch_reconciliation_assignment.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: _assignment_key, _unavailable, propose_batch_assignment, solve, visit | __future__, functools, math, typing | No direct textual caller found | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 202 |
| `api.pesaguard/pesaguard_backend_pipeline/canonical_app.py` | Application or supporting implementation; responsibility assessed from name and package context. | None | __future__, fastapi_app, os, uvicorn | No direct textual caller found | In-memory/contracts or indirect dependencies | 3 test file name/reference(s) | Compatibility/transition surface; not a permanent implementation owner. | KEEP temporary / MOVE callers / REMOVE shim. | 19 |
| `api.pesaguard/pesaguard_backend_pipeline/communications/__init__.py` | Communication domain, outbox or delivery implementation. | None | application.email_service, core.enums, core.exceptions, core.interfaces, events, providers.email, providers.resend, providers.smtp | No direct textual caller found | HTTP/provider API | 56 test file name/reference(s) | Communication-context module; verify provider/outbox ownership. | KEEP or INVESTIGATE | 60 |
| `api.pesaguard/pesaguard_backend_pipeline/communications/ai_assistant.py` | Communication domain, outbox or delivery implementation. | F: answer_cost_this_month, answer_delivery_drop, answer_otp_patterns, answer_provider_healthiest, answer_tenant_volumes (+1) | __future__, anomaly, cost, datetime, models, providers.health, sqlalchemy, sqlalchemy.orm | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Communication-context module; verify provider/outbox ownership. | KEEP or INVESTIGATE | 91 |
| `api.pesaguard/pesaguard_backend_pipeline/communications/anomaly.py` | Communication domain, outbox or delivery implementation. | F: _finding, _hour_bucket_expression, _is_sqlite, _sensitivity, _supporting_causes (+5) | __future__, datetime, models, os, sqlalchemy, sqlalchemy.orm, typing | api.pesaguard/pesaguard_backend_pipeline/tests/test_anomaly_rules.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_anomaly_scoring.py, api.pesaguard/src/pesaguard/workers/reconciliation/job.py | SQLAlchemy/PostgreSQL | 20 test file name/reference(s) | Communication-context module; verify provider/outbox ownership. | KEEP or INVESTIGATE | 201 |
| `api.pesaguard/pesaguard_backend_pipeline/communications/application/__init__.py` | Communication application service. | None | email_service | No direct textual caller found | In-memory/contracts or indirect dependencies | 56 test file name/reference(s) | Communication-context module; verify provider/outbox ownership. | KEEP or INVESTIGATE | 5 |
| `api.pesaguard/pesaguard_backend_pipeline/communications/application/email_service.py` | Communication application service. | C: EmailService<br>F: __init__, enqueue, health_snapshot, send | __future__, core.enums, core.exceptions, core.interfaces, models, notification_service, providers.email, sqlalchemy.orm | api.pesaguard/pesaguard_backend_pipeline/app_3_features.py, api.pesaguard/pesaguard_backend_pipeline/escalation_engine.py, api.pesaguard/pesaguard_backend_pipeline/public_status.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_email_resend.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_email_service_resend.py; +2 more | SQLAlchemy/PostgreSQL, HTTP/provider API | 5 test file name/reference(s) | Communication-context module; verify provider/outbox ownership. | KEEP or INVESTIGATE | 131 |
| `api.pesaguard/pesaguard_backend_pipeline/communications/application/notification_service.py` | Communication application service. | C: NotificationService<br>F: __init__, enqueue, send | __future__, core.enums, core.exceptions, core.interfaces, core.state_machine, datetime, domain, models | No direct textual caller found | SQLAlchemy/PostgreSQL | 4 test file name/reference(s) | Communication-context module; verify provider/outbox ownership. | KEEP or INVESTIGATE | 159 |
| `api.pesaguard/pesaguard_backend_pipeline/communications/campaigns.py` | Communication domain, outbox or delivery implementation. | C: CampaignStateError<br>F: _currency, _env_int, _hydrate_batch, campaign_progress, cancel_campaign (+5) | __future__, application.notification_service, core.enums, core.interfaces, cost, datetime, domain, models | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Communication-context module; verify provider/outbox ownership. | KEEP or INVESTIGATE | 253 |
| `api.pesaguard/pesaguard_backend_pipeline/communications/core/__init__.py` | Communication domain contract, interface or state implementation. | None | None | No direct textual caller found | In-memory/contracts or indirect dependencies | 56 test file name/reference(s) | Communication-context module; verify provider/outbox ownership. | KEEP or INVESTIGATE | 1 |
| `api.pesaguard/pesaguard_backend_pipeline/communications/core/enums.py` | Communication domain contract, interface or state implementation. | C: CommunicationChannel, CommunicationPriority, NotificationStatus | __future__, enum | No direct textual caller found | In-memory/contracts or indirect dependencies | 10 test file name/reference(s) | Communication-context module; verify provider/outbox ownership. | KEEP or INVESTIGATE | 41 |
| `api.pesaguard/pesaguard_backend_pipeline/communications/core/error_categories.py` | Communication domain contract, interface or state implementation. | C: ProviderErrorCategory<br>F: category_for_code, category_for_exception, classify_provider_error, failover_eligible, is_retryable | __future__, enum | No direct textual caller found | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Communication-context module; verify provider/outbox ownership. | KEEP or INVESTIGATE | 103 |
| `api.pesaguard/pesaguard_backend_pipeline/communications/core/exceptions.py` | Communication domain contract, interface or state implementation. | C: CommunicationError, PermanentCommunicationError, TransientCommunicationError<br>F: __init__ | __future__ | api.pesaguard/.venv/bin/jp.py, api.pesaguard/.venv/lib/python3.12/site-packages/alembic/util/pyfiles.py, api.pesaguard/.venv/lib/python3.12/site-packages/argon2/__init__.py, api.pesaguard/.venv/lib/python3.12/site-packages/botocore/compat.py, api.pesaguard/.venv/lib/python3.12/site-packages/botocore/vendored/requests/packages/urllib3/__init__.py; +195 more | In-memory/contracts or indirect dependencies | 40 test file name/reference(s) | Communication-context module; verify provider/outbox ownership. | KEEP or INVESTIGATE | 62 |
| `api.pesaguard/pesaguard_backend_pipeline/communications/core/interfaces.py` | Communication domain contract, interface or state implementation. | C: CommunicationProvider, NotificationRequest, ProviderMessage<br>F: send, validate_recipient | __future__, dataclasses, enums, typing | api.pesaguard/.venv/lib/python3.12/site-packages/grpc/beta/_client_adaptations.py, api.pesaguard/.venv/lib/python3.12/site-packages/grpc/beta/_server_adaptations.py, api.pesaguard/.venv/lib/python3.12/site-packages/grpc/beta/implementations.py, api.pesaguard/.venv/lib/python3.12/site-packages/grpc/beta/utilities.py, api.pesaguard/.venv/lib/python3.12/site-packages/sqlalchemy/connectors/pyodbc.py; +37 more | In-memory/contracts or indirect dependencies | 12 test file name/reference(s) | Communication-context module; verify provider/outbox ownership. | KEEP or INVESTIGATE | 40 |
| `api.pesaguard/pesaguard_backend_pipeline/communications/core/state_machine.py` | Communication domain contract, interface or state implementation. | C: InvalidNotificationTransition<br>F: can_transition, transition | __future__, enums | No direct textual caller found | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Communication-context module; verify provider/outbox ownership. | KEEP or INVESTIGATE | 79 |
| `api.pesaguard/pesaguard_backend_pipeline/communications/cost.py` | Communication domain, outbox or delivery implementation. | F: _spend_rows, _unit_costs, build_cost, campaign_cost, cost_by_channel (+5) | __future__, core.enums, datetime, json, models, os, sqlalchemy.orm, typing | api.pesaguard/.venv/lib/python3.12/site-packages/opentelemetry/sdk/_configuration/__init__.py, api.pesaguard/.venv312/lib/python3.12/site-packages/opentelemetry/sdk/_configuration/__init__.py, api.pesaguard/pesaguard_backend_pipeline/communications/ai_assistant.py, api.pesaguard/pesaguard_backend_pipeline/communications/operations_routes.py | SQLAlchemy/PostgreSQL | 2 test file name/reference(s) | Communication-context module; verify provider/outbox ownership. | KEEP or INVESTIGATE | 198 |
| `api.pesaguard/pesaguard_backend_pipeline/communications/diagnostics.py` | Communication domain, outbox or delivery implementation. | F: build_mail_config_diagnostics | , __future__, email.utils, os, providers.smtp, re, typing | api.pesaguard/pesaguard_backend_pipeline/tests/test_mail_diagnostics.py | HTTP/provider API | 5 test file name/reference(s) | Communication-context module; verify provider/outbox ownership. | KEEP or INVESTIGATE | 83 |
| `api.pesaguard/pesaguard_backend_pipeline/communications/domain.py` | Communication domain, outbox or delivery implementation. | C: OtpRateLimited<br>F: __init__, _env_int, _hash_otp, _otp_pepper, approve_template (+7) | __future__, core.enums, datetime, environment, hashlib, hmac, metrics, models | api.pesaguard/pesaguard_backend_pipeline/tests/test_otp.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_security_event_instrumentation.py | SQLAlchemy/PostgreSQL, HTTP/provider API | 21 test file name/reference(s) | Communication-context module; verify provider/outbox ownership. | KEEP or INVESTIGATE | 262 |
| `api.pesaguard/pesaguard_backend_pipeline/communications/events.py` | Communication domain, outbox or delivery implementation. | F: build_notification_event, build_status_event, discrepancy_notification_event, fraud_notification_event, publish_notification_event (+4) | __future__, datetime, logging, producer, topics, typing, uuid | api.pesaguard/.venv/lib/python3.12/site-packages/sqlalchemy/engine/__init__.py, api.pesaguard/.venv/lib/python3.12/site-packages/sqlalchemy/pool/__init__.py, api.pesaguard/.venv/lib/python3.12/site-packages/sqlalchemy/sql/naming.py, api.pesaguard/.venv/lib/python3.12/site-packages/sqlalchemy/testing/fixtures/orm.py, api.pesaguard/.venv312/lib/python3.12/site-packages/sqlalchemy/engine/__init__.py; +3 more | Kafka/Redpanda | 38 test file name/reference(s) | Communication-context module; verify provider/outbox ownership. | KEEP or INVESTIGATE | 204 |
| `api.pesaguard/pesaguard_backend_pipeline/communications/fcm_outbox.py` | Communication domain, outbox or delivery implementation. | C: FcmPushOutboxEntry<br>F: _retry_delay, enqueue_fcm_push, process_fcm_push_outbox_once | __future__, datetime, firebase_push, hashlib, logging, os, pesaguard_backend_pipeline.models, socket | api.pesaguard/pesaguard_backend_pipeline/alembic/migration_metadata.py | SQLAlchemy/PostgreSQL | 1 test file name/reference(s) | Communication-context module; verify provider/outbox ownership. | KEEP or INVESTIGATE | 155 |
| `api.pesaguard/pesaguard_backend_pipeline/communications/fcm_worker.py` | Communication delivery worker. | F: main | __future__, environment, fcm_outbox, logging, os, sqlalchemy, sqlalchemy.orm, time | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Communication-context module; verify provider/outbox ownership. | KEEP or INVESTIGATE | 45 |
| `api.pesaguard/pesaguard_backend_pipeline/communications/firebase_push.py` | Communication domain, outbox or delivery implementation. | C: FirebaseDeliveryError<br>F: _firebase_messaging, send_user_push | __future__, datetime, firebase_admin, json, logging, os, pesaguard_backend_pipeline.data_protection, pesaguard_backend_pipeline.models | No direct textual caller found | SQLAlchemy/PostgreSQL | 1 test file name/reference(s) | Communication-context module; verify provider/outbox ownership. | KEEP or INVESTIGATE | 149 |
| `api.pesaguard/pesaguard_backend_pipeline/communications/flags.py` | Communication domain, outbox or delivery implementation. | F: is_enabled, snapshot | __future__, os | No direct textual caller found | In-memory/contracts or indirect dependencies | 5 test file name/reference(s) | Communication-context module; verify provider/outbox ownership. | KEEP or INVESTIGATE | 31 |
| `api.pesaguard/pesaguard_backend_pipeline/communications/governor.py` | Communication domain, outbox or delivery implementation. | C: RateGovernor, _Bucket<br>F: __init__, _bucket_for, _env_int, acquire, default_provider_rate_per_minute (+4) | __future__, core.enums, dataclasses, os, threading, time | No direct textual caller found | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Communication-context module; verify provider/outbox ownership. | KEEP or INVESTIGATE | 112 |
| `api.pesaguard/pesaguard_backend_pipeline/communications/incidents.py` | Communication domain, outbox or delivery implementation. | C: InvalidIncidentTransition<br>F: _cooldown_minutes, _next_reference, incident_payload, queue_latency_seconds, report_incident (+3) | __future__, datetime, json, models, os, sqlalchemy.orm, typing, uuid | No direct textual caller found | SQLAlchemy/PostgreSQL | 5 test file name/reference(s) | Communication-context module; verify provider/outbox ownership. | KEEP or INVESTIGATE | 181 |
| `api.pesaguard/pesaguard_backend_pipeline/communications/mailer.py` | Communication domain, outbox or delivery implementation. | C: AccessUpdatedEmail, EmailEvent, EmailTemplateDefinition, EmailTemplateKey, MailResult (+13)<br>F: _layout, _log_delivery_failure, _plain_label, _provider_message_id, _safe_delivery_error (+42) | __future__, collections.abc, core.enums, core.exceptions, core.interfaces, dataclasses, datetime, email_branding | api.pesaguard/pesaguard_backend_pipeline/communications/diagnostics.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_email_resend.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_password_reset_links.py, api.pesaguard/scripts/diagnose_mail.py, api.pesaguard/scripts/verify_resend_live.py | HTTP/provider API | 11 test file name/reference(s) | Communication-context module; verify provider/outbox ownership. | KEEP or INVESTIGATE | 2148 |
| `api.pesaguard/pesaguard_backend_pipeline/communications/models.py` | Communication domain, outbox or delivery implementation. | C: CommunicationAttempt, CommunicationCampaign, CommunicationCampaignRecipient, CommunicationConsent, CommunicationConversation (+13)<br>F: utc_now | __future__, datetime, models, pesaguard_backend_pipeline.models, sqlalchemy, sqlalchemy.orm, sys | api.pesaguard/pesaguard_backend_pipeline/action_audit.py, api.pesaguard/pesaguard_backend_pipeline/aggregation_service.py, api.pesaguard/pesaguard_backend_pipeline/alembic/migration_metadata.py, api.pesaguard/pesaguard_backend_pipeline/alerting_service.py, api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py; +118 more | SQLAlchemy/PostgreSQL | 71 test file name/reference(s) | Oversized or cross-cutting module; split needed. | SPLIT | 470 |
| `api.pesaguard/pesaguard_backend_pipeline/communications/operations_routes.py` | Communication HTTP route or webhook. | F: _attempt_payload, _campaign_state_action, _error, _latencies, _message_summary (+28) | __future__, campaigns, core.state_machine, cost, datetime, flags, flask, incidents | No direct textual caller found | In-memory/contracts or indirect dependencies | No direct name reference found | Communication-context module; verify provider/outbox ownership. | KEEP or INVESTIGATE | 550 |
| `api.pesaguard/pesaguard_backend_pipeline/communications/outbox.py` | Communication domain, outbox or delivery implementation. | F: _assert_lease, claim_entries, complete_entry, enqueue_notification, fail_entry (+2) | __future__, core.state_machine, datetime, models, sqlalchemy, sqlalchemy.orm, uuid | No direct textual caller found | SQLAlchemy/PostgreSQL | 20 test file name/reference(s) | Communication-context module; verify provider/outbox ownership. | KEEP or INVESTIGATE | 132 |
| `api.pesaguard/pesaguard_backend_pipeline/communications/policy.py` | Communication domain, outbox or delivery implementation. | C: NotificationPolicyEngine, PolicyDecision, RiskClass<br>F: __init__, _amount, _apply_quiet_hours, _decide_fraud_blocked, _decide_fraud_confirmed (+22) | __future__, core.enums, dataclasses, datetime, domain, enum, json, models | api.pesaguard/.venv/lib/python3.12/site-packages/google/api/control_pb2.py, api.pesaguard/.venv312/lib/python3.12/site-packages/google/api/control_pb2.py | In-memory/contracts or indirect dependencies | 18 test file name/reference(s) | Communication-context module; verify provider/outbox ownership. | KEEP or INVESTIGATE | 366 |
| `api.pesaguard/pesaguard_backend_pipeline/communications/product_routes.py` | Communication HTTP route or webhook. | F: _csv_cell, _parse_datetime, _template_payload, analytics_route, approve_template_route (+11) | __future__, core.enums, csv, datetime, domain, flask, io, models | No direct textual caller found | Files/serialized data | 2 test file name/reference(s) | Communication-context module; verify provider/outbox ownership. | KEEP or INVESTIGATE | 213 |
| `api.pesaguard/pesaguard_backend_pipeline/communications/providers/__init__.py` | Communication provider adapter or provider routing implementation. | None | email, smtp | No direct textual caller found | HTTP/provider API | 56 test file name/reference(s) | Communication-context module; verify provider/outbox ownership. | KEEP or INVESTIGATE | 21 |
| `api.pesaguard/pesaguard_backend_pipeline/communications/providers/africas_talking.py` | Communication provider adapter or provider routing implementation. | C: AfricasTalkingProvider<br>F: __init__, _provider_message_id, _send, validate_recipient | __future__, base, core.enums, core.exceptions, core.interfaces, typing | No direct textual caller found | In-memory/contracts or indirect dependencies | 4 test file name/reference(s) | Communication-context module; verify provider/outbox ownership. | KEEP or INVESTIGATE | 69 |
| `api.pesaguard/pesaguard_backend_pipeline/communications/providers/base.py` | Communication provider adapter or provider routing implementation. | C: ProviderAdapter, UnsupportedChannelError<br>F: __init__, _send, send, validate_recipient | __future__, abc, collections.abc, core.enums, core.exceptions, core.interfaces | api.pesaguard/.venv/lib/python3.12/site-packages/OpenSSL/crypto.py, api.pesaguard/.venv/lib/python3.12/site-packages/PIL/ImageFont.py, api.pesaguard/.venv/lib/python3.12/site-packages/_pytest/fixtures.py, api.pesaguard/.venv/lib/python3.12/site-packages/_pytest/pathlib.py, api.pesaguard/.venv/lib/python3.12/site-packages/_pytest/python.py; +290 more | In-memory/contracts or indirect dependencies | 98 test file name/reference(s) | Communication-context module; verify provider/outbox ownership. | KEEP or INVESTIGATE | 39 |
| `api.pesaguard/pesaguard_backend_pipeline/communications/providers/email.py` | Communication provider adapter or provider routing implementation. | C: CentralizedTransactionalEmailProvider, EmailProviderAnalytics, EmailProviderConfig, EmailProviderFactory, EmailProviderHealth (+2)<br>F: __init__, _ensure, _normalize, create, get (+13) | __future__, core.enums, core.exceptions, core.interfaces, dataclasses, factory, mailer, models | api.pesaguard/.venv/lib/python3.12/site-packages/botocore/auth.py, api.pesaguard/.venv/lib/python3.12/site-packages/botocore/compat.py, api.pesaguard/.venv/lib/python3.12/site-packages/botocore/utils.py, api.pesaguard/.venv/lib/python3.12/site-packages/cachecontrol/controller.py, api.pesaguard/.venv/lib/python3.12/site-packages/cachecontrol/heuristics.py; +116 more | SQLAlchemy/PostgreSQL, HTTP/provider API | 43 test file name/reference(s) | Communication-context module; verify provider/outbox ownership. | KEEP or INVESTIGATE | 313 |
| `api.pesaguard/pesaguard_backend_pipeline/communications/providers/factory.py` | Communication provider adapter or provider routing implementation. | F: build_default_provider_for_channel, build_resend_email_provider, build_sms_provider, build_smtp_email_provider, configured_email_provider_name | __future__, core.enums, firebase_messaging, generic, os, resend, smtp, typing | api.pesaguard/.venv/lib/python3.12/site-packages/pip/_internal/resolution/resolvelib/candidates.py, api.pesaguard/.venv/lib/python3.12/site-packages/pip/_vendor/pkg_resources/__init__.py, api.pesaguard/.venv312/lib/python3.12/site-packages/pip/_internal/resolution/resolvelib/candidates.py, api.pesaguard/.venv312/lib/python3.12/site-packages/pip/_vendor/pkg_resources/__init__.py | HTTP/provider API | 37 test file name/reference(s) | Communication-context module; verify provider/outbox ownership. | KEEP or INVESTIGATE | 60 |
| `api.pesaguard/pesaguard_backend_pipeline/communications/providers/firebase_messaging.py` | Communication provider adapter or provider routing implementation. | C: FirebaseMessagingProvider<br>F: send, validate_recipient | __future__, core.enums, core.exceptions, core.interfaces, pesaguard_backend_pipeline.app_4_advanced_features, pesaguard_backend_pipeline.communications.firebase_push, uuid | No direct textual caller found | SQLAlchemy/PostgreSQL | 1 test file name/reference(s) | Communication-context module; verify provider/outbox ownership. | KEEP or INVESTIGATE | 57 |
| `api.pesaguard/pesaguard_backend_pipeline/communications/providers/generic.py` | Communication provider adapter or provider routing implementation. | C: GenericChannelProvider<br>F: __init__, _send | __future__, base, core.enums, core.exceptions, core.interfaces, typing | api.pesaguard/.venv/lib/python3.12/site-packages/opentelemetry/util/http/__init__.py, api.pesaguard/.venv/lib/python3.12/site-packages/packaging/tags.py, api.pesaguard/.venv/lib/python3.12/site-packages/pip/_vendor/packaging/tags.py, api.pesaguard/.venv/lib/python3.12/site-packages/pydantic/v1/generics.py, api.pesaguard/.venv/lib/python3.12/site-packages/sqlalchemy/util/__init__.py; +5 more | In-memory/contracts or indirect dependencies | 7 test file name/reference(s) | Communication-context module; verify provider/outbox ownership. | KEEP or INVESTIGATE | 29 |
| `api.pesaguard/pesaguard_backend_pipeline/communications/providers/health.py` | Communication provider adapter or provider routing implementation. | C: HealthLevel<br>F: _level, _window_hours, all_provider_health, provider_health_snapshot | __future__, datetime, enum, models, os, sqlalchemy, sqlalchemy.orm, typing | api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py, api.pesaguard/pesaguard_backend_pipeline/app.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_production_readiness_gates.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_readiness_hardening.py | SQLAlchemy/PostgreSQL | 17 test file name/reference(s) | Communication-context module; verify provider/outbox ownership. | KEEP or INVESTIGATE | 145 |
| `api.pesaguard/pesaguard_backend_pipeline/communications/providers/resend.py` | Communication provider adapter or provider routing implementation. | C: ResendEmailProvider<br>F: __init__, _mask_recipient, _render_html, _safe_error_message, _send (+1) | __future__, base, core.enums, core.exceptions, core.interfaces, email.utils, email_branding, html | api.pesaguard/pesaguard_backend_pipeline/tests/test_email_service_resend.py | HTTP/provider API | 19 test file name/reference(s) | Communication-context module; verify provider/outbox ownership. | KEEP or INVESTIGATE | 317 |
| `api.pesaguard/pesaguard_backend_pipeline/communications/providers/router.py` | Communication provider adapter or provider routing implementation. | C: CircuitBreaker, CircuitState, ProviderHealth, ProviderRouter<br>F: __init__, allow, average_latency_ms, breaker, record_failure (+3) | __future__, core.enums, core.error_categories, core.exceptions, core.interfaces, dataclasses, datetime, enum | api.pesaguard/.venv/lib/python3.12/site-packages/sentry_sdk/integrations/pyramid.py, api.pesaguard/.venv312/lib/python3.12/site-packages/sentry_sdk/integrations/pyramid.py, api.pesaguard/src/pesaguard/main.py | In-memory/contracts or indirect dependencies | 3 test file name/reference(s) | Communication-context module; verify provider/outbox ownership. | KEEP or INVESTIGATE | 175 |
| `api.pesaguard/pesaguard_backend_pipeline/communications/providers/smtp.py` | Communication provider adapter or provider routing implementation. | C: SMTPEmailProvider<br>F: _authenticated_smtp, _environment_flag, _log_smtp_error, _safe_smtp_message, _send (+5) | __future__, base, collections.abc, contextlib, core.enums, core.exceptions, core.interfaces, email.message | api.pesaguard/pesaguard_backend_pipeline/email_service.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_email_smtp.py, api.pesaguard/scripts/verify_resend_live.py | HTTP/provider API | 12 test file name/reference(s) | Communication-context module; verify provider/outbox ownership. | KEEP or INVESTIGATE | 298 |
| `api.pesaguard/pesaguard_backend_pipeline/communications/routes.py` | Communication HTTP route or webhook. | F: create_webhook_blueprint, send_email, send_sms | __future__, application.email_service, application.notification_service, auth_rbac, core.enums, core.interfaces, flask, mailer | api.pesaguard/pesaguard_backend_pipeline/tenant_org_routes.py, api.pesaguard/pesaguard_backend_pipeline/transaction_routes.py | HTTP/provider API | 23 test file name/reference(s) | Communication-context module; verify provider/outbox ownership. | KEEP or INVESTIGATE | 119 |
| `api.pesaguard/pesaguard_backend_pipeline/communications/webhooks.py` | Communication HTTP route or webhook. | F: _apply_delivery_payload, _first_string, _map_delivery_status, _max_age_seconds, _parse_payload (+11) | __future__, core.enums, core.state_machine, datetime, events, hashlib, hmac, json | No direct textual caller found | SQLAlchemy/PostgreSQL, HTTP/provider API | 10 test file name/reference(s) | Communication-context module; verify provider/outbox ownership. | KEEP or INVESTIGATE | 481 |
| `api.pesaguard/pesaguard_backend_pipeline/communications/worker.py` | Communication delivery worker. | None | pathlib, pesaguard.workers.notifications, sys | api.pesaguard/.venv/lib/python3.12/site-packages/greenlet/tests/test_interpreter_shutdown.py, api.pesaguard/.venv/lib/python3.12/site-packages/opentelemetry/sdk/_shared_internal/__init__.py, api.pesaguard/.venv/lib/python3.12/site-packages/pip/_vendor/urllib3/contrib/emscripten/fetch.py, api.pesaguard/.venv/lib/python3.12/site-packages/rq/worker.py, api.pesaguard/.venv/lib/python3.12/site-packages/rq/worker_pool.py; +8 more | In-memory/contracts or indirect dependencies | 36 test file name/reference(s) | Communication-context module; verify provider/outbox ownership. | KEEP or INVESTIGATE | 15 |
| `api.pesaguard/pesaguard_backend_pipeline/connectors/__init__.py` | Connector registry, interface or provider/source implementation. | None | connectors.registry | No direct textual caller found | In-memory/contracts or indirect dependencies | 56 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 5 |
| `api.pesaguard/pesaguard_backend_pipeline/connectors/airtel/__init__.py` | Connector registry, interface or provider/source implementation. | C: AirtelConnector<br>F: __init__ | connectors.base, ingestion | No direct textual caller found | In-memory/contracts or indirect dependencies | 56 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 12 |
| `api.pesaguard/pesaguard_backend_pipeline/connectors/banks/__init__.py` | Connector registry, interface or provider/source implementation. | C: BankConnector<br>F: __init__ | connectors.base, ingestion | No direct textual caller found | In-memory/contracts or indirect dependencies | 56 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 12 |
| `api.pesaguard/pesaguard_backend_pipeline/connectors/base.py` | Connector registry, interface or provider/source implementation. | C: AdapterConnector, Connector<br>F: __init__, authenticate, emit, fetch, ingest (+2) | __future__, abc, ingestion, typing | api.pesaguard/.venv/lib/python3.12/site-packages/OpenSSL/crypto.py, api.pesaguard/.venv/lib/python3.12/site-packages/PIL/ImageFont.py, api.pesaguard/.venv/lib/python3.12/site-packages/_pytest/fixtures.py, api.pesaguard/.venv/lib/python3.12/site-packages/_pytest/pathlib.py, api.pesaguard/.venv/lib/python3.12/site-packages/_pytest/python.py; +290 more | In-memory/contracts or indirect dependencies | 98 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 71 |
| `api.pesaguard/pesaguard_backend_pipeline/connectors/files/__init__.py` | Connector registry, interface or provider/source implementation. | C: FileConnector<br>F: __init__ | connectors.base, ingestion | No direct textual caller found | Files/serialized data | 56 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 12 |
| `api.pesaguard/pesaguard_backend_pipeline/connectors/mpesa/__init__.py` | Connector registry, interface or provider/source implementation. | C: MpesaConnector, SafaricomConnector<br>F: __init__ | connectors.base, ingestion | No direct textual caller found | In-memory/contracts or indirect dependencies | 56 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 17 |
| `api.pesaguard/pesaguard_backend_pipeline/connectors/pos/__init__.py` | Connector registry, interface or provider/source implementation. | C: PosConnector<br>F: __init__ | connectors.base, ingestion | No direct textual caller found | In-memory/contracts or indirect dependencies | 56 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 12 |
| `api.pesaguard/pesaguard_backend_pipeline/connectors/registry.py` | Connector registry, interface or provider/source implementation. | F: connector_factories, get_connector | __future__, connectors.airtel, connectors.banks, connectors.files, connectors.mpesa, connectors.pos, typing | api.pesaguard/.venv/lib/python3.12/site-packages/rq/executions.py, api.pesaguard/.venv/lib/python3.12/site-packages/rq/registry.py, api.pesaguard/.venv/lib/python3.12/site-packages/sqlalchemy/engine/url.py, api.pesaguard/.venv/lib/python3.12/site-packages/sqlalchemy/event/attr.py, api.pesaguard/.venv/lib/python3.12/site-packages/sqlalchemy/orm/__init__.py; +19 more | Files/serialized data | 29 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 29 |
| `api.pesaguard/pesaguard_backend_pipeline/contract_diff.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: ContractChange, DiffReport, GitError<br>F: _diff_registry, _git, _names_at_base, _show_at_base, breaking (+8) | __future__, argparse, dataclasses, json, pathlib, schema_compatibility, subprocess, typing | api.pesaguard/pesaguard_backend_pipeline/tests/test_contract_diff.py | Kafka/Redpanda | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 294 |
| `api.pesaguard/pesaguard_backend_pipeline/contract_lint.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: LintFinding, LintReport<br>F: _check_contract_shape, _check_refs, _check_registry, _iter_refs, _lint_document (+7) | __future__, argparse, dataclasses, json, jsonschema, jsonschema.exceptions, pathlib, typing | api.pesaguard/pesaguard_backend_pipeline/tests/test_contract_lint.py | Kafka/Redpanda, Redis | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 344 |
| `api.pesaguard/pesaguard_backend_pipeline/contract_versioning.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: ContractPolicy, UnsupportedContractVersion<br>F: normalize_version, validate_contract_version | __future__, dataclasses, re | api.pesaguard/pesaguard_backend_pipeline/event_bus.py, api.pesaguard/pesaguard_backend_pipeline/source_contracts.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_contract_versioning.py | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 54 |
| `api.pesaguard/pesaguard_backend_pipeline/core_data_engineering.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: CanonicalRecord, CatalogEntry, CoreDataEngineering, DataRepository, InMemoryDataRepository (+2)<br>F: __init__, __post_init__, _amount, _stable_id, _text (+18) | __future__, collections, data_lineage, dataclasses, datetime, decimal, hashlib, json | api.pesaguard/pesaguard_backend_pipeline/tests/test_core_data_engineering.py | Kafka/Redpanda | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 285 |
| `api.pesaguard/pesaguard_backend_pipeline/daraja_tenant_routing.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: AmbiguousDarajaShortcode, DarajaTenantResolutionError, UnknownDarajaShortcode<br>F: _configured_shortcodes, _is_mpesa_provider, resolve_daraja_integration, resolve_daraja_tenant | __future__, models, re, sqlalchemy.orm | api.pesaguard/pesaguard_backend_pipeline/app.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_daraja_tenant_routing.py | SQLAlchemy/PostgreSQL | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 132 |
| `api.pesaguard/pesaguard_backend_pipeline/dashboard/api/models/action_audit.py` | Dashboard ORM or role model. | F: build_audit_entry | __future__, pesaguard_backend_pipeline.action_audit, typing | api.pesaguard/pesaguard_backend_pipeline/alembic/migration_metadata.py, api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py, api.pesaguard/pesaguard_backend_pipeline/app_3_features.py, api.pesaguard/pesaguard_backend_pipeline/audit_events.py, api.pesaguard/pesaguard_backend_pipeline/deletion_workflow.py; +36 more | Kafka/Redpanda | 30 test file name/reference(s) | Oversized or cross-cutting module; split needed. | SPLIT | 44 |
| `api.pesaguard/pesaguard_backend_pipeline/dashboard/api/models/roles.py` | Dashboard ORM or role model. | C: RoleDefinition<br>F: __post_init__, _validate_role_definitions, enforce_permission, has_permission, is_valid_role | __future__, dataclasses, types, typing | api.pesaguard/.venv/lib/python3.12/site-packages/sqlalchemy/dialects/_typing.py, api.pesaguard/.venv/lib/python3.12/site-packages/sqlalchemy/dialects/mssql/base.py, api.pesaguard/.venv/lib/python3.12/site-packages/sqlalchemy/dialects/mysql/base.py, api.pesaguard/.venv/lib/python3.12/site-packages/sqlalchemy/dialects/mysql/expression.py, api.pesaguard/.venv/lib/python3.12/site-packages/sqlalchemy/dialects/postgresql/base.py; +79 more | In-memory/contracts or indirect dependencies | 24 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 132 |
| `api.pesaguard/pesaguard_backend_pipeline/dashboard/api/models/test_roles.py` | Dashboard ORM or role model. | F: test_enforce_permission_includes_tenant_context, test_permissions_are_immutable, test_role_lookup_normalizes_names_and_denies_unknown_roles | dashboard.api.models.roles, pytest | No direct textual caller found | In-memory/contracts or indirect dependencies | No direct name reference found | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 31 |
| `api.pesaguard/pesaguard_backend_pipeline/dashboard/api/routes/export.py` | Dashboard HTTP route. | F: _parse_iso_datetime, _sanitize_csv_cell, export_csv, generate_csv_stream | __future__, csv, datetime, flask, io, logging, pesaguard_backend_pipeline.app_2, pesaguard_backend_pipeline.models | api.pesaguard/.venv/lib/python3.12/site-packages/jinja2/compiler.py, api.pesaguard/.venv/lib/python3.12/site-packages/opentelemetry/sdk/metrics/__init__.py, api.pesaguard/.venv312/lib/python3.12/site-packages/jinja2/compiler.py, api.pesaguard/.venv312/lib/python3.12/site-packages/opentelemetry/sdk/metrics/__init__.py, api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py; +1 more | SQLAlchemy/PostgreSQL, Files/serialized data | 11 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 155 |
| `api.pesaguard/pesaguard_backend_pipeline/data_catalog.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: CatalogError, DataCatalog, DatasetAsset<br>F: __init__, dataset, from_dict, from_file, list (+2) | __future__, dataclasses, json, pathlib, typing | api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py, api.pesaguard/pesaguard_backend_pipeline/data_dictionary.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_data_catalog.py | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 95 |
| `api.pesaguard/pesaguard_backend_pipeline/data_dictionary.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: DataDictionary, DictionaryError, FieldDefinition<br>F: __init__, dataset, field, from_dict, from_file (+2) | __future__, data_catalog, dataclasses, json, pathlib, typing | api.pesaguard/pesaguard_backend_pipeline/tests/test_data_dictionary.py | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 97 |
| `api.pesaguard/pesaguard_backend_pipeline/data_lineage.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: DataLineage, LineageEntry<br>F: __post_init__, _freeze, _iso_now, _lineage_seed, _thaw (+8) | __future__, copy, dataclasses, datetime, hashlib, json, types, typing | api.pesaguard/pesaguard_backend_pipeline/core_data_engineering.py, api.pesaguard/pesaguard_backend_pipeline/data_profiling.py, api.pesaguard/pesaguard_backend_pipeline/data_quality.py, api.pesaguard/pesaguard_backend_pipeline/provenance.py, api.pesaguard/pesaguard_backend_pipeline/schema_evolution.py; +1 more | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 176 |
| `api.pesaguard/pesaguard_backend_pipeline/data_profiling.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: _sample_len, profile_payload, profile_record | __future__, data_lineage, typing | api.pesaguard/pesaguard_backend_pipeline/provenance.py | In-memory/contracts or indirect dependencies | No direct name reference found | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 48 |
| `api.pesaguard/pesaguard_backend_pipeline/data_protection.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: _active_fernet, _configured_secrets, _fernet, decrypt_value, encrypt_value (+5) | __future__, base64, cryptography.fernet, environment, hashlib, hmac, json, os | api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261003_mfa_factor_architecture.py, api.pesaguard/pesaguard_backend_pipeline/api_core_jobs.py, api.pesaguard/pesaguard_backend_pipeline/background_tasks.py, api.pesaguard/pesaguard_backend_pipeline/event_store.py, api.pesaguard/pesaguard_backend_pipeline/producer.py; +5 more | In-memory/contracts or indirect dependencies | 5 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 114 |
| `api.pesaguard/pesaguard_backend_pipeline/data_quality.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: DataQualityFailure, DataQualityResult, DataQualityRule, DataQualityStatus<br>F: _failure_dict, _json_hash, _normalize_payload, _now_iso, _profile_payload (+15) | __future__, data_lineage, dataclasses, datetime, dq_rules, hashlib, json, typing | api.pesaguard/pesaguard_backend_pipeline/dq_rules.py, api.pesaguard/pesaguard_backend_pipeline/provenance.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_data_quality_layer.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_phase5_observability.py | In-memory/contracts or indirect dependencies | 7 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 287 |
| `api.pesaguard/pesaguard_backend_pipeline/deletion_workflow.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: DeletionWorkflow, DeletionWorkflowError<br>F: __init__, dependency_report, execute, request | __future__, action_audit, datetime, hashlib, json, models, retention_policy, typing | api.pesaguard/pesaguard_backend_pipeline/tests/test_deletion_workflow.py, api.pesaguard/pesaguard_backend_pipeline/workflow_api.py | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 146 |
| `api.pesaguard/pesaguard_backend_pipeline/discrepancy_dao.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: DiscrepancyDAO<br>F: _append_timeline, _serialize_details, get_by_id, save_discrepancy | __future__, datetime, json, logging, metrics, models, sqlalchemy.orm, typing | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 144 |
| `api.pesaguard/pesaguard_backend_pipeline/dq_rules.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: _parse_timestamp, _pick_string, _rule_amount_positive, _rule_currency_valid, _rule_provider_valid (+5) | __future__, data_quality, datetime, decimal, typing | api.pesaguard/pesaguard_backend_pipeline/data_quality.py, api.pesaguard/pesaguard_backend_pipeline/provenance.py | In-memory/contracts or indirect dependencies | No direct name reference found | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 143 |
| `api.pesaguard/pesaguard_backend_pipeline/email_branding.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: ensure_branded_email_html, escape_email_value, render_branded_email | __future__, html, re, urllib.parse | api.pesaguard/pesaguard_backend_pipeline/communications/mailer.py, api.pesaguard/pesaguard_backend_pipeline/communications/providers/resend.py, api.pesaguard/pesaguard_backend_pipeline/communications/providers/smtp.py, api.pesaguard/pesaguard_backend_pipeline/email_service.py, api.pesaguard/pesaguard_backend_pipeline/notifier.py; +1 more | In-memory/contracts or indirect dependencies | No direct name reference found | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 117 |
| `api.pesaguard/pesaguard_backend_pipeline/email_service.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: EmailService<br>F: __init__, _branded_email, _build_escalation_html, _build_escalation_text, _build_reconciliation_html (+12) | __future__, communications.mailer, communications.providers.smtp, concurrent.futures, datetime, email_branding, environment, hashlib | api.pesaguard/pesaguard_backend_pipeline/app_3_features.py, api.pesaguard/pesaguard_backend_pipeline/escalation_engine.py, api.pesaguard/pesaguard_backend_pipeline/public_status.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_email_resend.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_email_service_resend.py; +2 more | SQLAlchemy/PostgreSQL, HTTP/provider API | 5 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 505 |
| `api.pesaguard/pesaguard_backend_pipeline/enrichment_service.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: EnrichmentContext, EnrichmentService, HistoricalStatistics<br>F: __init__, enrich, to_payload | __future__, dataclasses, ingestion, typing | api.pesaguard/pesaguard_backend_pipeline/realtime_pipeline.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_enrichment_service.py | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 87 |
| `api.pesaguard/pesaguard_backend_pipeline/environment.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: _compat_load_backend_env | os, pathlib, pesaguard.core.config, sys | api.pesaguard/.venv/lib/python3.12/site-packages/attr/converters.py, api.pesaguard/.venv/lib/python3.12/site-packages/botocore/configprovider.py, api.pesaguard/.venv/lib/python3.12/site-packages/botocore/session.py, api.pesaguard/.venv/lib/python3.12/site-packages/botocore/tokens.py, api.pesaguard/.venv/lib/python3.12/site-packages/click/core.py; +73 more | In-memory/contracts or indirect dependencies | 40 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 54 |
| `api.pesaguard/pesaguard_backend_pipeline/escalation_engine.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: EscalationEngine<br>F: __init__, _escalate_to_operator, _evaluate_condition, _execute_escalation, _get_field_value (+16) | __future__, datetime, email_service, hashlib, hmac, json, logging, models | api.pesaguard/pesaguard_backend_pipeline/app_3_features.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_escalation_actions.py | SQLAlchemy/PostgreSQL, HTTP/provider API | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 487 |
| `api.pesaguard/pesaguard_backend_pipeline/etl_pipeline.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: ELTPipeline, ETLPipeline, RawDataset, RawDatasetLoader<br>F: __init__, load, read, run, transform_loaded | __future__, batch_ingestion, dataclasses, hashlib, ingestion, typing | api.pesaguard/pesaguard_backend_pipeline/tests/test_etl_pipeline.py | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 68 |
| `api.pesaguard/pesaguard_backend_pipeline/event_bus.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: BackpressureGate, ConsumerLagRegistry, DeadLetterEvent, DeliveryResult, EventContractError (+4)<br>F: __init__, __post_init__, _load_durable_state, _partition_lag_key, _persist_dead_letter (+22) | __future__, contract_versioning, dataclasses, datetime, hashlib, json, kafka, kafka.admin | api.pesaguard/pesaguard_backend_pipeline/audit_events.py, api.pesaguard/pesaguard_backend_pipeline/batch_events.py, api.pesaguard/pesaguard_backend_pipeline/event_consumer.py, api.pesaguard/pesaguard_backend_pipeline/event_store.py, api.pesaguard/pesaguard_backend_pipeline/lifecycle_events.py; +15 more | Kafka/Redpanda, Redis | 9 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 617 |
| `api.pesaguard/pesaguard_backend_pipeline/event_consumer.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: ConsumerGroup, EventConsumer<br>F: __init__, consume, default_consumer_groups, lag_snapshot, register (+2) | __future__, collections, dataclasses, event_bus, metrics, typing | api.pesaguard/pesaguard_backend_pipeline/tests/test_backward_compatibility.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_contract_testing.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_phase4_event_bus.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_phase5_observability.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_phase6_e2e_traceability.py; +1 more | Kafka/Redpanda | 6 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 146 |
| `api.pesaguard/pesaguard_backend_pipeline/event_store.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: EventStore, ProcessResult<br>F: __init__, _classify_existing_replay, _currency, _ensure_ready, _money (+19) | __future__, algorithmic_intelligence, data_protection, datetime, decimal, enum, environment, event_bus | api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py, api.pesaguard/pesaguard_backend_pipeline/app.py, api.pesaguard/pesaguard_backend_pipeline/background_tasks.py, api.pesaguard/pesaguard_backend_pipeline/lifecycle_events.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_batch_ingestion.py; +20 more | SQLAlchemy/PostgreSQL, Kafka/Redpanda, Files/serialized data | 20 test file name/reference(s) | Oversized or cross-cutting module; split needed. | SPLIT | 1140 |
| `api.pesaguard/pesaguard_backend_pipeline/expected_ledger.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: ExpectedLedgerConnector, ExpectedLedgerImportService, ExpectedLedgerRowError, IdempotencyConflictError<br>F: __init__, _delete_unclaimed, _existing_job, _idempotency_digest, _iter_csv_rows (+8) | __future__, action_audit, base_connector, batch_ingestion, collections.abc, csv, datetime, decimal | api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py, api.pesaguard/pesaguard_backend_pipeline/base_connector.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_expected_ledger.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_postgres_concurrency.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_transaction_routes.py; +1 more | SQLAlchemy/PostgreSQL, Files/serialized data | 6 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 569 |
| `api.pesaguard/pesaguard_backend_pipeline/export_routes.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: _get_db_session, customer_audit, customer_deadletters, customer_reports, customer_transaction_detail (+3) | __future__, action_audit, app_2, auth_rbac, csv, datetime, flask, io | api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_csv_exports.py | SQLAlchemy/PostgreSQL, Files/serialized data | 2 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 291 |
| `api.pesaguard/pesaguard_backend_pipeline/fastapi_app.py` | Application or supporting implementation; responsibility assessed from name and package context. | None | pesaguard.main | No direct textual caller found | In-memory/contracts or indirect dependencies | 5 test file name/reference(s) | Compatibility/transition surface; not a permanent implementation owner. | KEEP temporary / MOVE callers / REMOVE shim. | 5 |
| `api.pesaguard/pesaguard_backend_pipeline/fraud_events.py` | Application or supporting implementation; responsibility assessed from name and package context. | None | pathlib, pesaguard.modules.investigations, sys | No direct textual caller found | In-memory/contracts or indirect dependencies | No direct name reference found | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 12 |
| `api.pesaguard/pesaguard_backend_pipeline/fraud_risk_engine.py` | Application or supporting implementation; responsibility assessed from name and package context. | None | pathlib, pesaguard.modules.risk, sys | api.pesaguard/performance/benchmarks/fraud.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_algorithmic_intelligence.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_fraud_risk_engine.py, api.pesaguard/src/pesaguard/modules/investigations/fraud_events.py, api.pesaguard/src/pesaguard/modules/transactions/presentation/routes.py; +1 more | In-memory/contracts or indirect dependencies | 2 test file name/reference(s) | Compatibility/transition surface; not a permanent implementation owner. | KEEP temporary / MOVE callers / REMOVE shim. | 12 |
| `api.pesaguard/pesaguard_backend_pipeline/health.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: _get_or_create_engine, _get_or_create_redis_client, build_health_payload, check_daraja_connectivity, check_database_connection (+3) | __future__, concurrent.futures, environment, kafka, logging, metrics, os, pesaguard.infrastructure.database | api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py, api.pesaguard/pesaguard_backend_pipeline/app.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_production_readiness_gates.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_readiness_hardening.py | SQLAlchemy/PostgreSQL, Kafka/Redpanda, Redis, HTTP/provider API | 17 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 250 |
| `api.pesaguard/pesaguard_backend_pipeline/idempotency.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: _normalize_amount, _normalize_msisdn, _normalize_time, derive_idempotency_key | __future__, datetime, hashlib, typing | api.pesaguard/pesaguard_backend_pipeline/app.py, api.pesaguard/pesaguard_backend_pipeline/event_store.py, api.pesaguard/src/pesaguard/modules/transactions/application/ingestion.py | In-memory/contracts or indirect dependencies | 36 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 48 |
| `api.pesaguard/pesaguard_backend_pipeline/infra/configure.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: main, server_name | __future__, argparse, dotenv, os, pathlib, re, subprocess, sys | api.pesaguard/.venv/lib/python3.12/site-packages/sqlalchemy/dialects/mysql/provision.py, api.pesaguard/.venv/lib/python3.12/site-packages/sqlalchemy/dialects/oracle/provision.py, api.pesaguard/.venv/lib/python3.12/site-packages/sqlalchemy/orm/__init__.py, api.pesaguard/.venv312/lib/python3.12/site-packages/sqlalchemy/dialects/mysql/provision.py, api.pesaguard/.venv312/lib/python3.12/site-packages/sqlalchemy/dialects/oracle/provision.py; +16 more | In-memory/contracts or indirect dependencies | 42 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP; migrate under infrastructure contracts | 67 |
| `api.pesaguard/pesaguard_backend_pipeline/infra/tests/test_configuration.py` | Regression, contract, integration or release test. | F: deployment, invoke, test_alternate_file_supplies_interpolation_and_service_env, test_host_nginx_preserves_runtime_variables, test_invalid_hostname_rejected (+3) | json, os, pathlib, pytest, shutil, subprocess, sys | No direct textual caller found | Kafka/Redpanda, Redis | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 120 |
| `api.pesaguard/pesaguard_backend_pipeline/ingestion.py` | Application or supporting implementation; responsibility assessed from name and package context. | None | pathlib, pesaguard.modules.transactions.application, sys | api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py, api.pesaguard/pesaguard_backend_pipeline/app.py, api.pesaguard/pesaguard_backend_pipeline/connectors/airtel/__init__.py, api.pesaguard/pesaguard_backend_pipeline/connectors/banks/__init__.py, api.pesaguard/pesaguard_backend_pipeline/connectors/base.py; +13 more | In-memory/contracts or indirect dependencies | 23 test file name/reference(s) | Compatibility/transition surface; not a permanent implementation owner. | KEEP temporary / MOVE callers / REMOVE shim. | 12 |
| `api.pesaguard/pesaguard_backend_pipeline/init_db.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: main | __future__, alembic, alembic.config, environment, logging, os, pathlib, sys | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 46 |
| `api.pesaguard/pesaguard_backend_pipeline/internal_service_auth.py` | Identity-preserving compatibility adapter for `src/pesaguard/modules/identity/service_auth.py` | Dashboard bridge routes now import the identity module directly | 39 focused developer-key/service-auth tests; legacy module identity regression test | Redis, Flask, JWKS endpoint | Route contract and full-suite verification | Migration complete for implementation ownership; Google OAuth remains separate legacy composition | ADAPTER | 13 |
| `api.pesaguard/pesaguard_backend_pipeline/lifecycle.py` | Application or supporting implementation; responsibility assessed from name and package context. | None | pathlib, pesaguard.modules.exceptions, sys | api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py, api.pesaguard/pesaguard_backend_pipeline/batch_events.py, api.pesaguard/pesaguard_backend_pipeline/event_store.py, api.pesaguard/pesaguard_backend_pipeline/lifecycle_events.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_lifecycle_integrity.py; +3 more | In-memory/contracts or indirect dependencies | 21 test file name/reference(s) | Compatibility/transition surface; not a permanent implementation owner. | KEEP temporary / MOVE callers / REMOVE shim. | 12 |
| `api.pesaguard/pesaguard_backend_pipeline/lifecycle_events.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: LifecyclePublication<br>F: drain_lifecycle_events, pending_lifecycle_event, transition_and_stage_lifecycle_event | __future__, dataclasses, event_bus, event_store, lifecycle, os, producer, typing | No direct textual caller found | Kafka/Redpanda | No direct name reference found | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 124 |
| `api.pesaguard/pesaguard_backend_pipeline/lineage.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: record_lineage, trace_transaction | __future__, datetime, models, typing, uuid | api.pesaguard/pesaguard_backend_pipeline/event_store.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_lineage.py | In-memory/contracts or indirect dependencies | 9 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 59 |
| `api.pesaguard/pesaguard_backend_pipeline/localization_utils.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: _resolve_path, format_ke_currency, format_ke_datetime, normalise_locale, resolve_translation | __future__, datetime, decimal, typing, zoneinfo | api.pesaguard/pesaguard_backend_pipeline/alert_template_loader.py, api.pesaguard/pesaguard_backend_pipeline/email_service.py, api.pesaguard/pesaguard_backend_pipeline/notifier.py, api.pesaguard/pesaguard_backend_pipeline/operations/scheduled_reports.py, api.pesaguard/pesaguard_backend_pipeline/operations/seed_staging_data.py; +1 more | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 114 |
| `api.pesaguard/pesaguard_backend_pipeline/logging_utils.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: JsonFormatter<br>F: bind_observability_context, clear_observability_context, configure_logging, correlation_context, format (+4) | __future__, contextlib, contextvars, datetime, json, logging, os, sys | api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py, api.pesaguard/pesaguard_backend_pipeline/app.py, api.pesaguard/pesaguard_backend_pipeline/app_3_features.py, api.pesaguard/pesaguard_backend_pipeline/app_4_advanced_features.py, api.pesaguard/pesaguard_backend_pipeline/event_bus.py; +12 more | In-memory/contracts or indirect dependencies | 5 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 153 |
| `api.pesaguard/pesaguard_backend_pipeline/metrics.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: _after_application_query, _alert_counter, _before_application_query, _counter, _ensure_engine_listeners (+20) | __future__, environment, event_bus, importlib, json, logging, logging_utils, models | api.pesaguard/.venv/lib/python3.12/site-packages/google/cloud/storage/_opentelemetry_metrics.py, api.pesaguard/.venv/lib/python3.12/site-packages/opentelemetry/exporter/otlp/proto/common/_internal/metrics_encoder/__init__.py, api.pesaguard/.venv/lib/python3.12/site-packages/opentelemetry/exporter/otlp/proto/grpc/metric_exporter/__init__.py, api.pesaguard/.venv/lib/python3.12/site-packages/opentelemetry/exporter/otlp/proto/http/metric_exporter/__init__.py, api.pesaguard/.venv/lib/python3.12/site-packages/opentelemetry/metrics/_internal/instrument.py; +48 more | SQLAlchemy/PostgreSQL, Kafka/Redpanda, Redis, HTTP/provider API | 21 test file name/reference(s) | Oversized or cross-cutting module; split needed. | SPLIT | 1098 |
| `api.pesaguard/pesaguard_backend_pipeline/models.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: ApiClientIdentity, ApiKeyLifecycleIdempotencyRecord, ApiKeyRecord, AssistedOnboardingCase, AssistedOnboardingContactActivity (+116)<br>F: _reject_discrepancy_event_delete, _reject_discrepancy_event_update, _transaction_id_default, _transaction_key_default | __future__, datetime, sqlalchemy, sqlalchemy.orm, typing, uuid | api.pesaguard/pesaguard_backend_pipeline/action_audit.py, api.pesaguard/pesaguard_backend_pipeline/aggregation_service.py, api.pesaguard/pesaguard_backend_pipeline/alembic/migration_metadata.py, api.pesaguard/pesaguard_backend_pipeline/alerting_service.py, api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py; +119 more | SQLAlchemy/PostgreSQL, HTTP/provider API | 71 test file name/reference(s) | Oversized or cross-cutting module; split needed. | SPLIT | 3844 |
| `api.pesaguard/pesaguard_backend_pipeline/mpesa_configuration.py` | Application or supporting implementation; responsibility assessed from name and package context. | None | pesaguard.integrations.mpesa.configuration | api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py, api.pesaguard/pesaguard_backend_pipeline/api_core_jobs.py, api.pesaguard/pesaguard_backend_pipeline/app.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_base_schema_migrations.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_mpesa_configuration.py; +2 more | In-memory/contracts or indirect dependencies | 6 test file name/reference(s) | Compatibility/transition surface; not a permanent implementation owner. | KEEP temporary / MOVE callers / REMOVE shim. | 8 |
| `api.pesaguard/pesaguard_backend_pipeline/mpesa_integration_service.py` | Application or supporting implementation; responsibility assessed from name and package context. | None | pesaguard.integrations.mpesa.integrations | api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py, api.pesaguard/pesaguard_backend_pipeline/api_core_jobs.py, api.pesaguard/pesaguard_backend_pipeline/app.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_mpesa_configuration.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_mpesa_operations.py; +1 more | In-memory/contracts or indirect dependencies | 3 test file name/reference(s) | Compatibility/transition surface; not a permanent implementation owner. | KEEP temporary / MOVE callers / REMOVE shim. | 13 |
| `api.pesaguard/pesaguard_backend_pipeline/mpesa_operation_service.py` | Application or supporting implementation; responsibility assessed from name and package context. | None | pesaguard.modules.transactions.application.mpesa_operations | api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py, api.pesaguard/pesaguard_backend_pipeline/app.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_mpesa_operations.py | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Compatibility/transition surface; not a permanent implementation owner. | KEEP temporary / MOVE callers / REMOVE shim. | 7 |
| `api.pesaguard/pesaguard_backend_pipeline/mpesa_operation_webhooks.py` | Application or supporting implementation; responsibility assessed from name and package context. | None | pesaguard.modules.transactions.mpesa_webhooks | api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py, api.pesaguard/pesaguard_backend_pipeline/app.py | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 7 |
| `api.pesaguard/pesaguard_backend_pipeline/mpesa_stk_service.py` | Application or supporting implementation; responsibility assessed from name and package context. | None | pesaguard.integrations.mpesa.stk | api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py, api.pesaguard/pesaguard_backend_pipeline/app.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_mpesa_stk.py | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Compatibility/transition surface; not a permanent implementation owner. | KEEP temporary / MOVE callers / REMOVE shim. | 5 |
| `api.pesaguard/pesaguard_backend_pipeline/normalization.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: NormalizationError<br>F: normalize_amount, normalize_currency, normalize_identifier, normalize_location, normalize_phone (+4) | __future__, datetime, decimal, re, typing, zoneinfo | api.pesaguard/pesaguard_backend_pipeline/api_validation.py, api.pesaguard/pesaguard_backend_pipeline/event_store.py, api.pesaguard/pesaguard_backend_pipeline/expected_ledger.py, api.pesaguard/pesaguard_backend_pipeline/reversal_lifecycle_integration.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_normalization.py; +3 more | In-memory/contracts or indirect dependencies | 6 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 134 |
| `api.pesaguard/pesaguard_backend_pipeline/notifier.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: _format_alert_html, _format_alert_text, _format_slack_alert_text, _format_sms_alert_text, _template_context (+3) | __future__, alert_template_loader, communications.mailer, email_branding, hashlib, json, localization_utils, logging | api.pesaguard/pesaguard_backend_pipeline/alerting_service.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_email_templates.py | HTTP/provider API | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 273 |
| `api.pesaguard/pesaguard_backend_pipeline/observability.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: _instrument_application, _kafka_instrumentation_supported, _load_dotenv_file, _normalized_environment, _release_name (+19) | __future__, contextlib, environment, importlib, logging, logging_utils, opentelemetry.instrumentation.sqlalchemy, opentelemetry.propagate | api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py, api.pesaguard/pesaguard_backend_pipeline/app.py, api.pesaguard/pesaguard_backend_pipeline/background_tasks.py, api.pesaguard/pesaguard_backend_pipeline/event_bus.py, api.pesaguard/pesaguard_backend_pipeline/event_store.py; +8 more | SQLAlchemy/PostgreSQL, Kafka/Redpanda, Redis | 6 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 614 |
| `api.pesaguard/pesaguard_backend_pipeline/on_call_service.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: OnCallService<br>F: __init__, _ensure_utc, _parse_iso_datetime, _rotation_to_dict, bulk_create_rotations (+10) | __future__, alert_service, alerting, datetime, logging, models, sqlalchemy.orm, typing | api.pesaguard/pesaguard_backend_pipeline/app_3_features.py | SQLAlchemy/PostgreSQL | No direct name reference found | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 371 |
| `api.pesaguard/pesaguard_backend_pipeline/onboarding_roles.py` | Application or supporting implementation; responsibility assessed from name and package context. | None | None | api.pesaguard/src/pesaguard/modules/onboarding/workflow_routes.py | In-memory/contracts or indirect dependencies | No direct name reference found | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 7 |
| `api.pesaguard/pesaguard_backend_pipeline/onboarding_workflow_routes.py` | Application or supporting implementation; responsibility assessed from name and package context. | None | pathlib, pesaguard.modules.onboarding, sys | api.pesaguard/pesaguard_backend_pipeline/tests/test_auth_lifecycle.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_public_contact.py | In-memory/contracts or indirect dependencies | 2 test file name/reference(s) | Compatibility/transition surface; not a permanent implementation owner. | KEEP temporary / MOVE callers / REMOVE shim. | 12 |
| `api.pesaguard/pesaguard_backend_pipeline/operations/alertmanager_smoke.py` | Operational runbook, smoke check, load test or maintenance script. | F: main | __future__, argparse, datetime, os, requests, sys, uuid | No direct textual caller found | HTTP/provider API | No direct name reference found | Operational script; keep outside runtime application imports. | KEEP under operations tooling | 53 |
| `api.pesaguard/pesaguard_backend_pipeline/operations/audit_endpoints.py` | Operational runbook, smoke check, load test or maintenance script. | F: _methods, main | pathlib, re, sys | No direct textual caller found | In-memory/contracts or indirect dependencies | No direct name reference found | Operational script; keep outside runtime application imports. | KEEP under operations tooling | 91 |
| `api.pesaguard/pesaguard_backend_pipeline/operations/backup_postgres.py` | Operational runbook, smoke check, load test or maintenance script. | F: _redirect | __future__, pathlib, sys | api.pesaguard/pesaguard_backend_pipeline/tests/test_backup_integrity.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_disaster_recovery.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_phase8_backup_dr.py | In-memory/contracts or indirect dependencies | 5 test file name/reference(s) | Operational script; keep outside runtime application imports. | KEEP under operations tooling | 45 |
| `api.pesaguard/pesaguard_backend_pipeline/operations/generate_endpoint_map.py` | Operational runbook, smoke check, load test or maintenance script. | F: main | authorization_policy, pathlib, re, sys | No direct textual caller found | In-memory/contracts or indirect dependencies | No direct name reference found | Operational script; keep outside runtime application imports. | KEEP under operations tooling | 79 |
| `api.pesaguard/pesaguard_backend_pipeline/operations/generate_pilot_record.py` | Operational runbook, smoke check, load test or maintenance script. | F: main | __future__, datetime, json, os | No direct textual caller found | Files/serialized data | No direct name reference found | Operational script; keep outside runtime application imports. | KEEP under operations tooling | 39 |
| `api.pesaguard/pesaguard_backend_pipeline/operations/generate_synthetic_dataset.py` | Operational runbook, smoke check, load test or maintenance script. | F: build_dataset, main | __future__, datetime, decimal, environment, json, models, os, pathlib | No direct textual caller found | SQLAlchemy/PostgreSQL, Files/serialized data | 1 test file name/reference(s) | Operational script; keep outside runtime application imports. | KEEP under operations tooling | 321 |
| `api.pesaguard/pesaguard_backend_pipeline/operations/ground_truth_certification.py` | Operational runbook, smoke check, load test or maintenance script. | F: load_cases, main, register_cases, validate_cases | __future__, argparse, datetime, environment, json, models, os, pathlib | No direct textual caller found | SQLAlchemy/PostgreSQL | 1 test file name/reference(s) | Operational script; keep outside runtime application imports. | KEEP under operations tooling | 151 |
| `api.pesaguard/pesaguard_backend_pipeline/operations/production_integration_smoke.py` | Operational runbook, smoke check, load test or maintenance script. | F: main, request | __future__, json, math, os, sys, time, urllib.error, urllib.parse | No direct textual caller found | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Operational script; keep outside runtime application imports. | KEEP under operations tooling | 135 |
| `api.pesaguard/pesaguard_backend_pipeline/operations/replay_kafka_range.py` | Operational runbook, smoke check, load test or maintenance script. | F: main, replay | __future__, argparse, json, kafka, os, typing | No direct textual caller found | Kafka/Redpanda | No direct name reference found | Operational script; keep outside runtime application imports. | KEEP under operations tooling | 101 |
| `api.pesaguard/pesaguard_backend_pipeline/operations/restore_drill.py` | Operational runbook, smoke check, load test or maintenance script. | F: main, run_restore_drill | __future__, argparse, datetime, json, os, pathlib, pesaguard_backend_pipeline.operations, subprocess | api.pesaguard/pesaguard_backend_pipeline/tests/test_disaster_recovery.py | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Operational script; keep outside runtime application imports. | KEEP under operations tooling | 58 |
| `api.pesaguard/pesaguard_backend_pipeline/operations/rotate_encryption_keys.py` | Operational runbook, smoke check, load test or maintenance script. | F: rotate_encryption_keys | __future__, pesaguard_backend_pipeline.app_4_advanced_features, pesaguard_backend_pipeline.data_protection, pesaguard_backend_pipeline.models, pesaguard_backend_pipeline.provider_management_service | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Operational script; keep outside runtime application imports. | KEEP under operations tooling | 75 |
| `api.pesaguard/pesaguard_backend_pipeline/operations/run_auth_load_test.py` | Operational runbook, smoke check, load test or maintenance script. | C: LatencyHistogram<br>F: __init__, _decode_payload, _load_users, _request_json, _worker (+7) | __future__, argparse, collections, concurrent.futures, datetime, json, math, os | api.pesaguard/pesaguard_backend_pipeline/tests/test_auth_load_tools.py | Redis, HTTP/provider API | 1 test file name/reference(s) | Operational script; keep outside runtime application imports. | KEEP under operations tooling | 390 |
| `api.pesaguard/pesaguard_backend_pipeline/operations/run_device_migration_benchmark.py` | Operational runbook, smoke check, load test or maintenance script. | F: _load_migration, main, run | __future__, alembic.migration, alembic.operations, argparse, importlib.util, json, os, pathlib | No direct textual caller found | SQLAlchemy/PostgreSQL | 1 test file name/reference(s) | Operational script; keep outside runtime application imports. | KEEP under operations tooling | 213 |
| `api.pesaguard/pesaguard_backend_pipeline/operations/run_endpoint_load_test.py` | Operational runbook, smoke check, load test or maintenance script. | F: _load_json_object, _load_payload_template, _render_template, _request, _run_phase (+8) | __future__, argparse, base64, collections, concurrent.futures, datetime, hashlib, hmac | api.pesaguard/pesaguard_backend_pipeline/tests/test_endpoint_load_test.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_performance_benchmarks.py | Redis, HTTP/provider API | 2 test file name/reference(s) | Operational script; keep outside runtime application imports. | KEEP under operations tooling | 644 |
| `api.pesaguard/pesaguard_backend_pipeline/operations/run_load_test.py` | Operational runbook, smoke check, load test or maintenance script. | F: generate_mock_event_pair, main, run_benchmark_worker | __future__, argparse, concurrent.futures, json, pathlib, pesaguard_backend_pipeline.reconciliation_engine, reconciliation_engine, sys | No direct textual caller found | In-memory/contracts or indirect dependencies | No direct name reference found | Operational script; keep outside runtime application imports. | KEEP under operations tooling | 173 |
| `api.pesaguard/pesaguard_backend_pipeline/operations/run_postgres_load_test.py` | Operational runbook, smoke check, load test or maintenance script. | F: _connect, _read_probe, _validate_target, main, percentile (+1) | __future__, argparse, concurrent.futures, json, math, os, performance.benchmarks.report, platform | No direct textual caller found | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Operational script; keep outside runtime application imports. | KEEP under operations tooling | 213 |
| `api.pesaguard/pesaguard_backend_pipeline/operations/run_restore_drill.py` | Operational runbook, smoke check, load test or maintenance script. | F: main, run | __future__, argparse, json, os, pathlib, subprocess | No direct textual caller found | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Operational script; keep outside runtime application imports. | KEEP under operations tooling | 58 |
| `api.pesaguard/pesaguard_backend_pipeline/operations/scheduled_reports.py` | Operational runbook, smoke check, load test or maintenance script. | F: generate_report_for_tenant, get_all_active_tenants | __future__, argparse, datetime, environment, json, localization_utils, logging, metrics | No direct textual caller found | SQLAlchemy/PostgreSQL | 2 test file name/reference(s) | Operational script; keep outside runtime application imports. | KEEP under operations tooling | 183 |
| `api.pesaguard/pesaguard_backend_pipeline/operations/seed_staging_data.py` | Operational runbook, smoke check, load test or maintenance script. | F: get_engine, seed_staging_data | __future__, datetime, localization_utils, logging, models, os, pesaguard_backend_pipeline.localization_utils, pesaguard_backend_pipeline.models | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Operational script; keep outside runtime application imports. | KEEP under operations tooling | 156 |
| `api.pesaguard/pesaguard_backend_pipeline/operations/validate_restore.py` | Operational runbook, smoke check, load test or maintenance script. | F: _db_args, _financial_total, _query, main, validate | __future__, argparse, decimal, json, os, pathlib, subprocess, urllib.parse | api.pesaguard/pesaguard_backend_pipeline/operations/restore_drill.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_disaster_recovery.py | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Operational script; keep outside runtime application imports. | KEEP under operations tooling | 117 |
| `api.pesaguard/pesaguard_backend_pipeline/otel_tracing.py` | Application or supporting implementation; responsibility assessed from name and package context. | None | __future__, observability | api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py, api.pesaguard/pesaguard_backend_pipeline/app.py | SQLAlchemy/PostgreSQL, Kafka/Redpanda, Redis | No direct name reference found | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 38 |
| `api.pesaguard/pesaguard_backend_pipeline/partitioning.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: _utc, event_partition_key, raw_object_partition, transaction_query_dimensions | __future__, datetime, typing | api.pesaguard/pesaguard_backend_pipeline/producer.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_partitioning.py, api.pesaguard/src/pesaguard/modules/transactions/application/batch_ingestion.py | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 45 |
| `api.pesaguard/pesaguard_backend_pipeline/phase_manager.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: Phase<br>F: as_markdown, get_phase, list_business_readiness_items, list_phases, phase_as_markdown (+1) | __future__, argparse, dataclasses, json, sys, typing | api.pesaguard/pesaguard_backend_pipeline/tests/test_phase_manager.py | Kafka/Redpanda, Files/serialized data | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 326 |
| `api.pesaguard/pesaguard_backend_pipeline/producer.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: CircuitBreaker, CircuitBreakerOpenException, _ProducerManager<br>F: __init__, _fallback_to_dead_letter_queue, _validate_payload_schema, can_execute, get_producer (+7) | __future__, app_2, data_protection, datetime, event_bus, hashlib, json, kafka | api.pesaguard/pesaguard_backend_pipeline/audit_events.py, api.pesaguard/pesaguard_backend_pipeline/background_tasks.py, api.pesaguard/pesaguard_backend_pipeline/batch_events.py, api.pesaguard/pesaguard_backend_pipeline/lifecycle_events.py, api.pesaguard/pesaguard_backend_pipeline/realtime_pipeline.py; +9 more | SQLAlchemy/PostgreSQL, Kafka/Redpanda | 12 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 436 |
| `api.pesaguard/pesaguard_backend_pipeline/prometheus_auth.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: prometheus_token_matches | __future__, flask, hmac, logging, os, pathlib | api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py, api.pesaguard/pesaguard_backend_pipeline/app.py | In-memory/contracts or indirect dependencies | No direct name reference found | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 33 |
| `api.pesaguard/pesaguard_backend_pipeline/provenance.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: DataProvenance, ProvenanceError<br>F: __init__, _iso_now, _normalize_payload, _pick, _provenance_row_from_quality (+11) | __future__, data_lineage, data_profiling, data_quality, datetime, dq_rules, hashlib, json | api.pesaguard/pesaguard_backend_pipeline/event_store.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_data_quality_layer.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_provenance_ingestion_atomic.py | In-memory/contracts or indirect dependencies | 9 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 440 |
| `api.pesaguard/pesaguard_backend_pipeline/provider_management_service.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: ProviderManagementService<br>F: __init__, _build_fernet, _credential_metadata, _decrypt_value, _encrypt_value (+18) | __future__, action_audit, base64, contextlib, cryptography.exceptions, cryptography.fernet, cryptography.hazmat.primitives.ciphers.aead, datetime | api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_base_schema_migrations.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_dashboard_api.py | SQLAlchemy/PostgreSQL | 2 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 593 |
| `api.pesaguard/pesaguard_backend_pipeline/providermock.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: ProviderMock<br>F: __init__, build_fake_provider, configure, parse_webhook, send_stk_push (+2) | __future__, datetime, hashlib, hmac, json, typing | No direct textual caller found | In-memory/contracts or indirect dependencies | No direct name reference found | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 42 |
| `api.pesaguard/pesaguard_backend_pipeline/proxy_config.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: ProxyConfigurationError, TrustedProxyConfig<br>F: _contains, _parse_networks, contains_any_proxy, contains_forwarded_proxy, contains_peer (+1) | __future__, collections.abc, dataclasses, ipaddress, os | api.pesaguard/pesaguard_backend_pipeline/security_helpers.py, api.pesaguard/src/pesaguard/core/config/environment.py | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 113 |
| `api.pesaguard/pesaguard_backend_pipeline/public_contact.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: _clean_text, _enqueue_contact_email, _error, _release_hourly_reservations, _reserve_hourly_submission (+5) | __future__, collections.abc, communications.application.email_service, communications.core.enums, communications.core.interfaces, communications.models, communications.providers.factory, datetime | api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py, api.pesaguard/pesaguard_backend_pipeline/public_contact_admin.py, api.pesaguard/pesaguard_backend_pipeline/public_contact_webhooks.py, api.pesaguard/pesaguard_backend_pipeline/public_request_tracking.py, api.pesaguard/pesaguard_backend_pipeline/public_sales_support.py; +8 more | SQLAlchemy/PostgreSQL | 7 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 599 |
| `api.pesaguard/pesaguard_backend_pipeline/public_contact_admin.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: _activity_payload, _admin_attachment_payload, _customer_tracking_link, _document_requirement_payload, _enquiry_payload (+31) | __future__, action_audit, communications.application.email_service, communications.core.enums, communications.core.interfaces, communications.models, communications.outbox, datetime | api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_public_contact.py | SQLAlchemy/PostgreSQL, R2/object storage, HTTP/provider API | 1 test file name/reference(s) | Oversized or cross-cutting module; split needed. | SPLIT | 1891 |
| `api.pesaguard/pesaguard_backend_pipeline/public_contact_lifecycle.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: StatusTransitionError<br>F: record_initial_status, record_status_transition | __future__, datetime, models, typing, uuid | api.pesaguard/pesaguard_backend_pipeline/public_contact.py, api.pesaguard/pesaguard_backend_pipeline/public_contact_admin.py, api.pesaguard/pesaguard_backend_pipeline/public_contact_webhooks.py, api.pesaguard/pesaguard_backend_pipeline/public_request_tracking.py, api.pesaguard/pesaguard_backend_pipeline/public_sales_support.py; +4 more | In-memory/contracts or indirect dependencies | 3 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 155 |
| `api.pesaguard/pesaguard_backend_pipeline/public_contact_webhooks.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: InboundEmailFetchError, InboundEmailTooLargeError, _PlainTextExtractor<br>F: __init__, _attachment_metadata, _event_timestamp, _fetch_resend_received_email, _header_value (+13) | __future__, base64, collections.abc, communications.core.enums, communications.core.state_machine, communications.models, communications.providers.factory, datetime | api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_public_contact.py | SQLAlchemy/PostgreSQL, HTTP/provider API | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 745 |
| `api.pesaguard/pesaguard_backend_pipeline/public_request_tracking.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: _api_error, _attachment_payload, _clean_message, _document_requirement_payload, _enquiry_for (+25) | __future__, collections.abc, communications.application.email_service, communications.core.enums, communications.core.interfaces, communications.domain, communications.mailer, communications.models | api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_public_request_tracking.py | SQLAlchemy/PostgreSQL, R2/object storage, HTTP/provider API | 1 test file name/reference(s) | Oversized or cross-cutting module; split needed. | SPLIT | 1655 |
| `api.pesaguard/pesaguard_backend_pipeline/public_sales_support.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: _optional_text, _validate_sales, _validate_support, create_public_sales_support_blueprint, submit (+3) | __future__, communications.core.enums, communications.core.interfaces, communications.providers.factory, datetime, flask, hashlib, hmac | api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_public_contact.py | SQLAlchemy/PostgreSQL | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 480 |
| `api.pesaguard/pesaguard_backend_pipeline/public_status.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: _as_utc, _daily_history, _deliver_email, _digest, _fingerprint (+29) | __future__, base64, concurrent.futures, datetime, email_service, flask, hashlib, hmac | api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_public_status.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_readiness_hardening.py | SQLAlchemy/PostgreSQL, Kafka/Redpanda, Redis, HTTP/provider API | 4 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 1174 |
| `api.pesaguard/pesaguard_backend_pipeline/public_status_operations.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: _as_utc, _authorized, _developer_platform_operations, _incident_json, _iso (+23) | __future__, datetime, flask, hmac, models, os, requests, threading | api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py, api.pesaguard/pesaguard_backend_pipeline/public_status.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_public_status.py | Kafka/Redpanda, Redis, HTTP/provider API | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 972 |
| `api.pesaguard/pesaguard_backend_pipeline/r2_storage.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: R2ConfigurationError, R2ObjectStore, R2StorageError<br>F: __init__, _client, delete, document_object_key, get (+3) | __future__, boto3, boto3.s3.transfer, environment, os, typing | api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py, api.pesaguard/pesaguard_backend_pipeline/app_4_advanced_features.py, api.pesaguard/pesaguard_backend_pipeline/expected_ledger.py, api.pesaguard/pesaguard_backend_pipeline/public_contact_admin.py, api.pesaguard/pesaguard_backend_pipeline/public_request_tracking.py; +4 more | R2/object storage | 3 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 128 |
| `api.pesaguard/pesaguard_backend_pipeline/rate_limiter.py` | Compatibility adapter for `src/pesaguard/infrastructure/cache/rate_limiter.py` | Legacy imports resolve to the canonical module object; Flask behavior and caller contracts preserved | 14 runtime/test references; 34 focused rate-limit/auth tests and full suite | Redis, Flask | Import-identity regression test | Migration complete for implementation ownership; IP resolution still imports the legacy security helper | ADAPTER | 13 |
| `api.pesaguard/pesaguard_backend_pipeline/rbac.py` | Application or supporting implementation; responsibility assessed from name and package context. | None | pesaguard_backend_pipeline.role_models | No direct textual caller found | In-memory/contracts or indirect dependencies | 25 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 3 |
| `api.pesaguard/pesaguard_backend_pipeline/realtime_pipeline.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: PipelineContractError, RealtimeTransactionPipeline<br>F: __init__, _canonical_from_event, _child_event, _publish, enrich (+5) | __future__, decimal, enrichment_service, event_bus, ingestion, producer, typing | api.pesaguard/pesaguard_backend_pipeline/tests/test_realtime_pipeline.py, api.pesaguard/src/pesaguard/workers/ingestion/realtime.py | Kafka/Redpanda | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 116 |
| `api.pesaguard/pesaguard_backend_pipeline/realtime_worker.py` | Application or supporting implementation; responsibility assessed from name and package context. | None | pathlib, pesaguard.workers.ingestion, sys | api.pesaguard/pesaguard_backend_pipeline/tests/test_realtime_worker.py | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Compatibility/transition surface; not a permanent implementation owner. | KEEP temporary / MOVE callers / REMOVE shim. | 12 |
| `api.pesaguard/pesaguard_backend_pipeline/reconciliation_engine.py` | Application or supporting implementation; responsibility assessed from name and package context. | None | pathlib, pesaguard.modules.reconciliation.application, sys | api.pesaguard/performance/benchmarks/reconciliation.py, api.pesaguard/pesaguard_backend_pipeline/operations/ground_truth_certification.py, api.pesaguard/pesaguard_backend_pipeline/operations/run_load_test.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_phase3_reconciliation.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_reconciliation.py; +7 more | In-memory/contracts or indirect dependencies | 9 test file name/reference(s) | Compatibility/transition surface; not a permanent implementation owner. | KEEP temporary / MOVE callers / REMOVE shim. | 12 |
| `api.pesaguard/pesaguard_backend_pipeline/reconciliation_evaluation.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: _identifier, _metrics, _ratio, evaluate_reconciliation_predictions | __future__, collections.abc, typing | api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_reconciliation_evaluation.py | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 111 |
| `api.pesaguard/pesaguard_backend_pipeline/reconciliation_job.py` | Application or supporting implementation; responsibility assessed from name and package context. | None | pathlib, pesaguard.workers.reconciliation, sys | api.pesaguard/pesaguard_backend_pipeline/api_core_jobs.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_alerting_monitoring.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_auth_lifecycle.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_phase6_e2e_traceability.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_postgres_concurrency.py; +4 more | In-memory/contracts or indirect dependencies | 11 test file name/reference(s) | Compatibility/transition surface; not a permanent implementation owner. | KEEP temporary / MOVE callers / REMOVE shim. | 12 |
| `api.pesaguard/pesaguard_backend_pipeline/reconciliation_release_gate.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: ReleaseGatePolicy<br>F: __post_init__, evaluate_reconciliation_release_gate | __future__, dataclasses, math, typing | api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_reconciliation_release_gate.py | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 125 |
| `api.pesaguard/pesaguard_backend_pipeline/reconciliation_scoring.py` | Application or supporting implementation; responsibility assessed from name and package context. | None | pathlib, pesaguard.modules.matching, sys | api.pesaguard/pesaguard_backend_pipeline/tests/test_reconciliation_scoring_decimal.py | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Compatibility/transition surface; not a permanent implementation owner. | KEEP temporary / MOVE callers / REMOVE shim. | 12 |
| `api.pesaguard/pesaguard_backend_pipeline/reconciliation_utils.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: _get_amount, _get_reference, _get_timestamp, exact_match, find_exact_match (+3) | __future__, datetime, decimal, logging, re, typing, zoneinfo | api.pesaguard/pesaguard_backend_pipeline/tests/test_reconciliation_utils.py, api.pesaguard/src/pesaguard/modules/reconciliation/application/engine.py | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 210 |
| `api.pesaguard/pesaguard_backend_pipeline/recording.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: Recording, RecordingMeta, RecordingStore<br>F: __init__, append, export, list, load (+3) | __future__, collections, dataclasses, datetime, event_bus, json, logging, pathlib | api.pesaguard/.venv/lib/python3.12/site-packages/sentry_sdk/integrations/logging.py, api.pesaguard/.venv312/lib/python3.12/site-packages/sentry_sdk/integrations/logging.py | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 157 |
| `api.pesaguard/pesaguard_backend_pipeline/registry_datasource_client.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: DatasourceContractError, DatasourceError, DatasourceNotConfigured, DatasourceSettings, DatasourceUnavailable (+1)<br>F: __init__, from_env, lookup | __future__, dataclasses, os, requests, typing, urllib.parse | No direct textual caller found | HTTP/provider API | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 111 |
| `api.pesaguard/pesaguard_backend_pipeline/registry_datasource_routes.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: create_registry_datasource_blueprint, lookup_registry_evidence | __future__, auth_rbac, flask, logging, models, pesaguard_backend_pipeline.registry_datasource_client, sqlalchemy, typing | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 106 |
| `api.pesaguard/pesaguard_backend_pipeline/request_management.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: _error, _iso, accept_request, approve_request, assign_request (+12) | __future__, datetime, flask, models, public_contact_lifecycle, sqlalchemy.exc, typing, uuid | api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py | SQLAlchemy/PostgreSQL, HTTP/provider API | No direct name reference found | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 551 |
| `api.pesaguard/pesaguard_backend_pipeline/retention_cleanup.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: _count_audit_archival_candidates, _delete_in_batches, _hold_exclusion, cleanup_retention, get_database_url (+3) | __future__, action_audit, argparse, datetime, environment, logging, metrics, models | No direct textual caller found | SQLAlchemy/PostgreSQL | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 268 |
| `api.pesaguard/pesaguard_backend_pipeline/retention_policy.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: DataRetentionRule, RetentionPolicy, RetentionPolicyError<br>F: __init__, from_dict, from_file, load_retention_policy, retention_days (+1) | __future__, dataclasses, json, os, pathlib, typing | api.pesaguard/pesaguard_backend_pipeline/deletion_workflow.py, api.pesaguard/pesaguard_backend_pipeline/retention_cleanup.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_deletion_workflow.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_retention_policy.py | In-memory/contracts or indirect dependencies | 3 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 78 |
| `api.pesaguard/pesaguard_backend_pipeline/reversal_lifecycle_integration.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: _first, _normalize_provider_time, _row_record, assess_persisted_reversal, is_reversal_event | __future__, collections.abc, models, normalization, sqlalchemy, sqlalchemy.orm, transaction_lifecycle_algorithms, typing | api.pesaguard/src/pesaguard/workers/reconciliation/job.py | SQLAlchemy/PostgreSQL | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 206 |
| `api.pesaguard/pesaguard_backend_pipeline/role_models.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: RoleDefinition<br>F: enforce_permission, get_role_permissions, has_permission | __future__, dataclasses, logging, typing | No direct textual caller found | In-memory/contracts or indirect dependencies | No direct name reference found | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 136 |
| `api.pesaguard/pesaguard_backend_pipeline/runtime_config.py` | Application or supporting implementation; responsibility assessed from name and package context. | None | pesaguard.core.config.settings | api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 5 |
| `api.pesaguard/pesaguard_backend_pipeline/scheduled_reports.py` | Application or supporting implementation; responsibility assessed from name and package context. | None | operations.scheduled_reports | No direct textual caller found | In-memory/contracts or indirect dependencies | 2 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 8 |
| `api.pesaguard/pesaguard_backend_pipeline/schema_compatibility.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: IncompatibleSchemaError, SchemaChange<br>F: __init__, assert_backward_compatible, compare_openapi, compare_schemas, main | __future__, argparse, dataclasses, json, pathlib, typing | api.pesaguard/pesaguard_backend_pipeline/contract_diff.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_schema_compatibility.py | In-memory/contracts or indirect dependencies | 3 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 122 |
| `api.pesaguard/pesaguard_backend_pipeline/schema_evolution.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: _pick, assess_schema_compatibility, pipeline_version_from_context, schema_version_from_payload, version_pair | __future__, data_lineage, typing | api.pesaguard/pesaguard_backend_pipeline/provenance.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_schema_lineage_hardening.py | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 62 |
| `api.pesaguard/pesaguard_backend_pipeline/schema_validation.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: SchemaValidationError<br>F: _validate, validate_audit_event, validate_canonical_transaction, validate_event_envelope | __future__, jsonschema, typing | api.pesaguard/pesaguard_backend_pipeline/event_bus.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_audit_event_contract.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_schema_validation.py, api.pesaguard/src/pesaguard/modules/transactions/application/ingestion.py | In-memory/contracts or indirect dependencies | 3 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 97 |
| `api.pesaguard/pesaguard_backend_pipeline/scripts/encrypt_webhook_signing_secrets.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: main | __future__, argparse, data_protection, models, os, sqlalchemy, sqlalchemy.orm, sys | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 91 |
| `api.pesaguard/pesaguard_backend_pipeline/scripts/verify_daraja_env.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: _encryption_key_length, main, validate_env_file | __future__, argparse, base64, dotenv, ipaddress, os, pathlib, re | No direct textual caller found | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 142 |
| `api.pesaguard/pesaguard_backend_pipeline/search_engine.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: AdvancedSearchEngine<br>F: __init__, _build_expression_clause, _condition_to_sql_clause, _incident_to_dict, _parse_individual_term (+4) | __future__, datetime, logging, models, re, sqlalchemy, sqlalchemy.orm, typing | api.pesaguard/pesaguard_backend_pipeline/app_3_features.py | SQLAlchemy/PostgreSQL | No direct name reference found | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 280 |
| `api.pesaguard/pesaguard_backend_pipeline/security_helpers.py` | Identity-preserving compatibility adapter for `src/pesaguard/core/security/request_security.py` | Runtime callers and tests continue to resolve to the canonical module object | 46 focused request-security/rate-limit tests; import-identity regression and full suite | Flask request, proxy configuration | Proxy-chain, webhook auth, body-limit contracts | Migration complete for implementation ownership; full security review remains outstanding | ADAPTER | 13 |
| `api.pesaguard/pesaguard_backend_pipeline/settlement_arrival_algorithms.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: _aware_datetime, _quantile, estimate_settlement_arrival_window | __future__, datetime, math, typing | api.pesaguard/pesaguard_backend_pipeline/tests/test_settlement_arrival_algorithms.py | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 167 |
| `api.pesaguard/pesaguard_backend_pipeline/shared/daraja/__init__.py` | M-Pesa Daraja configuration, OAuth or callback support. | None | oauth | No direct textual caller found | In-memory/contracts or indirect dependencies | 56 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 3 |
| `api.pesaguard/pesaguard_backend_pipeline/shared/daraja/auth_client.py` | M-Pesa Daraja configuration, OAuth or callback support. | C: DarajaAuthClient<br>F: __init__, _fetch_access_token, _read_cache, _send_once, _write_cache (+3) | __future__, logging, requests, shared.daraja.oauth, typing, utils.retries | No direct textual caller found | HTTP/provider API | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 115 |
| `api.pesaguard/pesaguard_backend_pipeline/shared/daraja/config.py` | M-Pesa Daraja configuration, OAuth or callback support. | C: DarajaConfig<br>F: __init__, get_credentials, is_configured | __future__, logging, os, typing | api.pesaguard/.venv/lib/python3.12/site-packages/_pytest/fixtures.py, api.pesaguard/.venv/lib/python3.12/site-packages/alembic/config.py, api.pesaguard/.venv/lib/python3.12/site-packages/alembic/testing/__init__.py, api.pesaguard/.venv/lib/python3.12/site-packages/alembic/testing/fixtures.py, api.pesaguard/.venv/lib/python3.12/site-packages/alembic/testing/suite/_autogen_fixtures.py; +120 more | In-memory/contracts or indirect dependencies | 81 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 62 |
| `api.pesaguard/pesaguard_backend_pipeline/shared/daraja/oauth.py` | M-Pesa Daraja configuration, OAuth or callback support. | C: DarajaOAuth<br>F: __init__, _call, _fetch_and_cache_token, _get_redis_client, _read_redis_cache (+3) | __future__, hashlib, json, logging, os, redis, requests, threading | api.pesaguard/.venv/lib/python3.12/site-packages/google/auth/_oauth2client.py, api.pesaguard/.venv312/lib/python3.12/site-packages/google/auth/_oauth2client.py | Redis, HTTP/provider API | 7 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 139 |
| `api.pesaguard/pesaguard_backend_pipeline/shared/daraja/validator.py` | M-Pesa Daraja configuration, OAuth or callback support. | F: _decode_base64, _decode_hex, _looks_like_signature, _scan, _strip_prefix (+3) | __future__, base64, hashlib, hmac, typing | api.pesaguard/.venv/lib/python3.12/site-packages/jsonschema/_keywords.py, api.pesaguard/.venv/lib/python3.12/site-packages/jsonschema/_legacy_keywords.py, api.pesaguard/.venv/lib/python3.12/site-packages/jsonschema/benchmarks/nested_schemas.py, api.pesaguard/.venv/lib/python3.12/site-packages/pydantic/v1/decorator.py, api.pesaguard/.venv312/lib/python3.12/site-packages/jsonschema/_keywords.py; +7 more | In-memory/contracts or indirect dependencies | 24 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 163 |
| `api.pesaguard/pesaguard_backend_pipeline/shared_init.py` | Application or supporting implementation; responsibility assessed from name and package context. | None | None | No direct textual caller found | In-memory/contracts or indirect dependencies | No direct name reference found | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 1 |
| `api.pesaguard/pesaguard_backend_pipeline/smart_reconciliation_algorithms.py` | Application or supporting implementation; responsibility assessed from name and package context. | None | pathlib, pesaguard.modules.matching, sys | api.pesaguard/src/pesaguard/modules/reconciliation/application/engine.py | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Compatibility/transition surface; not a permanent implementation owner. | KEEP temporary / MOVE callers / REMOVE shim. | 12 |
| `api.pesaguard/pesaguard_backend_pipeline/source_contracts.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: SourceContractError<br>F: _schema_for, validate_source_payload | __future__, contract_versioning, json, jsonschema, pathlib, typing | api.pesaguard/pesaguard_backend_pipeline/tests/test_contract_versioning.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_source_contracts.py, api.pesaguard/src/pesaguard/modules/transactions/application/ingestion.py | In-memory/contracts or indirect dependencies | 2 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 55 |
| `api.pesaguard/pesaguard_backend_pipeline/status_email_templates.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: render_status_email | __future__, email_branding, typing | api.pesaguard/pesaguard_backend_pipeline/public_status.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_status_email_templates.py | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 59 |
| `api.pesaguard/pesaguard_backend_pipeline/support_sla.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: _business_days, _business_deadline, _clock_setting, _holidays, _next_day (+3) | __future__, datetime, os, zoneinfo | api.pesaguard/pesaguard_backend_pipeline/public_contact.py, api.pesaguard/pesaguard_backend_pipeline/public_contact_admin.py, api.pesaguard/pesaguard_backend_pipeline/public_sales_support.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_support_sla.py | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 141 |
| `api.pesaguard/pesaguard_backend_pipeline/tenant_org_dashboard.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: TenantOrgDashboard<br>F: __init__, build_billing_snapshot, build_dashboard | __future__, typing | No direct textual caller found | In-memory/contracts or indirect dependencies | No direct name reference found | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 37 |
| `api.pesaguard/pesaguard_backend_pipeline/tenant_org_routes.py` | Application or supporting implementation; responsibility assessed from name and package context. | None | pathlib, pesaguard.modules.organizations.presentation, sys | api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Compatibility/transition surface; not a permanent implementation owner. | KEEP temporary / MOVE callers / REMOVE shim. | 12 |
| `api.pesaguard/pesaguard_backend_pipeline/tenant_organization_service.py` | Application or supporting implementation; responsibility assessed from name and package context. | None | pathlib, pesaguard.modules.organizations.application, sys | api.pesaguard/pesaguard_backend_pipeline/tests/test_tenant_organization_service.py | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Compatibility/transition surface; not a permanent implementation owner. | KEEP temporary / MOVE callers / REMOVE shim. | 12 |
| `api.pesaguard/pesaguard_backend_pipeline/tenant_settings.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: _get_current_context, get_tenant_settings, trigger_test_alert, update_tenant_settings | __future__, flask, logging, pesaguard_backend_pipeline.alerting_service, pesaguard_backend_pipeline.rbac, pesaguard_backend_pipeline.security_helpers, pesaguard_backend_pipeline.tenant_settings_store, typing | api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py, api.pesaguard/pesaguard_backend_pipeline/app.py, api.pesaguard/pesaguard_backend_pipeline/app_3_features.py, api.pesaguard/pesaguard_backend_pipeline/background_tasks.py, api.pesaguard/pesaguard_backend_pipeline/escalation_engine.py; +2 more | In-memory/contracts or indirect dependencies | 9 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 126 |
| `api.pesaguard/pesaguard_backend_pipeline/tenant_settings_store.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: TenantSettingsStore<br>F: __init__, _load, _save, get, get_all_tenants (+4) | __future__, copy, json, os, typing | No direct textual caller found | In-memory/contracts or indirect dependencies | No direct name reference found | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 94 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/auth_seed.py` | Regression, contract, integration or release test. | F: seed_account, seed_account_and_token | __future__, auth_rbac, models, typing | api.pesaguard/pesaguard_backend_pipeline/tests/test_dashboard_api.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_dashboard_features.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_features.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_transaction_routes.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_workflow_api.py | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 60 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/conftest.py` | Regression, contract, integration or release test. | C: InMemoryRedisLimiter<br>F: __init__, is_allowed, record_distinct, release_distinct, reserve_distinct (+3) | action_audit, app_4_advanced_features, auth_rbac, models, os, pytest, rate_limiter, sqlalchemy.orm | No direct textual caller found | SQLAlchemy/PostgreSQL, Redis | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 107 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_action_audit.py` | Regression, contract, integration or release test. | F: fail, test_action_audit_record_is_frozen, test_audit_delivery_metrics_are_tenant_authorized, test_audit_delivery_retries_then_dead_letters_and_recovers_claims, test_audit_entries_are_append_only_after_insert (+8) | cryptography.hazmat.primitives.asymmetric.ed25519, datetime, pathlib, pesaguard_backend_pipeline.action_audit, pytest, sqlalchemy, sqlalchemy.orm | No direct textual caller found | SQLAlchemy/PostgreSQL | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 327 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_admin_control_plane.py` | Regression, contract, integration or release test. | F: _authorize_as, _principal, control_plane, test_admin_registers_are_paginated_and_do_not_return_payment_personal_data, test_admin_routes_reject_missing_and_invalid_sessions (+4) | __future__, fastapi.testclient, flask, importlib, pesaguard_backend_pipeline.auth_rbac, pesaguard_backend_pipeline.models, pytest, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 240 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_advanced_features.py` | Regression, contract, integration or release test. | C: TestAdvancedSearch, TestAuthentication, TestEmailNotifications, TestEscalationRules, TestOnCallRotations (+2)<br>F: admin_token, client, operator_token, test_bulk_assign_rate_limit, test_bulk_create_on_call (+18) | app_4_advanced_features, auth_rbac, datetime, json, models, os, pytest, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 437 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_advanced_reconciliation_algorithms.py` | Regression, contract, integration or release test. | F: _history_for, test_distribution_shift_detects_median_change, test_distribution_shift_handles_zero_reference_median, test_distribution_shift_ignores_invalid_values_but_reports_them, test_distribution_shift_reports_insufficient_data_as_unavailable (+6) | datetime, pesaguard_backend_pipeline.advanced_reconciliation_algorithms, pytest | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 117 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_aggregation_service.py` | Regression, contract, integration or release test. | F: test_aggregate_transactions_builds_dashboard_metrics, test_incremental_metrics_persist_hour_day_and_week_buckets | aggregation_service, decimal, models, sqlalchemy, sqlalchemy.orm | No direct textual caller found | SQLAlchemy/PostgreSQL | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 45 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_alert_delivery_routing.py` | Regression, contract, integration or release test. | F: _send, alertmanager_yaml, alerts_yaml, failing_slack, fake_send (+6) | __future__, alerting_service, metrics, models, pathlib, pytest, sqlalchemy, sqlalchemy.orm | No direct textual caller found | SQLAlchemy/PostgreSQL | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 133 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_alerting_monitoring.py` | Regression, contract, integration or release test. | C: DummyConsumer, DummyProducer, DummyService, Future<br>F: __init__, close, commit, flush, get (+9) | action_audit, alerting_consumer, alerting_service, metrics, models, os, reconciliation_job, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL, Kafka/Redpanda | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 178 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_alertmanager_live.py` | Regression, contract, integration or release test. | F: test_alertmanager_routes_a_test_alert_to_the_pesa_guard_webhook | __future__, os, pytest, requests, time, uuid | No direct textual caller found | HTTP/provider API | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 71 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_algorithmic_intelligence.py` | Regression, contract, integration or release test. | F: test_batch_quality_profile_reports_missing_invalid_duplicate_late_and_schema_drift, test_candidate_ranking_refuses_equal_scoring_ambiguous_matches, test_candidate_ranking_selects_only_unambiguous_exact_evidence, test_candidate_scoring_fails_closed_when_time_evidence_is_missing, test_candidate_scoring_only_auto_matches_complete_exact_evidence (+23) | algorithmic_intelligence, datetime, fraud_risk_engine, pytest | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 372 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_algorithmic_safeguards.py` | Regression, contract, integration or release test. | F: test_data_quality_profile_identifies_missing_fields, test_data_quality_profile_reports_unknown_uniqueness_not_a_false_pass, test_event_time_classifies_future_stale_and_invalid_separately, test_replay_classifier_distinguishes_new_identical_and_conflicting_events, test_replay_classifier_does_not_infer_identity_from_amount_or_time (+2) | algorithmic_safeguards, datetime | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 49 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_anomaly_rules.py` | Regression, contract, integration or release test. | F: test_clean_transaction_has_no_anomalies, test_duplicate_transaction_flagged, test_invalid_amount_type_flagged, test_large_amount_flagged, test_robust_baseline_does_not_flag_typical_amount (+3) | anomaly_rules, os, sys | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 70 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_anomaly_scoring.py` | Regression, contract, integration or release test. | F: test_amount_threshold_comparisons_keep_decimal_precision, test_anomaly_scoring_highly_anomalous, test_anomaly_scoring_standard, test_off_hours_scoring_normalizes_to_east_africa_time | anomaly_rules, os, sys | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 55 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_api_idempotency_contract.py` | Regression, contract, integration or release test. | F: _request, api_client, test_api_idempotency_key_replays_without_duplication, test_api_idempotency_requires_key_and_tenant, test_authenticated_principal_cannot_override_transaction_tenant (+1) | app, auth_rbac, hashlib, importlib, models, pytest, sqlalchemy, sqlalchemy.orm | No direct textual caller found | SQLAlchemy/PostgreSQL | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 287 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_api_schema_validation.py` | Regression, contract, integration or release test. | F: _request, test_transaction_request_rejects_nonpositive_and_subcent_amounts, test_transaction_request_schema_accepts_valid_payload, test_transaction_request_schema_rejects_bad_currency_and_body, test_transaction_response_schema_is_checked | api_validation | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 51 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_app_security_headers.py` | Regression, contract, integration or release test. | F: test_alertmanager_receiver_accepts_configured_bearer_secret, test_alertmanager_receiver_fails_closed_without_secret_in_production, test_alertmanager_receiver_rejects_wrong_secret, test_auth_responses_are_not_cacheable, test_authenticated_api_responses_are_not_cacheable (+2) | __future__, app, flask, logging_utils | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 116 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_archival.py` | Regression, contract, integration or release test. | F: test_archival_moves_records_to_policy_selected_warm_and_cold_tiers, test_archival_requires_business_approved_windows | archival, datetime, pytest | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 20 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_audit_event_contract.py` | Regression, contract, integration or release test. | F: test_audit_event_contract_accepts_actor_action_resource_and_changes, test_audit_event_contract_rejects_missing_actor | pytest, schema_validation | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 24 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_audit_hardening.py` | Regression, contract, integration or release test. | C: AllowRateLimit<br>F: audit_dashboard_client, is_allowed, limited, test_canonical_asgi_entrypoint_serves_auth_and_dashboard_contract, test_dashboard_cors_allows_expected_app_origin_and_headers (+16) | __future__, action_audit, app_2, auth_rbac, environment, fastapi.testclient, flask, importlib | No direct textual caller found | Redis | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 444 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_auth_lifecycle.py` | Regression, contract, integration or release test. | C: AcceptedEmailProvider, FailingEmailProvider, FakeOnboardingR2Store<br>F: __init__, _clean_user_email, _retired_partner_management_test_is_cross_tenant_scoped_and_requires_ready_accounts, accept_email, accepted (+60) | action_audit, api_core_jobs, app_4_advanced_features, auth_rbac, background_tasks, communications.core.exceptions, communications.core.interfaces, communications.models | No direct textual caller found | SQLAlchemy/PostgreSQL, R2/object storage, HTTP/provider API | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 5877 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_auth_load_tools.py` | Regression, contract, integration or release test. | F: fake_request, test_auth_load_runner_accounts_for_login_and_device_requests, test_auth_load_target_requires_a_safe_nonproduction_origin, test_device_migration_benchmark_requires_postgresql, test_latency_histogram_uses_fixed_memory_and_reports_upper_bounds | operations, pytest | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 61 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_backend_features.py` | Regression, contract, integration or release test. | F: setup_test_db, test_export_routes_and_deadletters_and_transactions, test_reconciliation_audit_writes, test_scheduled_reports_generation | csv, datetime, importlib, io, json, os, pesaguard_backend_pipeline, pesaguard_backend_pipeline.action_audit | No direct textual caller found | SQLAlchemy/PostgreSQL, Files/serialized data | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 186 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_backup_integrity.py` | Regression, contract, integration or release test. | F: test_backup_manifest_detects_tampering, test_backup_manifest_is_optional_for_legacy_artifacts, test_pitr_rejects_sql_dump_archives | pathlib, pesaguard_backend_pipeline, pytest | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 35 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_backward_compatibility.py` | Regression, contract, integration or release test. | F: test_v2_api_validator_accepts_legacy_v1_transaction_fields, test_v2_event_consumer_accepts_v1_event_fixture | api_validation, event_bus, event_consumer, json, pathlib | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 30 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_base_schema_migrations.py` | Regression, contract, integration or release test. | C: BaseSchemaMigrationTests<br>F: load_migration, test_alembic_heads_does_not_require_application_secrets, test_audit_outbox_accepts_the_full_generated_audit_id, test_auth_email_delivery_tracking_migration_round_trips, test_base_session_table_exists_before_lifecycle_migration (+15) | action_audit, alembic.migration, alembic.operations, datetime, importlib.util, mpesa_configuration, os, pathlib | No direct textual caller found | SQLAlchemy/PostgreSQL | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 741 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_batch_ingestion.py` | Regression, contract, integration or release test. | C: FakeIngestionService, RecordingStream<br>F: __init__, _csv_content, ingest, read, test_column_mapping_is_tenant_validated_and_pinned_to_import_job (+11) | action_audit, batch_ingestion, csv, event_store, importlib, io, logging_utils, models | No direct textual caller found | SQLAlchemy/PostgreSQL, Files/serialized data | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 632 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_batch_reconciliation_assignment.py` | Regression, contract, integration or release test. | F: test_below_threshold_and_ineligible_candidates_are_not_assigned, test_duplicate_transaction_ids_are_rejected, test_global_assignment_never_reuses_a_ledger_candidate, test_global_assignment_prefers_higher_total_not_independent_greedy_choice, test_invalid_scores_are_rejected (+3) | pesaguard_backend_pipeline.batch_reconciliation_assignment, pytest | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 110 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_canonical_app_routes.py` | Regression, contract, integration or release test. | F: test_canonical_asgi_app_mounts_daraja_webhook_gateway, test_legacy_entry_point_exports_the_canonical_application, test_mpesa_operation_callback_is_registered_once_per_wsgi_application | pesaguard.main, pesaguard_backend_pipeline.api.dashboard_app, pesaguard_backend_pipeline.app, pesaguard_backend_pipeline.fastapi_app | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 30 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_canonical_database.py` | Regression, contract, integration or release test. | F: create_engine, create_sessions, test_canonical_database_engine_and_session_factory, test_event_store_uses_shared_database_lifecycle_without_changing_sqlite_defaults, test_legacy_notification_worker_command_starts_canonical_worker (+2) | event_store, pathlib, pesaguard.infrastructure.database, pesaguard.workers.notifications, runpy, sqlalchemy, sqlalchemy.pool, workflow_worker | No direct textual caller found | SQLAlchemy/PostgreSQL | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 88 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_communication_import_aliases.py` | Regression, contract, integration or release test. | F: test_communications_models_use_one_local_module_identity | os, pathlib, pytest, subprocess, sys | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 84 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_communications.py` | Regression, contract, integration or release test. | C: FakeAfricasTalkingClient<br>F: __init__, _normalize_phone_number, _session, send_sms, test_africas_talking_adapter_normalizes_and_returns_provider_message (+8) | __future__, hashlib, hmac, json, pesaguard_backend_pipeline.communications.application.notification_service, pesaguard_backend_pipeline.communications.core.enums, pesaguard_backend_pipeline.communications.core.exceptions, pesaguard_backend_pipeline.communications.core.interfaces | No direct textual caller found | SQLAlchemy/PostgreSQL | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 194 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_communications_chaos.py` | Regression, contract, integration or release test. | C: AlwaysFails, EmailChaosProvider, FakeAfricasTalkingClient, RateLimitedOnce, TimeoutThenOk<br>F: __init__, _enqueue, _normalize_phone_number, _session, _signed (+13) | __future__, datetime, hashlib, hmac, json, pesaguard_backend_pipeline.communications.application.notification_service, pesaguard_backend_pipeline.communications.core.enums, pesaguard_backend_pipeline.communications.core.exceptions | No direct textual caller found | SQLAlchemy/PostgreSQL | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 293 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_communications_intelligence.py` | Regression, contract, integration or release test. | C: FailingProvider, PermanentSmsFailure, StubProvider<br>F: __init__, _notification_with_provider_message, _signed, send, session (+27) | __future__, communications.domain, datetime, hashlib, hmac, os, pesaguard_backend_pipeline.communications.anomaly, pesaguard_backend_pipeline.communications.application.notification_service | No direct textual caller found | SQLAlchemy/PostgreSQL, HTTP/provider API | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 692 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_communications_load.py` | Regression, contract, integration or release test. | C: InstantProvider<br>F: __init__, _enqueue_batch, _session, send, test_enqueue_throughput_100 (+6) | __future__, datetime, pesaguard_backend_pipeline.communications.application.notification_service, pesaguard_backend_pipeline.communications.core.enums, pesaguard_backend_pipeline.communications.core.interfaces, pesaguard_backend_pipeline.communications.models, pesaguard_backend_pipeline.communications.worker, pesaguard_backend_pipeline.models | No direct textual caller found | SQLAlchemy/PostgreSQL | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 182 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_communications_product.py` | Regression, contract, integration or release test. | C: Provider<br>F: __init__, send, session, test_provider_router_fails_over_after_transient_error, test_quiet_hours_and_otp_attempt_limits (+2) | datetime, pesaguard_backend_pipeline.communications.core.enums, pesaguard_backend_pipeline.communications.core.exceptions, pesaguard_backend_pipeline.communications.core.interfaces, pesaguard_backend_pipeline.communications.domain, pesaguard_backend_pipeline.communications.models, pesaguard_backend_pipeline.communications.providers.router, pesaguard_backend_pipeline.models | No direct textual caller found | SQLAlchemy/PostgreSQL | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 66 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_communications_resilience.py` | Regression, contract, integration or release test. | C: EmailGateway, Gate, Gateway<br>F: send, send_message, test_all_non_sms_channel_adapters_use_the_same_contract, test_email_provider_and_factory_default_to_smtp, test_email_provider_factory_can_select_resend (+6) | pesaguard_backend_pipeline.communications.application.email_service, pesaguard_backend_pipeline.communications.core.enums, pesaguard_backend_pipeline.communications.core.interfaces, pesaguard_backend_pipeline.communications.product_routes, pesaguard_backend_pipeline.communications.providers.email, pesaguard_backend_pipeline.communications.providers.factory, pesaguard_backend_pipeline.communications.providers.generic, pesaguard_backend_pipeline.communications.providers.resend | No direct textual caller found | HTTP/provider API, Files/serialized data | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 104 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_config.py` | Regression, contract, integration or release test. | F: configure_test_database, should_use_in_memory_db | os | api.pesaguard/pesaguard_backend_pipeline/tests/conftest.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_advanced_features.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_device_risk_auth.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_export_tenant_scoping.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_iam_foundation.py; +7 more | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 27 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_connectors.py` | Regression, contract, integration or release test. | C: Connection, Engine, FakeEventStore, Result<br>F: __enter__, __exit__, connect, execute, fail_request (+10) | base_connector, connectors.registry, datetime, decimal, event_store, ingestion, json, pytest | No direct textual caller found | HTTP/provider API, Files/serialized data | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 180 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_contract_diff.py` | Regression, contract, integration or release test. | F: _contract, _diff, _git, _init_repo, _write (+13) | contract_diff, json, pathlib, pytest, subprocess | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 234 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_contract_lint.py` | Regression, contract, integration or release test. | F: _checks, _contract, _write, _write_library, _write_registry (+13) | contract_lint, json, pathlib | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 187 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_contract_testing.py` | Regression, contract, integration or release test. | C: CapturingProducer<br>F: __init__, _inventory_entries, _load_topic_inventory, _transaction_payload, _write_topic_inventory (+13) | event_bus, event_consumer, event_store, models, pathlib, producer, pytest, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL, Kafka/Redpanda | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 282 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_contract_versioning.py` | Regression, contract, integration or release test. | F: test_contract_versions_accept_current_and_reject_unknown_major, test_event_schema_version_is_enforced, test_source_schema_version_is_enforced | contract_versioning, event_bus, pytest, source_contracts | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 22 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_core_data_engineering.py` | Regression, contract, integration or release test. | C: Connector<br>F: payload, read, test_aggregation_is_tenant_scoped_and_partitioned, test_api_event_and_batch_share_idempotent_canonical_pipeline, test_connector_ingestion_uses_same_controls (+1) | core_data_engineering, datetime, decimal | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 65 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_csv_exports.py` | Regression, contract, integration or release test. | F: test_sanitize_csv_cell_prefixes_spreadsheet_formulas, test_sanitize_csv_cell_preserves_non_formula_values | export_routes, pytest | No direct textual caller found | Files/serialized data | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 13 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_daraja_auth.py` | Regression, contract, integration or release test. | C: DummyResponse, DummySession<br>F: __init__, get, json, no_durable_oauth_cache, request (+2) | os, pytest, shared.daraja.auth_client, shared.daraja.oauth, sys, types | No direct textual caller found | Redis | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 91 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_daraja_env_verifier.py` | Regression, contract, integration or release test. | F: test_daraja_environment_check_accepts_sandbox_c2b_without_stk_passkey, test_daraja_environment_check_is_networkless_and_redacts_values | os, pathlib, subprocess, sys | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 74 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_daraja_tenant_routing.py` | Regression, contract, integration or release test. | F: _provider, session_factory, test_duplicate_shortcode_ownership_is_rejected_as_ambiguous, test_generic_payment_provider_does_not_claim_mpesa_shortcode, test_invalid_shortcode_is_rejected (+3) | daraja_tenant_routing, models, pytest, sqlalchemy, sqlalchemy.orm | No direct textual caller found | SQLAlchemy/PostgreSQL | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 83 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_daraja_validation.py` | Regression, contract, integration or release test. | F: _flat_payload, test_event_store_does_not_round_subcent_amounts, test_failed_stk_callback_uses_safe_generic_failure_description, test_flat_callback_preserves_amount_as_exact_decimal_text, test_flat_callback_rejects_nonfinite_and_subcent_amounts (+1) | event_store, pytest, validators | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 54 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_dashboard_api.py` | Regression, contract, integration or release test. | C: FakeConnection, FakeQueue, FakeReplica<br>F: __enter__, __exit__, __init__, accepted_daraja_request, connect (+60) | action_audit, app_2, auth_rbac, auth_seed, background_tasks, data_protection, datetime, importlib | No direct textual caller found | SQLAlchemy/PostgreSQL, Kafka/Redpanda, Redis, Files/serialized data | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 2222 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_dashboard_features.py` | Regression, contract, integration or release test. | F: auth_headers, client, seed_discrepancy, test_activity_feed_and_assignment_queue_are_available, test_dataset_catalog_endpoints_require_auth_and_return_registered_metadata (+3) | app_2, auth_rbac, auth_seed, datetime, models, pytest, sqlalchemy, sqlalchemy.orm | No direct textual caller found | SQLAlchemy/PostgreSQL | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 194 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_data_catalog.py` | Regression, contract, integration or release test. | F: test_catalog_registers_required_assets_and_metadata, test_catalog_rejects_missing_dataset_metadata | data_catalog, json, pytest | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 22 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_data_dictionary.py` | Regression, contract, integration or release test. | F: test_dictionary_exposes_field_level_contracts, test_dictionary_must_link_to_catalog | data_dictionary, json, pytest | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 21 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_data_protection.py` | Regression, contract, integration or release test. | F: test_identifier_tokens_are_deterministic_without_revealing_plaintext, test_protect_payload_is_idempotent_for_already_encrypted_values, test_sensitive_payload_values_are_encrypted_and_round_trip | data_protection | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 27 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_data_quality_layer.py` | Regression, contract, integration or release test. | F: _payload, test_data_quality_accepts_exact_decimal_string, test_data_quality_does_not_accept_out_of_scope_payment_rails, test_data_quality_rejects_boolean_and_malformed_monetary_values, test_data_quality_rejects_non_finite_monetary_values (+7) | data_quality, models, provenance, sqlalchemy, sqlalchemy.orm | No direct textual caller found | SQLAlchemy/PostgreSQL | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 154 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_deletion_workflow.py` | Regression, contract, integration or release test. | F: _session, policy, test_expired_transaction_can_be_deleted_only_after_authorization, test_retained_transaction_is_anonymized_and_audited | action_audit, datetime, deletion_workflow, models, retention_policy, sqlalchemy, sqlalchemy.orm | No direct textual caller found | SQLAlchemy/PostgreSQL | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 44 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_dev_auth_bypass.py` | Regression, contract, integration or release test. | F: limited, local_dev_bypass, protected, test_auth_rate_limiter_is_skipped_for_anonymous_local_bypass, test_bypass_configuration_fails_outside_development (+4) | app_4_advanced_features, auth_rbac, flask, pytest, rate_limiter | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 119 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_developer_api_key_sync.py` | Regression, contract, integration or release test. | C: FakeRedis, RateLimited, Response, Unavailable<br>F: __init__, _b64url_uint, _hmac_service_headers, _service_token, _signed_lifecycle_request (+38) | action_audit, api.dashboard_app, auth_rbac, base64, cryptography.hazmat.primitives.asymmetric, datetime, hashlib, hmac | No direct textual caller found | Redis | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 1476 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_device_risk_auth.py` | Regression, contract, integration or release test. | F: _clean, _create_user, _login, capture_login_otp, client (+9) | app_4_advanced_features, communications.models, datetime, json, models, pytest, test_config, time | No direct textual caller found | SQLAlchemy/PostgreSQL | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 518 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_diagnose_mail_cli.py` | Regression, contract, integration or release test. | C: SMTP<br>F: cli, send, test_diagnostics_report_smtp_configuration_without_exposing_values, test_diagnostics_require_an_explicit_action, test_live_diagnostic_sends_only_one_fixed_recipient_and_hides_code (+2) | __future__, importlib.util, pathlib, pytest, types | No direct textual caller found | HTTP/provider API | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 106 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_disaster_recovery.py` | Regression, contract, integration or release test. | F: test_backup_status_marker_is_machine_readable, test_restore_drill_reports_validation_result, test_restore_validation_checks_structural_and_business_gates, test_restore_validation_detects_integrity_violation, test_restore_validation_rejects_invalid_financial_totals | json, pathlib, pesaguard_backend_pipeline, pesaguard_backend_pipeline.operations, pesaguard_backend_pipeline.operations.validate_restore, pytest | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 93 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_email_catalog.py` | Regression, contract, integration or release test. | F: _payloads, test_catalog_templates_render_light_html_plain_text_and_support_reply_to, test_registry_rejects_missing_or_unexpected_fields_without_sending, test_resend_failure_uses_smtp_once_with_same_request_and_reply_to, test_sensitive_provider_errors_are_redacted_from_logs (+1) | communications.mailer, pytest, types | No direct textual caller found | HTTP/provider API | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 260 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_email_resend.py` | Regression, contract, integration or release test. | C: FailedProvider, Provider, Resend, Response, SMTP<br>F: _stub_mailer_provider, deliver, json, post, reset_email_diagnostic_mode (+18) | communications, communications.core.enums, communications.core.exceptions, communications.core.interfaces, communications.providers.resend, email_service, pytest | No direct textual caller found | HTTP/provider API | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 741 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_email_service_resend.py` | Regression, contract, integration or release test. | F: test_resend_requires_explicit_sender_and_api_key, test_resend_transport_does_not_expose_provider_error_body, test_resend_transport_uses_api_key_idempotency_and_list_unsubscribe | __future__, communications.providers, email_service, unittest.mock | No direct textual caller found | HTTP/provider API | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 85 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_email_smtp.py` | Regression, contract, integration or release test. | C: FakeSMTP<br>F: __enter__, __exit__, __init__, _request, _smtp_environment (+14) | __future__, pesaguard_backend_pipeline.communications.core.enums, pesaguard_backend_pipeline.communications.core.exceptions, pesaguard_backend_pipeline.communications.core.interfaces, pesaguard_backend_pipeline.communications.providers, pytest, smtplib | No direct textual caller found | HTTP/provider API | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 317 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_email_templates.py` | Regression, contract, integration or release test. | F: _application_confirmation, _service, capture, test_account_notice_and_generic_email_use_branded_shell, test_application_submission_email_allows_local_tracking_only_outside_production (+6) | communications.mailer, datetime, email_service, notifier | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 188 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_endpoint_load_test.py` | Regression, contract, integration or release test. | C: Handler<br>F: do_POST, endpoint_server, log_message, test_cli_rejects_unconfirmed_or_missing_hmac_secret_without_traffic, test_cli_writes_an_accepted_local_run_report (+11) | http.server, json, operations, pytest, shared.daraja.validator, sys, threading | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 453 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_enrichment_service.py` | Regression, contract, integration or release test. | F: test_enrichment_adds_merchant_customer_history_risk_device_and_frequency | enrichment_service, ingestion | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 36 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_environment.py` | Regression, contract, integration or release test. | F: _set_valid_production_email_environment, _set_valid_production_url_environment, env_file, test_api_production_template_has_required_keys_and_no_sms_settings, test_cloudflare_r2_configuration_accepts_valid_values (+39) | app, environment, os, pathlib, pytest, re, shared.daraja.config | No direct textual caller found | Kafka/Redpanda, Redis, HTTP/provider API | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 605 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_escalation_actions.py` | Regression, contract, integration or release test. | C: DummyEmailService, DummyResponse<br>F: __init__, build_session, fake_post, send_escalation_notification, test_notify_action_sends_email (+1) | escalation_engine, models, sqlalchemy, sqlalchemy.orm, sys | No direct textual caller found | SQLAlchemy/PostgreSQL, HTTP/provider API | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 134 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_etl_pipeline.py` | Regression, contract, integration or release test. | C: FakeEventStore<br>F: mark_processed, test_elt_transforms_loaded_raw_records_without_mutating_object, test_etl_transforms_and_loads_from_immutable_raw_dataset | etl_pipeline, event_store, ingestion | No direct textual caller found | Files/serialized data | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 45 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_expected_ledger.py` | Regression, contract, integration or release test. | C: FailingStorage<br>F: _csv, _service, open, test_expected_ledger_requires_timezone_and_csv_contract, test_preview_validates_versioned_csv_without_persisting_rows (+4) | action_audit, base_connector, batch_ingestion, datetime, decimal, expected_ledger, io, models | No direct textual caller found | SQLAlchemy/PostgreSQL, Files/serialized data | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 258 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_export_tenant_scoping.py` | Regression, contract, integration or release test. | F: client, test_export_requires_tenant_scope | app_2, pytest, test_config | No direct textual caller found | Files/serialized data | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 18 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_fastapi_control_plane.py` | Regression, contract, integration or release test. | F: _payload, authentication_probe, boom, control_plane, discrepancies (+11) | fastapi, fastapi.testclient, flask, pesaguard.bootstrap, pytest | No direct textual caller found | HTTP/provider API | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 183 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_fcm_outbox.py` | Regression, contract, integration or release test. | F: _session, sender, test_enqueue_is_idempotent_per_tenant_user_and_event, test_worker_marks_successful_delivery_completed, test_worker_retries_transient_delivery_failure | datetime, pesaguard_backend_pipeline.communications.fcm_outbox, sqlalchemy, sqlalchemy.orm | No direct textual caller found | SQLAlchemy/PostgreSQL | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 89 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_features.py` | Regression, contract, integration or release test. | F: test_auto_escalate, test_bulk_assign, test_client, test_filter_presets_get, test_filter_presets_post (+4) | action_audit, app_2, auth_rbac, auth_seed, datetime, importlib, models, os | No direct textual caller found | SQLAlchemy/PostgreSQL | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 270 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_fraud_risk_engine.py` | Regression, contract, integration or release test. | F: test_cumulative_activity_counts_distinct_customer_events, test_cumulative_activity_requires_valid_identity_and_subthreshold_amount, test_cumulative_activity_signal_is_explainable_and_non_blocking, test_daraja_compact_timestamp_uses_kenya_local_hour_for_time_risk, test_detection_latency_uses_event_time_not_decision_age (+10) | datetime, fraud_risk_engine, pytest | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 174 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_frontend_dashboard.py` | Regression, contract, integration or release test. | F: read, test_accessibility_markup, test_app_memory_only_token, test_app_rejects_insecure_urls, test_app_safe_dom_and_masking (+9) | __future__, pathlib, pytest, re | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 134 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_generate_synthetic_dataset.py` | Regression, contract, integration or release test. | F: test_synthetic_dataset_is_tenant_scoped_and_complete | models, operations.generate_synthetic_dataset, sqlalchemy, sqlalchemy.orm | No direct textual caller found | SQLAlchemy/PostgreSQL | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 39 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_google_oidc.py` | Regression, contract, integration or release test. | C: _TestJwksClient<br>F: __init__, _id_token, _mock_token_exchange, _start_flow, client (+13) | __future__, app_4_advanced_features, cryptography.hazmat.primitives.asymmetric, datetime, jwt, models, pytest, types | No direct textual caller found | SQLAlchemy/PostgreSQL | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 400 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_ground_truth_certification.py` | Regression, contract, integration or release test. | F: test_register_and_validate_approved_business_cases, test_validation_does_not_certify_a_sample_without_positive_cases, test_validation_reports_false_positive_and_false_negative_metrics | datetime, models, operations.ground_truth_certification, sqlalchemy, sqlalchemy.orm | No direct textual caller found | SQLAlchemy/PostgreSQL | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 132 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_iam_foundation.py` | Regression, contract, integration or release test. | F: client, iam_token, test_external_identity_and_role_binding_are_tenant_scoped, test_oidc_client_secret_is_encrypted_at_rest, test_payload_encryption_key_is_required_outside_development (+4) | app_4_advanced_features, auth_rbac, data_protection, jwt, models, pytest, test_config | No direct textual caller found | SQLAlchemy/PostgreSQL | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 412 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_ingestion.py` | Regression, contract, integration or release test. | C: FakeEventStore<br>F: __init__, mark_processed, mpesa_payload, test_all_source_adapters_share_one_envelope_contract, test_connector_emit_accepts_sources_without_transaction_timestamp (+11) | connectors.registry, dataclasses, importlib, ingestion | No direct textual caller found | Files/serialized data | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 257 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_insecure_secret_guard.py` | Regression, contract, integration or release test. | F: test_api_auth_cannot_be_disabled_in_staging_or_production, test_insecure_jwt_bootstrap_secret_is_limited_to_dev_and_test | auth_rbac, pytest | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 34 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_integration_end_to_end.py` | Regression, contract, integration or release test. | F: test_metrics_payload_is_prometheus_text, test_operational_documents_are_present | __future__, json, logging, metrics, models, os, pathlib, pytest | No direct textual caller found | SQLAlchemy/PostgreSQL | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 45 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_internal_api_contract.py` | Regression, contract, integration or release test. | F: test_private_internal_contract_covers_all_core_service_routes, test_private_routes_are_not_published_in_customer_openapi | json, pathlib, yaml | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 53 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_kafka_lag_live.py` | Regression, contract, integration or release test. | F: _bootstrap_servers, _create_topic, _live_broker_enabled, test_broker_consumer_lag_is_empty_when_kafka_is_not_configured, test_broker_consumer_lag_reads_env_configured_topics (+2) | __future__, event_bus, json, kafka, kafka.admin, os, pytest, uuid | No direct textual caller found | Kafka/Redpanda | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 126 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_least_privilege_authorization.py` | Regression, contract, integration or release test. | F: _read_route_audit, test_customer_scopes_must_be_known_and_sorted, test_discrepancy_replay_permission_is_limited_to_operator_roles, test_every_mapped_endpoint_requires_known_permission, test_internal_scopes_never_customer_visible (+11) | auth_rbac, authorization_policy, pathlib, pytest, sys | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 210 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_lifecycle_integrity.py` | Regression, contract, integration or release test. | F: test_data_lifecycle_requires_archive_before_delete, test_discrepancy_event_records_cannot_be_updated_or_deleted, test_discrepancy_lifecycle_rejects_resolution_regression, test_invalid_data_can_be_quarantined_and_then_deleted, test_reconciliation_lifecycle_allows_forward_progression (+1) | lifecycle, models, pytest, sqlalchemy, sqlalchemy.orm | No direct textual caller found | SQLAlchemy/PostgreSQL | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 67 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_lineage.py` | Regression, contract, integration or release test. | F: test_lineage_trace_connects_source_and_processing_stages | lineage, models, sqlalchemy, sqlalchemy.orm | No direct textual caller found | SQLAlchemy/PostgreSQL | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 19 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_live_traceability.py` | Regression, contract, integration or release test. | F: test_gateway_postgres_kafka_consumer_reconciliation_notification_traceability | __future__, json, os, pathlib, pytest, requests, sqlalchemy, uuid | No direct textual caller found | SQLAlchemy/PostgreSQL, Kafka/Redpanda, HTTP/provider API | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 87 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_localization_fallback.py` | Regression, contract, integration or release test. | F: test_camel_case_english_fallback, test_email_service_uses_locale_aware_subject_and_body, test_existing_translation_is_returned_without_fallback, test_ke_formatters_use_kenya_conventions, test_locale_updates_are_normalized_on_persist (+5) | app_4_advanced_features, email_service, json, localization_utils, pathlib, sys, tenant_settings | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 123 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_login_attempt_protection.py` | Regression, contract, integration or release test. | C: SharedBackend<br>F: __init__, _clean, client, is_allowed, record_distinct (+10) | action_audit, app_4_advanced_features, auth_rbac, datetime, models, pytest, rate_limiter, test_config | No direct textual caller found | SQLAlchemy/PostgreSQL, Redis | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 380 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_login_hardening.py` | Regression, contract, integration or release test. | F: _clean, client, test_login_requires_an_email_address_and_normalizes_it, test_login_requires_tenant_when_email_matches_multiple_accounts, test_login_uses_generic_failure_and_audits_authentication_events | action_audit, app_4_advanced_features, datetime, models, pytest, test_config | No direct textual caller found | SQLAlchemy/PostgreSQL | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 154 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_mail_diagnostics.py` | Regression, contract, integration or release test. | C: SMTP<br>F: _configure_mail_env, test_mail_config_report_exposes_sanitized_smtp_verification_failure, test_mail_config_report_is_sanitized_and_includes_provider_errors, verify | __future__, communications | No direct textual caller found | HTTP/provider API | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 69 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_mpesa_configuration.py` | Regression, contract, integration or release test. | F: _organization_id, _save, fake_request, mpesa_service, rejected_authentication (+18) | action_audit, importlib, json, models, mpesa_configuration, mpesa_integration_service, pytest, sqlalchemy | No direct textual caller found | SQLAlchemy/PostgreSQL, HTTP/provider API | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 699 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_mpesa_operations.py` | Regression, contract, integration or release test. | C: FakeIngestion<br>F: _initiate, _successful_result, fake_request, ingest_mpesa_operation, operation_context (+7) | action_audit, datetime, event_store, importlib, json, models, mpesa_configuration, mpesa_integration_service | No direct textual caller found | SQLAlchemy/PostgreSQL | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 387 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_mpesa_stk.py` | Regression, contract, integration or release test. | C: FakeIngestion<br>F: _successful_callback, fake_request, ingest, stk_context, test_legacy_stk_service_import_uses_mpesa_integration_module (+3) | action_audit, datetime, event_store, importlib, json, models, mpesa_configuration, mpesa_integration_service | No direct textual caller found | SQLAlchemy/PostgreSQL | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 264 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_normalization.py` | Regression, contract, integration or release test. | F: test_amount_normalization_rejects_rounding_and_unsupported_precision, test_normalizes_financial_values_and_eat_timestamp, test_normalizes_provider_type_and_status_aliases | normalization, pytest | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 33 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_observability_otel.py` | Regression, contract, integration or release test. | C: FakeFastAPIInstrumentor, FakeFlaskInstrumentor, FakeKafkaInstrumentor, FakeTracerProvider<br>F: __init__, instrument, instrument_app, missing_kafka_python, test_extract_preserves_otel_sdk_contract_when_available (+9) | __future__, observability, pytest, types | No direct textual caller found | Kafka/Redpanda | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 164 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_openapi_contract.py` | Regression, contract, integration or release test. | F: test_authoritative_contract_operations_match_registered_routes, test_authoritative_openapi_contract_covers_required_domains, test_dashboard_http_errors_include_contract_request_id, test_root_server_contract_operations_match_registered_dashboard_routes, test_runtime_contract_uses_root_server_for_legacy_dashboard_routes | api.dashboard_app, app_4_advanced_features, json, pathlib, re | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 195 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_otp.py` | Regression, contract, integration or release test. | F: _as_utc, db, test_issued_otp_is_six_digits_hmac_hashed_and_expires_after_five_minutes, test_otp_allows_five_checks_then_wipes_the_hash, test_otp_cooldown_and_resend_invalidate_the_previous_code | __future__, communications, communications.domain, communications.models, datetime, pytest, sqlalchemy, sqlalchemy.orm | No direct textual caller found | SQLAlchemy/PostgreSQL, HTTP/provider API | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 127 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_partitioning.py` | Regression, contract, integration or release test. | F: test_event_key_preserves_tenant_provider_and_transaction_ordering, test_query_dimensions_are_explicit_and_bounded, test_raw_objects_use_tenant_source_and_date_partitions | datetime, partitioning | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 26 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_password_credentials.py` | Regression, contract, integration or release test. | F: _clean, client, mock_password_reset_email_delivery, test_argon2id_credential_rotation_history_and_single_use_reset | app_4_advanced_features, communications.models, models, pytest, types | No direct textual caller found | SQLAlchemy/PostgreSQL | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 136 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_password_policy.py` | Regression, contract, integration or release test. | C: BreachResponse<br>F: _clean, client, test_common_maximum_and_breached_passwords_are_rejected, test_passphrase_policy_change_and_admin_reset | app_4_advanced_features, auth_rbac, hashlib, models, pytest, test_config | No direct textual caller found | SQLAlchemy/PostgreSQL, HTTP/provider API | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 146 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_password_reset_links.py` | Regression, contract, integration or release test. | F: _accepted_email, _register_verified_user, _reset_token, client, resend_failure (+11) | action_audit, app_4_advanced_features, communications, communications.models, communications.webhooks, datetime, fastapi.testclient, hashlib | No direct textual caller found | SQLAlchemy/PostgreSQL, HTTP/provider API | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 450 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_performance_benchmarks.py` | Regression, contract, integration or release test. | F: test_benchmark_html_escapes_report_data_and_json_is_machine_readable, test_http_load_runner_blocks_production_domain, test_postgres_benchmark_rejects_unsafe_targets_before_connecting, test_redis_benchmark_rejects_non_loopback_targets_before_connecting, test_synthetic_fraud_benchmark_uses_tenant_partitioned_history (+1) | __future__, json, operations, performance.benchmarks, performance.benchmarks.report, pytest | No direct textual caller found | Redis | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 79 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_phase1_full_integrity.py` | Regression, contract, integration or release test. | F: _assert_exit_gates, _count, _payload, _store, attempt (+13) | __future__, concurrent.futures, datetime, event_store, hashlib, models, sqlalchemy, sqlalchemy.orm | No direct textual caller found | SQLAlchemy/PostgreSQL | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 496 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_phase1_integrity.py` | Regression, contract, integration or release test. | F: _payload, _store, submit, test_conflicting_replay_is_quarantined_in_caller_session, test_conflicting_replay_is_quarantined_without_creating_second_transaction (+5) | concurrent.futures, event_store, lifecycle, models, sqlalchemy, sqlalchemy.orm | No direct textual caller found | SQLAlchemy/PostgreSQL | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 171 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_phase3_reconciliation.py` | Regression, contract, integration or release test. | F: record, test_golden_dataset_is_100_percent_correct, test_ground_truth_capture_is_immutable_and_measureable, test_invalid_input_is_exception_and_pending_candidate_is_not_silent, test_legacy_reconciliation_does_not_round_sub_cent_amount_into_a_match (+8) | datetime, json, models, pathlib, pytest, reconciliation_engine, sqlalchemy, sqlalchemy.orm | No direct textual caller found | SQLAlchemy/PostgreSQL | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 182 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_phase4_event_bus.py` | Regression, contract, integration or release test. | C: BatchProducer, CapturingProducer, FakeRedis, Future, TransactionalHandler<br>F: __call__, __init__, _event, flush, get (+18) | event_bus, event_consumer, json, logging_utils, metrics, observability, producer, pytest | No direct textual caller found | Redis | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 364 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_phase5_observability.py` | Regression, contract, integration or release test. | C: Producer<br>F: send, test_application_business_retry_and_lag_metrics_are_recorded, test_data_quality_metrics_accept_dimension_scores, test_phase5_alert_rules_cover_required_failure_domains, test_pipeline_metrics_record_tenant_scoped_outcomes_and_latency (+2) | data_quality, event_bus, event_consumer, json, logging, logging_utils, metrics, pathlib | No direct textual caller found | Kafka/Redpanda | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 108 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_phase6_e2e_traceability.py` | Regression, contract, integration or release test. | C: CapturingProducer, Future<br>F: _json_logs, fake_slack, gateway, get, send (+1) | __future__, action_audit, alerting_consumer, alerting_service, app, event_bus, event_consumer, importlib | No direct textual caller found | SQLAlchemy/PostgreSQL, Kafka/Redpanda | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 290 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_phase6_observability_runtime.py` | Regression, contract, integration or release test. | C: _FakeRedisClient, _FlakyRedis<br>F: __init__, execute, expire, get, hgetall (+18) | __future__, metrics, os, pathlib, pytest, sqlalchemy, subprocess, sys | No direct textual caller found | SQLAlchemy/PostgreSQL, Redis | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 247 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_phase8_backup_dr.py` | Regression, contract, integration or release test. | C: TestRecoveryScenarios<br>F: _has_pg_dump, monkeypatch_backup_env, test_bad_migration_recovery, test_create_backup_invokes_pg_dump_with_correct_args, test_create_backup_produces_encrypted_artifact (+17) | __future__, datetime, gzip, json, os, pathlib, pesaguard_backend_pipeline, pytest | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 377 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_phase8_release_gate.py` | Regression, contract, integration or release test. | F: complete_evidence, test_phase8_cli_reads_evidence_without_printing_references, test_phase8_gate_accepts_complete_evidence_for_exact_staged_artifact, test_phase8_gate_blocks_artifact_or_staging_revision_mismatch, test_phase8_gate_blocks_missing_approvals_and_external_evidence | json, pathlib, sys, verify_phase8_release | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 83 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_phase_manager.py` | Regression, contract, integration or release test. | F: test_business_readiness_items, test_phase_count, test_phase_titles | phase_manager, sys | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 33 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_postgres_concurrency.py` | Regression, contract, integration or release test. | F: _reconciliation_case, attempt, create_session, fail_audit, persist (+8) | __future__, action_audit, app_4_advanced_features, batch_ingestion, datetime, event_store, expected_ledger, io | No direct textual caller found | SQLAlchemy/PostgreSQL, Files/serialized data | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 450 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_production_integration_smoke.py` | Regression, contract, integration or release test. | F: configure_minimal_environment, fake_healthy_request, fake_request, test_authenticated_read_requires_token, test_otel_endpoint_validation_does_not_claim_delivery (+7) | __future__, importlib.util, pathlib | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 117 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_production_readiness_gates.py` | Regression, contract, integration or release test. | F: _reload_health, delayed_redis_check, successful_check, test_development_keeps_redis_and_kafka_optional, test_explicit_health_gate_overrides_environment_default (+6) | health, importlib, threading | No direct textual caller found | Kafka/Redpanda, Redis | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 218 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_provenance_ingestion_atomic.py` | Regression, contract, integration or release test. | F: _payload, _store, fail_provenance, test_callback_tenant_spoofing_fails_before_transaction_acceptance, test_m_pesa_ingestion_persists_transaction_and_provenance_together (+3) | event_store, models, provenance | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 130 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_public_contact.py` | Regression, contract, integration or release test. | C: AllowedRedisLimiter, EmptyQuery, RacingSession, ReservationLimiter<br>F: __getattr__, __init__, authenticate_as, commit, deliver (+57) | action_audit, assisted_onboarding_intake, auth_rbac, base64, communications.core.exceptions, communications.core.interfaces, communications.models, communications.providers.resend | No direct textual caller found | SQLAlchemy/PostgreSQL, Redis, HTTP/provider API | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 2820 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_public_contact_lifecycle.py` | Regression, contract, integration or release test. | C: SessionCapture<br>F: __init__, add, test_customer_cannot_reopen_a_closed_request, test_initial_status_is_recorded_with_customer_actor, test_transition_records_status_and_resolution_timestamps | datetime, public_contact_lifecycle, pytest, types | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 79 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_public_contact_status_migration.py` | Regression, contract, integration or release test. | F: _migration_module, test_status_history_migration_expands_statuses_and_enforces_append_only | alembic.migration, alembic.operations, importlib.util, pathlib, pytest, sqlalchemy, sqlalchemy.exc | No direct textual caller found | SQLAlchemy/PostgreSQL | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 63 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_public_request_tracking.py` | Regression, contract, integration or release test. | C: AllowedRedisLimiter, MemoryR2<br>F: _create_request, _create_tracking_token, delete, fake_send, is_allowed (+8) | communications.mailer, communications.models, communications.providers.resend, datetime, flask, io, models, public_contact_lifecycle | No direct textual caller found | SQLAlchemy/PostgreSQL, Redis, R2/object storage, HTTP/provider API | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 490 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_public_status.py` | Regression, contract, integration or release test. | C: FakeMailer, Response, TimedOutProbe<br>F: __init__, configuration_error, fake_get, fake_probe, json (+29) | __future__, base64, concurrent.futures, datetime, flask, hashlib, hmac, json | No direct textual caller found | SQLAlchemy/PostgreSQL, Kafka/Redpanda, Redis, HTTP/provider API | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 850 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_r2_storage.py` | Regression, contract, integration or release test. | C: FakeR2Client<br>F: __init__, delete_object, get_object, put_object, test_document_object_key_is_tenant_scoped_and_sanitized (+4) | io, pesaguard_backend_pipeline.batch_ingestion, pesaguard_backend_pipeline.r2_storage, sys, types | No direct textual caller found | R2/object storage, Files/serialized data | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 130 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_rate_limiter_production_fail_closed.py` | Regression, contract, integration or release test. | F: test_development_can_explicitly_use_memory_when_redis_unavailable, test_production_rate_limiter_fails_closed_without_redis | rate_limiter | No direct textual caller found | Redis | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 32 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_rate_limiter_redis_keys.py` | Regression, contract, integration or release test. | C: _RedisClient<br>F: __init__, delete, eval, test_distinct_attempts_use_separate_bounded_key_from_token_bucket, test_in_memory_distinct_attempt_tracking_has_a_hard_cap (+2) | __future__, rate_limiter | No direct textual caller found | Redis | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 111 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_rbac_enforcement.py` | Regression, contract, integration or release test. | F: client, test_viewer_cannot_access_admin_only_route | app_2, importlib, pytest, test_config | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 24 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_readiness_hardening.py` | Regression, contract, integration or release test. | C: FakeClient, FakeConnection, FakeJob, FakeProducer, FakeQueue (+1)<br>F: __enter__, __exit__, __init__, bootstrap_connected, close (+30) | api, app, app_2, auth_rbac, background_tasks, builtins, health, importlib | No direct textual caller found | SQLAlchemy/PostgreSQL, Kafka/Redpanda, Redis | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 838 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_realtime_pipeline.py` | Regression, contract, integration or release test. | F: _received, test_realtime_pipeline_preserves_lineage_across_stages | event_bus, realtime_pipeline | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 42 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_realtime_worker.py` | Regression, contract, integration or release test. | F: test_realtime_stages_have_independent_topics_and_groups | realtime_worker, topics | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 10 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_reconciliation.py` | Regression, contract, integration or release test. | F: make_event, make_internal_record, test_ambiguous_equal_candidates_require_manual_review, test_amount_within_tolerance_is_reviewed_not_auto_matched, test_duplicate_transaction_is_flagged_without_double_alerting (+6) | importlib, reconciliation_engine | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 137 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_reconciliation_ambiguity.py` | Regression, contract, integration or release test. | F: test_reconciliation_refuses_tied_non_reference_candidates, test_reconciliation_still_selects_a_single_clear_candidate | datetime, reconciliation_engine | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 72 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_reconciliation_batch.py` | Regression, contract, integration or release test. | F: fake_process, test_polled_batch_counts_failures_and_commits_only_successes, test_polled_batch_preserves_partition_order_and_bounds_batch | reconciliation_job, types | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 37 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_reconciliation_evaluation.py` | Regression, contract, integration or release test. | F: test_automatic_match_requires_a_predicted_ledger_id, test_empty_ground_truth_is_unavailable_not_zero_performance, test_evaluation_reports_precision_recall_review_rate_and_coverage, test_identifiers_are_normalized_but_invalid_types_are_rejected, test_missing_required_fields_are_rejected (+4) | pytest, reconciliation_evaluation | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 100 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_reconciliation_missing_ledger_timestamp.py` | Regression, contract, integration or release test. | F: test_exact_reference_and_amount_without_ledger_timestamp_requires_review, test_missing_timestamp_does_not_trigger_guard_for_unrelated_reference | reconciliation_engine | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 59 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_reconciliation_quality_gate.py` | Regression, contract, integration or release test. | F: event, ledger, test_missing_or_ambiguous_event_timestamp_fails_closed, test_missing_transaction_id_fails_closed_before_candidate_selection, test_non_positive_amount_fails_closed_before_matching (+1) | reconciliation_engine | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 62 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_reconciliation_release_gate.py` | Regression, contract, integration or release test. | F: test_release_gate_blocks_empty_or_small_datasets, test_release_gate_blocks_metrics_that_fail_policy, test_release_gate_blocks_non_holdout_or_missing_provenance, test_release_gate_blocks_unavailable_metrics_instead_of_treating_them_as_zero, test_release_gate_passes_only_with_holdout_provenance_and_review (+2) | pytest, reconciliation_release_gate | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 88 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_reconciliation_scope_guard.py` | Regression, contract, integration or release test. | F: evaluate, test_class_engine_rejects_explicit_scope_conflict_before_matching, test_explicit_cross_tenant_candidate_never_auto_matches, test_explicit_provider_account_and_currency_conflicts_fail_closed, test_matching_scoped_candidate_keeps_existing_exact_match_behavior | reconciliation_engine | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 90 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_reconciliation_scoring_decimal.py` | Regression, contract, integration or release test. | F: _event, _record, test_amount_evidence_uses_exact_decimal_arithmetic, test_decimal_amount_mismatch_is_not_rounded_into_an_exact_match, test_invalid_amounts_never_contribute_positive_amount_evidence | pytest, reconciliation_scoring | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 35 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_reconciliation_state.py` | Regression, contract, integration or release test. | C: Connector, FakeEngine, Future, Producer, Registry<br>F: __init__, _event, fetch_candidate_records, flush, get (+8) | action_audit, decimal, event_store, json, models, reconciliation_job, sqlalchemy, sqlalchemy.orm | No direct textual caller found | SQLAlchemy/PostgreSQL | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 332 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_reconciliation_utils.py` | Regression, contract, integration or release test. | F: test_daraja_and_iso_timestamps_compare_in_utc, test_exact_match_by_reference_and_amount, test_normalize_daraja_flat_c2b, test_time_window_match_by_ref_and_time, test_validate_signature_hex | datetime, importlib, os, reconciliation_utils, sys | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 59 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_redis_cache.py` | Regression, contract, integration or release test. | C: FakeRedis<br>F: __init__, execute, get, pipeline, set (+3) | app, app_2, importlib, models, os, pytest, redis, sys | No direct textual caller found | Redis | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 131 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_redis_recovery.py` | Regression, contract, integration or release test. | C: _ClosableClient<br>F: __init__, close, mget, test_rate_limiter_discards_stale_client_pool, test_shared_metrics_invalidates_stale_redis_client | metrics, rate_limiter | No direct textual caller found | Redis | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 47 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_registration_hardening.py` | Regression, contract, integration or release test. | F: _clean, _expire_resend_cooldown, _reset_registration_route_limiter, accepted, client (+7) | action_audit, app_4_advanced_features, communications.mailer, communications.models, datetime, models, pesaguard_backend_pipeline.rate_limiter, pytest | No direct textual caller found | SQLAlchemy/PostgreSQL, HTTP/provider API | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 370 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_registry_datasource_client.py` | Regression, contract, integration or release test. | F: make_client, test_auth_failure_is_configuration_error, test_identifier_choice_is_exactly_one, test_invalid_payload_fails_closed, test_local_http_is_allowed_only_in_development (+6) | pesaguard_backend_pipeline.registry_datasource_client, pytest, requests, unittest.mock | No direct textual caller found | HTTP/provider API | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 123 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_release_workflow_security.py` | Regression, contract, integration or release test. | F: _workflow, test_ci_and_release_run_fatal_lint_and_undefined_name_checks, test_ci_workflows_never_enable_unrestricted_webhook_sources, test_release_promotes_only_staging_verified_digest_after_manual_request, test_service_integration_uses_a_dedicated_kafka_gate | pathlib, yaml | No direct textual caller found | Kafka/Redpanda | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 85 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_request_management_foundation.py` | Regression, contract, integration or release test. | C: SessionCapture<br>F: __init__, add, request_record, test_arbitrary_request_transition_is_rejected, test_supported_request_transitions | datetime, public_contact_lifecycle, pytest, types | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 80 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_resend_live_cli.py` | Regression, contract, integration or release test. | F: accepted, cli, send, test_live_runner_targets_fixed_inbox_and_reports_all_email_events, test_live_sends_require_explicit_flag (+3) | importlib.util, pathlib, pytest, types | No direct textual caller found | HTTP/provider API | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 145 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_resend_provider.py` | Regression, contract, integration or release test. | F: request, test_resend_provider_escapes_untrusted_message_and_rejects_untrusted_action_url, test_resend_provider_requires_api_key_and_verified_sender, test_resend_provider_sends_branded_multipart_payload_with_idempotency, test_resend_provider_treats_auth_and_validation_errors_as_permanent (+1) | __future__, pesaguard_backend_pipeline.communications.core.enums, pesaguard_backend_pipeline.communications.core.exceptions, pesaguard_backend_pipeline.communications.core.interfaces, pesaguard_backend_pipeline.communications.providers.resend, pytest, unittest.mock | No direct textual caller found | HTTP/provider API | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 96 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_retention_cleanup.py` | Regression, contract, integration or release test. | F: test_cleanup_retention_deletes_older_records | datetime, importlib, os, pesaguard_backend_pipeline.action_audit, pesaguard_backend_pipeline.models, pesaguard_backend_pipeline.retention_cleanup, sqlalchemy, sqlalchemy.orm | No direct textual caller found | SQLAlchemy/PostgreSQL | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 60 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_retention_policy.py` | Regression, contract, integration or release test. | F: test_configured_retention_policy_covers_required_categories, test_retention_policy_rejects_incomplete_rules | json, pytest, retention_policy | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 27 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_reversal_lifecycle_integration.py` | Regression, contract, integration or release test. | F: _reversal_event, _row, _session_with_rows, _stored_row, test_adapter_uses_database_columns_for_scope_and_identity (+8) | decimal, pesaguard_backend_pipeline.models, pesaguard_backend_pipeline.reversal_lifecycle_integration, sqlalchemy, sqlalchemy.orm | No direct textual caller found | SQLAlchemy/PostgreSQL | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 182 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_scheduled_reports.py` | Regression, contract, integration or release test. | F: _transaction, test_scheduled_reports_count_and_discover_only_tenant_scoped_transactions | importlib, models, operations.scheduled_reports, sqlalchemy, sqlalchemy.orm | No direct textual caller found | SQLAlchemy/PostgreSQL | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 50 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_schema_compatibility.py` | Regression, contract, integration or release test. | F: _schema, test_breaking_changes_require_explicit_review, test_compatibility_report_can_be_used_for_migration_review, test_numeric_temporal_and_rename_changes_are_breaking, test_openapi_gate_detects_removed_endpoint_method_and_response (+1) | pytest, schema_compatibility | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 47 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_schema_lineage_hardening.py` | Regression, contract, integration or release test. | F: test_lineage_entries_are_deeply_immutable, test_schema_registry_accepts_only_explicit_versions | data_lineage, pytest, schema_evolution | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 33 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_schema_registry.py` | Regression, contract, integration or release test. | F: test_schema_registry_files_are_machine_readable_and_structurally_valid | json, jsonschema, pathlib | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 16 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_schema_validation.py` | Regression, contract, integration or release test. | F: test_canonical_schema_rejects_invalid_currency, test_canonical_schema_rejects_missing_financial_fields, test_consumer_boundary_rejects_invalid_event_envelope, test_consumer_dead_letters_invalid_event_before_handler | event_bus, event_consumer, pytest, schema_validation | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 43 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_security_event_instrumentation.py` | Regression, contract, integration or release test. | C: BrokenRedisLimiter, _OtpTable<br>F: _ensure_otp_schema, _reset_security_counter, _security_count, _spy_on_security_events, broken_metric (+19) | __future__, api.dashboard_app, auth_rbac, communications, communications.models, communications.webhooks, datetime, flask | No direct textual caller found | SQLAlchemy/PostgreSQL, Redis | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 327 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_sentry_observability.py` | Regression, contract, integration or release test. | F: test_init_sentry_handles_existing_sdk_path, test_init_sentry_handles_missing_dsn, test_init_sentry_skips_blank_or_malformed_dsn, test_load_dotenv_file_populates_sentry_settings | importlib, os, pathlib | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 56 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_session_lifecycle_fail_closed.py` | Regression, contract, integration or release test. | C: _BrokenSession<br>F: __init__, close, execute, rollback, test_missing_session_id_is_rejected_in_production_like_environments (+3) | auth_rbac, pytest | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 78 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_session_management.py` | Regression, contract, integration or release test. | F: _clean, client, test_idle_expiry_marks_session_expired_and_rejects_access, test_refresh_token_lifetime_is_capped_by_role_and_session_absolute_expiry, test_session_creation_renewal_device_logout_and_global_logout (+1) | app_4_advanced_features, auth_rbac, datetime, jwt, models, pytest, test_config | No direct textual caller found | SQLAlchemy/PostgreSQL | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 233 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_settlement_arrival_algorithms.py` | Regression, contract, integration or release test. | F: observations, test_cross_tenant_provider_account_and_currency_history_is_excluded, test_estimator_returns_scoped_empirical_window_and_never_authorizes_posting, test_incomplete_history_fails_closed_even_with_enough_samples, test_invalid_configuration_fails_closed (+6) | datetime, pytest, settlement_arrival_algorithms | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 141 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_smart_reconciliation_algorithms.py` | Regression, contract, integration or release test. | F: test_bad_algorithm_parameters_fail_closed, test_candidate_score_does_not_hide_reference_or_phone_conflicts, test_candidate_score_exposes_evidence_and_conflicts, test_engine_shadow_mode_is_opt_in_and_does_not_change_legacy_decision, test_fallback_fingerprint_accepts_amount_time_and_reference_without_phone (+23) | datetime, pesaguard_backend_pipeline.smart_reconciliation_algorithms, pytest, reconciliation_engine | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 366 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_source_contracts.py` | Regression, contract, integration or release test. | F: test_invalid_source_contract_never_reaches_event_store, test_mpesa_contract_rejects_malformed_phone, test_provider_contracts_reject_missing_required_fields | ingestion, pytest, source_contracts, tests.test_ingestion | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 36 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_status_email_templates.py` | Regression, contract, integration or release test. | F: test_all_status_lifecycle_templates_render_html_and_plain_text, test_status_email_template_escapes_untrusted_event_content | status_email_templates | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 39 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_streaming_alignment.py` | Regression, contract, integration or release test. | F: test_late_arriving_event, test_recent_event_not_late | datetime, reconciliation_engine, zoneinfo | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 30 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_support_sla.py` | Regression, contract, integration or release test. | F: test_sla_deadline_respects_business_hours_weekends_and_holidays | datetime, support_sla | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 18 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_tenant_organization_service.py` | Regression, contract, integration or release test. | F: _build_service, test_legacy_organization_imports_use_domain_modules, test_organization_owner_must_belong_to_the_same_tenant, test_organization_service_supports_tenant_scoped_orgs_and_teams, test_organization_service_tracks_configuration_limits_and_usage | __future__, importlib, models, sqlalchemy, sqlalchemy.orm, tenant_organization_service | No direct textual caller found | SQLAlchemy/PostgreSQL | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 121 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_tenant_scope_constraints.py` | Regression, contract, integration or release test. | F: engine, test_database_rejects_empty_tenant_ids | communications.models, pesaguard_backend_pipeline.models, pytest, sqlalchemy, sqlalchemy.orm | No direct textual caller found | SQLAlchemy/PostgreSQL | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 209 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_token_revocation.py` | Regression, contract, integration or release test. | F: _clean, client, test_revocation_levels_and_emergency_global_revoke | app_4_advanced_features, models, pytest, test_config | No direct textual caller found | SQLAlchemy/PostgreSQL | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 115 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_transaction_lifecycle_algorithms.py` | Regression, contract, integration or release test. | F: original, reversal, test_cumulative_confirmed_reversals_cannot_exceed_original_amount, test_duplicate_reversal_id_is_reviewed, test_invalid_argument_shapes_are_rejected (+5) | datetime, pesaguard_backend_pipeline.transaction_lifecycle_algorithms, pytest | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 117 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_transaction_outbox.py` | Regression, contract, integration or release test. | F: _payload, test_accepted_transaction_and_outbox_are_committed_together, test_duplicate_transaction_does_not_create_second_outbox_row, test_exhausted_outbox_is_atomically_dead_lettered, test_outbox_claim_and_failure_release_are_replayable (+2) | background_tasks, event_store, models, os, producer, sqlalchemy, sqlalchemy.orm | No direct textual caller found | SQLAlchemy/PostgreSQL, Kafka/Redpanda | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 150 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_transaction_routes.py` | Regression, contract, integration or release test. | C: CapturingImportService, StaleDraftImportService<br>F: _create, _transaction_payload, dashboard_api, enqueue, submit (+23) | __future__, action_audit, auth_rbac, auth_seed, background_tasks, batch_ingestion, dataclasses, datetime | No direct textual caller found | SQLAlchemy/PostgreSQL, Files/serialized data | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 1381 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_transformation_store.py` | Regression, contract, integration or release test. | F: test_transformation_records_are_append_only_and_replay_safe | models, sqlalchemy, sqlalchemy.orm, transformation_store | No direct textual caller found | SQLAlchemy/PostgreSQL | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 42 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_webhook_manager.py` | Regression, contract, integration or release test. | C: FakePool, FakeResponse<br>F: __init__, close, release_conn, request, test_permanently_failed_webhook_sends_alert_from_alerts_sender (+6) | models, pytest, sqlalchemy, sqlalchemy.orm, types, webhook_manager, webhook_transport | No direct textual caller found | SQLAlchemy/PostgreSQL | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 192 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_workflow_api.py` | Regression, contract, integration or release test. | C: StubEmailService, StubR2Storage<br>F: __init__, delete, enqueue, open_stream, put_stream (+21) | action_audit, app_2, auth_rbac, auth_seed, datetime, decimal, importlib, io | No direct textual caller found | SQLAlchemy/PostgreSQL, R2/object storage, Files/serialized data | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 1577 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_workflow_scheduler.py` | Regression, contract, integration or release test. | C: FakeRegistry, Response<br>F: fake_post, fake_process, from_env, get_connector, raise_for_status (+7) | action_audit, datetime, models, reconciliation_job, sqlalchemy, sqlalchemy.orm, types, workflow_models | No direct textual caller found | SQLAlchemy/PostgreSQL | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 405 |
| `api.pesaguard/pesaguard_backend_pipeline/tests/test_workflow_scheduler_import.py` | Regression, contract, integration or release test. | C: WorkflowSchedulerImportTests<br>F: test_worker_imports_do_not_duplicate_audit_table | os, pathlib, subprocess, sys, unittest | No direct textual caller found | Test fixtures/mocks | This is the test module | Test coverage module; implementation responsibility remains elsewhere. | KEEP; update imports during migration. | 32 |
| `api.pesaguard/pesaguard_backend_pipeline/topics.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: provision_topics | __future__, kafka, kafka.admin, logging, os, sys, typing | api.pesaguard/.venv/lib/python3.12/site-packages/kafka/consumer/group.py, api.pesaguard/.venv/lib/python3.12/site-packages/kafka/consumer/subscription_state.py, api.pesaguard/.venv312/lib/python3.12/site-packages/kafka/consumer/group.py, api.pesaguard/.venv312/lib/python3.12/site-packages/kafka/consumer/subscription_state.py, api.pesaguard/pesaguard_backend_pipeline/communications/events.py; +4 more | Kafka/Redpanda | 3 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 343 |
| `api.pesaguard/pesaguard_backend_pipeline/transaction_lifecycle_algorithms.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: _amount, _first, _scope_value, _timestamp, assess_reversal_lifecycle | __future__, datetime, decimal, typing | api.pesaguard/pesaguard_backend_pipeline/reversal_lifecycle_integration.py | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 191 |
| `api.pesaguard/pesaguard_backend_pipeline/transaction_routes.py` | Application or supporting implementation; responsibility assessed from name and package context. | None | pathlib, pesaguard.modules.transactions.presentation, sys | api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py, api.pesaguard/pesaguard_backend_pipeline/app.py | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Compatibility/transition surface; not a permanent implementation owner. | KEEP temporary / MOVE callers / REMOVE shim. | 12 |
| `api.pesaguard/pesaguard_backend_pipeline/transformation_store.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: record_transformation_stage | __future__, datetime, hashlib, json, models, typing, uuid | api.pesaguard/pesaguard_backend_pipeline/event_store.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_transformation_store.py | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 53 |
| `api.pesaguard/pesaguard_backend_pipeline/utils/__init__.py` | Application or supporting implementation; responsibility assessed from name and package context. | None | None | No direct textual caller found | In-memory/contracts or indirect dependencies | 56 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 1 |
| `api.pesaguard/pesaguard_backend_pipeline/utils/retries.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: retry_with_backoff | __future__, random, time, typing | api.pesaguard/.venv/lib/python3.12/site-packages/google/cloud/firestore_v1/bulk_writer.py, api.pesaguard/.venv312/lib/python3.12/site-packages/google/cloud/firestore_v1/bulk_writer.py | In-memory/contracts or indirect dependencies | 7 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 38 |
| `api.pesaguard/pesaguard_backend_pipeline/validators.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: _validate_b2c_callback, _validate_stk_push_callback, extract_canonical_event, validate_daraja_payload | __future__, datetime, decimal, logging, normalization, re, typing | api.pesaguard/pesaguard_backend_pipeline/app.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_daraja_validation.py, api.pesaguard/src/pesaguard/integrations/mpesa/stk.py, api.pesaguard/src/pesaguard/modules/transactions/application/ingestion.py | In-memory/contracts or indirect dependencies | 15 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 211 |
| `api.pesaguard/pesaguard_backend_pipeline/webhook_manager.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: WebhookManager<br>F: __init__, _deliver_webhook, _generate_signature, _is_private_or_reserved, _validate_webhook_url (+6) | __future__, communications.mailer, data_protection, datetime, hashlib, hmac, ipaddress, json | api.pesaguard/pesaguard_backend_pipeline/app_3_features.py, api.pesaguard/pesaguard_backend_pipeline/escalation_engine.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_webhook_manager.py | SQLAlchemy/PostgreSQL, HTTP/provider API | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 388 |
| `api.pesaguard/pesaguard_backend_pipeline/webhook_transport.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: _public_ip, post_json_pinned | __future__, ipaddress, json, socket, types, typing, urllib.parse, urllib3 | api.pesaguard/pesaguard_backend_pipeline/tests/test_webhook_manager.py, api.pesaguard/pesaguard_backend_pipeline/webhook_manager.py | In-memory/contracts or indirect dependencies | 1 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 107 |
| `api.pesaguard/pesaguard_backend_pipeline/workflow_api.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: _contains_sensitive_evidence, _create_domain, _get_domain_record, _json_object, _list_domain (+28) | __future__, action_audit, auth_rbac, communications.application.email_service, communications.core.enums, communications.core.interfaces, communications.providers.factory, datetime | api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_workflow_api.py | SQLAlchemy/PostgreSQL, R2/object storage | 1 test file name/reference(s) | Oversized or cross-cutting module; split needed. | SPLIT | 2127 |
| `api.pesaguard/pesaguard_backend_pipeline/workflow_models.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: ManualMatchAssociation, TenantWorkflowRecord | __future__, datetime, models, sqlalchemy, uuid | api.pesaguard/pesaguard_backend_pipeline/alembic/migration_metadata.py, api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py, api.pesaguard/pesaguard_backend_pipeline/operations/generate_synthetic_dataset.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_batch_ingestion.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_reconciliation_state.py; +8 more | SQLAlchemy/PostgreSQL | 4 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 120 |
| `api.pesaguard/pesaguard_backend_pipeline/workflow_scheduler.py` | Application or supporting implementation; responsibility assessed from name and package context. | None | pathlib, pesaguard.workers.scheduled, sys | api.pesaguard/pesaguard_backend_pipeline/tests/test_public_contact.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_workflow_scheduler.py, api.pesaguard/pesaguard_backend_pipeline/workflow_worker.py | In-memory/contracts or indirect dependencies | 4 test file name/reference(s) | Compatibility/transition surface; not a permanent implementation owner. | KEEP temporary / MOVE callers / REMOVE shim. | 12 |
| `api.pesaguard/pesaguard_backend_pipeline/workflow_worker.py` | Application or supporting implementation; responsibility assessed from name and package context. | F: _request_stop, _worker_database, main, run_worker_cycle | __future__, action_audit, collections.abc, contextlib, environment, logging, models, os | api.pesaguard/pesaguard_backend_pipeline/tests/test_canonical_database.py | SQLAlchemy/PostgreSQL, HTTP/provider API | 1 test file name/reference(s) | Compatibility/transition surface; not a permanent implementation owner. | KEEP temporary / MOVE callers / REMOVE shim. | 93 |
### `src/pesaguard/`

| File | Main responsibility | Main classes/functions | Imports | Callers | Data access | Tests | Assessment | Recommendation | LOC |
|---|---|---|---|---|---|---|---|---|---:|
| `api.pesaguard/src/pesaguard/__init__.py` | Application or supporting implementation; responsibility assessed from name and package context. | None | None | No direct textual caller found | In-memory/contracts or indirect dependencies | 56 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 1 |
| `api.pesaguard/src/pesaguard/bootstrap.py` | Application or supporting implementation; responsibility assessed from name and package context. | C: ApplicationDependencies, _RestoreMountPrefix<br>F: __call__, __init__, add_security_headers, create_app, health (+5) | __future__, a2wsgi, collections.abc, dataclasses, fastapi, fastapi.responses, hmac, os | No direct textual caller found | Kafka/Redpanda, Redis, HTTP/provider API | 9 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 229 |
| `api.pesaguard/src/pesaguard/core/__init__.py` | Core configuration, settings or framework support. | None | None | No direct textual caller found | In-memory/contracts or indirect dependencies | 56 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 1 |
| `api.pesaguard/src/pesaguard/core/config/__init__.py` | Core configuration, settings or framework support. | None | pesaguard.core.config.environment, pesaguard.core.config.settings | No direct textual caller found | In-memory/contracts or indirect dependencies | 56 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 15 |
| `api.pesaguard/src/pesaguard/core/config/environment.py` | Core configuration, settings or framework support. | F: _decode_mpesa_key, _parse_environment_url, load_backend_env, required_env, runtime_environment (+10) | __future__, base64, dotenv, email.utils, ipaddress, os, pathlib, proxy_config | api.pesaguard/.venv/lib/python3.12/site-packages/attr/converters.py, api.pesaguard/.venv/lib/python3.12/site-packages/botocore/configprovider.py, api.pesaguard/.venv/lib/python3.12/site-packages/botocore/session.py, api.pesaguard/.venv/lib/python3.12/site-packages/botocore/tokens.py, api.pesaguard/.venv/lib/python3.12/site-packages/click/core.py; +73 more | Kafka/Redpanda, Redis, HTTP/provider API | 40 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 427 |
| `api.pesaguard/src/pesaguard/core/config/settings.py` | Core configuration, settings or framework support. | C: RuntimeConfig<br>F: _int_env, from_env | __future__, dataclasses, os, pesaguard.core.config.environment | api.pesaguard/.venv/lib/python3.12/site-packages/sentry_sdk/integrations/django/__init__.py, api.pesaguard/.venv/lib/python3.12/site-packages/sentry_sdk/integrations/django/caching.py, api.pesaguard/.venv/lib/python3.12/site-packages/sentry_sdk/spotlight.py, api.pesaguard/.venv312/lib/python3.12/site-packages/sentry_sdk/integrations/django/__init__.py, api.pesaguard/.venv312/lib/python3.12/site-packages/sentry_sdk/integrations/django/caching.py; +1 more | Kafka/Redpanda, Redis | 22 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 47 |
| `api.pesaguard/src/pesaguard/infrastructure/__init__.py` | Infrastructure database or runtime adapter. | None | None | No direct textual caller found | In-memory/contracts or indirect dependencies | 56 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 1 |
| `api.pesaguard/src/pesaguard/infrastructure/database/__init__.py` | Infrastructure database or runtime adapter. | None | pesaguard.infrastructure.database.engine, pesaguard.infrastructure.database.session | No direct textual caller found | SQLAlchemy/PostgreSQL | 56 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 6 |
| `api.pesaguard/src/pesaguard/infrastructure/database/engine.py` | Infrastructure database or runtime adapter. | F: create_database_engine | __future__, os, sqlalchemy, sqlalchemy.pool, typing | api.pesaguard/.venv/lib/python3.12/site-packages/alembic/templates/generic/env.py, api.pesaguard/.venv/lib/python3.12/site-packages/alembic/templates/multidb/env.py, api.pesaguard/.venv/lib/python3.12/site-packages/alembic/templates/pyproject/env.py, api.pesaguard/.venv/lib/python3.12/site-packages/alembic/testing/__init__.py, api.pesaguard/.venv/lib/python3.12/site-packages/alembic/testing/env.py; +33 more | SQLAlchemy/PostgreSQL | 76 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 63 |
| `api.pesaguard/src/pesaguard/infrastructure/database/session.py` | Infrastructure database or runtime adapter. | F: create_session_factory | __future__, collections.abc, sqlalchemy.orm, typing | api.pesaguard/.venv/lib/python3.12/site-packages/botocore/useragent.py, api.pesaguard/.venv/lib/python3.12/site-packages/flask/__init__.py, api.pesaguard/.venv/lib/python3.12/site-packages/flask/app.py, api.pesaguard/.venv/lib/python3.12/site-packages/flask/helpers.py, api.pesaguard/.venv/lib/python3.12/site-packages/google/auth/aio/transport/sessions.py; +84 more | SQLAlchemy/PostgreSQL | 88 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 13 |
| `api.pesaguard/src/pesaguard/integrations/__init__.py` | Application or supporting implementation; responsibility assessed from name and package context. | None | None | No direct textual caller found | In-memory/contracts or indirect dependencies | 56 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 1 |
| `api.pesaguard/src/pesaguard/integrations/mpesa/__init__.py` | M-Pesa Daraja integration, configuration or STK implementation. | None | None | No direct textual caller found | In-memory/contracts or indirect dependencies | 56 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 1 |
| `api.pesaguard/src/pesaguard/integrations/mpesa/configuration.py` | M-Pesa Daraja integration, configuration or STK implementation. | C: MpesaConfigurationError, MpesaConfigurationService<br>F: __init__, _audit, _callback_base_url, _callback_urls, _decode (+16) | __future__, action_audit, base64, collections.abc, contextlib, cryptography.exceptions, cryptography.hazmat.primitives.ciphers.aead, datetime | api.pesaguard/.venv/lib/python3.12/site-packages/pip/_internal/configuration.py, api.pesaguard/.venv312/lib/python3.12/site-packages/pip/_internal/configuration.py | SQLAlchemy/PostgreSQL | 36 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 889 |
| `api.pesaguard/src/pesaguard/integrations/mpesa/integrations.py` | M-Pesa Daraja integration, configuration or STK implementation. | C: MpesaIntegrationService<br>F: __init__, _business_profile, _callback_url, _serialize, _service_is_configured (+14) | __future__, action_audit, datetime, models, pesaguard.integrations.mpesa.configuration, re, sqlalchemy.orm, typing | No direct textual caller found | SQLAlchemy/PostgreSQL | 5 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 1097 |
| `api.pesaguard/src/pesaguard/integrations/mpesa/stk.py` | M-Pesa Daraja integration, configuration or STK implementation. | C: MpesaStkService<br>F: __init__, _callback_url, _mark_dispatch_failed, _metadata, _normalize_amount (+5) | __future__, base64, collections.abc, datetime, decimal, event_store, hashlib, hmac | No direct textual caller found | SQLAlchemy/PostgreSQL | 5 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 581 |
| `api.pesaguard/src/pesaguard/main.py` | Application or supporting implementation; responsibility assessed from name and package context. | None | __future__, bootstrap, observability, pesaguard.modules.platform_admin.api, pesaguard_backend_pipeline, pesaguard_backend_pipeline.api.dashboard_app, pesaguard_backend_pipeline.communications.diagnostics, pesaguard_backend_pipeline.environment | api.pesaguard/.venv/lib/python3.12/site-packages/_pytest/pytester.py, api.pesaguard/.venv/lib/python3.12/site-packages/alembic/__main__.py, api.pesaguard/.venv/lib/python3.12/site-packages/fastapi/__main__.py, api.pesaguard/.venv/lib/python3.12/site-packages/fastapi/cli.py, api.pesaguard/.venv/lib/python3.12/site-packages/flask/__main__.py; +37 more | In-memory/contracts or indirect dependencies | 87 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 41 |
| `api.pesaguard/src/pesaguard/modules/exceptions/__init__.py` | Exception lifecycle implementation. | None | None | No direct textual caller found | In-memory/contracts or indirect dependencies | 56 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 1 |
| `api.pesaguard/src/pesaguard/modules/exceptions/lifecycle.py` | Exception lifecycle implementation. | C: InvalidLifecycleTransition<br>F: transition, transition_data_lifecycle, transition_discrepancy, transition_reconciliation, transition_transaction | __future__, typing | api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py, api.pesaguard/pesaguard_backend_pipeline/batch_events.py, api.pesaguard/pesaguard_backend_pipeline/event_store.py, api.pesaguard/pesaguard_backend_pipeline/lifecycle.py, api.pesaguard/pesaguard_backend_pipeline/lifecycle_events.py; +4 more | In-memory/contracts or indirect dependencies | 21 test file name/reference(s) | Compatibility/transition surface; not a permanent implementation owner. | KEEP temporary / MOVE callers / REMOVE shim. | 80 |
| `api.pesaguard/src/pesaguard/modules/identity/__init__.py` | Identity, authentication or RBAC implementation. | None | None | No direct textual caller found | In-memory/contracts or indirect dependencies | 56 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 1 |
| `api.pesaguard/src/pesaguard/modules/identity/auth_rbac.py` | Identity, authentication or RBAC implementation. | C: AuthRBAC, AuthenticationUnavailable, IdentityAccessService, RefreshTokenRecord, RefreshTokenRotationInProgress (+2)<br>F: __init__, _account_authorization_context, _account_authorization_version, _account_is_active_and_current, _allow_insecure_development_secret (+60) | __future__, authorization_policy, datetime, flask, functools, hashlib, hmac, ipaddress | api.pesaguard/pesaguard_backend_pipeline/alembic/migration_metadata.py, api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py, api.pesaguard/pesaguard_backend_pipeline/app.py, api.pesaguard/pesaguard_backend_pipeline/app_3_features.py, api.pesaguard/pesaguard_backend_pipeline/auth_rbac.py; +32 more | SQLAlchemy/PostgreSQL, HTTP/provider API | 25 test file name/reference(s) | Compatibility/transition surface; not a permanent implementation owner. | KEEP temporary / MOVE callers / REMOVE shim. | 2665 |
| `api.pesaguard/src/pesaguard/modules/investigations/__init__.py` | Fraud/investigation event implementation. | None | None | No direct textual caller found | In-memory/contracts or indirect dependencies | 56 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 1 |
| `api.pesaguard/src/pesaguard/modules/investigations/fraud_events.py` | Fraud/investigation event implementation. | F: _publish, publish_fraud_analysis, publish_fraud_analysis_started, publish_fraud_review_decision | __future__, event_bus, fraud_risk_engine, logging, producer, typing | api.pesaguard/pesaguard_backend_pipeline/fraud_events.py | Kafka/Redpanda | No direct name reference found | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 105 |
| `api.pesaguard/src/pesaguard/modules/matching/__init__.py` | Matching algorithm or score implementation. | None | None | No direct textual caller found | In-memory/contracts or indirect dependencies | 56 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 1 |
| `api.pesaguard/src/pesaguard/modules/matching/algorithms.py` | Matching algorithm or score implementation. | C: CandidateScore, RiskAssessment<br>F: _decimal, _normalized_text, _scope_conflicts, _utc_timestamp, assess_rule_based_risk (+6) | __future__, dataclasses, datetime, decimal, hashlib, json, math, statistics | api.pesaguard/.venv/lib/python3.12/site-packages/cryptography/hazmat/primitives/ciphers/modes.py, api.pesaguard/.venv312/lib/python3.12/site-packages/cryptography/hazmat/primitives/ciphers/modes.py, api.pesaguard/pesaguard_backend_pipeline/smart_reconciliation_algorithms.py | In-memory/contracts or indirect dependencies | 4 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 413 |
| `api.pesaguard/src/pesaguard/modules/matching/scoring.py` | Matching algorithm or score implementation. | F: _norm_text, _parse_time, _similarity, _to_decimal, score_match | __future__, datetime, decimal, rapidfuzz.distance, typing | api.pesaguard/pesaguard_backend_pipeline/reconciliation_scoring.py | In-memory/contracts or indirect dependencies | 3 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 142 |
| `api.pesaguard/src/pesaguard/modules/onboarding/__init__.py` | Onboarding workflow or intake implementation. | None | None | No direct textual caller found | In-memory/contracts or indirect dependencies | 56 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 1 |
| `api.pesaguard/src/pesaguard/modules/onboarding/assisted_intake.py` | Onboarding workflow or intake implementation. | F: _clean, _duplicate_fingerprint, _enqueue_customer_status_email, _enqueue_email, _error (+21) | __future__, auth_rbac, communications.application.email_service, communications.core.enums, communications.core.interfaces, communications.providers.factory, datetime, flask | api.pesaguard/pesaguard_backend_pipeline/assisted_onboarding_intake.py | SQLAlchemy/PostgreSQL | No direct name reference found | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 1710 |
| `api.pesaguard/src/pesaguard/modules/onboarding/workflow_routes.py` | Onboarding workflow or intake implementation. | F: _activate_workspace, _assisted_case_customer_user_id, _assisted_representative_account, _assisted_representative_display_name, _assisted_session_conflicts (+76) | __future__, app_4_advanced_features, auth_rbac, datetime, flask, hashlib, json, logging | api.pesaguard/pesaguard_backend_pipeline/onboarding_workflow_routes.py | SQLAlchemy/PostgreSQL, HTTP/provider API | 2 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 4319 |
| `api.pesaguard/src/pesaguard/modules/organizations/__init__.py` | Organization domain or presentation implementation. | None | None | No direct textual caller found | In-memory/contracts or indirect dependencies | 56 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 1 |
| `api.pesaguard/src/pesaguard/modules/organizations/application/__init__.py` | Organization domain or presentation implementation. | None | None | No direct textual caller found | In-memory/contracts or indirect dependencies | 56 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 1 |
| `api.pesaguard/src/pesaguard/modules/organizations/application/service.py` | Organization domain or presentation implementation. | C: OrganizationOwnerNotFound, TenantOrganizationService<br>F: __init__, _serialize, _session, _slugify, add_user_to_organization (+9) | __future__, datetime, models, re, sqlalchemy.orm, typing, uuid | api.pesaguard/.venv/lib/python3.12/site-packages/botocore/client.py, api.pesaguard/.venv/lib/python3.12/site-packages/firebase_admin/credentials.py, api.pesaguard/.venv/lib/python3.12/site-packages/google/api_core/general_helpers.py, api.pesaguard/.venv/lib/python3.12/site-packages/google/api_core/operations_v1/abstract_operations_client.py, api.pesaguard/.venv/lib/python3.12/site-packages/google/api_core/operations_v1/transports/base.py; +49 more | SQLAlchemy/PostgreSQL | 50 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 362 |
| `api.pesaguard/src/pesaguard/modules/organizations/presentation/__init__.py` | Organization domain or presentation implementation. | None | None | No direct textual caller found | In-memory/contracts or indirect dependencies | 56 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 1 |
| `api.pesaguard/src/pesaguard/modules/organizations/presentation/routes.py` | Organization domain or presentation implementation. | F: _get_service, _resolve_session_factory, _tenant_scope, add_member, create_approval (+8) | __future__, app_2, auth_rbac, flask, models, pesaguard.modules.organizations.application.service, re, typing | api.pesaguard/pesaguard_backend_pipeline/tenant_org_routes.py, api.pesaguard/pesaguard_backend_pipeline/transaction_routes.py | SQLAlchemy/PostgreSQL | 23 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 394 |
| `api.pesaguard/src/pesaguard/modules/platform_admin/__init__.py` | Platform administration API implementation. | None | None | No direct textual caller found | In-memory/contracts or indirect dependencies | 56 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 1 |
| `api.pesaguard/src/pesaguard/modules/platform_admin/api.py` | Platform administration API implementation. | F: _count, _iso, admin_activity, admin_exceptions, admin_ingestion (+12) | __future__, collections.abc, datetime, fastapi, logging, pesaguard_backend_pipeline.api.dashboard_app, pesaguard_backend_pipeline.auth_rbac, pesaguard_backend_pipeline.health | api.pesaguard/.venv/lib/python3.12/site-packages/alembic/testing/suite/_autogen_fixtures.py, api.pesaguard/.venv/lib/python3.12/site-packages/google/api/service_pb2.py, api.pesaguard/.venv/lib/python3.12/site-packages/google/auth/_default.py, api.pesaguard/.venv/lib/python3.12/site-packages/google/protobuf/descriptor.py, api.pesaguard/.venv/lib/python3.12/site-packages/google/protobuf/internal/python_message.py; +26 more | SQLAlchemy/PostgreSQL | 67 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 707 |
| `api.pesaguard/src/pesaguard/modules/reconciliation/__init__.py` | Reconciliation domain/application implementation. | None | None | No direct textual caller found | In-memory/contracts or indirect dependencies | 56 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 1 |
| `api.pesaguard/src/pesaguard/modules/reconciliation/application/__init__.py` | Reconciliation domain/application implementation. | None | None | No direct textual caller found | In-memory/contracts or indirect dependencies | 56 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 1 |
| `api.pesaguard/src/pesaguard/modules/reconciliation/application/engine.py` | Reconciliation domain/application implementation. | C: ReconciliationEngine<br>F: __init__, _amount, _amount_matches, _coerce_amount, _exact_match (+19) | __future__, datetime, decimal, event_store, logging, models, normalization, pesaguard.modules.matching.scoring | api.pesaguard/.venv/lib/python3.12/site-packages/alembic/templates/generic/env.py, api.pesaguard/.venv/lib/python3.12/site-packages/alembic/templates/multidb/env.py, api.pesaguard/.venv/lib/python3.12/site-packages/alembic/templates/pyproject/env.py, api.pesaguard/.venv/lib/python3.12/site-packages/alembic/testing/__init__.py, api.pesaguard/.venv/lib/python3.12/site-packages/alembic/testing/env.py; +33 more | In-memory/contracts or indirect dependencies | 76 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 1073 |
| `api.pesaguard/src/pesaguard/modules/risk/__init__.py` | Risk assessment implementation. | None | None | No direct textual caller found | In-memory/contracts or indirect dependencies | 56 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 1 |
| `api.pesaguard/src/pesaguard/modules/risk/engine.py` | Risk assessment implementation. | C: FraudFeatures, RiskDecision, RuleResult<br>F: _action, _identity, _number, _risk_level, _timestamp (+7) | __future__, algorithmic_intelligence, dataclasses, datetime, math, models, statistics, typing | api.pesaguard/.venv/lib/python3.12/site-packages/alembic/templates/generic/env.py, api.pesaguard/.venv/lib/python3.12/site-packages/alembic/templates/multidb/env.py, api.pesaguard/.venv/lib/python3.12/site-packages/alembic/templates/pyproject/env.py, api.pesaguard/.venv/lib/python3.12/site-packages/alembic/testing/__init__.py, api.pesaguard/.venv/lib/python3.12/site-packages/alembic/testing/env.py; +33 more | In-memory/contracts or indirect dependencies | 76 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 359 |
| `api.pesaguard/src/pesaguard/modules/transactions/__init__.py` | Transaction integration or domain implementation. | None | None | No direct textual caller found | In-memory/contracts or indirect dependencies | 56 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 1 |
| `api.pesaguard/src/pesaguard/modules/transactions/application/__init__.py` | Transaction application service or import/lifecycle logic. | None | None | No direct textual caller found | In-memory/contracts or indirect dependencies | 56 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 1 |
| `api.pesaguard/src/pesaguard/modules/transactions/application/batch_ingestion.py` | Transaction application service or import/lifecycle logic. | C: BatchImportDraftConflictError, BatchImportError, BatchImportIdempotencyConflictError, BatchImportService, ColumnMappingRowError (+1)<br>F: __init__, _apply_column_mapping, _copy_bounded, _delete_unclaimed_object, _format_for (+21) | __future__, action_audit, csv, datetime, decimal, event_store, expected_ledger, hashlib | api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py, api.pesaguard/pesaguard_backend_pipeline/background_tasks.py, api.pesaguard/pesaguard_backend_pipeline/batch_ingestion.py, api.pesaguard/pesaguard_backend_pipeline/etl_pipeline.py, api.pesaguard/pesaguard_backend_pipeline/expected_ledger.py; +4 more | SQLAlchemy/PostgreSQL, R2/object storage, Files/serialized data | 5 test file name/reference(s) | Compatibility/transition surface; not a permanent implementation owner. | KEEP temporary / MOVE callers / REMOVE shim. | 950 |
| `api.pesaguard/src/pesaguard/modules/transactions/application/ingestion.py` | Transaction application service or import/lifecycle logic. | C: AirtelMoneyAdapter, BankAdapter, CanonicalTransaction, CsvAdapter, ExternalApiAdapter (+10)<br>F: __init__, _build_envelope, _canonical_transaction_id, emit, ingest (+3) | __future__, abc, dataclasses, datetime, decimal, event_store, hashlib, idempotency | api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py, api.pesaguard/pesaguard_backend_pipeline/app.py, api.pesaguard/pesaguard_backend_pipeline/connectors/airtel/__init__.py, api.pesaguard/pesaguard_backend_pipeline/connectors/banks/__init__.py, api.pesaguard/pesaguard_backend_pipeline/connectors/base.py; +14 more | Files/serialized data | 23 test file name/reference(s) | Compatibility/transition surface; not a permanent implementation owner. | KEEP temporary / MOVE callers / REMOVE shim. | 478 |
| `api.pesaguard/src/pesaguard/modules/transactions/application/mpesa_operations.py` | Transaction application service or import/lifecycle logic. | C: MpesaOperationService<br>F: __init__, _callback_url, _command, _mark_dispatch_failed, _normalize_amount (+11) | __future__, base64, collections.abc, datetime, decimal, event_store, hashlib, hmac | No direct textual caller found | SQLAlchemy/PostgreSQL | 2 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 846 |
| `api.pesaguard/src/pesaguard/modules/transactions/application/validation_rules.py` | Transaction application service or import/lifecycle logic. | F: validate_validation_rule_payload, validation_rule_matches | __future__, datetime, decimal, re, typing | No direct textual caller found | In-memory/contracts or indirect dependencies | 3 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 60 |
| `api.pesaguard/src/pesaguard/modules/transactions/mpesa_webhooks.py` | Transaction integration or domain implementation. | F: create_mpesa_operation_webhook_blueprint, mpesa_operation_callback | __future__, flask, logging, metrics, pesaguard.integrations.mpesa.configuration, sqlalchemy.exc, typing | No direct textual caller found | SQLAlchemy/PostgreSQL | No direct name reference found | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 59 |
| `api.pesaguard/src/pesaguard/modules/transactions/presentation/__init__.py` | Transaction HTTP presentation. | None | None | No direct textual caller found | In-memory/contracts or indirect dependencies | 56 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 1 |
| `api.pesaguard/src/pesaguard/modules/transactions/presentation/routes.py` | Transaction HTTP presentation. | F: _apply_transaction_organization_scope, _organization_transaction_scope, _reconciliation_payload, _request_hash, _risk_score_payload (+14) | __future__, api_validation, auth_rbac, background_tasks, datetime, event_store, flask, fraud_risk_engine | api.pesaguard/pesaguard_backend_pipeline/tenant_org_routes.py, api.pesaguard/pesaguard_backend_pipeline/transaction_routes.py | SQLAlchemy/PostgreSQL | 23 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 838 |
| `api.pesaguard/src/pesaguard/workers/__init__.py` | Background worker implementation. | None | None | No direct textual caller found | In-memory/contracts or indirect dependencies | 56 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 1 |
| `api.pesaguard/src/pesaguard/workers/ingestion/__init__.py` | Real-time ingestion-stage worker. | None | None | No direct textual caller found | In-memory/contracts or indirect dependencies | 56 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 1 |
| `api.pesaguard/src/pesaguard/workers/ingestion/realtime.py` | Real-time ingestion-stage worker. | C: Stage<br>F: run_stage | __future__, dataclasses, event_bus, json, kafka, logging, os, producer | api.pesaguard/.venv/lib/python3.12/site-packages/google/cloud/firestore_admin_v1/types/database.py, api.pesaguard/.venv312/lib/python3.12/site-packages/google/cloud/firestore_admin_v1/types/database.py, api.pesaguard/pesaguard_backend_pipeline/realtime_worker.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_realtime_pipeline.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_realtime_worker.py | Kafka/Redpanda | 3 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 74 |
| `api.pesaguard/src/pesaguard/workers/notifications/__init__.py` | Notification delivery worker. | None | None | No direct textual caller found | In-memory/contracts or indirect dependencies | 56 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 1 |
| `api.pesaguard/src/pesaguard/workers/notifications/worker.py` | Notification delivery worker. | F: _database_session_factory, _enqueue_policy_email_event, _enqueue_policy_sms_event, _handle_send_failure, _mark_public_contact_delivery (+8) | __future__, collections.abc, communications.application.notification_service, communications.core.enums, communications.core.error_categories, communications.core.exceptions, communications.core.interfaces, communications.core.state_machine | api.pesaguard/.venv/lib/python3.12/site-packages/greenlet/tests/test_interpreter_shutdown.py, api.pesaguard/.venv/lib/python3.12/site-packages/opentelemetry/sdk/_shared_internal/__init__.py, api.pesaguard/.venv/lib/python3.12/site-packages/pip/_vendor/urllib3/contrib/emscripten/fetch.py, api.pesaguard/.venv/lib/python3.12/site-packages/rq/worker.py, api.pesaguard/.venv/lib/python3.12/site-packages/rq/worker_pool.py; +9 more | SQLAlchemy/PostgreSQL, Kafka/Redpanda, HTTP/provider API | 36 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 551 |
| `api.pesaguard/src/pesaguard/workers/reconciliation/__init__.py` | Reconciliation worker orchestration. | None | None | No direct textual caller found | In-memory/contracts or indirect dependencies | 56 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 1 |
| `api.pesaguard/src/pesaguard/workers/reconciliation/job.py` | Reconciliation worker orchestration. | C: TenantConcurrencyLimiter<br>F: __init__, _commit_message, _load_active_matching_policy, _message_traceparent, _persist_atomically (+10) | __future__, anomaly_rules, background_tasks, base_connector, communications.events, contextlib, datetime, decimal | api.pesaguard/.venv/lib/python3.12/site-packages/rq/job.py, api.pesaguard/.venv312/lib/python3.12/site-packages/rq/job.py, api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20260923_add_import_jobs.py, api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261241_import_column_mapping_snapshot.py, api.pesaguard/pesaguard_backend_pipeline/alembic/versions/20261242_import_validation_rule_snapshots.py; +6 more | SQLAlchemy/PostgreSQL, Kafka/Redpanda | 22 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 951 |
| `api.pesaguard/src/pesaguard/workers/scheduled/__init__.py` | Scheduled workflow worker. | None | None | No direct textual caller found | In-memory/contracts or indirect dependencies | 56 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 1 |
| `api.pesaguard/src/pesaguard/workers/scheduled/workflow.py` | Scheduled workflow worker. | F: _as_utc, _audit, _audit_run_transition, _next_run, _parse_datetime (+8) | __future__, calendar, datetime, environment, hashlib, html, logging, models | api.pesaguard/pesaguard_backend_pipeline/alembic/migration_metadata.py, api.pesaguard/pesaguard_backend_pipeline/api/dashboard_app.py, api.pesaguard/pesaguard_backend_pipeline/onboarding_workflow_routes.py, api.pesaguard/pesaguard_backend_pipeline/operations/generate_synthetic_dataset.py, api.pesaguard/pesaguard_backend_pipeline/tests/test_batch_ingestion.py; +11 more | SQLAlchemy/PostgreSQL, HTTP/provider API | 14 test file name/reference(s) | Coherent or supporting module; verify callers before moving. | KEEP or INVESTIGATE | 832 |

## 17. Complete directory tree (excluding caches and generated bytecode)

```text
api.pesaguard/
|-- alerting/
|   `-- templates/
|       |-- alert_fields_en.md
|       |-- alert_fields_sw.md
|       |-- slack_template_en.md
|       |-- slack_template_sw.md
|       |-- sms_template_en.md
|       `-- sms_template_sw.md
|-- docs/
|   |-- adr/
|   |   |-- 0001-manual-match-association-boundary.md
|   |   `-- 0001-reuse-public-enquiry-records.md
|   |-- algorithms/
|   |   |-- ADVANCED_RECONCILIATION_ALGORITHMS.md
|   |   |-- ALGORITHM_COVERAGE_AND_PRODUCTION_GAPS.md
|   |   |-- GLOBAL_BATCH_ASSIGNMENT.md
|   |   |-- RECONCILIATION_GROUND_TRUTH_EVALUATION.md
|   |   |-- RECONCILIATION_MATCHING_GUARDRAILS.md
|   |   |-- RECONCILIATION_SCOPE_SAFETY.md
|   |   |-- REVERSAL_LIFECYCLE_INTEGRATION.md
|   |   |-- SETTLEMENT_ARRIVAL_WINDOW_ESTIMATOR.md
|   |   |-- SMART_RECONCILIATION_ALGORITHMS.md
|   |   |-- TRANSACTION_INTELLIGENCE.md
|   |   |-- TRANSACTION_INTELLIGENCE_SAFEGUARDS.md
|   |   `-- TRANSACTION_LIFECYCLE_ALGORITHMS.md
|   |-- api/
|   |   |-- API_EXAMPLES.md
|   |   |-- API_OVERVIEW.md
|   |   |-- API_VERSIONING.md
|   |   |-- AUTHENTICATION.md
|   |   |-- AUTHORIZATION.md
|   |   |-- ERROR_CODES.md
|   |   |-- IDEMPOTENCY.md
|   |   |-- openapi.implemented.json
|   |   |-- openapi.json
|   |   |-- OPENAPI.md
|   |   |-- PAGINATION.md
|   |   |-- RATE_LIMITING.md
|   |   `-- WEBHOOKS.md
|   |-- architecture/
|   |   |-- API_ARCHITECTURE.md
|   |   |-- API_ARCHITECTURE_AUDIT.md
|   |   |-- API_PESAGUARD_FULL_STRUCTURE_AUDIT_AND_RESTRUCTURING_PLAN.md
|   |   |-- ARCHITECTURE_DECISION_RECORDS.md
|   |   |-- BACKEND_PIPELINE_CURRENT_ARCHITECTURE.md
|   |   |-- CANONICAL_APPLICATION_ENTRYPOINT.md
|   |   |-- COMPONENT_ARCHITECTURE.md
|   |   |-- CURRENT_ARCHITECTURE.md
|   |   |-- DATA_FLOW.md
|   |   |-- DATA_LIFECYCLE.md
|   |   |-- DATA_PLATFORM_ARCHITECTURE.md
|   |   |-- DATABASE_ARCHITECTURE.md
|   |   |-- DEPENDENCY_MAP.md
|   |   |-- DISASTER_RECOVERY.md
|   |   |-- DOMAIN_BOUNDARIES.md
|   |   |-- ENGINEERING_PRINCIPLES.md
|   |   |-- EVENT_ARCHITECTURE.md
|   |   |-- FILE_CLEANUP_REPORT.md
|   |   |-- FINAL_ARCHITECTURE.md
|   |   |-- FINAL_RESTRUCTURING_STATUS.md
|   |   |-- HIGH_AVAILABILITY.md
|   |   |-- MULTI_TENANCY_ARCHITECTURE.md
|   |   |-- PESAGUARD_BACKEND_PIPELINE_DEEP_AUDIT_AND_RESTRUCTURING_PLAN.md
|   |   |-- RESTRUCTURING_MASTER_PLAN.md
|   |   |-- SCALABILITY.md
|   |   |-- SECURITY_ARCHITECTURE.md
|   |   |-- SERVICE_BOUNDARIES.md
|   |   |-- STATE_OWNERSHIP.md
|   |   |-- SYSTEM_ARCHITECTURE.md
|   |   |-- SYSTEM_INVARIANTS.md
|   |   |-- TARGET_ARCHITECTURE.md
|   |   `-- TRUST_BOUNDARIES.md
|   |-- audit/
|   |   |-- BASELINE_AUDIT.md
|   |   |-- FINDINGS_REGISTER.md
|   |   |-- PRE_PRODUCTION_AUDIT_REPORT.md
|   |   |-- PRODUCTION_READINESS_AUDIT.md
|   |   |-- PRODUCTION_RELEASE_GATE.md
|   |   |-- RELEASE_BLOCKERS.md
|   |   |-- REMEDIATION_REGISTER.md
|   |   `-- REMEDIATION_ROADMAP.md
|   |-- authentication-repair/
|   |   |-- DEPLOYMENT_CHECKLIST.md
|   |   |-- EMAIL_DELIVERY_REPORT.md
|   |   |-- IMPLEMENTATION_REPORT.md
|   |   |-- INITIAL_AUDIT.md
|   |   |-- ROOT_CAUSE_ANALYSIS.md
|   |   |-- SECURITY_REVIEW.md
|   |   `-- TEST_REPORT.md
|   |-- compliance/
|   |   |-- ACCESS_CONTROL.md
|   |   |-- AUDITABILITY.md
|   |   |-- COMPLIANCE_ROADMAP.md
|   |   |-- DATA_GOVERNANCE.md
|   |   |-- DATA_RESIDENCY.md
|   |   |-- DATA_RETENTION.md
|   |   `-- PRIVACY.md
|   |-- dashboard/
|   |   |-- CORE_API_PAGE_INTEGRATION_MATRIX.md
|   |   `-- WORKFLOW_API_CONTRACT.md
|   |-- database/
|   |   |-- BACKUPS.md
|   |   |-- CORE_DATA_ENGINEERING.md
|   |   |-- DATA_ARCHIVAL.md
|   |   |-- DATA_DICTIONARY.md
|   |   |-- DATA_RETENTION.md
|   |   |-- DATABASE_BACKUP_RECOVERY.md
|   |   |-- DATABASE_SCHEMA.md
|   |   |-- INDEXES.md
|   |   |-- MIGRATIONS.md
|   |   |-- RELATIONSHIPS.md
|   |   |-- RESTORE_PROCEDURES.md
|   |   `-- TABLES.md
|   |-- decisions/
|   |   |-- ADR-001-MODULAR-MONOLITH.md
|   |   |-- ADR-002-POSTGRESQL.md
|   |   |-- ADR-003-KAFKA.md
|   |   |-- ADR-004-REDIS.md
|   |   |-- ADR-005-PROVIDER-ADAPTERS.md
|   |   |-- ADR-006-MULTI-TENANCY.md
|   |   |-- ADR-007-AWS-ARCHITECTURE.md
|   |   `-- ARCHITECTURE_DECISION_RECORDS.md
|   |-- development/
|   |   |-- ARCHITECTURE_GUIDELINES.md
|   |   |-- BRANCHING_STRATEGY.md
|   |   |-- CODE_REVIEW.md
|   |   |-- CODE_STYLE.md
|   |   |-- CONTRIBUTING.md
|   |   |-- DEBUGGING.md
|   |   |-- DEPENDENCY_MANAGEMENT.md
|   |   |-- DEVELOPMENT_SETUP.md
|   |   |-- FEATURE_DESIGN_CHECKLIST.md
|   |   |-- GIT_WORKFLOW.md
|   |   |-- PULL_REQUESTS.md
|   |   `-- TESTING.md
|   |-- domains/
|   |   |-- audit/
|   |   |   |-- AUDIT_EVENTS.md
|   |   |   |-- OVERVIEW.md
|   |   |   `-- TRACEABILITY.md
|   |   |-- communications/
|   |   |   |-- DELIVERY_PIPELINE.md
|   |   |   |-- ESCALATION.md
|   |   |   |-- NOTIFICATION_POLICY.md
|   |   |   `-- OVERVIEW.md
|   |   |-- fraud/
|   |   |   |-- ANOMALIES.md
|   |   |   |-- DETECTION_ENGINE.md
|   |   |   |-- FRAUD_RULES.md
|   |   |   |-- OVERVIEW.md
|   |   |   |-- RESPONSE_WORKFLOW.md
|   |   |   `-- RISK_SCORING.md
|   |   |-- identity/
|   |   |   |-- ORGANIZATIONS.md
|   |   |   |-- OVERVIEW.md
|   |   |   |-- PERMISSIONS.md
|   |   |   |-- ROLES.md
|   |   |   |-- SESSIONS.md
|   |   |   `-- USERS.md
|   |   |-- reconciliation/
|   |   |   |-- EXCEPTIONS.md
|   |   |   |-- MATCHING_ENGINE.md
|   |   |   |-- MATCHING_RULES.md
|   |   |   |-- OVERVIEW.md
|   |   |   |-- RECONCILIATION_LIFECYCLE.md
|   |   |   |-- SCORING.md
|   |   |   `-- SETTLEMENTS.md
|   |   |-- reports/
|   |   |   `-- OVERVIEW.md
|   |   `-- transactions/
|   |       |-- IDEMPOTENCY.md
|   |       |-- OVERVIEW.md
|   |       |-- TRANSACTION_LIFECYCLE.md
|   |       `-- TRANSACTION_STATES.md
|   |-- infrastructure/
|   |   |-- API_ENVIRONMENT_INVENTORY.md
|   |   |-- AWS_ARCHITECTURE.md
|   |   |-- AWS_EC2_DEPLOYMENT.md
|   |   |-- AWS_SERVICES.md
|   |   |-- BACKEND_ENVIRONMENT.md
|   |   |-- BACKEND_PIPELINE_INFRA_README.md
|   |   |-- CLOUDFLARE_R2_DOCUMENT_STORAGE.md
|   |   |-- CLOUDFLARE_TUNNEL.md
|   |   |-- DOCKER.md
|   |   |-- ENVIRONMENTS.md
|   |   |-- GOOGLE_OAUTH_SETUP.md
|   |   |-- INFRASTRUCTURE_AS_CODE.md
|   |   |-- INFRASTRUCTURE_README.md
|   |   |-- KAFKA.md
|   |   |-- LOAD_BALANCING.md
|   |   |-- LOCAL_DEVELOPMENT.md
|   |   |-- NETWORKING.md
|   |   |-- OVERVIEW.md
|   |   |-- POSTGRESQL.md
|   |   |-- REDIS.md
|   |   |-- SECRETS.md
|   |   `-- STORAGE.md
|   |-- integrations/
|   |   |-- airtel-money/
|   |   |   |-- AUTHENTICATION.md
|   |   |   |-- CALLBACKS.md
|   |   |   |-- ERROR_HANDLING.md
|   |   |   |-- OVERVIEW.md
|   |   |   |-- PAYMENTS.md
|   |   |   |-- RECONCILIATION.md
|   |   |   |-- TROUBLESHOOTING.md
|   |   |   `-- WEBHOOKS.md
|   |   |-- banks/
|   |   |   |-- ACCOUNT_STATEMENTS.md
|   |   |   |-- BANK_ADAPTER_ARCHITECTURE.md
|   |   |   |-- ERROR_HANDLING.md
|   |   |   |-- OVERVIEW.md
|   |   |   |-- RECONCILIATION.md
|   |   |   |-- TRANSACTION_IMPORT.md
|   |   |   |-- TROUBLESHOOTING.md
|   |   |   `-- WEBHOOKS.md
|   |   |-- communications/
|   |   |   |-- AFRICAS_TALKING.md
|   |   |   |-- DELIVERY.md
|   |   |   |-- EMAIL.md
|   |   |   |-- OVERVIEW.md
|   |   |   |-- RESEND_EMAIL_NOTIFICATIONS.md
|   |   |   |-- TEMPLATES.md
|   |   |   |-- TROUBLESHOOTING.md
|   |   |   |-- WEBHOOKS.md
|   |   |   `-- WHATSAPP.md
|   |   |-- mpesa/
|   |   |   |-- AUTHENTICATION.md
|   |   |   |-- B2B.md
|   |   |   |-- B2C.md
|   |   |   |-- C2B.md
|   |   |   |-- CALLBACKS.md
|   |   |   |-- ERROR_HANDLING.md
|   |   |   |-- OVERVIEW.md
|   |   |   |-- RECONCILIATION.md
|   |   |   |-- STK_PUSH.md
|   |   |   |-- TROUBLESHOOTING.md
|   |   |   `-- WEBHOOKS.md
|   |   `-- LOCAL_DATASOURCE_REGISTRY.md
|   |-- observability/
|   |   |-- ALERTS.md
|   |   |-- HEALTH_CHECKS.md
|   |   |-- LOGGING.md
|   |   |-- METRICS.md
|   |   |-- OBSERVABILITY.md
|   |   |-- SLIS.md
|   |   |-- SLOS.md
|   |   `-- TRACING.md
|   |-- onboarding/
|   |   |-- ADMIN_PROVISIONING.md
|   |   |-- API_CONTRACTS.md
|   |   |-- APPLICATION_LIFECYCLE.md
|   |   |-- ARCHITECTURE.md
|   |   |-- ASSISTED_ONBOARDING.md
|   |   |-- DATABASE_SCHEMA.md
|   |   |-- EMAIL_EVENTS.md
|   |   |-- INVITATIONS.md
|   |   |-- NOTIFICATION_EVENTS.md
|   |   |-- ONBOARDING_METHODS.md
|   |   |-- OPERATIONS_RUNBOOK.md
|   |   |-- PARTNER_REFERRALS.md
|   |   |-- SECURITY.md
|   |   |-- TENANT_PROVISIONING.md
|   |   |-- TESTING_EVIDENCE.md
|   |   `-- VERIFICATION.md
|   |-- operations/
|   |   |-- ALERTING.md
|   |   |-- CAPACITY_PLANNING.md
|   |   |-- DEPLOYMENT.md
|   |   |-- DEPLOYMENT_REDIS_OBSERVABILITY_CHECKLIST.md
|   |   |-- DISASTER_RECOVERY.md
|   |   |-- END_TO_END_INTEGRATION_VERIFICATION.md
|   |   |-- INCIDENT_MANAGEMENT.md
|   |   |-- KAFKA_CONNECTIVITY.md
|   |   |-- load-test-payload.example.json
|   |   |-- LOCAL_DOCKER_TESTING.md
|   |   |-- LOGGING.md
|   |   |-- MONITORING.md
|   |   |-- NGINX_CONFIGURATION.md
|   |   |-- ON_CALL.md
|   |   |-- OPENTELEMETRY.md
|   |   |-- OPERATIONS_OVERVIEW.md
|   |   |-- PERFORMANCE.md
|   |   |-- PRODUCTION_CERTIFICATION.md
|   |   |-- PRODUCTION_DEPLOYMENT_RUNBOOK.md
|   |   |-- PRODUCTION_ENVIRONMENT.md
|   |   |-- RECONCILIATION_CERTIFICATION.md
|   |   |-- RELEASE_PROCESS.md
|   |   |-- RELEASE_REMEDIATION_CHECKLIST.md
|   |   |-- RENDER_DEPLOYMENT.md
|   |   |-- ROLLBACK.md
|   |   |-- SECRETS_ROTATION.md
|   |   |-- TROUBLESHOOTING.md
|   |   `-- VPS_DEPLOYMENT.md
|   |-- product/
|   |   |-- DATA_RESIDENCY.md
|   |   |-- FEATURES.md
|   |   |-- FRAUD_WORKFLOW.md
|   |   |-- NOTIFICATION_WORKFLOW.md
|   |   |-- PILOT_READINESS.md
|   |   |-- PRODUCT_OVERVIEW.md
|   |   |-- PRODUCT_SCOPE.md
|   |   |-- RECONCILIATION_WORKFLOW.md
|   |   |-- ROADMAP.md
|   |   |-- USER_FLOWS.md
|   |   `-- USER_ROLES.md
|   |-- production-integration/
|   |   |-- API_INTEGRATION_CONTRACTS.md
|   |   |-- APPLICATION_CONNECTION_MATRIX.md
|   |   |-- AUTHENTICATION_AND_CORS.md
|   |   |-- DEPLOYMENT_AND_ROLLBACK.md
|   |   |-- DNS_AND_TLS.md
|   |   |-- ECOSYSTEM_ARCHITECTURE.md
|   |   |-- EMAIL_AND_NOTIFICATION_LINKS.md
|   |   |-- ENVIRONMENT_CONFIGURATION.md
|   |   |-- PRODUCTION_DOMAIN_REGISTRY.md
|   |   |-- PRODUCTION_READINESS_REPORT.md
|   |   |-- PRODUCTION_SMOKE_TESTS.md
|   |   `-- STATUS_MONITORING_ARCHITECTURE.md
|   |-- production-readiness/
|   |   |-- FINAL_VERIFICATION_AND_READINESS_REPORT.md
|   |   |-- PRODUCTION_READINESS.md
|   |   `-- PRODUCTION_TEST_RESULTS.md
|   |-- request-management/
|   |   |-- REQUEST_MANAGEMENT_ARCHITECTURE.md
|   |   |-- REQUEST_MANAGEMENT_AUDIT.md
|   |   |-- REQUEST_MANAGEMENT_IMPLEMENTATION_PLAN.md
|   |   `-- REQUEST_TRACKING_IMPLEMENTATION_REPORT.md
|   |-- runbooks/
|   |   |-- AIRTEL_FAILURE.md
|   |   |-- API_DOWN.md
|   |   |-- BANK_PROVIDER_FAILURE.md
|   |   |-- DATABASE_FAILURE.md
|   |   |-- DISASTER_RECOVERY.md
|   |   |-- FRAUD_ALERT_SPIKE.md
|   |   |-- HIGH_ERROR_RATE.md
|   |   |-- HIGH_LATENCY.md
|   |   |-- KAFKA_FAILURE.md
|   |   |-- MPESA_FAILURE.md
|   |   |-- QUEUE_BACKLOG.md
|   |   |-- RECONCILIATION_FAILURE.md
|   |   |-- REDIS_FAILURE.md
|   |   `-- WEBHOOK_FAILURE.md
|   |-- security/
|   |   |-- API_SECURITY.md
|   |   |-- AUDIT_LOGGING.md
|   |   |-- AUTHENTICATION.md
|   |   |-- AUTHORIZATION.md
|   |   |-- ENCRYPTION.md
|   |   |-- IMPLEMENTATION_TRACKER.md
|   |   |-- INCIDENT_RESPONSE.md
|   |   |-- RATE_LIMITING.md
|   |   |-- SECRETS_MANAGEMENT.md
|   |   |-- SECURITY_CHECKLIST.md
|   |   |-- SECURITY_CONTROLS.md
|   |   |-- SECURITY_OVERVIEW.md
|   |   |-- THREAT_MODEL.md
|   |   |-- TOKEN_SECURITY.md
|   |   |-- VULNERABILITY_MANAGEMENT.md
|   |   |-- WEBHOOK_SECRET_MIGRATION.md
|   |   `-- WEBHOOK_SECURITY.md
|   |-- testing/
|   |   |-- CONTRACT_TESTING.md
|   |   |-- E2E_TESTING.md
|   |   |-- INTEGRATION_TESTING.md
|   |   |-- PERFORMANCE_TESTING.md
|   |   |-- SECURITY_TESTING.md
|   |   |-- TEST_DATA.md
|   |   |-- TEST_STRATEGY.md
|   |   `-- UNIT_TESTING.md
|   |-- README.md
|   |-- request-management-architecture.md
|   |-- request-management-audit.md
|   `-- request-management-progress.md
|-- infra/
|   |-- docker/
|   |   |-- postgres/
|   |   |   `-- provision_service_roles.sql
|   |   |-- docker-compose.aws.yml
|   |   |-- docker-compose.full.yml
|   |   |-- docker-compose.production.yml
|   |   |-- docker-compose.staging.yml
|   |   |-- docker-compose.tunnel.yml
|   |   |-- docker-compose.yml
|   |   |-- Dockerfile
|   |   |-- Dockerfile.redpanda
|   |   |-- Dockerfile.worker
|   |   |-- nginx.conf
|   |   `-- redpanda-entrypoint.sh
|   |-- nginx/
|   |   |-- pesaguard-api.conf
|   |   `-- pesaguard-cloudflare-realip.conf
|   |-- redpanda/
|   |   |-- schemas/
|   |   |   `-- transaction-event.json
|   |   `-- topics.yaml
|   |-- systemd/
|   |   |-- pesaguard-api.service
|   |   |-- pesaguard-backup.service
|   |   `-- pesaguard-backup.timer
|   |-- tests/
|   |   |-- test_configuration.py
|   |   |-- test_production_backup.py
|   |   `-- test_render_blueprint.py
|   |-- configure.py
|   |-- pesaguard-backup.service
|   |-- pesaguard-backup.timer
|   |-- scheduled_reports.service
|   |-- scheduled_reports.timer
|   `-- service_env.py
|-- monitoring/
|   |-- grafana/
|   |   |-- dashboards/
|   |   |   `-- performance.json
|   |   `-- provisioning/
|   |       |-- dashboards/
|   |       |   `-- pesaguard.yml
|   |       `-- datasources/
|   |           `-- pesaguard-prometheus.yml
|   |-- alertmanager.yml
|   |-- alerts.yml
|   |-- grafana-dashboard.json
|   |-- otel-collector.yaml
|   `-- prometheus.yml
|-- performance/
|   |-- benchmarks/
|   |   |-- fraud.py
|   |   |-- reconciliation.py
|   |   |-- redis.py
|   |   |-- report.py
|   |   |-- sample_prometheus.py
|   |   `-- transaction-fixture.example.json
|   |-- k6/
|   |   |-- lib/
|   |   |   |-- config.js
|   |   |   `-- summary.js
|   |   |-- api-smoke.js
|   |   |-- endurance.js
|   |   |-- health.js
|   |   |-- mpesa-callbacks.js
|   |   |-- multi-tenant.js
|   |   |-- reconciliation.js
|   |   |-- spike.js
|   |   |-- stress.js
|   |   `-- transactions.js
|   |-- reports/
|   |   |-- fraud-local-smoke.html
|   |   |-- fraud-local-smoke.json
|   |   |-- k6-liveness-final.html
|   |   |-- k6-liveness-final.json
|   |   |-- k6-liveness-smoke.html
|   |   |-- k6-liveness-smoke.json
|   |   |-- reconciliation-local-smoke.html
|   |   `-- reconciliation-local-smoke.json
|   `-- README.md
|-- pesaguard_backend_pipeline/
|   |-- alembic/
|   |   |-- versions/
|   |   |   |-- 20260719_add_deadletters_reports_audit.py
|   |   |   |-- 20260722_add_transaction_constraints.py
|   |   |   |-- 20260725_add_webhook_signing_secret.py
|   |   |   |-- 20260726_add_payment_providers.py
|   |   |   |-- 20260907_add_refresh_token_records.py
|   |   |   |-- 20260908_add_audit_operations_controls.py
|   |   |   |-- 20260908_add_audit_outbox.py
|   |   |   |-- 20260908_add_communication_outbox.py
|   |   |   |-- 20260908_add_communication_product_capabilities.py
|   |   |   |-- 20260908_add_communication_resilience.py
|   |   |   |-- 20260908_add_communications_foundation.py
|   |   |   |-- 20260908_add_revoked_tokens.py
|   |   |   |-- 20260908_add_structured_audit_fields.py
|   |   |   |-- 20260908_encrypt_provider_configuration.py
|   |   |   |-- 20260908_harden_audit_integrity_controls.py
|   |   |   |-- 20260908_make_action_audit_append_only.py
|   |   |   |-- 20260909_harden_tenant_api_keys.py
|   |   |   |-- 20260909_scope_transaction_identity.py
|   |   |   |-- 20260912_add_reconciliation_state.py
|   |   |   |-- 20260912_add_transaction_outbox.py
|   |   |   |-- 20260912_convert_money_to_numeric.py
|   |   |   |-- 20260912_harden_mfa_challenges.py
|   |   |   |-- 20260912_harden_passwordless_challenges.py
|   |   |   |-- 20260913_add_immutable_financial_history.py
|   |   |   |-- 20260913_add_reconciliation_matches.py
|   |   |   |-- 20260913_add_tenant_scope_constraints.py
|   |   |   |-- 20260913_add_webhook_delivery_tenant_scope.py
|   |   |   |-- 20260913_harden_dead_letter_replay.py
|   |   |   |-- 20260913_phase1_foreign_keys.py
|   |   |   |-- 20260913_phase1_integrity_idempotency.py
|   |   |   |-- 20260913_require_positive_transaction_amounts.py
|   |   |   |-- 20260914_add_fraud_risk_assessments.py
|   |   |   |-- 20260914_add_ground_truth_approval.py
|   |   |   |-- 20260914_add_reconciliation_ground_truth.py
|   |   |   |-- 20260914_repair_dead_letter_created_at.py
|   |   |   |-- 20260917_add_webhook_delivery_tenant_webhook_index.py
|   |   |   |-- 20260923_add_deletion_requests.py
|   |   |   |-- 20260923_add_import_jobs.py
|   |   |   |-- 20260923_add_lineage_records.py
|   |   |   |-- 20260923_add_merchant_metrics.py
|   |   |   |-- 20260923_add_transaction_lifecycle.py
|   |   |   |-- 20260923_add_transformation_records.py
|   |   |   |-- 20260923_merge_fraud_and_lineage_heads.py
|   |   |   |-- 20260925_add_iam_foundation.py
|   |   |   |-- 20260925_add_password_credentials.py
|   |   |   |-- 20260925_add_password_policies.py
|   |   |   |-- 20260925_add_user_identity.py
|   |   |   |-- 20260925_create_user_sessions.py
|   |   |   |-- 20260925_harden_user_sessions.py
|   |   |   |-- 20260928_add_discrepancy_filter_presets.py
|   |   |   |-- 20261001_add_user_devices.py
|   |   |   |-- 20261002_create_oidc_providers.py
|   |   |   |-- 20261002_encrypt_oidc_client_secrets.py
|   |   |   |-- 20261003_add_public_status_subscriptions.py
|   |   |   |-- 20261003_merge_auth_public_status_heads.py
|   |   |   |-- 20261003_mfa_factor_architecture.py
|   |   |   |-- 20261004_sync_developer_api_keys.py
|   |   |   |-- 20261007_add_api_key_lifecycle_idempotency.py
|   |   |   |-- 20261007_extend_api_key_idempotency_for_sync.py
|   |   |   |-- 20261018_create_transaction_provenances.py
|   |   |   |-- 20261018_tenant_workflow_records.py
|   |   |   |-- 20261102_dq_measurement_semantics.py
|   |   |   |-- 20261104_add_device_fcm_tokens.py
|   |   |   |-- 20261104_add_fcm_push_outbox.py
|   |   |   |-- 20261106_public_status_history.py
|   |   |   |-- 20261106_status_heartbeats.py
|   |   |   |-- 20261106_status_incidents_maintenance.py
|   |   |   |-- 20261106_status_ops_audit.py
|   |   |   |-- 20261106_status_resend_events.py
|   |   |   |-- 20261106_status_subscription_preferences.py
|   |   |   |-- 20261118_add_public_contact_enquiries.py
|   |   |   |-- 20261118_add_sales_support_metadata.py
|   |   |   |-- 20261119_add_contact_reference_number.py
|   |   |   |-- 20261120_add_active_otp_uniqueness.py
|   |   |   |-- 20261120_add_contact_conversations.py
|   |   |   |-- 20261121_contact_idempotency_identity.py
|   |   |   |-- 20261122_add_sales_support_workflows.py
|   |   |   |-- 20261122_post_onboarding_lifecycle.py
|   |   |   |-- 20261123_complete_customer_lifecycle.py
|   |   |   |-- 20261123_expand_public_contact_subject.py
|   |   |   |-- 20261124_add_email_notification_audit.py
|   |   |   |-- 20261125_add_otp_last_sent_at.py
|   |   |   |-- 20261126_add_onboarding_evidence_documents.py
|   |   |   |-- 20261127_merge_migration_heads.py
|   |   |   |-- 20261128_google_oidc_sign_in.py
|   |   |   |-- 20261129_add_document_object_keys.py
|   |   |   |-- 20261129_add_org_onboarding_tables.py
|   |   |   |-- 20261130_add_password_reset_request_limits.py
|   |   |   |-- 20261201_merge_document_and_password_heads.py
|   |   |   |-- 20261202_expand_onboarding_evidence_types.py
|   |   |   |-- 20261203_add_optional_onboarding_evidence_types.py
|   |   |   |-- 20261204_onboarding_workspace_persistence.py
|   |   |   |-- 20261205_mpesa_service_management.py
|   |   |   |-- 20261206_mpesa_organization_stk_correlation.py
|   |   |   |-- 20261207_mpesa_operations.py
|   |   |   |-- 20261208_expand_audit_outbox_id.py
|   |   |   |-- 20261209_onboarding_application_submissions.py
|   |   |   |-- 20261210_session_policy_trust_expiry.py
|   |   |   |-- 20261211_centralize_onboarding_application_lifecycle.py
|   |   |   |-- 20261212_multi_method_onboarding.py
|   |   |   |-- 20261213_assisted_onboarding_requests.py
|   |   |   |-- 20261214_onboarding_invitation_revocation.py
|   |   |   |-- 20261215_two_onboarding_methods.py
|   |   |   |-- 20261216_expand_assisted_case_states.py
|   |   |   |-- 20261216_remove_partner_acquisition.py
|   |   |   |-- 20261217_merge_unified_onboarding.py
|   |   |   |-- 20261218_onboarding_submission_revisions.py
|   |   |   |-- 20261219_onboarding_evidence_review.py
|   |   |   |-- 20261220_assisted_case_evidence.py
|   |   |   |-- 20261221_onboarding_provisioning_steps.py
|   |   |   |-- 20261222_restore_invitation_onboarding_method.py
|   |   |   |-- 20261223_assisted_engagement.py
|   |   |   |-- 20261224_onboarding_information_requests.py
|   |   |   |-- 20261225_expected_ledger_imports.py
|   |   |   |-- 20261226_discrepancy_event_immutability.py
|   |   |   |-- 20261227_add_missing_runtime_tables.py
|   |   |   |-- 20261228_public_request_tracking_sessions.py
|   |   |   |-- 20261229_public_contact_status_history.py
|   |   |   |-- 20261230_request_management_foundation.py
|   |   |   |-- 20261231_assisted_request_decisions.py
|   |   |   |-- 20261232_public_request_notification_reads.py
|   |   |   |-- 20261233_request_attachment_review.py
|   |   |   |-- 20261234_auth_email_delivery_tracking.py
|   |   |   |-- 20261235_access_request_duplicate_review.py
|   |   |   |-- 20261236_manual_match_proposals.py
|   |   |   |-- 20261237_manual_match_associations.py
|   |   |   |-- 20261238_column_mapping_drafts.py
|   |   |   |-- 20261239_validation_rule_drafts.py
|   |   |   |-- 20261240_import_pipeline_stages.py
|   |   |   |-- 20261241_import_column_mapping_snapshot.py
|   |   |   |-- 20261242_import_validation_rule_snapshots.py
|   |   |   `-- 20261243_import_submission_correlation.py
|   |   |-- env.py
|   |   `-- migration_metadata.py
|   |-- api/
|   |   `-- dashboard_app.py
|   |-- communications/
|   |   |-- application/
|   |   |   |-- __init__.py
|   |   |   |-- email_service.py
|   |   |   `-- notification_service.py
|   |   |-- core/
|   |   |   |-- __init__.py
|   |   |   |-- enums.py
|   |   |   |-- error_categories.py
|   |   |   |-- exceptions.py
|   |   |   |-- interfaces.py
|   |   |   `-- state_machine.py
|   |   |-- providers/
|   |   |   |-- __init__.py
|   |   |   |-- africas_talking.py
|   |   |   |-- base.py
|   |   |   |-- email.py
|   |   |   |-- factory.py
|   |   |   |-- firebase_messaging.py
|   |   |   |-- generic.py
|   |   |   |-- health.py
|   |   |   |-- resend.py
|   |   |   |-- router.py
|   |   |   `-- smtp.py
|   |   |-- __init__.py
|   |   |-- ai_assistant.py
|   |   |-- anomaly.py
|   |   |-- campaigns.py
|   |   |-- cost.py
|   |   |-- diagnostics.py
|   |   |-- domain.py
|   |   |-- events.py
|   |   |-- fcm_outbox.py
|   |   |-- fcm_worker.py
|   |   |-- firebase_push.py
|   |   |-- flags.py
|   |   |-- governor.py
|   |   |-- incidents.py
|   |   |-- mailer.py
|   |   |-- models.py
|   |   |-- operations_routes.py
|   |   |-- outbox.py
|   |   |-- policy.py
|   |   |-- product_routes.py
|   |   |-- routes.py
|   |   |-- webhooks.py
|   |   `-- worker.py
|   |-- connectors/
|   |   |-- airtel/
|   |   |   `-- __init__.py
|   |   |-- banks/
|   |   |   `-- __init__.py
|   |   |-- files/
|   |   |   `-- __init__.py
|   |   |-- mpesa/
|   |   |   `-- __init__.py
|   |   |-- pos/
|   |   |   `-- __init__.py
|   |   |-- __init__.py
|   |   |-- base.py
|   |   `-- registry.py
|   |-- dashboard/
|   |   |-- api/
|   |   |   |-- models/
|   |   |   |   |-- action_audit.py
|   |   |   |   |-- roles.py
|   |   |   |   `-- test_roles.py
|   |   |   `-- routes/
|   |   |       `-- export.py
|   |   `-- frontend/
|   |       `-- locales/
|   |           |-- en.json
|   |           `-- sw.json
|   |-- docs/
|   |   |-- api/
|   |   |   `-- openapi.json
|   |   |-- architecture/
|   |   `-- security/
|   |       `-- internal-api-v1.openapi.yaml
|   |-- infra/
|   |   |-- docker/
|   |   |   |-- docker-compose.aws.yml
|   |   |   |-- docker-compose.full.yml
|   |   |   |-- docker-compose.override.yml
|   |   |   |-- docker-compose.staging.yml
|   |   |   |-- docker-compose.tunnel.yml
|   |   |   |-- docker-compose.yml
|   |   |   |-- Dockerfile
|   |   |   |-- Dockerfile.worker
|   |   |   `-- nginx.conf
|   |   |-- nginx/
|   |   |   `-- pesaguard-api.conf
|   |   |-- redpanda/
|   |   |   |-- schemas/
|   |   |   |   `-- transaction-event.json
|   |   |   `-- topics.yaml
|   |   |-- tests/
|   |   |   `-- test_configuration.py
|   |   |-- configure.py
|   |   |-- pesaguard-backup.service
|   |   |-- pesaguard-backup.timer
|   |   |-- scheduled_reports.service
|   |   `-- scheduled_reports.timer
|   |-- migrations/
|   |   `-- add_tenant_organization_schema.sql
|   |-- monitoring/
|   |   |-- alertmanager.yml
|   |   |-- alerts.yml
|   |   `-- prometheus.yml
|   |-- operations/
|   |   |-- alertmanager_smoke.py
|   |   |-- audit_endpoints.py
|   |   |-- backup_postgres.py
|   |   |-- generate_endpoint_map.py
|   |   |-- generate_pilot_record.py
|   |   |-- generate_synthetic_dataset.py
|   |   |-- ground_truth_certification.py
|   |   |-- production_integration_smoke.py
|   |   |-- replay_kafka_range.py
|   |   |-- restore_drill.py
|   |   |-- rotate_encryption_keys.py
|   |   |-- run_auth_load_test.py
|   |   |-- run_device_migration_benchmark.py
|   |   |-- run_endpoint_load_test.py
|   |   |-- run_load_test.py
|   |   |-- run_postgres_load_test.py
|   |   |-- run_restore_drill.py
|   |   |-- scheduled_reports.py
|   |   |-- seed_staging_data.py
|   |   `-- validate_restore.py
|   |-- schemas/
|   |   |-- airtel-money-1.0.json
|   |   |-- bank-1.0.json
|   |   |-- common-1.0.json
|   |   |-- developer-api-key-lifecycle-1.0.json
|   |   |-- error-1.0.json
|   |   |-- event-envelope-1.0.json
|   |   |-- fraud-1.0.json
|   |   |-- mpesa-1.0.json
|   |   |-- notification-1.0.json
|   |   |-- pos-merchant-1.0.json
|   |   |-- reconciliation-1.0.json
|   |   |-- registry.json
|   |   `-- transaction-1.0.json
|   |-- scripts/
|   |   |-- encrypt_webhook_signing_secrets.py
|   |   `-- verify_daraja_env.py
|   |-- shared/
|   |   `-- daraja/
|   |       |-- __init__.py
|   |       |-- auth_client.py
|   |       |-- config.py
|   |       |-- oauth.py
|   |       `-- validator.py
|   |-- sql/
|   |   `-- migrations/
|   |       `-- 20261018_tenant_workflow_records.sql
|   |-- tests/
|   |   |-- fixtures/
|   |   |   |-- event_v1.json
|   |   |   `-- phase3_golden_dataset.json
|   |   |-- auth_seed.py
|   |   |-- conftest.py
|   |   |-- test_action_audit.py
|   |   |-- test_admin_control_plane.py
|   |   |-- test_advanced_features.py
|   |   |-- test_advanced_reconciliation_algorithms.py
|   |   |-- test_aggregation_service.py
|   |   |-- test_alert_delivery_routing.py
|   |   |-- test_alerting_monitoring.py
|   |   |-- test_alertmanager_live.py
|   |   |-- test_algorithmic_intelligence.py
|   |   |-- test_algorithmic_safeguards.py
|   |   |-- test_anomaly_rules.py
|   |   |-- test_anomaly_scoring.py
|   |   |-- test_api_idempotency_contract.py
|   |   |-- test_api_schema_validation.py
|   |   |-- test_app_security_headers.py
|   |   |-- test_archival.py
|   |   |-- test_audit_event_contract.py
|   |   |-- test_audit_hardening.py
|   |   |-- test_auth_lifecycle.py
|   |   |-- test_auth_load_tools.py
|   |   |-- test_backend_features.py
|   |   |-- test_backup_integrity.py
|   |   |-- test_backward_compatibility.py
|   |   |-- test_base_schema_migrations.py
|   |   |-- test_batch_ingestion.py
|   |   |-- test_batch_reconciliation_assignment.py
|   |   |-- test_canonical_app_routes.py
|   |   |-- test_canonical_database.py
|   |   |-- test_communication_import_aliases.py
|   |   |-- test_communications.py
|   |   |-- test_communications_chaos.py
|   |   |-- test_communications_intelligence.py
|   |   |-- test_communications_load.py
|   |   |-- test_communications_product.py
|   |   |-- test_communications_resilience.py
|   |   |-- test_config.py
|   |   |-- test_connectors.py
|   |   |-- test_contract_diff.py
|   |   |-- test_contract_lint.py
|   |   |-- test_contract_testing.py
|   |   |-- test_contract_versioning.py
|   |   |-- test_core_data_engineering.py
|   |   |-- test_csv_exports.py
|   |   |-- test_daraja_auth.py
|   |   |-- test_daraja_env_verifier.py
|   |   |-- test_daraja_tenant_routing.py
|   |   |-- test_daraja_validation.py
|   |   |-- test_dashboard_api.py
|   |   |-- test_dashboard_features.py
|   |   |-- test_data_catalog.py
|   |   |-- test_data_dictionary.py
|   |   |-- test_data_protection.py
|   |   |-- test_data_quality_layer.py
|   |   |-- test_deletion_workflow.py
|   |   |-- test_dev_auth_bypass.py
|   |   |-- test_developer_api_key_sync.py
|   |   |-- test_device_risk_auth.py
|   |   |-- test_diagnose_mail_cli.py
|   |   |-- test_disaster_recovery.py
|   |   |-- test_email_catalog.py
|   |   |-- test_email_resend.py
|   |   |-- test_email_service_resend.py
|   |   |-- test_email_smtp.py
|   |   |-- test_email_templates.py
|   |   |-- test_endpoint_load_test.py
|   |   |-- test_enrichment_service.py
|   |   |-- test_environment.py
|   |   |-- test_escalation_actions.py
|   |   |-- test_etl_pipeline.py
|   |   |-- test_expected_ledger.py
|   |   |-- test_export_tenant_scoping.py
|   |   |-- test_fastapi_control_plane.py
|   |   |-- test_fcm_outbox.py
|   |   |-- test_features.py
|   |   |-- test_fraud_risk_engine.py
|   |   |-- test_frontend_dashboard.py
|   |   |-- test_generate_synthetic_dataset.py
|   |   |-- test_google_oidc.py
|   |   |-- test_ground_truth_certification.py
|   |   |-- test_iam_foundation.py
|   |   |-- test_ingestion.py
|   |   |-- test_insecure_secret_guard.py
|   |   |-- test_integration_end_to_end.py
|   |   |-- test_internal_api_contract.py
|   |   |-- test_kafka_lag_live.py
|   |   |-- test_least_privilege_authorization.py
|   |   |-- test_lifecycle_integrity.py
|   |   |-- test_lineage.py
|   |   |-- test_live_traceability.py
|   |   |-- test_localization_fallback.py
|   |   |-- test_login_attempt_protection.py
|   |   |-- test_login_hardening.py
|   |   |-- test_mail_diagnostics.py
|   |   |-- test_mpesa_configuration.py
|   |   |-- test_mpesa_operations.py
|   |   |-- test_mpesa_stk.py
|   |   |-- test_normalization.py
|   |   |-- test_observability_otel.py
|   |   |-- test_openapi_contract.py
|   |   |-- test_otp.py
|   |   |-- test_partitioning.py
|   |   |-- test_password_credentials.py
|   |   |-- test_password_policy.py
|   |   |-- test_password_reset_links.py
|   |   |-- test_performance_benchmarks.py
|   |   |-- test_phase1_full_integrity.py
|   |   |-- test_phase1_integrity.py
|   |   |-- test_phase3_reconciliation.py
|   |   |-- test_phase4_event_bus.py
|   |   |-- test_phase5_observability.py
|   |   |-- test_phase6_e2e_traceability.py
|   |   |-- test_phase6_observability_runtime.py
|   |   |-- test_phase8_backup_dr.py
|   |   |-- test_phase8_release_gate.py
|   |   |-- test_phase_manager.py
|   |   |-- test_postgres_concurrency.py
|   |   |-- test_production_integration_smoke.py
|   |   |-- test_production_readiness_gates.py
|   |   |-- test_provenance_ingestion_atomic.py
|   |   |-- test_public_contact.py
|   |   |-- test_public_contact_lifecycle.py
|   |   |-- test_public_contact_status_migration.py
|   |   |-- test_public_request_tracking.py
|   |   |-- test_public_status.py
|   |   |-- test_r2_storage.py
|   |   |-- test_rate_limiter_production_fail_closed.py
|   |   |-- test_rate_limiter_redis_keys.py
|   |   |-- test_rbac_enforcement.py
|   |   |-- test_readiness_hardening.py
|   |   |-- test_realtime_pipeline.py
|   |   |-- test_realtime_worker.py
|   |   |-- test_reconciliation.py
|   |   |-- test_reconciliation_ambiguity.py
|   |   |-- test_reconciliation_batch.py
|   |   |-- test_reconciliation_evaluation.py
|   |   |-- test_reconciliation_missing_ledger_timestamp.py
|   |   |-- test_reconciliation_quality_gate.py
|   |   |-- test_reconciliation_release_gate.py
|   |   |-- test_reconciliation_scope_guard.py
|   |   |-- test_reconciliation_scoring_decimal.py
|   |   |-- test_reconciliation_state.py
|   |   |-- test_reconciliation_utils.py
|   |   |-- test_redis_cache.py
|   |   |-- test_redis_recovery.py
|   |   |-- test_registration_hardening.py
|   |   |-- test_registry_datasource_client.py
|   |   |-- test_release_workflow_security.py
|   |   |-- test_request_management_foundation.py
|   |   |-- test_resend_live_cli.py
|   |   |-- test_resend_provider.py
|   |   |-- test_retention_cleanup.py
|   |   |-- test_retention_policy.py
|   |   |-- test_reversal_lifecycle_integration.py
|   |   |-- test_scheduled_reports.py
|   |   |-- test_schema_compatibility.py
|   |   |-- test_schema_lineage_hardening.py
|   |   |-- test_schema_registry.py
|   |   |-- test_schema_validation.py
|   |   |-- test_security_event_instrumentation.py
|   |   |-- test_sentry_observability.py
|   |   |-- test_session_lifecycle_fail_closed.py
|   |   |-- test_session_management.py
|   |   |-- test_settlement_arrival_algorithms.py
|   |   |-- test_smart_reconciliation_algorithms.py
|   |   |-- test_source_contracts.py
|   |   |-- test_status_email_templates.py
|   |   |-- test_streaming_alignment.py
|   |   |-- test_support_sla.py
|   |   |-- test_tenant_organization_service.py
|   |   |-- test_tenant_scope_constraints.py
|   |   |-- test_token_revocation.py
|   |   |-- test_transaction_lifecycle_algorithms.py
|   |   |-- test_transaction_outbox.py
|   |   |-- test_transaction_routes.py
|   |   |-- test_transformation_store.py
|   |   |-- test_webhook_manager.py
|   |   |-- test_workflow_api.py
|   |   |-- test_workflow_scheduler.py
|   |   `-- test_workflow_scheduler_import.py
|   |-- utils/
|   |   |-- __init__.py
|   |   `-- retries.py
|   |-- __init__.py
|   |-- action_audit.py
|   |-- admin_api.py
|   |-- advanced_reconciliation_algorithms.py
|   |-- aggregation_service.py
|   |-- alert_template_loader.py
|   |-- alerting_consumer.py
|   |-- alerting_service.py
|   |-- algorithmic_intelligence.py
|   |-- algorithmic_safeguards.py
|   |-- anomaly_rules.py
|   |-- api_core_jobs.py
|   |-- api_validation.py
|   |-- app.py
|   |-- app_1.py
|   |-- app_2.py
|   |-- app_3_features.py
|   |-- app_4_advanced_features.py
|   |-- archival.py
|   |-- assisted_onboarding_intake.py
|   |-- audit_events.py
|   |-- auth_rbac.py
|   |-- authorization_policy.py
|   |-- background_tasks.py
|   |-- backup_postgres.py
|   |-- base_connector.py
|   |-- batch_events.py
|   |-- batch_ingestion.py
|   |-- batch_reconciliation_assignment.py
|   |-- canonical_app.py
|   |-- connector_mapping.yaml.example
|   |-- contract_diff.py
|   |-- contract_lint.py
|   |-- contract_versioning.py
|   |-- core_data_engineering.py
|   |-- counter_842009.db
|   |-- daraja_tenant_routing.py
|   |-- data_catalog.json
|   |-- data_catalog.py
|   |-- data_dictionary.json
|   |-- data_dictionary.py
|   |-- data_lineage.py
|   |-- data_profiling.py
|   |-- data_protection.py
|   |-- data_quality.py
|   |-- deletion_workflow.py
|   |-- discrepancy_dao.py
|   |-- dq_rules.json
|   |-- dq_rules.py
|   |-- email_branding.py
|   |-- email_service.py
|   |-- enrichment_service.py
|   |-- environment.py
|   |-- escalation_engine.py
|   |-- etl_pipeline.py
|   |-- event_bus.py
|   |-- event_consumer.py
|   |-- event_store.py
|   |-- expected_ledger.py
|   |-- export_routes.py
|   |-- fastapi_app.py
|   |-- fraud_events.py
|   |-- fraud_risk_engine.py
|   |-- health.py
|   |-- idempotency.py
|   |-- ingestion.py
|   |-- init_db.py
|   |-- internal_service_auth.py
|   |-- lifecycle.py
|   |-- lifecycle_events.py
|   |-- lineage.py
|   |-- localization_utils.py
|   |-- logging_utils.py
|   |-- metrics.py
|   |-- models.py
|   |-- mpesa_configuration.py
|   |-- mpesa_integration_service.py
|   |-- mpesa_operation_service.py
|   |-- mpesa_operation_webhooks.py
|   |-- mpesa_stk_service.py
|   |-- normalization.py
|   |-- notifier.py
|   |-- observability.py
|   |-- on_call_service.py
|   |-- onboarding_roles.py
|   |-- onboarding_workflow_routes.py
|   |-- otel_tracing.py
|   |-- partitioning.py
|   |-- phase_manager.py
|   |-- producer.py
|   |-- prometheus_auth.py
|   |-- provenance.py
|   |-- provider_management_service.py
|   |-- providermock.py
|   |-- proxy_config.py
|   |-- public_contact.py
|   |-- public_contact_admin.py
|   |-- public_contact_lifecycle.py
|   |-- public_contact_webhooks.py
|   |-- public_request_tracking.py
|   |-- public_sales_support.py
|   |-- public_status.py
|   |-- public_status_operations.py
|   |-- r2_storage.py
|   |-- rate_limiter.py
|   |-- rbac.py
|   |-- realtime_pipeline.py
|   |-- realtime_worker.py
|   |-- reconciliation_engine.py
|   |-- reconciliation_evaluation.py
|   |-- reconciliation_job.py
|   |-- reconciliation_release_gate.py
|   |-- reconciliation_scoring.py
|   |-- reconciliation_utils.py
|   |-- recording.py
|   |-- registry_datasource_client.py
|   |-- registry_datasource_routes.py
|   |-- request_management.py
|   |-- requirements-dev.txt
|   |-- requirements.txt
|   |-- retention_cleanup.py
|   |-- retention_policy.json
|   |-- retention_policy.py
|   |-- reversal_lifecycle_integration.py
|   |-- role_models.py
|   |-- runtime_config.py
|   |-- scheduled_reports.py
|   |-- schema_compatibility.py
|   |-- schema_evolution.py
|   |-- schema_validation.py
|   |-- search_engine.py
|   |-- security_helpers.py
|   |-- settlement_arrival_algorithms.py
|   |-- shared_init.py
|   |-- smart_reconciliation_algorithms.py
|   |-- source_contracts.py
|   |-- status_email_templates.py
|   |-- support_sla.py
|   |-- tenant_org_dashboard.py
|   |-- tenant_org_routes.py
|   |-- tenant_organization_service.py
|   |-- tenant_settings.json
|   |-- tenant_settings.py
|   |-- tenant_settings_store.py
|   |-- topics.py
|   |-- transaction_lifecycle_algorithms.py
|   |-- transaction_routes.py
|   |-- transformation_store.py
|   |-- validators.py
|   |-- webhook_manager.py
|   |-- webhook_transport.py
|   |-- worker_entrypoint.sh
|   |-- workflow_api.py
|   |-- workflow_models.py
|   |-- workflow_scheduler.py
|   `-- workflow_worker.py
|-- scripts/
|   |-- backup_postgres_production.sh
|   |-- deploy-render-staging.ps1
|   |-- diagnose_mail.py
|   |-- publish-render-image.ps1
|   |-- run_public_status_monitor.sh
|   |-- run_status_monitored_worker.py
|   |-- setup-local-docker.ps1
|   |-- test-local-docker.ps1
|   |-- test-local-python.ps1
|   |-- test_r2_storage.py
|   |-- verify_phase12_completion.py
|   |-- verify_phase3_completion.py
|   |-- verify_phase6_completion.py
|   |-- verify_phase7_completion.py
|   |-- verify_phase8_release.py
|   `-- verify_resend_live.py
|-- src/
|   `-- pesaguard/
|       |-- core/
|       |   |-- config/
|       |   |   |-- __init__.py
|       |   |   |-- environment.py
|       |   |   `-- settings.py
|       |   `-- __init__.py
|       |-- infrastructure/
|       |   |-- database/
|       |   |   |-- __init__.py
|       |   |   |-- engine.py
|       |   |   `-- session.py
|       |   `-- __init__.py
|       |-- integrations/
|       |   |-- mpesa/
|       |   |   |-- __init__.py
|       |   |   |-- configuration.py
|       |   |   |-- integrations.py
|       |   |   `-- stk.py
|       |   `-- __init__.py
|       |-- modules/
|       |   |-- audit/
|       |   |-- exceptions/
|       |   |   |-- __init__.py
|       |   |   `-- lifecycle.py
|       |   |-- identity/
|       |   |   |-- __init__.py
|       |   |   `-- auth_rbac.py
|       |   |-- investigations/
|       |   |   |-- __init__.py
|       |   |   `-- fraud_events.py
|       |   |-- matching/
|       |   |   |-- __init__.py
|       |   |   |-- algorithms.py
|       |   |   `-- scoring.py
|       |   |-- onboarding/
|       |   |   |-- __init__.py
|       |   |   |-- assisted_intake.py
|       |   |   `-- workflow_routes.py
|       |   |-- organizations/
|       |   |   |-- application/
|       |   |   |   |-- __init__.py
|       |   |   |   `-- service.py
|       |   |   |-- presentation/
|       |   |   |   |-- __init__.py
|       |   |   |   `-- routes.py
|       |   |   `-- __init__.py
|       |   |-- platform_admin/
|       |   |   |-- __init__.py
|       |   |   `-- api.py
|       |   |-- reconciliation/
|       |   |   |-- application/
|       |   |   |   |-- __init__.py
|       |   |   |   `-- engine.py
|       |   |   `-- __init__.py
|       |   |-- reporting/
|       |   |-- risk/
|       |   |   |-- __init__.py
|       |   |   `-- engine.py
|       |   |-- support/
|       |   `-- transactions/
|       |       |-- application/
|       |       |   |-- __init__.py
|       |       |   |-- batch_ingestion.py
|       |       |   |-- ingestion.py
|       |       |   |-- mpesa_operations.py
|       |       |   `-- validation_rules.py
|       |       |-- presentation/
|       |       |   |-- __init__.py
|       |       |   `-- routes.py
|       |       |-- __init__.py
|       |       `-- mpesa_webhooks.py
|       |-- workers/
|       |   |-- ingestion/
|       |   |   |-- __init__.py
|       |   |   `-- realtime.py
|       |   |-- notifications/
|       |   |   |-- __init__.py
|       |   |   `-- worker.py
|       |   |-- reconciliation/
|       |   |   |-- __init__.py
|       |   |   `-- job.py
|       |   |-- scheduled/
|       |   |   |-- __init__.py
|       |   |   `-- workflow.py
|       |   `-- __init__.py
|       |-- __init__.py
|       |-- bootstrap.py
|       `-- main.py
|-- tests/
|   `-- test_firebase_messaging_provider.py
|-- alembic.ini
|-- conftest.py
|-- counter_1001227.db
|-- counter_1002014.db
|-- counter_1007425.db
|-- counter_1010985.db
|-- counter_1019506.db
|-- counter_1024388.db
|-- counter_1040258.db
|-- counter_1051597.db
|-- counter_1064644.db
|-- counter_1064651.db
|-- counter_1072486.db
|-- counter_1077444.db
|-- counter_1081773.db
|-- counter_1087591.db
|-- counter_1122254.db
|-- counter_114196.db
|-- counter_1155809.db
|-- counter_1158012.db
|-- counter_1176796.db
|-- counter_1199106.db
|-- counter_1216973.db
|-- counter_1220650.db
|-- counter_1225007.db
|-- counter_1232963.db
|-- counter_1285257.db
|-- counter_1524659.db
|-- counter_1744842.db
|-- counter_1777729.db
|-- counter_1786358.db
|-- counter_1786845.db
|-- counter_1787422.db
|-- counter_1796705.db
|-- counter_1847655.db
|-- counter_1897338.db
|-- counter_2238249.db
|-- counter_2238897.db
|-- counter_2248901.db
|-- counter_2397313.db
|-- counter_406918.db
|-- counter_579848.db
|-- counter_630705.db
|-- counter_671468.db
|-- counter_677543.db
|-- counter_778186.db
|-- counter_780526.db
|-- counter_864389.db
|-- counter_873941.db
|-- counter_874234.db
|-- counter_875505.db
|-- counter_875533.db
|-- counter_877795.db
|-- counter_901636.db
|-- counter_902065.db
|-- counter_902467.db
|-- counter_906667.db
|-- counter_908055.db
|-- counter_927427.db
|-- counter_959624.db
|-- counter_973623.db
|-- counter_976790.db
|-- counter_977681.db
|-- counter_978429.db
|-- counter_986411.db
|-- GLOSSARY.md
|-- LICENSE
|-- pytest.ini
|-- README.md
|-- render.yaml
|-- routes_audit.txt
`-- SKILLS.MD
```
