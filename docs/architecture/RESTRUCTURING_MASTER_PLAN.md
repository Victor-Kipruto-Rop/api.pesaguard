# PesaGuard API restructuring master plan

**Repository:** `api.pesaguard`
**Branch:** `architecture/modular-monolith`
**Status:** In progress; this plan governs the remaining restructuring work.
**Last updated:** 2026-12-01

This plan is based on the checked-out source, deployment configuration, current
test results, and the audit in [API_ARCHITECTURE_AUDIT.md](./API_ARCHITECTURE_AUDIT.md).
It is not a declaration that the entire restructuring is complete.

## Plan provenance and current constraints

The initial request began with an audit and ASGI extraction. Two commits were
made before the expanded requirement for this master plan arrived:

- `199f314 refactor(api): extract canonical ASGI composition`
- `b5ce607 refactor(transactions): extract M-Pesa callback routes`

Those commits preserve the original production `fastapi_app:app` import and
introduce the first implemented package-owned modules. The expanded directive
requires the plan before further restructuring; therefore this document records
the prior work and is the required gate for subsequent phases. Do not rewrite
history to change that chronology.

The working tree also contains pre-existing user changes and untracked files.
Do not stage, overwrite, clean, or delete them unless an individual change is
proved to belong to a requested migration and is reviewed in its entirety.
Notable untracked data includes 56 local `.db` files and an additional Alembic
revision. The Docker context now excludes SQLite files; that does not authorize
deleting the local files.

## A. Current architecture assessment

### Repository shape

The tracked backend is concentrated in `pesaguard_backend_pipeline/`, which
contains over 140 root-level Python modules, an `api/` package, a
`communications/` package, connectors, workers, migrations, and 180 test
modules/files. The checkout currently exposes 567 tracked and untracked Python
files when the local changes are included. There are also 331 Markdown files,
36 YAML files, 12 JavaScript files, 56 untracked database files, and deployment,
SQL, shell, and PowerShell assets. Cache directories and virtual environments
are not source inventory.

The full per-file dependency and ownership ledger is a required Phase 1
deliverable and is **not yet complete**. Until it is complete, files not
explicitly mapped below remain in place; no deletion or broad move is approved.
The inventory counts and representative areas are recorded here so the ledger
can be completed without treating the large flat package as a single module.

### Application entry points and composition

| Existing entry point | Current role and evidence | Planned disposition |
|---|---|---|
| `pesaguard_backend_pipeline.fastapi_app:app` | Configured Uvicorn production import | Keep as compatibility wrapper until deployment migration is verified |
| `src/pesaguard.main:app` | Current canonical FastAPI composition root | Keep; progressively move initialization out of import time |
| `src/pesaguard.bootstrap` | Composes health/docs/security behavior and mounted WSGI apps using injected dependencies | Keep as framework composition seam; add explicit lifespan ownership as infrastructure moves |
| `pesaguard_backend_pipeline.app:app` | Flask webhook gateway; production Compose starts it independently | Retain until every callback and route contract is migrated and production routing is verified |
| `pesaguard_backend_pipeline.api.dashboard_app` | Dashboard Flask factory, dashboard routes, hooks, and a database session factory | Migrate route ownership by domain; retain a compatibility adapter while callers exist |
| `pesaguard_backend_pipeline.app_4_advanced_features` | Adds identity/OAuth/onboarding routes to `app.py`'s Flask object | Migrate identity routes and retain callback/session contracts |
| `pesaguard_backend_pipeline.app_2` | Compatibility alias for dashboard app | Keep only while imports require it; remove after repository-wide and deployment verification |
| `pesaguard_backend_pipeline.app_1:app` | Older standalone discrepancy dashboard | No checked-in production command found; investigate external use before removal |
| `pesaguard_backend_pipeline.app_3_features:app` | Older standalone features API | No checked-in production command found; investigate external use before removal |
| `pesaguard_backend_pipeline.canonical_app` | Legacy Uvicorn launcher | Retain until import/reference inventory establishes safe removal |

Compose currently runs distinct webhook receiver and dashboard/API processes,
plus reconciliation, workflow scheduling, RQ, and communications workers. One
canonical ASGI application does not by itself mean that production can safely
collapse these processes. Production deployment, live OAuth, callbacks, and
provider delivery have not been exercised.

### Business domains and current ownership

- **Identity:** `app_4_advanced_features.py`, `auth_rbac.py`,
  `authorization_policy.py`, role/session models, and revocation storage.
- **Organizations and onboarding:** `tenant_org_routes.py`,
  `tenant_organization_service.py`, `tenant_settings*`, and onboarding routes,
  intake, and models.
- **Transactions and M-Pesa:** transaction routes/lifecycle, `mpesa_*`,
  Daraja routing, operation callbacks, connectors, and the two Flask app
  registrations.
- **Ingestion and data quality:** batch ingestion, ETL, data quality, schema,
  catalog, lineage, and transformation modules.
- **Reconciliation and matching:** reconciliation engine/jobs/scoring,
  expected ledger, discrepancy persistence, matching algorithms, and
  evaluation/release-gate modules.
- **Risk and investigations:** fraud/risk engine, anomaly rules, escalation,
  and evidence/event modules.
- **Notifications and integrations:** `communications/`, email and alert
  modules, provider configuration, and webhook delivery.
- **Platform administration:** the admin API routes and explicit global
  permission check now live in `src/pesaguard/modules/platform_admin/api.py`.
- **Audit, support, and reporting:** audit/event modules, public/request
  management, support SLA, exports, scheduled reports, and reporting workers.

These are ownership candidates, not proof that each similarly named file is
active. Phase 1 must trace imports and runtime registration for every file
before its final disposition is marked.

### Persistence, workers, integration, and operations

- Primary SQLAlchemy models live in `models.py`; authentication revocation,
  audit, workflow, and communications maintain metadata that Alembic
  explicitly aggregates.
- Engines/session factories are independently constructed in the dashboard,
  auth, webhook/event-store, health, and worker paths. There is no single
  transaction/session owner yet. A repository search found 263 `create_engine`,
  `sessionmaker`, or `scoped_session` occurrences in 76 Python files including
  tests and operations scripts; this is a search count, not a count of live
  production pools.
- Alembic is under `pesaguard_backend_pipeline/alembic/`; the checked-out
  current head is `20261235_access_request_duplicate_review`. This additional
  revision was untracked before this restructuring work. Preserve history and
  do not infer that the expected prior revision is the current head.
- Redis clients are created by rate limiting, health, event, service-auth,
  Daraja OAuth, queue, and worker code. Queue and retry semantics are
  distributed. A focused search found direct Redis/RQ construction in 13
  runtime files; classify lazy clients separately from process-owned pools
  before consolidating them.
- Production Compose includes webhook receiver, dashboard API,
  reconciliation, workflow scheduler, RQ, and communications processes.
  Additional workers and timers exist; their production status requires
  command/reference tracing.
- Daraja, provider credential storage, callbacks, and email delivery are
  existing integrations. Do not invent another provider.
- Docker, Nginx, systemd, environment examples, monitoring, CI, and operations
  scripts are active compatibility evidence. Do not replace these systems
  without a tested migration.

### Baseline and current verification

The pre-change full-suite baseline was **1493 passed, 11 skipped, 4 failed**.
After the ASGI and transaction-route commits, a full run completed with
**1496 passed, 11 skipped, 4 failed**. The four baseline failures were the
duplicate `PESAGUARD_ENVIRONMENT` key in the pre-existing edited `.env.example`,
the test expecting revision `20261234` while the checked-out untracked
`20261235` revision is the current head, the provider-encryption envelope
expectation mismatch, and the JSON import parser test using unsupported `.json`
input. No new failure appeared in that run.

After moving platform-administration routes into their domain package, focused
ASGI/admin tests reported **22 passed**. Ruff was applied to the changed
platform-admin imports and passed. A local Docker image build and container
import smoke check confirmed canonical/compatibility app identity. The
post-move full suite completed with **1497 passed, 11 skipped, 4 failed**, and
1 warning. The four failures are the same baseline failures; no new failures
were observed. These are local checks only; they are not production/VPS,
provider, migration-apply, worker-operation, or staging evidence.

## B. Target architecture

Adopt a package-first modular monolith, not a microservice split. Add directories
only with implemented code and tests.

```text
src/pesaguard/
  main.py                         # canonical ASGI object
  bootstrap.py                    # HTTP composition and lifespan
  core/                           # typed settings, security primitives, errors
  api/v1/                          # versioned router composition/dependencies
  modules/
    identity/                     # identity/session/OAuth ownership
    organizations/                # organizations, membership, tenant policy
    onboarding/                   # onboarding lifecycle
    transactions/                 # transaction lifecycle and presentation
    platform_admin/               # platform-only operations and policy
    ingestion/                    # ingestion lifecycle and contracts
    reconciliation/               # decisions and orchestration
    matching/                     # deterministic matching rules
    exceptions/                   # discrepancy lifecycle
    risk/                         # risk scoring and evidence
    notifications/                # delivery orchestration
    audit/                        # protected audit behavior
    reporting/                    # report generation
    support/                      # support workflows
  integrations/
    mpesa/                        # Daraja client, auth, callbacks, contracts
    email/                        # current email provider adapters/templates
  infrastructure/
    database/                     # one engine/session/transaction lifecycle
    cache/ messaging/ queues/ storage/ observability/
  workers/                        # shared bootstrap and capability entrypoints
  events/                         # justified event/job contracts and handlers
```

The exact package list is conditional on discovered functionality. Do not create
placeholder packages. Domain modules own business rules and presentation
adapters; shared infrastructure owns resource lifecycles; cross-domain access
uses explicit application interfaces rather than private repository access.
Alembic revision files remain immutable and are moved only with verified
configuration/import compatibility.

## C. Migration inventory and disposition

The table below assigns every major source cohort and all currently identified
production entry points. It does **not** substitute for the pending per-file
ledger described above. For files not individually listed, the safe default
action is **Keep in place pending import/usage tracing**; no dead-code deletion
is authorized by this draft.

| Existing file/directory | Target location | Action | Dependencies to resolve | Verification |
|---|---|---|---|---|
| `src/pesaguard/main.py`, `bootstrap.py` | `src/pesaguard/` | Keep and deepen composition/lifespan | Flask adapters, health, config, resource lifecycle | Import identity, startup/shutdown, route/health tests |
| `pesaguard_backend_pipeline/fastapi_app.py` | Same compatibility path | Keep as thin export | Uvicorn/Docker/Compose and external imports | Import identity and production-command smoke |
| `pesaguard_backend_pipeline/app.py` | `modules/transactions`, `integrations/mpesa`, then compatibility adapter | Refactor by route/domain; retain until verified | Webhook signatures, tenant routing, callback idempotency, external process | Contract, callback, replay, and Compose tests |
| `pesaguard_backend_pipeline/api/dashboard_app.py` | `api/v1` composition plus domain presentation modules | Refactor incrementally; preserve Flask adapter | Dashboard routes/hooks, session factory, RQ submissions | Route parity, auth, tenant-isolation, worker-dispatch tests |
| `pesaguard_backend_pipeline/app_4_advanced_features.py` | `modules/identity` and `modules/onboarding` | Refactor; retain adapters | OAuth state/session, Google callback, onboarding state | OAuth contract, lifecycle, authorization tests |
| `pesaguard_backend_pipeline/app_1.py`, `app_3_features.py` | No target until usage is proven | Keep; mark cleanup candidate only after evidence | Dynamic/external imports and documented old routes | Reference search plus deployment owner confirmation |
| `pesaguard_backend_pipeline/app_2.py`, `canonical_app.py` | Compatibility package or removal after migration | Keep until callers are enumerated | Scripts, tests, imports, service commands | Repository-wide search and import tests |
| `pesaguard_backend_pipeline/admin_api.py` | `modules/platform_admin/api.py` | Moved; legacy name aliases the same module | Auth RBAC, shared models, read-only dashboard session | 22 focused tests; repeat full suite |
| `mpesa_operation_webhooks.py` | `modules/transactions/mpesa_webhooks.py` | Moved implementation; keep import adapter | Metrics/config imports and two Flask registrations | 34 callback/config/route tests; full-suite regression |
| `models.py`, audit/auth/workflow/communications metadata | `modules/*/infrastructure` plus `infrastructure/database` | Refactor ownership only after model/migration graph audit | Alembic metadata aggregation and imports | Alembic heads/history, schema diff, migration tests |
| `pesaguard_backend_pipeline/alembic/**` | `migrations/versions/` or retain current path if required | Preserve every revision; migrate configuration only with evidence | Revision graph, metadata imports, deployment command | Current heads, history, offline SQL, migration tests |
| Dashboard/auth/webhook/health/worker session factories | `infrastructure/database` | Consolidate after session semantics are inventoried | Read-only routing, SQLite test setup, transaction ownership | Rollback, pool lifecycle, concurrency, tenant tests |
| `environment.py`, `runtime_config.py`, Compose/env examples | `core/config` and deployment config | Consolidate names/validation; preserve env contract | Required settings and import-time validation | Configuration matrix and startup-failure tests |
| `communications/**`, `email_service.py`, alerting modules | `modules/notifications`, `integrations/email` | Classify then consolidate without parallel send | Provider failover, message idempotency, retry behavior | Provider contract, retry, sanitized-error tests |
| `reconciliation_*`, `matching*`, discrepancy modules | `modules/reconciliation`, `modules/matching`, `modules/exceptions` | Extract in dependency order, preserving algorithms | Current service/DAO transaction behavior | Deterministic, replay, regression, tenant tests |
| `ingestion*`, `batch_*`, ETL, data-quality modules | `modules/ingestion` and bounded storage adapters | Extract incrementally; preserve supported formats | Upload storage, parsing, background job contracts | Bounded-stream, malformed-row, retry tests |
| `fraud_*`, `anomaly_*`, escalation/investigation modules | `modules/risk` and `modules/investigations` where implemented | Classify and migrate without inventing features | Existing scoring semantics and evidence lifecycle | Golden/regression vectors and persistence tests |
| `reconciliation_job.py`, `workflow_*`, RQ and communications workers | `workers/<capability>` | Move entrypoints only after service reuse and command tracing | Queue names, IDs, retries, schedulers, shutdown | Startup command, retry, idempotency, Compose checks |
| Redis, Kafka/Redpanda, RQ, event-store modules | `infrastructure/cache|messaging|queues`, `events/` | Keep only justified existing infrastructure; centralize adapters | Topics, queue names, event schemas, deduplication | Contract, failure, replay, health tests |
| `metrics.py`, `observability.py`, logging/health modules | `infrastructure/observability` and `observability/` | Consolidate process initialization and contracts | Multiprocess metrics, correlation IDs, redaction | Health semantics, metrics, sanitized-log tests |
| `pesaguard_backend_pipeline/tests/**`, root `tests/**`, `infra/tests/**` | `tests/{unit,integration,contract,security,api,workers,database,architecture}` | Keep all tests; classify/move only with import/fixture preservation | Global fixtures and test DB ownership | Full suite plus exact selectors |
| Docker, Compose, Nginx, systemd, scripts, monitoring | Existing deployment paths until verified | Keep; update only for tested package/runtime changes | VPS process topology and resource ceilings | Compose config, image build, container and staging checks |
| `docs/**` | Existing docs; consolidate after source is authoritative | Keep and update relevant domain docs | Conflicting historical claims | Link/claim review against deployed and tested behavior |
| Untracked `counter_*.db`, extra migration/override/tests | User-owned checkout state | Preserve; exclude DB files from Docker context; inspect before any staging | Unknown origin and current user work | Read-only ownership review; never cleanup blindly |

For final acceptance, expand this table to one row per source/configuration/test
file. Record an explicit disposition (`Keep`, `Move`, `Merge`, `Refactor`,
`Replace`, or `Delete after verification`) and evidence for each. The 567-file
count is a current inventory aid, not a completed migration ledger.

## D. Sequential implementation phases

Phase status is updated only with evidence. A phase with partial work is not
marked complete.

| Phase | Objective and main tasks | Dependencies and risks | Required verification | Status |
|---|---|---|---|---|
| 1. Repository audit | Trace all source/config/test files, entrypoints, imports, dynamic registrations, deployment commands, workers, DB/session/model ownership, and production contracts; finish file ledger | Large flat package; untracked work and external callers make deletion risky | Inventory completeness check, import graph, Compose/systemd command map | **In progress; grouped audit exists, per-file map pending** |
| 2. Baseline and compatibility | Establish baseline and separate pre-existing failures from regressions; capture active deployment interfaces | Checkout contains pre-existing dirty changes and extra migration | Full pytest, Alembic heads/history, Compose config, Docker baseline | **Baseline done; final post-change full suite pending** |
| 3. Master plan | Save and maintain this codebase-specific plan before remaining moves | Initial two commits predate the expanded plan requirement | Review plan against audit and update statuses after each phase | **Draft saved; inventory/ownership refinement pending** |
| 4. Canonical composition | One canonical FastAPI object, compatibility import, health/docs/security and explicit route composition | Avoid removing Flask capabilities or changing production process topology | Import identity, route parity, health, Docker startup | **Partial: composition root and compatibility path implemented; lifespan/resource ownership remains** |
| 5. Configuration, security, lifecycle | One typed settings source, startup validation, centralized auth policy and lifecycle ownership | Secret requirements, import-time startup, environment compatibility | Required/missing config matrix, OAuth/state, auth/session, startup/shutdown tests | **Not started** |
| 6. Database and persistence | One engine/session provider and explicit transaction policy; domain model ownership without rewriting history | Multiple metadata bases/session factories, read-only routing, migration drift | Alembic graph, model metadata, rollback, concurrent/tenant tests | **Not started** |
| 7. Identity, organizations, onboarding | Extract account/session/OAuth, membership, onboarding workflows and policies | Google OAuth, existing sessions, staged registration, dirty user changes | OAuth contract, session revocation, onboarding lifecycle, cross-tenant tests | **Not started** |
| 8. Transactions, ingestion, Daraja | Extract transaction/ingestion domains and provider adapters; preserve callbacks and retries | Webhook source validation, idempotency, parser contracts, external provider | Callback replay, malformed payloads, import boundaries, route parity | **Partial: callback route implementation and admin route moved; broader transaction/provider domain pending** |
| 9. Reconciliation, matching, exceptions, risk | Move algorithms/services with stable transaction semantics | Existing algorithms and direct SQL paths; no speculative rewrites | Existing golden/regression tests, deterministic replay, tenant scoping | **Not started** |
| 10. Notifications, reporting, audit, support | Consolidate domain ownership and provider semantics | Current `communications/` package and legacy notifiers overlap | Failover/idempotency, exports, audit immutability, support access | **Not started** |
| 11. Workers, queues, events, schedulers | Organize entrypoints and share application services/resources | Preserve queue names, IDs, retry/scheduling, VPS memory | Worker import/startup, retry, shutdown, replay and Compose tests | **Not started** |
| 12. API routing and compatibility | Version routes and reduce Flask to explicit adapters, then remove only verified obsolete layers | Existing external paths and standalone webhook process | Contract tests, route comparison, deployment config review | **Partial: FastAPI composition exists; Flask/domain route migration pending** |
| 13. Observability and health | Centralize logging/metrics/tracing/health with existing semantics | Per-process instrumentation and multiprocess metrics | `/livez`, `/readyz`, `/health`, sanitized logs, metrics checks | **Partial: current endpoints composed; shared ownership pending** |
| 14. Security and tenant isolation | Review auth, permissions, CORS/proxy, callback authenticity, tenant data access | Broad attack surface; code inspection alone is insufficient | Negative cross-tenant and privilege tests; OAuth/callback contracts | **Not started as a complete review** |
| 15. Cleanup | Remove only proven unused code/dependencies and publish cleanup report | External callers and deployment references not exhaustively known | Reference graph, tests, deployment evidence, `FILE_CLEANUP_REPORT.md` | **Not started** |
| 16. Regression/integration | Run domain, integration, security, worker, migration, API and Docker checks | Local baseline failures and external infrastructure unavailable | Full suite and controlled integration environment | **Partial: post-move full suite recorded; integration/security/worker and production evidence remain** |
| 17. Final audit | Re-run inventory and verify every file disposition and compatibility contract | Depends on all migrations and cleanup | No unresolved imports, route/worker/migration checks | **Not started** |
| 18. Final reporting | Produce truthful final status and release/rollback instructions | No deployment authorization or live VPS access | Final report links to executed evidence only | **Not started** |

## E. Dependency and compatibility map

Keep these contracts stable unless an explicit versioned migration is approved:

- Uvicorn/Docker import: `pesaguard_backend_pipeline.fastapi_app:app`.
- Separate webhook receiver command and dashboard API Compose process.
- Existing public route paths, webhook prefixes, request/response shapes, and
  Flask mount-prefix restoration.
- Google OAuth start/callback/state handling, session cookies/tokens, and
  onboarding lifecycle.
- Existing Daraja callbacks, operation callback path, verification, result
  codes, idempotency, and tenant routing.
- PostgreSQL schema and Alembic revision graph, including the checked-out
  additional migration.
- Redis/Kafka/RQ queues, topics, job identifiers, retry behavior, and scheduler
  commands.
- Existing environment variable names and Compose/systemd/Nginx interfaces.
- `/livez`, `/readyz`, and `/health` semantics.

No live provider, production database, VPS, or deployment process is available
for this work. Local checks cannot establish those external contracts.

## F. Verification matrix

| Area | Minimum contract tests | Operational evidence required before release |
|---|---|---|
| Application | Canonical/legacy import identity, route composition, startup/shutdown | Docker command and VPS runbook smoke |
| Identity/OAuth | State, expiry, callback errors, session creation/revocation, permissions | Configured sandbox OAuth flow; no token logging |
| Tenant/organization | Negative cross-tenant reads/writes; membership policy | Integration DB with controlled tenants |
| Transactions/Daraja | Malformed payload, authenticity, duplicate replay, idempotency | Provider sandbox callback |
| Ingestion | Supported formats, bounded input, row errors, retries | Controlled storage/worker integration |
| Reconciliation/matching/risk | Existing algorithm regressions, deterministic replay, atomic persistence | Representative seeded integration dataset |
| Notifications | Provider failover, exact content/idempotency, sanitized failures | Provider sandbox or documented delivery environment |
| Database | Metadata import, migration graph, rollback, transaction boundaries | Staging DB migration/restore evidence |
| Workers/queues | Startup, queue identity, retry, graceful shutdown, poison job | Compose worker health and queue integration |
| Observability/health | Liveness independence, readiness dependencies, correlation/redaction | Metrics scrape and health probes in deployment-like env |
| Deployment | Compose config, image build, import/health smoke | VPS staging only; no production deployment in this task |

## G. Cleanup plan

1. Keep all migration history and source files until an import/runtime inventory
   demonstrates non-use.
2. Do not delete `app_1.py`, `app_3_features.py`, compatibility modules, SQL
   files, or test files based only on naming or absent Compose references.
3. Use a focused reference search and deployment owner evidence before removing
   any runtime entrypoint.
4. Remove only generated artifacts proved to be created by this task; retain
   user-owned untracked databases and files.
5. Add each verified removal/consolidation to
   `docs/architecture/FILE_CLEANUP_REPORT.md` with evidence.
6. Re-run full tests, import checks, Docker build, Compose validation, and
   migration graph checks after cleanup.

## Immediate next actions

1. Complete the remaining platform-admin extraction verification: compare the
   recorded full-suite failure set to baseline, update this plan and audit.
2. Complete Phase 1's per-file ownership/import/deployment ledger before moving
   more modules.
3. Establish dependency-ordered phases for settings, database/session ownership,
   identity/OAuth, transaction provider adapters, and workers.
4. Continue with small compatibility-preserving commits; do not stage the
   unrelated working-tree changes or untracked local data.

## H. Per-file Python inventory (provisional)

The following 567 Python paths are explicitly accounted for. The
target column is provisional, not approval to move files. Each stays at its
current path until its callers, runtime registrations, and tests are traced.
Complete the dependency and final-target columns during Phase 1; do not treat
a filename-derived target as proof of ownership.

| Existing Python file | Provisional target | Disposition | Dependency/verification gate |
|---|---|---|---|
| `conftest.py` | Keep at current path pending ownership and runtime-use trace | Keep pending trace | Search entrypoints/CI/deployment and run its existing tests |
| `infra/configure.py` | Keep in current operational/support location pending command tracing | Keep pending trace | CI, systemd, Compose, runbook, and script reference checks |
| `infra/service_env.py` | Keep in current operational/support location pending command tracing | Keep pending trace | CI, systemd, Compose, runbook, and script reference checks |
| `infra/tests/test_configuration.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `infra/tests/test_production_backup.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `infra/tests/test_render_blueprint.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `performance/benchmarks/fraud.py` | Keep in current operational/support location pending command tracing | Keep pending trace | CI, systemd, Compose, runbook, and script reference checks |
| `performance/benchmarks/reconciliation.py` | Keep in current operational/support location pending command tracing | Keep pending trace | CI, systemd, Compose, runbook, and script reference checks |
| `performance/benchmarks/redis.py` | Keep in current operational/support location pending command tracing | Keep pending trace | CI, systemd, Compose, runbook, and script reference checks |
| `performance/benchmarks/report.py` | Keep in current operational/support location pending command tracing | Keep pending trace | CI, systemd, Compose, runbook, and script reference checks |
| `performance/benchmarks/sample_prometheus.py` | Keep in current operational/support location pending command tracing | Keep pending trace | CI, systemd, Compose, runbook, and script reference checks |
| `pesaguard_backend_pipeline/__init__.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/action_audit.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/admin_api.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/advanced_reconciliation_algorithms.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/aggregation_service.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/alembic/env.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/migration_metadata.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260719_add_deadletters_reports_audit.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260722_add_transaction_constraints.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260725_add_webhook_signing_secret.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260726_add_payment_providers.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260907_add_refresh_token_records.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260908_add_audit_operations_controls.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260908_add_audit_outbox.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260908_add_communication_outbox.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260908_add_communication_product_capabilities.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260908_add_communication_resilience.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260908_add_communications_foundation.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260908_add_revoked_tokens.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260908_add_structured_audit_fields.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260908_encrypt_provider_configuration.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260908_harden_audit_integrity_controls.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260908_make_action_audit_append_only.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260909_harden_tenant_api_keys.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260909_scope_transaction_identity.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260912_add_reconciliation_state.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260912_add_transaction_outbox.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260912_convert_money_to_numeric.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260912_harden_mfa_challenges.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260912_harden_passwordless_challenges.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260913_add_immutable_financial_history.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260913_add_reconciliation_matches.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260913_add_tenant_scope_constraints.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260913_add_webhook_delivery_tenant_scope.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260913_harden_dead_letter_replay.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260913_phase1_foreign_keys.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260913_phase1_integrity_idempotency.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260913_require_positive_transaction_amounts.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260914_add_fraud_risk_assessments.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260914_add_ground_truth_approval.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260914_add_reconciliation_ground_truth.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260914_repair_dead_letter_created_at.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260917_add_webhook_delivery_tenant_webhook_index.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260923_add_deletion_requests.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260923_add_import_jobs.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260923_add_lineage_records.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260923_add_merchant_metrics.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260923_add_transaction_lifecycle.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260923_add_transformation_records.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260923_merge_fraud_and_lineage_heads.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260925_add_iam_foundation.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260925_add_password_credentials.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260925_add_password_policies.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260925_add_user_identity.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260925_create_user_sessions.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260925_harden_user_sessions.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20260928_add_discrepancy_filter_presets.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261001_add_user_devices.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261002_create_oidc_providers.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261002_encrypt_oidc_client_secrets.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261003_add_public_status_subscriptions.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261003_merge_auth_public_status_heads.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261003_mfa_factor_architecture.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261004_sync_developer_api_keys.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261007_add_api_key_lifecycle_idempotency.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261007_extend_api_key_idempotency_for_sync.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261018_create_transaction_provenances.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261018_tenant_workflow_records.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261102_dq_measurement_semantics.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261104_add_device_fcm_tokens.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261104_add_fcm_push_outbox.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261106_public_status_history.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261106_status_heartbeats.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261106_status_incidents_maintenance.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261106_status_ops_audit.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261106_status_resend_events.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261106_status_subscription_preferences.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261118_add_public_contact_enquiries.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261118_add_sales_support_metadata.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261119_add_contact_reference_number.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261120_add_active_otp_uniqueness.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261120_add_contact_conversations.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261121_contact_idempotency_identity.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261122_add_sales_support_workflows.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261122_post_onboarding_lifecycle.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261123_complete_customer_lifecycle.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261123_expand_public_contact_subject.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261124_add_email_notification_audit.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261125_add_otp_last_sent_at.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261126_add_onboarding_evidence_documents.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261127_merge_migration_heads.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261128_google_oidc_sign_in.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261129_add_document_object_keys.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261129_add_org_onboarding_tables.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261130_add_password_reset_request_limits.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261201_merge_document_and_password_heads.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261202_expand_onboarding_evidence_types.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261203_add_optional_onboarding_evidence_types.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261204_onboarding_workspace_persistence.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261205_mpesa_service_management.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261206_mpesa_organization_stk_correlation.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261207_mpesa_operations.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261208_expand_audit_outbox_id.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261209_onboarding_application_submissions.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261210_session_policy_trust_expiry.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261211_centralize_onboarding_application_lifecycle.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261212_multi_method_onboarding.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261213_assisted_onboarding_requests.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261214_onboarding_invitation_revocation.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261215_two_onboarding_methods.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261216_expand_assisted_case_states.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261216_remove_partner_acquisition.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261217_merge_unified_onboarding.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261218_onboarding_submission_revisions.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261219_onboarding_evidence_review.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261220_assisted_case_evidence.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261221_onboarding_provisioning_steps.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261222_restore_invitation_onboarding_method.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261223_assisted_engagement.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261224_onboarding_information_requests.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261225_expected_ledger_imports.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261226_discrepancy_event_immutability.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261227_add_missing_runtime_tables.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261228_public_request_tracking_sessions.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261229_public_contact_status_history.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261230_request_management_foundation.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261231_assisted_request_decisions.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261232_public_request_notification_reads.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261233_request_attachment_review.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261234_auth_email_delivery_tracking.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alembic/versions/20261235_access_request_duplicate_review.py` | Preserve in Alembic tree; evaluate `migrations/versions/` after import audit | Keep pending trace | Revision graph, metadata imports, `alembic heads/history`, migration tests |
| `pesaguard_backend_pipeline/alert_template_loader.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/alerting_consumer.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/alerting_service.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/algorithmic_intelligence.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/algorithmic_safeguards.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/anomaly_rules.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/api/dashboard_app.py` | `api/v1/` composition and owning domain presentation; assign per route | Keep pending trace | Route/auth/tenant contract tests and deployment path search |
| `pesaguard_backend_pipeline/api_core_jobs.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/api_validation.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/app.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/app_1.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/app_2.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/app_3_features.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/app_4_advanced_features.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/archival.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/assisted_onboarding_intake.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/audit_events.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/auth_rbac.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/authorization_policy.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/background_tasks.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/backup_postgres.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/base_connector.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/batch_events.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/batch_ingestion.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/batch_reconciliation_assignment.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/canonical_app.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/communications/__init__.py` | Classify between `modules/notifications/` and `integrations/email/` | Keep pending trace | Provider contracts, retries, idempotency, imports |
| `pesaguard_backend_pipeline/communications/ai_assistant.py` | Classify between `modules/notifications/` and `integrations/email/` | Keep pending trace | Provider contracts, retries, idempotency, imports |
| `pesaguard_backend_pipeline/communications/anomaly.py` | Classify between `modules/notifications/` and `integrations/email/` | Keep pending trace | Provider contracts, retries, idempotency, imports |
| `pesaguard_backend_pipeline/communications/application/__init__.py` | Classify between `modules/notifications/` and `integrations/email/` | Keep pending trace | Provider contracts, retries, idempotency, imports |
| `pesaguard_backend_pipeline/communications/application/email_service.py` | Classify between `modules/notifications/` and `integrations/email/` | Keep pending trace | Provider contracts, retries, idempotency, imports |
| `pesaguard_backend_pipeline/communications/application/notification_service.py` | Classify between `modules/notifications/` and `integrations/email/` | Keep pending trace | Provider contracts, retries, idempotency, imports |
| `pesaguard_backend_pipeline/communications/campaigns.py` | Classify between `modules/notifications/` and `integrations/email/` | Keep pending trace | Provider contracts, retries, idempotency, imports |
| `pesaguard_backend_pipeline/communications/core/__init__.py` | Classify between `modules/notifications/` and `integrations/email/` | Keep pending trace | Provider contracts, retries, idempotency, imports |
| `pesaguard_backend_pipeline/communications/core/enums.py` | Classify between `modules/notifications/` and `integrations/email/` | Keep pending trace | Provider contracts, retries, idempotency, imports |
| `pesaguard_backend_pipeline/communications/core/error_categories.py` | Classify between `modules/notifications/` and `integrations/email/` | Keep pending trace | Provider contracts, retries, idempotency, imports |
| `pesaguard_backend_pipeline/communications/core/exceptions.py` | Classify between `modules/notifications/` and `integrations/email/` | Keep pending trace | Provider contracts, retries, idempotency, imports |
| `pesaguard_backend_pipeline/communications/core/interfaces.py` | Classify between `modules/notifications/` and `integrations/email/` | Keep pending trace | Provider contracts, retries, idempotency, imports |
| `pesaguard_backend_pipeline/communications/core/state_machine.py` | Classify between `modules/notifications/` and `integrations/email/` | Keep pending trace | Provider contracts, retries, idempotency, imports |
| `pesaguard_backend_pipeline/communications/cost.py` | Classify between `modules/notifications/` and `integrations/email/` | Keep pending trace | Provider contracts, retries, idempotency, imports |
| `pesaguard_backend_pipeline/communications/diagnostics.py` | Classify between `modules/notifications/` and `integrations/email/` | Keep pending trace | Provider contracts, retries, idempotency, imports |
| `pesaguard_backend_pipeline/communications/domain.py` | Classify between `modules/notifications/` and `integrations/email/` | Keep pending trace | Provider contracts, retries, idempotency, imports |
| `pesaguard_backend_pipeline/communications/events.py` | Classify between `modules/notifications/` and `integrations/email/` | Keep pending trace | Provider contracts, retries, idempotency, imports |
| `pesaguard_backend_pipeline/communications/fcm_outbox.py` | Classify between `modules/notifications/` and `integrations/email/` | Keep pending trace | Provider contracts, retries, idempotency, imports |
| `pesaguard_backend_pipeline/communications/fcm_worker.py` | Classify between `modules/notifications/` and `integrations/email/` | Keep pending trace | Provider contracts, retries, idempotency, imports |
| `pesaguard_backend_pipeline/communications/firebase_push.py` | Classify between `modules/notifications/` and `integrations/email/` | Keep pending trace | Provider contracts, retries, idempotency, imports |
| `pesaguard_backend_pipeline/communications/flags.py` | Classify between `modules/notifications/` and `integrations/email/` | Keep pending trace | Provider contracts, retries, idempotency, imports |
| `pesaguard_backend_pipeline/communications/governor.py` | Classify between `modules/notifications/` and `integrations/email/` | Keep pending trace | Provider contracts, retries, idempotency, imports |
| `pesaguard_backend_pipeline/communications/incidents.py` | Classify between `modules/notifications/` and `integrations/email/` | Keep pending trace | Provider contracts, retries, idempotency, imports |
| `pesaguard_backend_pipeline/communications/mailer.py` | Classify between `modules/notifications/` and `integrations/email/` | Keep pending trace | Provider contracts, retries, idempotency, imports |
| `pesaguard_backend_pipeline/communications/models.py` | Classify between `modules/notifications/` and `integrations/email/` | Keep pending trace | Provider contracts, retries, idempotency, imports |
| `pesaguard_backend_pipeline/communications/operations_routes.py` | Classify between `modules/notifications/` and `integrations/email/` | Keep pending trace | Provider contracts, retries, idempotency, imports |
| `pesaguard_backend_pipeline/communications/outbox.py` | Classify between `modules/notifications/` and `integrations/email/` | Keep pending trace | Provider contracts, retries, idempotency, imports |
| `pesaguard_backend_pipeline/communications/policy.py` | Classify between `modules/notifications/` and `integrations/email/` | Keep pending trace | Provider contracts, retries, idempotency, imports |
| `pesaguard_backend_pipeline/communications/product_routes.py` | Classify between `modules/notifications/` and `integrations/email/` | Keep pending trace | Provider contracts, retries, idempotency, imports |
| `pesaguard_backend_pipeline/communications/providers/__init__.py` | Classify between `modules/notifications/` and `integrations/email/` | Keep pending trace | Provider contracts, retries, idempotency, imports |
| `pesaguard_backend_pipeline/communications/providers/africas_talking.py` | Classify between `modules/notifications/` and `integrations/email/` | Keep pending trace | Provider contracts, retries, idempotency, imports |
| `pesaguard_backend_pipeline/communications/providers/base.py` | Classify between `modules/notifications/` and `integrations/email/` | Keep pending trace | Provider contracts, retries, idempotency, imports |
| `pesaguard_backend_pipeline/communications/providers/email.py` | Classify between `modules/notifications/` and `integrations/email/` | Keep pending trace | Provider contracts, retries, idempotency, imports |
| `pesaguard_backend_pipeline/communications/providers/factory.py` | Classify between `modules/notifications/` and `integrations/email/` | Keep pending trace | Provider contracts, retries, idempotency, imports |
| `pesaguard_backend_pipeline/communications/providers/firebase_messaging.py` | Classify between `modules/notifications/` and `integrations/email/` | Keep pending trace | Provider contracts, retries, idempotency, imports |
| `pesaguard_backend_pipeline/communications/providers/generic.py` | Classify between `modules/notifications/` and `integrations/email/` | Keep pending trace | Provider contracts, retries, idempotency, imports |
| `pesaguard_backend_pipeline/communications/providers/health.py` | Classify between `modules/notifications/` and `integrations/email/` | Keep pending trace | Provider contracts, retries, idempotency, imports |
| `pesaguard_backend_pipeline/communications/providers/resend.py` | Classify between `modules/notifications/` and `integrations/email/` | Keep pending trace | Provider contracts, retries, idempotency, imports |
| `pesaguard_backend_pipeline/communications/providers/router.py` | Classify between `modules/notifications/` and `integrations/email/` | Keep pending trace | Provider contracts, retries, idempotency, imports |
| `pesaguard_backend_pipeline/communications/providers/smtp.py` | Classify between `modules/notifications/` and `integrations/email/` | Keep pending trace | Provider contracts, retries, idempotency, imports |
| `pesaguard_backend_pipeline/communications/routes.py` | Classify between `modules/notifications/` and `integrations/email/` | Keep pending trace | Provider contracts, retries, idempotency, imports |
| `pesaguard_backend_pipeline/communications/webhooks.py` | Classify between `modules/notifications/` and `integrations/email/` | Keep pending trace | Provider contracts, retries, idempotency, imports |
| `pesaguard_backend_pipeline/communications/worker.py` | Classify between `modules/notifications/` and `integrations/email/` | Keep pending trace | Provider contracts, retries, idempotency, imports |
| `pesaguard_backend_pipeline/connectors/__init__.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/connectors/airtel/__init__.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/connectors/banks/__init__.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/connectors/base.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/connectors/files/__init__.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/connectors/mpesa/__init__.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/connectors/pos/__init__.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/connectors/registry.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/contract_diff.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/contract_lint.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/contract_versioning.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/core_data_engineering.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/daraja_tenant_routing.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/dashboard/api/models/action_audit.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/dashboard/api/models/roles.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/dashboard/api/models/test_roles.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/dashboard/api/routes/export.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/data_catalog.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/data_dictionary.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/data_lineage.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/data_profiling.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/data_protection.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/data_quality.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/deletion_workflow.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/discrepancy_dao.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/dq_rules.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/email_branding.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/email_service.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/enrichment_service.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/environment.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/escalation_engine.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/etl_pipeline.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/event_bus.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/event_consumer.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/event_store.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/expected_ledger.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/export_routes.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/fastapi_app.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/fraud_events.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/fraud_risk_engine.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/health.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/idempotency.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/infra/configure.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/infra/tests/test_configuration.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/ingestion.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/init_db.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/internal_service_auth.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/lifecycle.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/lifecycle_events.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/lineage.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/localization_utils.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/logging_utils.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/metrics.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/models.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/mpesa_configuration.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/mpesa_integration_service.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/mpesa_operation_service.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/mpesa_operation_webhooks.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/mpesa_stk_service.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/normalization.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/notifier.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/observability.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/on_call_service.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/onboarding_roles.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/onboarding_workflow_routes.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/operations/alertmanager_smoke.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/operations/audit_endpoints.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/operations/backup_postgres.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/operations/generate_endpoint_map.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/operations/generate_pilot_record.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/operations/generate_synthetic_dataset.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/operations/ground_truth_certification.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/operations/production_integration_smoke.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/operations/replay_kafka_range.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/operations/restore_drill.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/operations/rotate_encryption_keys.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/operations/run_auth_load_test.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/operations/run_device_migration_benchmark.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/operations/run_endpoint_load_test.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/operations/run_load_test.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/operations/run_postgres_load_test.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/operations/run_restore_drill.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/operations/scheduled_reports.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/operations/seed_staging_data.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/operations/validate_restore.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/otel_tracing.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/partitioning.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/phase_manager.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/producer.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/prometheus_auth.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/provenance.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/provider_management_service.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/providermock.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/proxy_config.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/public_contact.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/public_contact_admin.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/public_contact_lifecycle.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/public_contact_webhooks.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/public_request_tracking.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/public_sales_support.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/public_status.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/public_status_operations.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/r2_storage.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/rate_limiter.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/rbac.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/realtime_pipeline.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/realtime_worker.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/reconciliation_engine.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/reconciliation_evaluation.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/reconciliation_job.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/reconciliation_release_gate.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/reconciliation_scoring.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/reconciliation_utils.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/recording.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/registry_datasource_client.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/registry_datasource_routes.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/request_management.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/retention_cleanup.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/retention_policy.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/reversal_lifecycle_integration.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/role_models.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/runtime_config.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/scheduled_reports.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/schema_compatibility.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/schema_evolution.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/schema_validation.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/scripts/encrypt_webhook_signing_secrets.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/scripts/verify_daraja_env.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/search_engine.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/security_helpers.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/settlement_arrival_algorithms.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/shared/daraja/__init__.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/shared/daraja/auth_client.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/shared/daraja/config.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/shared/daraja/oauth.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/shared/daraja/validator.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/shared_init.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/smart_reconciliation_algorithms.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/source_contracts.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/status_email_templates.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/support_sla.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/tenant_org_dashboard.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/tenant_org_routes.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/tenant_organization_service.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/tenant_settings.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/tenant_settings_store.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/tests/auth_seed.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/conftest.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_action_audit.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_admin_control_plane.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_advanced_features.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_advanced_reconciliation_algorithms.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_aggregation_service.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_alert_delivery_routing.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_alerting_monitoring.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_alertmanager_live.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_algorithmic_intelligence.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_algorithmic_safeguards.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_anomaly_rules.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_anomaly_scoring.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_api_idempotency_contract.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_api_schema_validation.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_app_security_headers.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_archival.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_audit_event_contract.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_audit_hardening.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_auth_lifecycle.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_auth_load_tools.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_backend_features.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_backup_integrity.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_backward_compatibility.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_base_schema_migrations.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_batch_ingestion.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_batch_reconciliation_assignment.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_canonical_app_routes.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_communication_import_aliases.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_communications.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_communications_chaos.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_communications_intelligence.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_communications_load.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_communications_product.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_communications_resilience.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_config.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_connectors.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_contract_diff.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_contract_lint.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_contract_testing.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_contract_versioning.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_core_data_engineering.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_csv_exports.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_daraja_auth.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_daraja_env_verifier.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_daraja_tenant_routing.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_daraja_validation.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_dashboard_api.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_dashboard_features.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_data_catalog.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_data_dictionary.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_data_protection.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_data_quality_layer.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_deletion_workflow.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_dev_auth_bypass.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_developer_api_key_sync.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_device_risk_auth.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_diagnose_mail_cli.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_disaster_recovery.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_email_catalog.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_email_resend.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_email_service_resend.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_email_smtp.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_email_templates.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_endpoint_load_test.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_enrichment_service.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_environment.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_escalation_actions.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_etl_pipeline.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_expected_ledger.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_export_tenant_scoping.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_fastapi_control_plane.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_fcm_outbox.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_features.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_fraud_risk_engine.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_frontend_dashboard.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_generate_synthetic_dataset.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_google_oidc.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_ground_truth_certification.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_iam_foundation.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_ingestion.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_insecure_secret_guard.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_integration_end_to_end.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_internal_api_contract.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_kafka_lag_live.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_least_privilege_authorization.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_lifecycle_integrity.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_lineage.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_live_traceability.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_localization_fallback.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_login_attempt_protection.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_login_hardening.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_mail_diagnostics.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_mpesa_configuration.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_mpesa_operations.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_mpesa_stk.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_normalization.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_observability_otel.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_openapi_contract.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_otp.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_partitioning.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_password_credentials.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_password_policy.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_password_reset_links.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_performance_benchmarks.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_phase1_full_integrity.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_phase1_integrity.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_phase3_reconciliation.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_phase4_event_bus.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_phase5_observability.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_phase6_e2e_traceability.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_phase6_observability_runtime.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_phase8_backup_dr.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_phase8_release_gate.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_phase_manager.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_postgres_concurrency.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_production_integration_smoke.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_production_readiness_gates.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_provenance_ingestion_atomic.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_public_contact.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_public_contact_lifecycle.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_public_contact_status_migration.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_public_request_tracking.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_public_status.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_r2_storage.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_rate_limiter_production_fail_closed.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_rate_limiter_redis_keys.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_rbac_enforcement.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_readiness_hardening.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_realtime_pipeline.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_realtime_worker.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_reconciliation.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_reconciliation_ambiguity.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_reconciliation_batch.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_reconciliation_evaluation.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_reconciliation_missing_ledger_timestamp.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_reconciliation_quality_gate.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_reconciliation_release_gate.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_reconciliation_scope_guard.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_reconciliation_scoring_decimal.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_reconciliation_state.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_reconciliation_utils.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_redis_cache.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_redis_recovery.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_registration_hardening.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_registry_datasource_client.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_release_workflow_security.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_request_management_foundation.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_resend_live_cli.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_resend_provider.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_retention_cleanup.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_retention_policy.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_reversal_lifecycle_integration.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_scheduled_reports.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_schema_compatibility.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_schema_lineage_hardening.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_schema_registry.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_schema_validation.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_security_event_instrumentation.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_sentry_observability.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_session_lifecycle_fail_closed.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_session_management.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_settlement_arrival_algorithms.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_smart_reconciliation_algorithms.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_source_contracts.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_status_email_templates.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_streaming_alignment.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_support_sla.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_tenant_organization_service.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_tenant_scope_constraints.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_token_revocation.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_transaction_lifecycle_algorithms.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_transaction_outbox.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_transaction_routes.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_transformation_store.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_webhook_manager.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_workflow_api.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_workflow_scheduler.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/tests/test_workflow_scheduler_import.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |
| `pesaguard_backend_pipeline/topics.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/transaction_lifecycle_algorithms.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/transaction_routes.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/transformation_store.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/utils/__init__.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/utils/retries.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/validators.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/webhook_manager.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/webhook_transport.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/workflow_api.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/workflow_models.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/workflow_scheduler.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `pesaguard_backend_pipeline/workflow_worker.py` | Owning domain or shared infrastructure; determine from imports and behavior | Keep pending trace | Static/dynamic callers, DB/config/queue dependencies, focused tests |
| `scripts/diagnose_mail.py` | Keep in current operational/support location pending command tracing | Keep pending trace | CI, systemd, Compose, runbook, and script reference checks |
| `scripts/run_status_monitored_worker.py` | Keep in current operational/support location pending command tracing | Keep pending trace | CI, systemd, Compose, runbook, and script reference checks |
| `scripts/test_r2_storage.py` | Keep in current operational/support location pending command tracing | Keep pending trace | CI, systemd, Compose, runbook, and script reference checks |
| `scripts/verify_phase12_completion.py` | Keep in current operational/support location pending command tracing | Keep pending trace | CI, systemd, Compose, runbook, and script reference checks |
| `scripts/verify_phase3_completion.py` | Keep in current operational/support location pending command tracing | Keep pending trace | CI, systemd, Compose, runbook, and script reference checks |
| `scripts/verify_phase6_completion.py` | Keep in current operational/support location pending command tracing | Keep pending trace | CI, systemd, Compose, runbook, and script reference checks |
| `scripts/verify_phase7_completion.py` | Keep in current operational/support location pending command tracing | Keep pending trace | CI, systemd, Compose, runbook, and script reference checks |
| `scripts/verify_phase8_release.py` | Keep in current operational/support location pending command tracing | Keep pending trace | CI, systemd, Compose, runbook, and script reference checks |
| `scripts/verify_resend_live.py` | Keep in current operational/support location pending command tracing | Keep pending trace | CI, systemd, Compose, runbook, and script reference checks |
| `src/pesaguard/__init__.py` | Current `src/pesaguard/` package; validate domain ownership | Keep pending trace | Focused unit/API tests and import check |
| `src/pesaguard/bootstrap.py` | Current `src/pesaguard/` package; validate domain ownership | Keep pending trace | Focused unit/API tests and import check |
| `src/pesaguard/main.py` | Current `src/pesaguard/` package; validate domain ownership | Keep pending trace | Focused unit/API tests and import check |
| `src/pesaguard/modules/platform_admin/__init__.py` | Current `src/pesaguard/` package; validate domain ownership | Keep pending trace | Focused unit/API tests and import check |
| `src/pesaguard/modules/platform_admin/api.py` | Current `src/pesaguard/` package; validate domain ownership | Keep pending trace | Focused unit/API tests and import check |
| `src/pesaguard/modules/transactions/__init__.py` | Current `src/pesaguard/` package; validate domain ownership | Keep pending trace | Focused unit/API tests and import check |
| `src/pesaguard/modules/transactions/mpesa_webhooks.py` | Current `src/pesaguard/` package; validate domain ownership | Keep pending trace | Focused unit/API tests and import check |
| `tests/test_firebase_messaging_provider.py` | `tests/` layout by purpose, after fixture/import audit | Keep pending trace | Existing selector, fixture ownership, then full regression suite |

## I. Per-file non-Python source and runtime inventory (provisional)

The following 134 non-Python, non-Markdown, non-database paths are
listed individually. These are provisional dispositions: preserve each path
until its runtime/documentation use is checked. Markdown documentation is
covered by the `docs/**` cohort above; local `.db` artifacts are retained
as user-owned workspace files and excluded from image build context.

| Existing file | Provisional target | Disposition | Dependency/verification gate |
|---|---|---|---|
| `.dockerignore` | Keep at current path; inspect purpose and consumer before any action | Keep pending trace | Read-only reference search and owning subsystem verification |
| `.env.example` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `.env.production.example` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `.env.staging.example` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `.github/dependabot.yml` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `.github/workflows/ci.yml` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `.github/workflows/communications.yml` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `.github/workflows/dependency-scan.yml` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `.github/workflows/docker-image.yml` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `.github/workflows/integration-services.yml` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `.github/workflows/local-docker.yml` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `.github/workflows/performance.yml` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `.github/workflows/production-smoke.yml` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `.github/workflows/public-status-monitor.yml` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `.github/workflows/python-publish.yml` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `.github/workflows/release.yml` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `.github/workflows/security-dependency-audit.yml` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `.github/workflows/sourcery.yml` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `.github/workflows/sync-docs.yml` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `.gitignore` | Keep at current path; inspect purpose and consumer before any action | Keep pending trace | Read-only reference search and owning subsystem verification |
| `.gitlab-ci.yml` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `.sourcery.yaml` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `LICENSE` | Keep at current path; inspect purpose and consumer before any action | Keep pending trace | Read-only reference search and owning subsystem verification |
| `alembic.ini` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `docs/api/openapi.implemented.json` | Keep as schema, configuration, or fixture until consumer is identified | Keep pending trace | Search file consumers and run the owning contract/test selector |
| `docs/api/openapi.json` | Keep as schema, configuration, or fixture until consumer is identified | Keep pending trace | Search file consumers and run the owning contract/test selector |
| `docs/operations/load-test-payload.example.json` | Keep as schema, configuration, or fixture until consumer is identified | Keep pending trace | Search file consumers and run the owning contract/test selector |
| `infra/.env.example` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `infra/docker/Dockerfile` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `infra/docker/Dockerfile.redpanda` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `infra/docker/Dockerfile.worker` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `infra/docker/docker-compose.aws.yml` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `infra/docker/docker-compose.full.yml` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `infra/docker/docker-compose.production.yml` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `infra/docker/docker-compose.staging.yml` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `infra/docker/docker-compose.tunnel.yml` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `infra/docker/docker-compose.yml` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `infra/docker/nginx.conf` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `infra/docker/postgres/provision_service_roles.sql` | Keep in current SQL/migration location; do not rewrite or delete | Keep pending trace | Migration/use search, schema compatibility, and database tests |
| `infra/docker/redpanda-entrypoint.sh` | Keep at current path; inspect purpose and consumer before any action | Keep pending trace | Read-only reference search and owning subsystem verification |
| `infra/nginx/pesaguard-api.conf` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `infra/nginx/pesaguard-cloudflare-realip.conf` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `infra/pesaguard-backup.service` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `infra/pesaguard-backup.timer` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `infra/redpanda/schemas/transaction-event.json` | Keep as schema, configuration, or fixture until consumer is identified | Keep pending trace | Search file consumers and run the owning contract/test selector |
| `infra/redpanda/topics.yaml` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `infra/scheduled_reports.service` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `infra/scheduled_reports.timer` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `infra/systemd/pesaguard-api.service` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `infra/systemd/pesaguard-backup.service` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `infra/systemd/pesaguard-backup.timer` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `monitoring/alertmanager.yml` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `monitoring/alerts.yml` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `monitoring/grafana-dashboard.json` | Keep as schema, configuration, or fixture until consumer is identified | Keep pending trace | Search file consumers and run the owning contract/test selector |
| `monitoring/grafana/dashboards/performance.json` | Keep as schema, configuration, or fixture until consumer is identified | Keep pending trace | Search file consumers and run the owning contract/test selector |
| `monitoring/grafana/provisioning/dashboards/pesaguard.yml` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `monitoring/grafana/provisioning/datasources/pesaguard-prometheus.yml` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `monitoring/otel-collector.yaml` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `monitoring/prometheus.yml` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `performance/benchmarks/transaction-fixture.example.json` | Keep as schema, configuration, or fixture until consumer is identified | Keep pending trace | Search file consumers and run the owning contract/test selector |
| `performance/k6/api-smoke.js` | Keep with current API/static/frontend owner pending route and build tracing | Keep pending trace | Serving/build/import references and existing UI/API contract tests |
| `performance/k6/endurance.js` | Keep with current API/static/frontend owner pending route and build tracing | Keep pending trace | Serving/build/import references and existing UI/API contract tests |
| `performance/k6/health.js` | Keep with current API/static/frontend owner pending route and build tracing | Keep pending trace | Serving/build/import references and existing UI/API contract tests |
| `performance/k6/lib/config.js` | Keep with current API/static/frontend owner pending route and build tracing | Keep pending trace | Serving/build/import references and existing UI/API contract tests |
| `performance/k6/lib/summary.js` | Keep with current API/static/frontend owner pending route and build tracing | Keep pending trace | Serving/build/import references and existing UI/API contract tests |
| `performance/k6/mpesa-callbacks.js` | Keep with current API/static/frontend owner pending route and build tracing | Keep pending trace | Serving/build/import references and existing UI/API contract tests |
| `performance/k6/multi-tenant.js` | Keep with current API/static/frontend owner pending route and build tracing | Keep pending trace | Serving/build/import references and existing UI/API contract tests |
| `performance/k6/reconciliation.js` | Keep with current API/static/frontend owner pending route and build tracing | Keep pending trace | Serving/build/import references and existing UI/API contract tests |
| `performance/k6/spike.js` | Keep with current API/static/frontend owner pending route and build tracing | Keep pending trace | Serving/build/import references and existing UI/API contract tests |
| `performance/k6/stress.js` | Keep with current API/static/frontend owner pending route and build tracing | Keep pending trace | Serving/build/import references and existing UI/API contract tests |
| `performance/k6/transactions.js` | Keep with current API/static/frontend owner pending route and build tracing | Keep pending trace | Serving/build/import references and existing UI/API contract tests |
| `pesaguard-backup-public.asc` | Keep at current path; inspect purpose and consumer before any action | Keep pending trace | Read-only reference search and owning subsystem verification |
| `pesaguard_backend_pipeline/connector_mapping.yaml.example` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `pesaguard_backend_pipeline/dashboard/frontend/locales/en.json` | Keep as schema, configuration, or fixture until consumer is identified | Keep pending trace | Search file consumers and run the owning contract/test selector |
| `pesaguard_backend_pipeline/dashboard/frontend/locales/sw.json` | Keep as schema, configuration, or fixture until consumer is identified | Keep pending trace | Search file consumers and run the owning contract/test selector |
| `pesaguard_backend_pipeline/data_catalog.json` | Keep as schema, configuration, or fixture until consumer is identified | Keep pending trace | Search file consumers and run the owning contract/test selector |
| `pesaguard_backend_pipeline/data_dictionary.json` | Keep as schema, configuration, or fixture until consumer is identified | Keep pending trace | Search file consumers and run the owning contract/test selector |
| `pesaguard_backend_pipeline/docs/api/openapi.json` | Keep as schema, configuration, or fixture until consumer is identified | Keep pending trace | Search file consumers and run the owning contract/test selector |
| `pesaguard_backend_pipeline/docs/security/internal-api-v1.openapi.yaml` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `pesaguard_backend_pipeline/dq_rules.json` | Keep as schema, configuration, or fixture until consumer is identified | Keep pending trace | Search file consumers and run the owning contract/test selector |
| `pesaguard_backend_pipeline/frontend/communications/app.js` | Keep with current API/static/frontend owner pending route and build tracing | Keep pending trace | Serving/build/import references and existing UI/API contract tests |
| `pesaguard_backend_pipeline/frontend/communications/index.html` | Keep with current API/static/frontend owner pending route and build tracing | Keep pending trace | Serving/build/import references and existing UI/API contract tests |
| `pesaguard_backend_pipeline/frontend/nginx.conf` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `pesaguard_backend_pipeline/infra/docker/Dockerfile` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `pesaguard_backend_pipeline/infra/docker/Dockerfile.worker` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `pesaguard_backend_pipeline/infra/docker/docker-compose.aws.yml` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `pesaguard_backend_pipeline/infra/docker/docker-compose.full.yml` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `pesaguard_backend_pipeline/infra/docker/docker-compose.override.yml` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `pesaguard_backend_pipeline/infra/docker/docker-compose.staging.yml` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `pesaguard_backend_pipeline/infra/docker/docker-compose.tunnel.yml` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `pesaguard_backend_pipeline/infra/docker/docker-compose.yml` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `pesaguard_backend_pipeline/infra/docker/nginx.conf` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `pesaguard_backend_pipeline/infra/nginx/pesaguard-api.conf` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `pesaguard_backend_pipeline/infra/pesaguard-backup.service` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `pesaguard_backend_pipeline/infra/pesaguard-backup.timer` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `pesaguard_backend_pipeline/infra/redpanda/schemas/transaction-event.json` | Keep as schema, configuration, or fixture until consumer is identified | Keep pending trace | Search file consumers and run the owning contract/test selector |
| `pesaguard_backend_pipeline/infra/redpanda/topics.yaml` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `pesaguard_backend_pipeline/infra/scheduled_reports.service` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `pesaguard_backend_pipeline/infra/scheduled_reports.timer` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `pesaguard_backend_pipeline/migrations/add_tenant_organization_schema.sql` | Keep in current SQL/migration location; do not rewrite or delete | Keep pending trace | Migration/use search, schema compatibility, and database tests |
| `pesaguard_backend_pipeline/monitoring/alertmanager.yml` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `pesaguard_backend_pipeline/monitoring/alerts.yml` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `pesaguard_backend_pipeline/monitoring/prometheus.yml` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `pesaguard_backend_pipeline/requirements-dev.txt` | Keep as dependency or operational manifest pending environment comparison | Keep pending trace | Compare runtime/dev/test installs and CI/Docker consumers |
| `pesaguard_backend_pipeline/requirements.txt` | Keep as dependency or operational manifest pending environment comparison | Keep pending trace | Compare runtime/dev/test installs and CI/Docker consumers |
| `pesaguard_backend_pipeline/retention_policy.json` | Keep as schema, configuration, or fixture until consumer is identified | Keep pending trace | Search file consumers and run the owning contract/test selector |
| `pesaguard_backend_pipeline/schemas/airtel-money-1.0.json` | Keep as schema, configuration, or fixture until consumer is identified | Keep pending trace | Search file consumers and run the owning contract/test selector |
| `pesaguard_backend_pipeline/schemas/bank-1.0.json` | Keep as schema, configuration, or fixture until consumer is identified | Keep pending trace | Search file consumers and run the owning contract/test selector |
| `pesaguard_backend_pipeline/schemas/common-1.0.json` | Keep as schema, configuration, or fixture until consumer is identified | Keep pending trace | Search file consumers and run the owning contract/test selector |
| `pesaguard_backend_pipeline/schemas/developer-api-key-lifecycle-1.0.json` | Keep as schema, configuration, or fixture until consumer is identified | Keep pending trace | Search file consumers and run the owning contract/test selector |
| `pesaguard_backend_pipeline/schemas/error-1.0.json` | Keep as schema, configuration, or fixture until consumer is identified | Keep pending trace | Search file consumers and run the owning contract/test selector |
| `pesaguard_backend_pipeline/schemas/event-envelope-1.0.json` | Keep as schema, configuration, or fixture until consumer is identified | Keep pending trace | Search file consumers and run the owning contract/test selector |
| `pesaguard_backend_pipeline/schemas/fraud-1.0.json` | Keep as schema, configuration, or fixture until consumer is identified | Keep pending trace | Search file consumers and run the owning contract/test selector |
| `pesaguard_backend_pipeline/schemas/mpesa-1.0.json` | Keep as schema, configuration, or fixture until consumer is identified | Keep pending trace | Search file consumers and run the owning contract/test selector |
| `pesaguard_backend_pipeline/schemas/notification-1.0.json` | Keep as schema, configuration, or fixture until consumer is identified | Keep pending trace | Search file consumers and run the owning contract/test selector |
| `pesaguard_backend_pipeline/schemas/pos-merchant-1.0.json` | Keep as schema, configuration, or fixture until consumer is identified | Keep pending trace | Search file consumers and run the owning contract/test selector |
| `pesaguard_backend_pipeline/schemas/reconciliation-1.0.json` | Keep as schema, configuration, or fixture until consumer is identified | Keep pending trace | Search file consumers and run the owning contract/test selector |
| `pesaguard_backend_pipeline/schemas/registry.json` | Keep as schema, configuration, or fixture until consumer is identified | Keep pending trace | Search file consumers and run the owning contract/test selector |
| `pesaguard_backend_pipeline/schemas/transaction-1.0.json` | Keep as schema, configuration, or fixture until consumer is identified | Keep pending trace | Search file consumers and run the owning contract/test selector |
| `pesaguard_backend_pipeline/sql/migrations/20261018_tenant_workflow_records.sql` | Keep in current SQL/migration location; do not rewrite or delete | Keep pending trace | Migration/use search, schema compatibility, and database tests |
| `pesaguard_backend_pipeline/tenant_settings.json` | Keep as schema, configuration, or fixture until consumer is identified | Keep pending trace | Search file consumers and run the owning contract/test selector |
| `pesaguard_backend_pipeline/tests/fixtures/event_v1.json` | Keep as schema, configuration, or fixture until consumer is identified | Keep pending trace | Search file consumers and run the owning contract/test selector |
| `pesaguard_backend_pipeline/tests/fixtures/phase3_golden_dataset.json` | Keep as schema, configuration, or fixture until consumer is identified | Keep pending trace | Search file consumers and run the owning contract/test selector |
| `pesaguard_backend_pipeline/worker_entrypoint.sh` | Keep at current path; inspect purpose and consumer before any action | Keep pending trace | Read-only reference search and owning subsystem verification |
| `pytest.ini` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `render.yaml` | Keep in current deployment/configuration location until command references are verified | Keep pending trace | Compose, CI, Nginx, systemd, environment, and runbook reference search |
| `routes_audit.txt` | Keep as dependency or operational manifest pending environment comparison | Keep pending trace | Compare runtime/dev/test installs and CI/Docker consumers |
| `scripts/backup_postgres_production.sh` | Keep at current path; inspect purpose and consumer before any action | Keep pending trace | Read-only reference search and owning subsystem verification |
| `scripts/deploy-render-staging.ps1` | Keep at current path; inspect purpose and consumer before any action | Keep pending trace | Read-only reference search and owning subsystem verification |
| `scripts/publish-render-image.ps1` | Keep at current path; inspect purpose and consumer before any action | Keep pending trace | Read-only reference search and owning subsystem verification |
| `scripts/run_public_status_monitor.sh` | Keep at current path; inspect purpose and consumer before any action | Keep pending trace | Read-only reference search and owning subsystem verification |
| `scripts/setup-local-docker.ps1` | Keep at current path; inspect purpose and consumer before any action | Keep pending trace | Read-only reference search and owning subsystem verification |
| `scripts/test-local-docker.ps1` | Keep at current path; inspect purpose and consumer before any action | Keep pending trace | Read-only reference search and owning subsystem verification |
| `scripts/test-local-python.ps1` | Keep at current path; inspect purpose and consumer before any action | Keep pending trace | Read-only reference search and owning subsystem verification |
