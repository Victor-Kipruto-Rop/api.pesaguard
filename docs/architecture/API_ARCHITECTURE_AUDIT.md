# API architecture audit and restructuring record

**Audit date:** 2026-12-01
**Scope:** local `api.pesaguard` checkout and checked-in deployment/test configuration
**Status:** runtime/topology audit is partial; the per-file inventory and broader domain extraction remain in progress

This report distinguishes source/configuration evidence from runtime claims. The
production topology below is inferred from the checked-in Compose and systemd
configuration; no live production host, provider, or deployment was accessed.
The controlled migration sequence and current phase statuses are recorded in
[RESTRUCTURING_MASTER_PLAN.md](./RESTRUCTURING_MASTER_PLAN.md).

## Executive summary

The backend is a modular monolith in behavior but not yet in code layout. Most
business and infrastructure code lives in the flat
`pesaguard_backend_pipeline` package (over 140 top-level Python modules, plus
domain subpackages). `communications/` is the clearest existing domain package.
The dashboard Flask module composes many business routes directly, while
authentication is attached to the webhook Flask app as an import-time side
effect. Database engines, sessions, Redis clients, and configuration are
created in multiple modules.

The production FastAPI object now has one composition root at
`src/pesaguard/main.py`, with framework mounting and route composition in
`src/pesaguard/bootstrap.py`. The production-compatible
`pesaguard_backend_pipeline.fastapi_app:app` import remains available. This
consolidates ASGI composition; it does not yet extract the existing Flask
domains or change the deployed process topology. The expanded file-by-file ownership
ledger remains incomplete: the current checkout contains hundreds of source
files and user-owned untracked artifacts, so no broad cleanup is safe yet.

## Runtime applications and entry points

| Module / command | Observed responsibility | Production evidence |
|---|---|---|
| `pesaguard_backend_pipeline.fastapi_app:app` | Compatibility import of the canonical FastAPI app; mounted health/docs/admin routes and WSGI apps | `infra/docker/Dockerfile`, `infra/docker/docker-compose.yml`, `docker-compose.full.yml`, and the deployment runbook |
| `pesaguard_backend_pipeline.app:app` | Daraja webhook gateway, transaction routes, M-Pesa operation callbacks, tenant endpoints | Compose starts `python pesaguard_backend_pipeline/app.py` as `webhook_receiver`; the canonical ASGI app also mounts this app under `/webhook` |
| `pesaguard_backend_pipeline.api.dashboard_app:app` | Main Flask dashboard/API, authorization hooks, database/session configuration, route registration and job submission | `create_app()` is mounted at `/` by the ASGI app; `app_2.py` aliases this module for compatibility |
| `pesaguard_backend_pipeline.app_4_advanced_features` | Authentication, Google OAuth, session/MFA and onboarding routes; imports and extends `app.py`'s Flask object | Mounted at `/auth`, `/api/v1/auth`, and `/api/auth`; exercised by authentication/OIDC tests |
| `pesaguard_backend_pipeline.app_2` | Compatibility alias to `api.dashboard_app` | Imported by existing tests, scripts, and route modules; not a separate Flask server |
| `pesaguard_backend_pipeline.app_1:app` | Older standalone discrepancy dashboard with its own engine and admin-token auth | No production command or runtime import found in the checked-in Compose/systemd configuration; retained pending external-use confirmation |
| `pesaguard_backend_pipeline.app_3_features:app` | Older standalone features API with webhook, escalation, email, on-call, and search routes | No production command or runtime import found in the checked-in deployment configuration; retained pending external-use confirmation |
| `pesaguard_backend_pipeline.canonical_app` | Python/Uvicorn launcher importing `fastapi_app:app` | Kept for compatibility; the primary Compose command invokes Uvicorn directly |
| `pesaguard_backend_pipeline.app_4_advanced_features:app` | Does not define an independent Flask app; it imports the `app.py` Flask app and adds routes | Import behavior is guarded for blueprint registration and route reloads |

The active Compose topology has distinct `webhook_receiver` and `dashboard_api`
containers, in addition to reconciliation, workflow-scheduler, RQ, and
communications workers. Therefore “one canonical FastAPI app” means one
canonical ASGI application object and entry point, not one web container for the
entire existing production stack. Do not remove the standalone webhook process
as part of this refactor without an approved topology migration.

The checked-in production systemd unit starts the base and production Compose
files together. The base Compose commands identify the current process
contracts: `app.py` for webhooks, `reconciliation_job.py`, Uvicorn at
`fastapi_app:app`, `workflow_scheduler.py` behind the status monitor,
`worker_entrypoint.sh` for RQ, and `communications.worker` for delivery. The
RQ entrypoint preserves the priority queue contract
(`critical_alerts transaction_events webhooks default`, overridden by
`RQ_QUEUE_NAME`); the separate communications worker uses the same repository
image. Production Compose shares the durable `api_import_data` volume between
the dashboard and RQ worker. Redpanda is configured as a dependency for
webhook/reconciliation processing and must not be removed as an assumed
duplicate of Redis.

Other checked-in execution evidence is not equivalent to current production
use: `scheduled_reports.service` points to a different historical checkout
path (`/home/pesaguard/Desktop/pesaguard`), and the standalone backup unit runs
outside Compose. Keep these operational scripts intact pending host-level
verification. No live host or running-container inspection was performed.

## M-Pesa operation webhook registration

`create_mpesa_operation_webhook_blueprint()` is called once while building
`app.py` and once while building `api/dashboard_app.py`. These are distinct
Flask application objects: the former serves the standalone webhook process and
is mounted below `/webhook` by FastAPI; the latter is part of the dashboard
application. `app_4_advanced_features.py` imports the former app and checks
whether the blueprint already exists before registering related onboarding
blueprints. The evidence does not show two M-Pesa operation blueprint
registrations on either individual Flask app.

Both application route maps intentionally retain the callback rule and service
construction. A focused architecture test now verifies one registration per
Flask app. No callback route, signature, idempotency, or service implementation
was removed or rewritten.

## Dependency and ownership inventory

### API, identity, and tenant behavior

- FastAPI composition and health endpoints: `src/pesaguard/`.
- Platform administration routes and permissions:
  `src/pesaguard/modules/platform_admin/api.py`; the legacy `admin_api.py`
  import resolves to the same module.
- M-Pesa operation orchestration and callback presentation:
  `src/pesaguard/modules/transactions/application/mpesa_operations.py` and
  `src/pesaguard/modules/transactions/mpesa_webhooks.py`; the legacy flat
  module paths remain as compatibility imports.
- Flask route aggregation and dashboard request hooks: `api/dashboard_app.py`.
- Authentication and session lifecycle: `app_4_advanced_features.py`,
  `auth_rbac.py`, and `authorization_policy.py`.
- Tenant organizations and settings: `tenant_org_routes.py`,
  `tenant_organization_service.py`, `tenant_settings.py`, and
  `tenant_settings_store.py`.
- Dashboard blueprint registration includes tenant organizations, CSV exports,
  workflow and registry data-source routes, M-Pesa operation callbacks,
  communications webhooks/product/operations, public status/contact/sales/
  request routes, request management, and transaction routes. Their factories
  are in `tenant_org_routes.py`, `export_routes.py`, `workflow_api.py`,
  `registry_datasource_routes.py`, `mpesa_operation_webhooks.py`,
  `communications/*_routes.py`, `public_*`, `request_management.py`, and
  `transaction_routes.py`.
- The webhook Flask app owns Daraja transaction/operation callback routes,
  tenant settings, metrics, and operational endpoints. The auth module adds
  authentication and onboarding rules to that same app. The separate,
  unconfigured `app_3_features.py` contains older webhook-management,
  escalation, email, on-call, and search endpoints.

### Persistence access patterns and repositories

There is no single `repositories/` package or consistent repository interface.
Persistence is implemented by application/service modules and direct
SQLAlchemy queries: `event_store.py`, `discrepancy_dao.py`,
`tenant_settings_store.py`, `workflow_api.py`, and route modules. This is a
candidate for domain-owned repositories only where a real second adapter or
test seam justifies one; do not add pass-through repositories as scaffolding.

A read-only AST scan of an earlier 569-file snapshot found 1,287 static
internal import edges and 383 production-path files with no detected internal
importer. A later 574-file snapshot was recorded after the M-Pesa configuration
extraction; neither snapshot represents a completed or current file ledger.
Regenerate the inventory, parse results, and import graph before using these
counts. In either scan, modules without static importers are only candidates
because Compose/systemd commands, Alembic, dynamic imports, and external
callers are not fully represented by Python imports.

### Persistence, models, and migrations

- `models.py` defines the primary SQLAlchemy `Base`. Authentication revocation
  uses a separate metadata base; audit, workflow, and communications modules
  may alias the primary Base depending on import mode.
- `alembic/migration_metadata.py` explicitly gathers the metadata from core
  models, audit, auth revocation, workflow, and communications into one
  Alembic target. Keep this explicit aggregation intact during module moves.
- Engines/session factories are independently constructed in
  `api/dashboard_app.py`, `app_4_advanced_features.py`, `app_1.py`,
  `app.py`/`event_store.py`, health checks, and worker/task code.
- A repository search found 263 engine/session factory occurrences across 76
  Python files, including tests and operations scripts. This count is not the
  number of live pools; classify process ownership and test-only factories
  before consolidating.
- In the active dashboard import path, `api/dashboard_app.py` creates the
  primary engine at module import, optionally creates a read replica, builds a
  compatibility `SessionLocal` that makes a new `sessionmaker` per call, and
  configures auth revocation separately. It also constructs an `EventStore`
  from the database URL, which owns its own engine/session factory. The
  standalone webhook `app.py` separately constructs an `EventStore`; worker
  entrypoints such as `workflow_worker.py`, `reconciliation_job.py`, and
  `background_tasks.py` create process-specific engines and factories. These
  are concrete consolidation targets, but shared settings and per-process
  lifecycle semantics must be preserved rather than replacing them with one
  global engine.
- `models.py`, `auth_rbac.py`, and `action_audit.py` each define independent
  metadata bases; communications may use its own base depending on import
  mode. Alembic aggregates these metadata sources explicitly. Model ownership
  and module identity must be resolved before attempting to unify metadata.
- A canonical database engine/session factory seam now exists at
  `src/pesaguard/infrastructure/database/engine.py` and `session.py`.
  It provides process-owned SQLite/PostgreSQL construction and default
  `expire_on_commit=False` sessions. `EventStore` now uses these constructors
  while retaining its SQLite pool defaults and PostgreSQL isolation and timeout
  behavior. `workflow_worker.py` also uses the shared constructors while
  retaining its separately bounded pool settings and explicit disposal. The
  dashboard primary/replica engines, workflow session factory, and revocation
  session factory use the shared constructors; its custom read-only, fallback,
  and dynamically selected request sessions remain specialized. The
  identity/OAuth app engine and session factory also use the shared
  constructors while retaining its static SQLite pool. Other workers and
  process-owned factories remain until their lifecycle behavior can be migrated
  with explicit tests.
- The Alembic environment and revision files live under
  `pesaguard_backend_pipeline/alembic/`; the migration tree reported one head
  (`20261235_access_request_duplicate_review`) at audit time. That revision
  was already untracked in the worktree before restructuring began. No schema
  migration or production database operation was part of this change.

### Integrations and business processing

- Daraja/M-Pesa: `shared/daraja/`, `mpesa_*`, `daraja_tenant_routing.py`,
  `transaction_routes.py`, `app.py`, and the connector package. Operation
  orchestration lives in `modules/transactions/application/`; configuration
  and encryption live in `integrations/mpesa/configuration.py`; STK Push lives
  in `integrations/mpesa/stk.py`; integration lifecycle and deterministic
  service detection live in `integrations/mpesa/integrations.py`. These legacy
  imports remain thin compatibility adapters. Other Daraja routes and provider
  code remain pending their own dependency migration.
- Transaction ingestion and event processing: `ingestion.py`, `event_store.py`,
  `event_bus.py`, `producer.py`, `batch_ingestion.py`, and outbox modules.
- Reconciliation: `reconciliation_*`, `expected_ledger.py`, discrepancy and
  matching algorithms, and the standalone reconciliation job.
- Communications/email/push: the `communications/` package, plus legacy
  `email_service.py`, `notifier.py`, and alerting modules.
- Google OAuth/OIDC: identity routes in `app_4_advanced_features.py` and
  provider/session models in `models.py`.
- Authentication and RBAC implementation now lives in
  `src/pesaguard/modules/identity/auth_rbac.py`; the legacy
  `pesaguard_backend_pipeline.auth_rbac` module delegates public and private
  names to that implementation. Seventy-nine focused auth suites and fifty
  auth lifecycle tests pass after the move; OAuth route and onboarding behavior
  remain in their existing compatibility module until route extraction is
  safely dependency-mapped.
- Webhooks: Daraja callbacks, generic webhook delivery, communications
  webhooks, and public-contact webhooks have separate handlers and contracts.

### Workers and scheduled work

| Runtime | Startup command | Observed work |
|---|---|---|
| Reconciliation consumer | `python pesaguard_backend_pipeline/reconciliation_job.py` | Kafka-driven reconciliation |
| Workflow scheduler | `python pesaguard_backend_pipeline/workflow_scheduler.py` (status wrapper in Compose) | Database-backed workflow scheduling |
| RQ worker | `pesaguard_backend_pipeline/worker_entrypoint.sh` | RQ queues; script fallback order is `critical_alerts transaction_events webhooks default`, overridden by `RQ_QUEUE_NAME` |
| Communications worker | `python -m pesaguard_backend_pipeline.communications.worker` | Communications event consumption and delivery |
| Scheduled reports | `infra/scheduled_reports.service` / `.timer` and `operations/scheduled_reports.py` | Daily scheduled reports; `scheduled_reports.py` is a compatibility entry point |
| Retention cleanup | `retention_cleanup.py` and background-task/RQ functions | Retention and maintenance jobs |

Other worker-shaped modules include `realtime_worker.py` (separate Kafka
validation/normalization/enrichment/processing stages), `workflow_worker.py`,
and `alerting_consumer.py` (an in-process message processor, not a standalone
consumer). They are not listed as services in the default Compose file.
`reconciliation_job.py` and `realtime_worker.py` are distinct Kafka processing
paths and must not be collapsed without comparing topics, groups, and
acknowledgment behavior. Queue names and configured production commands remain
unchanged by the ASGI extraction. The workflow worker now uses the shared
database constructor and session factory under a worker-owned context manager;
other worker resource lifecycles remain distributed.

### Shared infrastructure and configuration

- Central configuration implementation now lives at
  `src/pesaguard/core/config/environment.py` and
  `src/pesaguard/core/config/settings.py`; legacy `environment.py` and
  `runtime_config.py` are compatibility adapters. The 55 environment/config
  tests pass against the compatibility seams.
- PostgreSQL configuration is read through `environment.py`,
  `runtime_config.py`, Compose environment, and service environment generation.
- Redis clients are cached or created in rate limiting, health, event state,
  internal service auth, Daraja OAuth, queue submission, and workers. A single
  shared cache/connection module is not yet established.
- Direct Redis/RQ construction appears in 13 runtime Python files, in addition
  to test fakes. A shared client should be introduced only after distinguishing
  process-owned clients from lazy or operation-specific connections.
- Logging is configured by `logging_utils.py` and per-process startup; metrics,
  Sentry, and OpenTelemetry are implemented in several shared modules and
  instrumented separately for Flask/ASGI processes.
- Deployment configuration is under `infra/`, `infra/docker/`, `monitoring/`,
  `render.yaml`, `.gitlab-ci.yml`, and GitHub workflows. Runtime environment
  examples are separate from the ignored `.env`; secret files were not read.

## Restructure mapping

| Existing source | New ownership / compatibility state |
|---|---|
| `pesaguard_backend_pipeline/fastapi_app.py` | Reduced to a compatibility export of `pesaguard.main:app` |
| FastAPI mounting, system metadata, health, and security headers formerly in `fastapi_app.py` | `src/pesaguard/bootstrap.py` |
| Application dependency wiring and imports of existing WSGI/domain modules | `src/pesaguard/main.py` |
| Platform administration API routes and permissions | `src/pesaguard/modules/platform_admin/api.py`; `pesaguard_backend_pipeline/admin_api.py` remains a compatibility alias |
| M-Pesa operation orchestration and callback route | `src/pesaguard/modules/transactions/application/mpesa_operations.py` and `src/pesaguard/modules/transactions/mpesa_webhooks.py`; existing Flask apps still register one blueprint each through compatibility imports |
| `canonical_app.py`, Docker Uvicorn target, Compose service names, and worker commands | Retained unchanged as deployment compatibility interfaces |
| `api/dashboard_app.py`, `app.py`, `app_2.py`, and `app_4_advanced_features.py` | Retained; extraction is deferred until callers and production contracts can be migrated and verified |
| `app_1.py` and `app_3_features.py` | Not removed; no active production reference was found in the inspected configuration, but absence of repository references does not prove external non-use |
| Alembic versions and model metadata | Unchanged |

Only directories with implemented code were added. Identity, ingestion,
reconciliation, and other domain extractions remain future work; no empty
directory scaffolding was added.

## Compatibility, data, and security assessment

- **API:** FastAPI metadata, liveness/readiness routes, admin router, auth mount
  paths, webhook mount path/prefix restoration, and dashboard catch-all mount
  remain. `fastapi_app:app` still resolves to the same canonical application.
- **M-Pesa:** callback route logic now lives in the transaction module; existing
  Flask app registrations, callback path, verification, response, and service
  behavior remain unchanged through the compatibility import.
- **Database:** no model or migration was changed; no database was migrated.
- **Workers:** entry points, queue selection, job implementations, and retry
  behavior were not changed. The Docker Python path was extended to include
  `src/`.
- **Security scope:** focused tests cover the existing route and mount contract,
  including the one-per-app M-Pesa callback registration. This is not a
  vulnerability assessment and does not establish production tenant-isolation
  behavior. Existing separate session factories and route modules remain areas
  for later security-focused consolidation.
- **Local verification:** 33 focused ASGI/compatibility tests and 34 focused
  transaction callback/configuration/route compatibility tests passed. Ruff and
  CI selectors passed; Compose configuration validated with `.env.example`;
  Alembic reported the single current head noted above. The Docker image built
  successfully. Container checks confirmed both `pesaguard.main:app` and
  `fastapi_app:app` resolve to the same object; `/livez` returned
  `{"status":"alive"}`, and unauthenticated `/api/v1/admin/session` returned
  401.
- **Post-refactor full suite before platform-admin move:** after both the ASGI
  composition extraction and transaction callback move, **1496 passed,
  11 skipped, 4 failed**, with the
  same four baseline failures listed above and 1 warning. The three-test
  increase in passing cases includes the new composition and compatibility
  checks; no new failures were observed.
- **After platform-admin move and before the transaction-service move:** the
  focused admin/ASGI selector passed **22 tests**, and the container import
  smoke passed. The full suite completed with **1497 passed, 11 skipped,
  4 failed**, and 1 warning. It reports the same four baseline failures and no
  new failures.
- **After transaction-service move:** the focused M-Pesa/configuration/
  dashboard-route selector passed **93 tests** before style-only lint fixes.
  The full suite after those fixes completed with **1498 passed, 11 skipped,
  4 failed**, 1 warning, and 2 subtests passed. The same four baseline failures
  remain, with no new failures. Ruff and `git diff --check` passed for the
  moved implementation.
- **After M-Pesa configuration move:** the focused configuration, operation,
  and STK selector passed **36 tests**. The full suite completed with
  **1499 passed, 11 skipped, 4 failed**, 1 warning, and 2 subtests passed.
  The same four baseline failures remained and no new failure was observed.
- **After M-Pesa STK move:** the focused configuration, operation, and STK
  selector passed **37 tests** after Ruff style fixes. The legacy STK class
  resolves to the same implementation in the integration package.
- **After M-Pesa integration-lifecycle move:** the focused configuration,
  operation, STK, and Daraja tenant-routing selector passed **48 tests**.
  Canonical `pesaguard.main:app` and compatibility
  `pesaguard_backend_pipeline.fastapi_app:app` imports resolved to the same
  object in a dotenv-disabled development smoke.
- **Production:** no staging deployment, provider callback, Google OAuth flow,
  production database, or live worker was exercised here. Local image and
  container checks do not establish deployment compatibility on a production
  host.

## Baseline and verification record

Before implementation, `.venv/bin/pytest -q` completed with **1493 passed,
11 skipped, 4 failed**, and 1 warning. The failures were:

1. `infra/tests/test_configuration.py::test_environment_templates_define_each_variable_once` — the pre-existing edited `.env.example` contains duplicate `PESAGUARD_ENVIRONMENT`.
2. `test_base_schema_migrations::test_alembic_heads_does_not_require_application_secrets` — the test expects the old `20261234` head while the already-present untracked `20261235` revision is the current head.
3. `test_base_schema_migrations::test_provider_encryption_migration_preserves_mpesa_envelopes` — expected an `AES-256-GCM` algorithm label but received the existing `enc:v1:` envelope.
4. `test_elt_transforms_loaded_raw_records_without_mutating_object` — the existing import parser rejects the test's `.json` input.

These failures predate the ASGI composition change and appeared in the initial
baseline. A separate `tests`/`infra/tests` run had 44 passed and the same
environment-template failure. They are historical baseline evidence, not the
latest test result: the most recent full run completed with **1532 passed,
24 skipped, 2 warnings, and 2 subtests passed** before subsequent dashboard
and identity/OAuth database changes. Because the checkout contains unrelated
pre-existing user changes, full-suite results are recorded for the checkout as
a whole and not attributed solely to the architecture work.

## Target ownership and remaining work

The extracted packages are a partial migration, not the complete target
modular monolith. Remaining work includes:

1. Finish the file-by-file ownership/runtime ledger and refresh static import,
   CLI, Compose/systemd, worker, migration, and dynamic-registration evidence.
2. Adopt the shared database engine/session constructors across remaining
   process-owned stores while preserving read-replica routing, pool sizing,
   transaction boundaries, and migration metadata.
3. Extract remaining identity/OIDC, onboarding, tenant, transaction, ingestion,
   reconciliation, matching, audit, support, reporting, and communications
   routes and application behavior without changing public contracts.
4. Consolidate Redis, queue, event, and observability resource lifecycles while
   preserving queue names, topics, job IDs, retry behavior, and idempotency.
5. Keep the two Flask applications and their M-Pesa callbacks until deployment
   evidence supports a topology change; compatibility imports alone do not
   make the legacy route composition complete.
6. Re-run the full security, API, worker, migration, container, and deployment
   gates. Production/staging provider and host operations remain unverified.

The full regression suite after EventStore and workflow-worker database
lifecycle changes completed with **1532 passed, 24 skipped, 2 warnings, and
2 subtests passed**. Subsequent dashboard and identity/OAuth database
constructor changes passed focused selectors: **66 tests** for dashboard
session-routing/database coverage and **69 tests** for identity/session/
database coverage. Rerun the broad suite after these latest changes. These
checks do not complete the architecture phases or establish deployment
readiness.

API and worker images built after EventStore and workflow-worker changes, with
recursive SQLite exclusions in `.dockerignore`; both contexts were about
1 MB, and container checks confirmed no `counter_*.db` files were included.
The API container preserved canonical/legacy ASGI app identity, and the worker
container imported the reconciliation, workflow, realtime-ingestion, and
notification entrypoints. Dashboard and identity/OAuth database changes landed
after those image builds; rebuild both images before using container
validation as evidence for the latest source. Docker Compose config passed,
and Alembic reported `20261243_import_submission_correlation` as its sole
head. Temporary verification images were removed. These checks do not
represent provider, staging, or production execution.

## Deployment and rollback

Use the existing image and Compose contract; keep
`pesaguard_backend_pipeline.fastapi_app:app` as the Uvicorn target. Validate the
Compose configuration with the repository's non-production example environment
and build the image in CI/staging before release. Do not apply a database
migration for this change.

If a deployed application fails after a future rollout, restore the previous
known-good image/release and the unchanged Compose/systemd configuration. Since
this refactor changes no schema, no database rollback is required. In source,
revert only the restructuring commit with `git revert <commit>`; do not reset
the branch or remove the independent uncommitted changes present at audit time.
