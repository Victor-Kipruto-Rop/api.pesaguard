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

The deployment inventory records six systemd unit files and identifies two
pairs with identical parsed definitions: the scheduled-report unit and the
PostgreSQL backup unit each have copies under `infra/` and
`pesaguard_backend_pipeline/infra/`. The scheduled-report unit points to the
historical checkout `/home/pesaguard/Desktop/pesaguard`; the standalone backup
unit also runs outside Compose. A separate unit under `infra/systemd/` defines
the Docker Compose stack and another backup implementation. Keep all units
intact until host installation and timer references are verified. No live host
or running-container inspection was performed.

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
- Tenant organizations: `src/pesaguard/modules/organizations/` owns the
  organization service and HTTP blueprint. Legacy route/service paths remain
  compatibility imports. The route blueprint receives its session factory
  from the host Flask application's extensions; it no longer imports the
  dashboard app to resolve a session.
- Tenant settings remain in `tenant_settings.py` and
  `tenant_settings_store.py`, pending ownership extraction.
- Dashboard blueprint registration includes tenant organizations, CSV exports,
  workflow and registry data-source routes, M-Pesa operation callbacks,
  communications webhooks/product/operations, public status/contact/sales/
  request routes, request management, and transaction routes. Their factories
  are in the canonical organization blueprint, `export_routes.py`, `workflow_api.py`,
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

The refreshed production-source scan finds direct SQLAlchemy `create_engine`
use only in `src/pesaguard/infrastructure/database/engine.py`. Dashboard
primary/replica construction and health-check engine caching both delegate to
that constructor with distinct pool settings; dashboard request-time session
routing remains a specialized compatibility adapter for replica fallback.
Redis client construction likewise appears only in the canonical cache
factory. This closes the direct-constructor search for those two resources,
but does not establish lifecycle ownership for every process, metadata
aggregation, or transaction policy.

The refreshed `API_SOURCE_INVENTORY.json` covers 132 canonical, 568 legacy,
and 19 supporting Python files, with 792 statically resolved internal import
edges and reverse importer lists. This is a dependency inventory, not a
complete ownership or runtime ledger: it excludes dynamic imports, unresolved
bare legacy imports, external callers, CLI/deployment entrypoints, and runtime
registrations. Modules without detected importers remain candidates for
investigation, not deletion.
`API_ROUTE_DEPLOYMENT_INVENTORY.json` now includes 34 route-bearing source
files, the 12 Compose definitions, and 77 service records with build/command,
dependency, port, volume, and environment-key evidence; environment values
are not copied into the report.
The inventory still cannot establish live host configuration or external use.

### Persistence, models, and migrations

- `src/pesaguard/infrastructure/database/base.py` owns the shared SQLAlchemy
  `Base`; legacy `models.py` re-exports it. Authentication revocation keeps a
  separate metadata base, while audit, workflow, and communications model
  modules now import the canonical shared base directly.
- `src/pesaguard/infrastructure/database/metadata.py` owns the explicit
  aggregation of core, audit, auth revocation, workflow, and communications
  metadata. The legacy `alembic/migration_metadata.py` path re-exports it for
  Alembic compatibility. Support, risk, and notification/communications model
  groups now have canonical ownership; most other model definitions remain in
  legacy packages.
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
- `src/pesaguard/infrastructure/database/base.py` owns the shared primary
  metadata base; `auth_rbac.py` defines the
  revocation metadata base. The audit module attaches its tables to the primary
  base when available and has a standalone fallback for isolated imports;
  communications may use its own base depending on import mode. Alembic
  now delegates metadata aggregation to the canonical database module. Eighteen
  Support models are defined under `src/pesaguard/modules/support/models.py`;
  the legacy aggregate re-exports those exact class identities. Other domain
  model ownership and import-mode behavior remain under audit.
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
- Subsequent focused migrations moved onboarding route session lookup behind a
  host-app extension seam and moved the remaining identified operational-script
  engine/session construction to the shared constructors. The five scripts
  dispose their owned engines; targeted onboarding/auth and script tests pass.
  OAuth route composition and legacy Flask hosting remain.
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
- Private service-to-service HMAC/JWT authentication now lives in
  `src/pesaguard/modules/identity/service_auth.py`. Dashboard bridge routes
  import the canonical module; the legacy `internal_service_auth.py` path
  preserves module identity. Thirty-nine focused developer-key/service-auth
  tests pass; Google OAuth request and response composition remains legacy-owned.
- Google ID-token signature, issuer, audience, expiry, nonce-claim, subject,
  and verified-email checks now live in
  `src/pesaguard/modules/identity/google_oidc.py`; the legacy authentication
  module delegates verification while preserving the injected JWKS client
  seam. Hashed one-use OAuth state/nonce creation and atomic consumption now
  live in `src/pesaguard/modules/identity/google_oauth_state.py`, and the
  authorization-code exchange lives in
  `src/pesaguard/modules/identity/google_oauth_client.py`. Account linking
  and atomic authenticated-session persistence now live in
  `src/pesaguard/modules/identity/google_oauth_accounts.py`; the legacy Flask
  adapter supplies request metadata and retains cookie, redirect, token, and
  response composition. Credential-account projection upserts live in
  `src/pesaguard/modules/identity/account_projection.py`; legacy auth callers
  retain their previous helper interface. Authenticated session-record
  construction is shared by password and Google sign-in in
  `src/pesaguard/modules/identity/session_records.py`; device profile parsing
  and upserts live in `src/pesaguard/modules/identity/device_identity.py`.
  The Google OAuth
  integration selectors pass 19 tests, and focused projection/session/auth
  regressions pass 71.
- Trusted-proxy IP resolution, request-body size checks, webhook source
  verification, and safe error text now live in
  `src/pesaguard/core/security/request_security.py`. Legacy imports remain
  identity-preserving adapters, while identity, onboarding, and rate-limiter
  modules now import the canonical helper directly. Focused security and
  rate-limit tests pass; this is not a complete security review.
- The append-only audit implementation now lives in
  `src/pesaguard/modules/audit/action_audit.py`; the legacy module preserves
  module identity for runtime callers and Alembic metadata aggregation. Its
  dependency on existing model metadata is intentionally unchanged, and the
  large audit implementation still needs decomposition.
- Webhooks: Daraja callbacks, generic webhook delivery, communications
  webhooks, and public-contact webhooks have separate handlers and contracts.

### Workers and scheduled work

| Runtime | Startup command | Observed work |
|---|---|---|
| Reconciliation consumer | `python pesaguard_backend_pipeline/reconciliation_job.py` | Kafka-driven reconciliation |
| Workflow scheduler | `python pesaguard_backend_pipeline/workflow_scheduler.py` (status wrapper in Compose) | Database-backed workflow scheduling |
| RQ worker | `pesaguard_backend_pipeline/worker_entrypoint.sh` | RQ queues; script fallback order is `critical_alerts transaction_events webhooks default`, overridden by `RQ_QUEUE_NAME` |
| Communications worker | `python -m pesaguard_backend_pipeline.communications.worker` | Communications event consumption and delivery |
| Scheduled reports | `infra/scheduled_reports.service` / `.timer` and `src/pesaguard/modules/reporting/scheduled_reports.py` | Daily scheduled reports; root and `operations/` modules are compatibility adapters |
| Retention cleanup | `retention_cleanup.py` and background-task/RQ functions | Retention and maintenance jobs |

The cross-domain RQ task registry now lives at
`src/pesaguard/workers/rq_tasks.py`. The historical
`pesaguard_backend_pipeline.background_tasks` import remains an
identity-preserving adapter so existing route imports and serialized RQ job
references continue to resolve. Queue names, retry settings, and job IDs were
not changed. The registry still combines several domain tasks and requires
further capability-level decomposition. Notification event queueing and its
handler now live at `src/pesaguard/workers/notifications/event_queue.py`;
reconciliation imports this domain worker directly, while the old RQ task
attributes remain re-exported for already-queued jobs.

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
- Redis client construction now uses the shared
  `src/pesaguard/infrastructure/cache/redis.py` factory across the identified
  runtime callers, preserving their current timeouts and decoding options.
  The rate-limiting implementation now lives at
  `src/pesaguard/infrastructure/cache/rate_limiter.py`; its legacy import path
  is an identity-preserving adapter. Client caches, retry/invalidation, and
  shutdown remain capability-owned; RQ queue construction is still
  distributed, and rate limiting still uses the legacy IP-resolution helper.
- Health checks, metrics, structured logging, and tracing/Sentry helpers have
  canonical implementations under `src/pesaguard/infrastructure/observability/`,
  with compatibility adapters at the prior pipeline paths. Initialization and
  resource lifecycle remain per-process across Flask/ASGI entrypoints.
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
| Public contact, request management, tracking, and request status lifecycle | `src/pesaguard/modules/support/`; 18 Support ORM models are canonically defined in `models.py`, and legacy module paths preserve import compatibility |
| Cloudflare R2 object storage | `src/pesaguard/infrastructure/storage/r2.py`; the legacy `r2_storage` imports alias the canonical adapter |
| Explainable fraud assessment persistence | `src/pesaguard/modules/risk/models.py`; legacy `FraudRiskAssessment` imports preserve class identity |
| FCM outbox worker | `src/pesaguard/workers/notifications/fcm_worker.py`; legacy module command and import remain compatible |
| `canonical_app.py`, Docker Uvicorn target, Compose service names, and worker commands | Retained unchanged as deployment compatibility interfaces |
| `api/dashboard_app.py`, `app.py`, `app_2.py`, and `app_4_advanced_features.py` | Retained; extraction is deferred until callers and production contracts can be migrated and verified |
| `app_1.py` and `app_3_features.py` | Not removed; no active production reference was found in the inspected configuration, but absence of repository references does not prove external non-use |
| Alembic versions and schema history | Unchanged; canonical metadata aggregation includes the shared base, Support models, and remaining legacy model registrations |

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
latest test result. Because the checkout contains unrelated pre-existing user
changes, full-suite results are recorded for the checkout as a whole and not
attributed solely to the architecture work.

## Target ownership and remaining work

The extracted packages are a partial migration, not the complete target
modular monolith. Remaining work includes:

1. Finish the file-by-file ownership/runtime ledger. The static source
   inventory is refreshed; CLI, Compose/systemd, worker, migration, external
   caller, and dynamic-registration evidence still needs complete mapping.
2. Verify shared database engine/session constructor coverage across all
   process-owned stores, then resolve metadata ownership and transaction policy
   while preserving read-replica routing, pool sizing, and migration history.
   The identified runtime and operational-script constructors have been moved;
   the full inventory and lifecycle review remain open.
3. Extract remaining OAuth request/response composition, tenant, transaction, ingestion,
   reconciliation, matching, audit, support, reporting, and communications
   routes and application behavior without changing public contracts.
   Identity account linking, identity projection, and authenticated-session
   persistence are package-owned; OAuth HTTP orchestration and Flask
   composition remain in the legacy app.
4. Consolidate Redis, queue, event, and observability resource lifecycles while
   preserving queue names, topics, job IDs, retry behavior, and idempotency.
5. Keep the two Flask applications and their M-Pesa callbacks until deployment
   evidence supports a topology change; compatibility imports alone do not
   make the legacy route composition complete.
6. Re-run the full security, API, worker, migration, container, and deployment
   gates. Production/staging provider and host operations remain unverified.

The full regression suite after notification-model ownership completed with
**1591 passed, 24 skipped, 2 warnings, and 2 subtests passed**. Subsequent
canonical Support, Identity, and worker model-import redirections passed the
focused owning-domain selector (**192 passed, 2 subtests**). The refreshed
source inventory contains 785 resolved import edges. The API and worker images
were rebuilt; the API container served `/livez`, and the worker image resolved
the compatibility task adapter and canonical notification models. Base, full,
and production-overlay Compose configuration passed with disposable
development placeholders. Alembic's sole head remains
`20261243_import_submission_correlation`; Ruff, `git diff --check`, and the
architecture guard passed. These are local checks and do not represent
provider, staging, or production execution.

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
