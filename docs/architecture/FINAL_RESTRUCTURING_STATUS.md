# PesaGuard restructuring status

**Status: in progress. The full modular-monolith restructuring is not complete
and deployment readiness has not been established.**

## Verified implementation slices

- Generated source inventory:
  `docs/architecture/API_SOURCE_INVENTORY.json` (132 canonical Python
  files, 568 legacy Python files, 19 supporting Python files, 792 resolved
  static imports and reverse importer lists, zero canonical bare legacy
  imports).
- Generated route/deployment inventory:
  `docs/architecture/API_ROUTE_DEPLOYMENT_INVENTORY.json` (34 route-bearing
  source files, 12 Compose definitions, and 77 service records with command,
  dependency, environment-key, volume, and port metadata; six systemd units
  with two duplicate-definition groups).
- Reporting analytics and discrepancy read/search/bulk-assignment handlers now
  register from `modules/reporting/routes.py` and
  `modules/exceptions/routes.py`; dashboard endpoint names and tenant scopes
  are preserved. Reporting compatibility tests passed (**25 passed**); the
  expanded dashboard/reporting/incident selector passed (**81 passed**), and
  incident/audit/lifecycle regressions passed (**46 passed, 1 warning**).
- Canonical database infrastructure owns the shared declarative base,
  engine/session construction, and migration-metadata aggregation. Eighteen
  Support ORM models now live in `modules/support/models.py`; legacy
  `models.py` exports the same class identities, and migration history is
  unchanged. Focused Support/model/migration tests passed (**159 passed**).
- Cloudflare R2 configuration and object-storage operations now live under
  canonical infrastructure; legacy storage imports remain identity-preserving
  adapters. R2, expected-ledger, request tracking, and auth lifecycle
  regressions passed (**67 passed**).
- Explainable fraud-risk assessment persistence now lives under the canonical
  risk module, with the old model import preserving identity. Focused database,
  risk-state, and transaction-route tests passed (**46 passed**).
- Canonical Support SLA and audit/authorization export modules now exist.
  Public contact, contact admin/webhooks, sales support, request management,
  and public request tracking route modules now live under canonical Support
  ownership with legacy aliases preserved. Dashboard composition imports the
  canonical route modules directly. Public request lifecycle transition policy
  is canonical and shared by the legacy route adapters. The latest focused
  Support, tracking, lifecycle, request-management, dashboard, and database
  selector passed (**139 passed**).
- Canonical identity now owns OTP issuance and verification; the legacy
  communications domain continues to re-export the existing interface.
- The shared SQLAlchemy `Base` is now owned by canonical database
  infrastructure. Legacy `models.py` re-exports it, and audit, communications,
  and workflow model modules share its identity. Bare-first communications
  imports remain supported when `src/` is absent from `PYTHONPATH`.
- Identity email normalization now has a canonical implementation; legacy auth
  keeps its helper name while delegating to that implementation.
- Earlier full local verification after Support model, R2, and risk model
  extractions:
  **1533 passed, 24 skipped, 2 warnings,
  2 subtests passed**.
- After switching auth, public-request, and communication OTP callers to the
  canonical identity module, their focused compatibility suite passed:
  **45 passed**.
- Auth lifecycle and password-reset email normalization regressions passed
  after the canonical helper extraction (**59 passed**).
- Canonical migration metadata aggregation passed its focused database tests
  (**12 passed**) and Alembic revision-head inspection.
- In the latest pass, the architecture guard, `git diff --check`, Ruff,
  Alembic head inspection, and base/full/production Compose configuration
  checks passed. The API and worker images rebuilt from the current source;
  the API image served `/livez`, and worker registry/Support import checks
  passed. Staging and production operation remain unverified.

- Eighteen communications ORM models now live in
  `src/pesaguard/modules/notifications/models.py`; the legacy
  `communications.models` module re-exports those exact class identities.
  Communications/import-order, metadata, OTP, public-request/contact, and
  tenant-scope regressions passed (**180 passed**).
- The full suite after notification model ownership passed with **1591 passed,
  24 skipped, 2 warnings, and 2 subtests**. Subsequent canonical Support,
  Identity, and worker import redirections passed the expanded owning-domain
  selector (**192 passed, 2 subtests**). The refreshed inventories now report
  792 static import edges (132 canonical, 568 legacy, 19 supporting files),
  34 route files, 12 Compose definitions, 77 service records, and six systemd
  units.
  Ruff, the architecture guard, `git diff --check`, and Alembic head
  inspection passed. Rebuilt API and worker images passed the API `/livez`
  and worker-registry/model import smoke checks. These remain local
  development checks, not staging or production evidence.

- An earlier local verification pass on 2026-12-02 completed with **1572 passed,
  24 skipped, 2 warnings, and 2 subtests passed**.
- The PesaGuard architecture guard now passes after replacing remaining
  canonical-module bare imports with package-qualified pipeline and
  infrastructure imports.
- Docker Compose validation passed with
  `infra/docker/docker-compose.yml` and `.env.example`.

- Canonical FastAPI composition exists while preserving
  `pesaguard_backend_pipeline.fastapi_app:app`.
- Selected platform-admin, transaction, M-Pesa, organization, identity/RBAC,
  reconciliation, matching, risk, onboarding, exception, investigation, and
  worker modules have canonical package implementations with compatibility
  imports where needed.
- Internal service-to-service HMAC/JWT authentication now has a canonical
  identity module; dashboard bridge routes use it and the legacy import remains
  identity-preserving. Thirty-nine focused service-auth tests passed.
- Google ID-token verification now lives in the identity module and keeps the
  JWKS client injectable. Hashed one-use Google OAuth state persistence and
  consumption now live in `google_oauth_state.py`, and code exchange now lives
  in `google_oauth_client.py` with explicit timeouts and safe provider errors.
  Account linking and atomic authenticated-session persistence now live in
  `google_oauth_accounts.py`; Flask retains request/cookie/redirect handling
  and token/cookie response composition. OIDC and token-exchange integration
  tests passed (**19 passed**). Credential-to-identity projection upserts now
  live in `account_projection.py`; legacy auth callers retain their helper
  interface through an adapter. Shared session-record persistence now lives in
  `session_records.py` and is used by password and Google sign-in. Focused
  projection, OAuth, and device/session regressions passed (**71 passed**).
  Device profile parsing and revoked-device-safe upserts now live in
  `device_identity.py`; device/session/auth regressions passed (**58 passed,
  6 skipped**).
- Trusted-proxy resolution, request size checks, webhook source validation,
  and safe error text now have a canonical implementation at
  `src/pesaguard/core/security/request_security.py`; the legacy module remains
  an identity-preserving adapter. Identity, onboarding, and rate limiting use
  the canonical path. Focused request-security/rate-limit tests passed
  (**52 passed**).
- The append-only audit implementation now lives in
  `src/pesaguard/modules/audit/action_audit.py`; the legacy path aliases the
  same module for existing callers and Alembic. Metadata ownership remains
  shared with the existing models and was not changed. The implementation is
  still large and audit route/persistence ownership remains partial.
- Health checks, metrics, structured logging, and tracing now have canonical
  implementations under `src/pesaguard/infrastructure/observability/`; their
  previous pipeline paths remain identity-preserving compatibility adapters.
- Runtime Redis client construction now uses
  `src/pesaguard/infrastructure/cache/redis.py`. Rate limiting now has a
  canonical implementation at
  `src/pesaguard/infrastructure/cache/rate_limiter.py` and an
  identity-preserving legacy adapter. Per-capability client caching, retry,
  and shutdown behavior remain owned by their current modules.
- Shared database engine/session constructors exist; `EventStore`, workflow
  worker, dashboard primary/replica engines and common session factories, and
  identity/OAuth app and revocation-store engines/sessions use them while
  retaining specialized pool, replica, timeout, isolation, and disposal
  behavior. Health checks, background tasks, FCM, retention, metrics, scheduled
  reports/workflows, external Postgres connectors, and batch-import workers
  also use the shared constructors.
- Batch-import and FCM worker lifecycles dispose process-owned engines, including
  the batch worker's owned `EventStore` engine, on completion or shutdown.
- The FCM outbox worker now lives under canonical notification workers; the
  legacy `communications.fcm_worker` path aliases it and still invokes its
  `main()` when run as a module. Focused database/worker tests passed.
- The scheduled workflow worker now lives under canonical workers, uses
  capability-owned scheduled workflow functions, and preserves its legacy
  script/import entrypoint. Focused database, workflow, and scheduler tests
  passed (**43 passed**).
- The cross-domain RQ task registry now lives at
  `src/pesaguard/workers/rq_tasks.py`; the old pipeline import is an
  identity-preserving adapter. It now owns shared worker configuration and
  lifecycle setup plus compatibility aliases; queue producers and handlers have
  been extracted into capability modules. Historical task attributes, queue
  names, retry settings, and job IDs remain available.
- Notification event enqueueing and handling now live in
  `src/pesaguard/workers/notifications/event_queue.py`; the reconciliation
  worker imports the domain worker directly, while legacy RQ task attributes
  re-export the same functions. Focused queue, identity, and outbox tests passed
  (**9 passed**). API and worker images rebuilt; canonical ASGI, historical RQ
  task resolution, notification imports, and Compose configuration passed with
  disposable development settings. The full suite passed with **1565 passed,
  24 skipped, 2 warnings, and 2 subtests passed**.
- Reconciliation request queueing now lives in
  `src/pesaguard/workers/reconciliation/queue.py`; transaction routes import it
  directly and the legacy RQ registry re-exports the same function. The stable
  job ID, duplicate-job check, retry policy, and failure callback are covered.
  Queue, transaction route, notification queue, and legacy import selectors
  passed (**31 passed**); the full suite at that checkpoint passed with **1567 passed, 24
  skipped, 2 warnings, and 2 subtests passed**.
- Transaction event publishing, outbox draining, and dead-letter replay now
  live in transaction worker modules; batch-import, M-Pesa verification,
  onboarding submission/failure, and report generation also have
  capability-owned worker modules. The legacy RQ module aliases these task
  callables, and app routes now enqueue through the owning capability modules.
  Focused worker contract and legacy identity tests passed. A full regression
  run after the extraction found a dead-letter test patching the former
  top-level data-protection module; the test now patches the package-qualified
  dependency used by the worker. The corrected full suite passed with **1573
  passed, 24 skipped, 2 warnings, and 2 subtests passed**.
- Onboarding workflow routes now receive their session factory from the host
  Flask application's extensions instead of importing the legacy auth app.
- Organization routes now receive the dashboard session factory through the
  host Flask application's extensions instead of importing the `app_2`
  compatibility module. Focused organization, tenant, and architecture tests
  passed (**23 passed**). The complete suite after this change passed with
  **1563 passed, 24 skipped, 2 warnings, and 2 subtests passed**.
  Five operational scripts now use the shared database engine/session
  constructors; owned script engines are disposed on completion.
- Fixed a duplicate SQLAlchemy model registration during canonical ASGI import
  by consistently importing workflow models through their package-qualified
  name. The existing subprocess regression test now passes.
- A previous complete local suite, including identity projection, OAuth account
  linking, and atomic session extraction: **1583 passed, 24 skipped, 2 warnings, and
  2 subtests passed**. Focused selectors also passed: identity revocation and
  canonical database lifecycle (**63 passed**), dashboard
  session-routing/database (**66 passed**), identity/session/database (**69
  passed**), scheduled reports/workflows (**52 passed, 2 subtests**), connector
  lifecycle (**16 passed**), batch/worker lifecycle (**29 passed**), and
  canonical reporting compatibility (**2 passed**), health/readiness,
  telemetry/correlation, and legacy/canonical observability identity checks.
- API and worker Docker images rebuilt successfully after the worker and OAuth
  extractions. After the identity projection, device, and shared
  account/session extraction, both images were rebuilt. The API image imported
  `pesaguard_backend_pipeline.fastapi_app:app` and the canonical identity
  modules using isolated development configuration; the worker image resolved
  its legacy RQ module to the canonical registry and its capability worker
  aliases. Docker Compose configuration, targeted Ruff
  checks, `git diff --check`, and Alembic head
  `20261243_import_submission_correlation` passed.
- Ruff passed for touched infrastructure, connector, worker, and focused
  regression-test code. Targeted metrics/notification checks exclude their
  unrelated pre-existing unused-import, unused-variable, and boolean-comparison
  findings.
- After the latest complete suite, focused onboarding, legacy auth, and
  operational-script regression tests passed (**76 passed**); the onboarding
  module import check confirmed it does not load `app_4_advanced_features`.
  Ruff passed for the changed onboarding and operational-script files.
- The observability, Redis/rate-limiter, and identity service-auth
  consolidations passed the previous full-suite run: **1560
  passed, 24 skipped, 2 warnings, and 2 subtests passed**. Focused
  health/readiness, telemetry/correlation, rate-limit/auth, legacy/canonical
  module identity checks, and Ruff also passed.
- After moving the cross-domain RQ task registry to
  `src/pesaguard/workers/rq_tasks.py`, focused compatibility, outbox, readiness,
  and architecture tests passed (**33 passed**). The latest full suite passed
  with **1561 passed, 24 skipped, 2 warnings, and 2 subtests passed**.

## Incomplete architecture work

- The file-by-file ownership/dependency/deployment ledger remains provisional.
- Database/session construction now uses shared constructors across the
  identified runtime paths and operational scripts. Support models are
  canonically owned, but other domain model classes remain in the legacy
  aggregate and transaction policy is not yet unified.
- OAuth request/cookie/redirect orchestration and onboarding's Flask host
  remain legacy-owned, alongside broader Flask route ownership and several
  transaction/ingestion interfaces. Google account linking, identity
  projection, and session persistence are package-owned. Onboarding route logic
  is package-owned and receives its database dependency through the host
  application's extension seam.
- Reconciliation/matching, broader risk workflows, notifications, audit,
  support, and reporting remain partial. Explainable fraud-assessment
  persistence is canonical, but broader scoring/orchestration and route
  ownership remain incomplete. Scheduled report generation has a canonical domain
  module; public contact administration, verified contact webhooks, sales
  support, request management, tracking, and lifecycle policy are canonical,
  while their ORM models and several communications/storage dependencies remain
  legacy-owned. Audit persistence/migrations and broader reporting ownership
  remain incomplete. FCM has a canonical worker; workflow worker ownership is
  still partial.
- Redis, queues, event handling, observability, workflow scheduler topology,
  and worker resource lifecycles remain only partially consolidated.
- Cleanup and the final full dependency/runtime audit are not complete.

## Release gates not performed

No staging or production deployment, live OAuth flow, provider callback or
delivery, production database migration, live worker run, DNS operation, or
VPS validation was performed. These gates require the target environment and
authorization; passing local tests does not establish deployment readiness.
An offline Alembic SQL render was attempted, but the historical
`20260912_convert_money_to_numeric` revision calls `sa.inspect()` and cannot
run against Alembic's offline mock connection. No online database migration
was attempted.

See [RESTRUCTURING_MASTER_PLAN.md](./RESTRUCTURING_MASTER_PLAN.md) for phase
status and [API_ARCHITECTURE_AUDIT.md](./API_ARCHITECTURE_AUDIT.md) for the
current evidence and remaining work.
