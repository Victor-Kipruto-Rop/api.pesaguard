# PesaGuard restructuring status

**Status: in progress. The full modular-monolith restructuring is not complete
and deployment readiness has not been established.**

## Verified implementation slices

- Canonical FastAPI composition exists while preserving
  `pesaguard_backend_pipeline.fastapi_app:app`.
- Selected platform-admin, transaction, M-Pesa, organization, identity/RBAC,
  reconciliation, matching, risk, onboarding, exception, investigation, and
  worker modules have canonical package implementations with compatibility
  imports where needed.
- Shared database engine/session constructors exist; `EventStore`, workflow
  worker, dashboard primary/replica engines and common session factories, and
  identity/OAuth app engine/session use them while retaining their specialized
  pool, replica, timeout, isolation, and disposal behavior.
- Latest full local suite before the dashboard and identity/OAuth changes:
  **1532 passed, 24 skipped, 2 warnings, and 2
  subtests passed**.
- Focused DB/workflow: **25 passed**; dashboard session-routing/database:
  **66 passed**; identity/session/database: **69 passed**.
- API and worker images built before the latest dashboard and identity/OAuth
  changes; both excluded nested local SQLite files, app identity and worker
  imports passed, Compose config passed, and Alembic reported
  `20261243_import_submission_correlation`. Rebuild images and rerun the full
  suite after these latest edits.
- Temporary image tags were removed after validation.

## Incomplete architecture work

- The file-by-file ownership/dependency/deployment ledger remains provisional.
- Database/session ownership is still distributed across dashboard, worker,
  event, health, and other runtime modules; model metadata remains aggregated
  from legacy packages.
- Identity/OAuth and onboarding route composition, broader Flask route
  ownership, and several transaction/ingestion interfaces remain legacy-owned.
- Reconciliation orchestration, notifications, audit, support, and reporting
  are not fully extracted. The attempted support/audit/reporting migration was
  rolled back to preserve module identity and behavior.
- Redis, queues, event handling, observability, and worker resource lifecycles
  remain only partially consolidated.
- Cleanup and the final full dependency/runtime audit are not complete.

## Release gates not performed

No staging or production deployment, live OAuth flow, provider callback or
delivery, production database migration, live worker run, DNS operation, or
VPS validation was performed. These gates require the target environment and
authorization; passing local tests does not establish deployment readiness.

See [RESTRUCTURING_MASTER_PLAN.md](./RESTRUCTURING_MASTER_PLAN.md) for phase
status and [API_ARCHITECTURE_AUDIT.md](./API_ARCHITECTURE_AUDIT.md) for the
current evidence and remaining work.
