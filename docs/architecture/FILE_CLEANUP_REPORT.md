# PesaGuard file cleanup report

## Safe completed cleanup

- Added canonical compatibility wrappers instead of deleting active legacy entry points.
- Preserved untracked `counter_*.db` files and unrelated dirty/untracked checkout data.
- Added recursive SQLite ignore patterns after verifying nested local databases
  were otherwise included in the worker image build context; rebuilt both images
  and confirmed those files were excluded without deleting local data.
- Added recursive SQLite ignore patterns after verifying nested local databases
  were otherwise included in the worker image build context; rebuilt both images
  and confirmed those files were excluded without deleting local data.
- Did not remove legacy Flask applications with no checked-in external-use evidence.
- Did not remove Docker, Compose, systemd, Nginx, Nginx, migrations, or deployment scripts.
- Did not remove or rewrite migration history.
- Did not delete communication frontend files because their deletions are unrelated user worktree changes.
- Moved the 18 communications ORM model implementations into
  `src/pesaguard/modules/notifications/models.py`; retained
  `communications/models.py` as a compatibility adapter with class identity
  preserved. No migration revision or table definition changed.
- Redirected canonical Identity, Support, and notification-worker callers to
  the canonical model module; legacy imports remain supported.

## Deletion criteria

Delete a legacy file only after all of these are satisfied:

1. No checked-in code, test, script, deployment, or runtime command imports it.
2. No external production caller is evidenced.
3. Compatibility behavior has one canonical implementation and tested aliases.
4. Route, worker, OAuth, webhook, and migration contracts pass focused and full suites.
5. The deletion is approved for the deployment process in scope.

## Verified compatibility surfaces retained

- `pesaguard_backend_pipeline.fastapi_app:app`
- `pesaguard_backend_pipeline.app:app`
- `pesaguard_backend_pipeline.api.dashboard_app`
- Legacy M-Pesa configuration, operation, STK, integration, webhook, and route imports
- Legacy transaction, ingestion, batch-ingestion, organization, auth/RBAC imports
- Legacy reconciliation, workflow, communications, and realtime worker entrypoints

## 2026-12-02 inventory evidence

- Generated source inventory: 132 canonical Python files, 568 legacy Python
  files, and 19 supporting Python files; 792 resolved static import edges and
  zero canonical bare legacy imports.
- Generated route/deployment inventory: 34 route-bearing source files and 12
  Docker Compose definitions.
- Reporting and selected discrepancy/incident routes now have canonical
  reporting/exceptions ownership; no legacy application file is removed by
  these route extractions.
- Added canonical database lifecycle and metadata exports.
- Added canonical Support SLA, audit export, and authorization export boundaries.
- No legacy source file was deleted in this pass.

The generated inventories are snapshots; dynamic imports, external callers,
live deployment commands and runtime-only registrations still require
environment-backed evidence before deletion.
