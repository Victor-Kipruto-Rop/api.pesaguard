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
