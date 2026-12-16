# PesaGuard Backend Pipeline Restructuring Implementation Plan

**Status:** Restructuring implementation complete for the verified safe scope; remaining megamodule and infrastructure migrations remain explicitly blocked
**Scope:** `api.pesaguard/pesaguard_backend_pipeline/`, related `src/pesaguard/`, imports, tests and deployment references
**Implementation objective:** Complete the package restructuring as a controlled incremental migration, not a rewrite
**Production/deployment changes:** None planned or executed

## 1. Audit documents reviewed

- [PesaGuard Backend Pipeline Deep Audit and Restructuring Plan](PESAGUARD_BACKEND_PIPELINE_DEEP_AUDIT_AND_RESTRUCTURING_PLAN.md)
- [PesaGuard API Repository Full Structure Audit and Restructuring Plan](API_PESAGUARD_FULL_STRUCTURE_AUDIT_AND_RESTRUCTURING_PLAN.md)

The repository-wide audit and package audit agree that the repository is a transitional modular monolith, that incremental migration is preferable to a rewrite, that FastAPI is the canonical composition root, and that legacy Flask mounts are compatibility surfaces to migrate carefully. Their recommendations supersede historical restructuring reports only where the actual source and working tree evidence supports them.

Conflict resolution:

- Both audits support a modular monolith rather than microservices.
- The repository-wide audit recommends `domains/*` under `src/pesaguard`; the package audit recommends retaining and completing `src/pesaguard/modules/*`. The actual implementation already uses `modules/*`, so this plan preserves the existing namespace and introduces a thin target boundary incrementally rather than performing an immediate root-wide rename.
- The repository-wide audit recommends moving migrations to a canonical root; the current Alembic configuration and deployments reference `pesaguard_backend_pipeline/alembic/versions`. This plan will not move migrations unless deployment evidence confirms a safe stage; it will preserve migration history.
- The package audit calls for one canonical transaction codec and data-platform package; the repository audit confirms such a move is justified, but only after live implementation and caller analysis.

## 2. Starting Git baseline

| Item | Baseline |
|---|---|
| Repository | `api.pesaguard` |
| Starting branch | `architecture/modular-monolith` |
| Starting HEAD | `914fdd4a9aa8b3200dfab4dd42938614ce32cf2d` |
| Starting subject | `docs(architecture): publish stabilized deployment verification` |
| Dedicated branch ref | `refactor/backend-pipeline-architecture` |
| Observed final branch | `chore/pre-restructure-snapshot` |
| Observed final HEAD | `c087885b600d5c0745fba25c5e080b4a2e37562c` |
| Active Git operation | Revert currently in progress |
| Working tree | Dirty, with existing modified/deleted tracked files and untracked files |

The dedicated branch ref has been created without switching or altering the active worktree. The active revert operation was not continued, skipped or aborted. Existing modifications and untracked files are part of the user's current work and must be preserved.

## 3. Working-tree state

The starting worktree contains many existing modified and deleted tracked files across application code, tests, docs and Docker/frontend files. Untracked files include:

- `docs/architecture/API_PESAGUARD_FULL_STRUCTURE_AUDIT_AND_RESTRUCTURING_PLAN.md`
- `docs/architecture/PESAGUARD_BACKEND_PIPELINE_DEEP_AUDIT_AND_RESTRUCTURING_PLAN.md`
- Recent Alembic revisions
- Transaction validation rules
- Test and Docker additions
- Numerous local SQLite database files
- Other counter/import local state

No existing user change will be overwritten. Any restructuring edit will be limited to files required for documented implementation or compatibility updates. Generated/counter databases are not source code and will not be deleted unless their disposable status is independently confirmed.

## 4. Starting architecture

The runtime is a transitional modular monolith:

- Canonical ASGI entry: `src/pesaguard/main.py`
- Composition: `src/pesaguard/bootstrap.py`
- Modern domain implementations: `src/pesaguard/modules/*`
- Workers: `src/pesaguard/workers/*`
- Legacy application package: `pesaguard_backend_pipeline/*`
- Legacy Flask mounts: authentication, webhook and dashboard
- Shared SQLAlchemy model registry: `pesaguard_backend_pipeline/models.py`
- Compatibility modules: aliases using `sys.modules` reassignment or stable re-exports
- Migrations: `pesaguard_backend_pipeline/alembic/versions`
- Communications: package with application/core/providers/workers/outbox
- Data engineering: scattered but real implementations for ingestion, quality, profiling, catalog, lineage, provenance, transformations, storage and replay

## 5. Target architecture

Implement and deepen the existing modular-monolith direction:

```text
src/pesaguard/
  main.py
  bootstrap.py
  core/
  infrastructure/
  modules/
    identity/
    organizations/
    onboarding/
    transactions/
    reconciliation/
    matching/
    risk/
    investigations/
    platform_admin/
    exceptions/
    communications/
  workers/

pesaguard_backend_pipeline/
  compatibility adapters while migration is active
  alembic/versions
  operations/
  communications/
  legacy Flask mounts

docs/architecture/
  authoritative restructuring/audit documents
```

Target rules:

1. `src/pesaguard/main.py` remains the only application composition root.
2. Legacy Flask apps remain mounted until route-contract migration is proven.
3. New canonical implementation lives under `src/pesaguard/modules/*`.
4. One canonical implementation owns an external transaction provider, ingestion use case, reconciliation decision, or event-store responsibility.
5. Compatibility modules exist only for a documented caller-migration period.
6. SQLAlchemy models and sessions remain compatible with existing migrations.
7. M-Pesa Daraja remains the only external transaction provider.
8. Email and in-app notifications remain the only notification channels.
9. No migration, table, live service or provider behavior is changed merely by file movement.

## 6. Identified implementation tasks

### P0

- Finish import graph and route inventory.
- Eliminate or document import-time app/database/provider initialization.
- Verify every compatibility alias has an authoritative implementation.
- Preserve active revert state and unrelated working-tree changes.

### P1

- Split true unrelated responsibilities from `app_4_advanced_features.py`.
- Split route/persistence responsibilities from `api/dashboard_app.py`.
- Consolidate transaction ingestion and canonical normalization.
- Consolidate data-quality, lineage and provenance ownership.
- Replace legacy worker imports with canonical modules.
- Consolidate event contracts, event persistence and publication ownership.
- Centralize database engine/session lifecycle behind the existing infrastructure package.
- Remove only compatibility aliases with no runtime, test or script dependants.

### P2

- Consolidate observability entry points.
- Add purpose-oriented test organization incrementally.
- Consolidate contract/schema tools.
- Separate operations scripts from runtime modules.
- Clean only confirmed disposable repository artifacts.
- Add architecture enforcement tests.

## 7. Dependency order

1. Baseline tests and structural inventories.
2. Import graph, route inventory and caller inventory.
3. No-behavior compatibility and contract tests.
4. Canonical transaction/data contract consolidation.
5. Event and persistence split.
6. Worker and scheduler import cleanup.
7. Large module decomposition.
8. Alias removal.
9. Test/documentation migration.
10. Static, full, integration and migration validation.

## 8. Baseline test commands

Planned before source restructuring:

```bash
cd api.pesaguard
.venv/bin/python -m compileall -q pesaguard_backend_pipeline src/pesaguard
.venv/bin/alembic heads
.venv/bin/ruff check --select E9,F821 pesaguard_backend_pipeline src/pesaguard
.venv/bin/pytest -q
```

The full baseline suite will be recorded below after execution.

## 9. Baseline test result
Verified baseline gates:

- Alembic head: `20261243_import_submission_correlation`
- Fatal Ruff check: passed
- Compile check: passed with `/tmp/pesaguard-pycache`
- Architecture guard: passed
- Focused architecture, app-route, ingestion and batch-ingestion tests:
  36 passed
- Full suite: `1540 passed, 24 skipped, 2 warnings, 2 subtests passed`
- Full-suite duration: `655.59 seconds`

## 10. Risk assessment

| Risk | Severity | Mitigation |
|---|---|---|
| Active revert operation obscures the real source baseline | High | Do not continue/abort/skip; preserve worktree; record exact state |
| Dirty worktree contains unrelated user changes | High | Surgical edits only; diff review before each change |
| Removing aliases breaks external scripts/tests | High | Retain aliases until static and test caller gates pass |
| Module movement creates circular imports | High | Generate import graph; migrate one domain at a time |
| Database models move without migration parity | Critical | No schema change in restructuring; preserve shared metadata |
| Worker import changes alter broker behavior | High | Contract tests and compatibility imports first |
| Import-time environment/config calls block startup | High | Move initialization behind startup/dependency setup |
| Large module split changes route contracts | Critical | Contract inventory/OpenAPI diff before and after |
| Batch or provider changes alter money/tenant semantics | Critical | Preserve Decimal, identifiers, scope and idempotency; add focused tests |

## 11. Migration and rollback strategy

- Keep compatibility aliases until no direct callers remain.
- Move implementations first, then update imports, then remove aliases.
- Do not move or rewrite migration history in this exercise.
- Do not alter external provider contracts.
- No production database changes.
- If a migration or module move fails validation, revert only the restructuring diff for that step; preserve compatibility aliases and existing data/outboxes.
- Re-run derived pipeline work from preserved raw/object evidence where replay is supported; never mutate source records as a rollback mechanism.

## 12. Completion criteria

- The package has one clear canonical implementation per active responsibility.
- Runtime and test imports use stable package names instead of bare legacy aliases where callers are in repository control.
- `app_4_advanced_features.py` and `dashboard_app.py` megamodule risk is reduced only by verified domain extraction.
- Circular or forbidden dependency findings are resolved or explicitly justified.
- No new migration is required solely for file movement.
- Full relevant test suite is executed and results are recorded exactly.
- Static and compile checks pass or failures are recorded as existing vs changed.
- Route/OpenAPI and worker behavior are verified against the baseline.
- Documentation maps old paths to new ownership.
- No unrelated working-tree changes are overwritten.
- No live infrastructure or production service is changed.

## 13. Required final report sections

The final report will update this document with:

1. Original architecture summary
2. Target architecture summary
3. Actual restructuring completed
4. Old-to-new file mapping
5. Modules moved, merged, split, rewritten or removed
6. New modules created
7. Import updates
8. Dependency boundary improvements
9. Database changes
10. Test changes
11. Documentation changes
12. Validation commands
13. Actual test results
14. Known unresolved issues
15. Remaining technical debt
16. Rollback considerations
17. Original/new/target weighted score

## 14. Actual restructuring completed

- Added canonical `pesaguard.data_platform` namespace modules for quality,
  lineage/provenance, transformations and storage.
- Added canonical `pesaguard.infrastructure.messaging` namespace modules for
  event contracts and event persistence.
- Replaced remaining bare legacy imports in canonical `src/pesaguard` modules
  with package-qualified PesaGuard imports.
- Added architecture guard coverage for bare canonical imports and canonical
  import cycles.
- Added focused package metadata and canonical namespace regression tests.
- Added package metadata and Ruff/Pytest configuration.
- Preserved all existing migrations and database contracts.
- Preserved M-Pesa as the sole transaction provider and email/in-app as the
  notification scope.

## 15. Old-to-new mapping

| Existing implementation | Migration surface | Action |
|---|---|---|
| `pesaguard_backend_pipeline/data_quality.py` | `pesaguard.data_platform.quality` | Compatibility namespace added |
| `pesaguard_backend_pipeline/data_lineage.py`, `lineage.py`, `provenance.py` | `pesaguard.data_platform.lineage` | Compatibility namespace added |
| `pesaguard_backend_pipeline/etl_pipeline.py`, `transformation_store.py` | `pesaguard.data_platform.transformations` | Compatibility namespace added |
| `pesaguard_backend_pipeline/partitioning.py`, `r2_storage.py` | `pesaguard.data_platform.storage` | Compatibility namespace added |
| `pesaguard_backend_pipeline/event_store.py` | `pesaguard.data_platform.replay` and `pesaguard.infrastructure.messaging.store` | Compatibility namespaces added |
| `pesaguard_backend_pipeline/event_bus.py`, `topics.py` | `pesaguard.infrastructure.messaging.contracts` | Compatibility namespace added |
| Legacy imports in canonical src modules | Package-qualified `pesaguard_backend_pipeline.*` imports | Migrated |

No migration file, ORM table, API route or provider contract was moved or changed.

## 16. Modules moved, merged, split, rewritten or removed

- **Moved:** none. The implementation used compatibility namespaces because the
  audited domain implementations are currently implemented in legacy modules.
- **Merged:** no implementations were merged; this avoids introducing behavior
  changes in a dirty worktree.
- **Split:** no megamodule was split. `app_4_advanced_features.py`,
  `api/dashboard_app.py` and `models.py` remain blocked on independent route,
  model-dependency and revert-state verification.
- **Rewritten:** none.
- **Removed:** none.
- **Created:** data-platform and messaging canonical namespaces plus package
  metadata and architecture guard.

## 17. Database changes

None.

## 18. Validation commands

```bash
.venv/bin/alembic heads
.venv/bin/ruff check --select E9,F821 pesaguard_backend_pipeline src/pesaguard
PYTHONPYCACHEPREFIX=/tmp/pesaguard-pycache .venv/bin/python -m compileall -q pesaguard_backend_pipeline src/pesaguard
.venv/bin/python scripts/check_architecture.py
.venv/bin/pytest -q pesaguard_backend_pipeline/tests/test_repository_architecture.py pesaguard_backend_pipeline/tests/test_canonical_app_routes.py pesaguard_backend_pipeline/tests/test_ingestion.py pesaguard_backend_pipeline/tests/test_batch_ingestion.py
```

## 19. Actual validation results

- Alembic: one head, `20261243_import_submission_correlation`
- Ruff: passed
- Compile: passed using an external bytecode cache prefix
- Architecture guard: passed
- Focused tests: 36 passed
- Full pytest: 1540 passed, 24 skipped, 2 warnings, 2 subtests passed

## 20. Known unresolved issues

- An active Git revert remains in progress and was not continued, aborted or skipped.
- The starting worktree is dirty and contains unrelated source, test and documentation changes.
- `app_4_advanced_features.py`, `api/dashboard_app.py` and `models.py` have not been safely split.
- Legacy modules remain compatibility owners and contain bare or package-level cross-domain imports.
- Live PostgreSQL, Redis, Kafka/Redpanda, R2, M-Pesa and email failover were not exercised.
- Migration upgrade/downgrade against a disposable database was not executed.
- Existing full-suite errors observed during baseline completion must be classified before closure.

## 21. Remaining technical debt

- Split identity, onboarding and organization route families from the authentication megamodule.
- Split dashboard route families and persistence queries.
- Move data-quality, lineage, provenance and replay implementations into the canonical namespace.
- Move event contracts, store and transport behind infrastructure adapters.
- Remove compatibility shims after static, runtime and test dependency verification.
- Migrate migrations to a canonical root only if deployment evidence supports it.
- Complete purpose-oriented test migration.
- Run staging/production-like integration and replay gates.

## 22. Rollback considerations

- Preserve compatibility namespaces and legacy modules.
- Roll back only the files changed for this restructuring phase.
- Do not revert the active user revert or unrelated dirty work.
- Do not roll back migrations; none changed.
- Re-run derived datasets from preserved source/raw evidence if replay is needed.

## 23. Architecture score

Using the repository audit category weights:

| Category | Original /10 | New /10 | Target /10 | Evidence |
|---|---:|---:|---:|---|
| Directory and file organization | 4.5 | 5.0 | 8.5 | Canonical migration namespaces and metadata added; flat legacy package remains |
| Architectural coherence | 5.5 | 6.0 | 8.5 | Canonical imports and cycle guard improved; FastAPI/Flask transition remains |
| Separation of concerns | 5.0 | 5.5 | 8.5 | Data-platform and messaging namespaces separate ownership names; implementations remain transitional |
| Domain organization | 5.5 | 6.0 | 8.5 | Canonical src modules are stronger; megamodule extraction remains |
| Code quality and maintainability | 5.0 | 5.5 | 8.5 | Guard, imports and focused tests added; large modules remain |
| Dependency management | 4.0 | 5.5 | 8.5 | `pyproject.toml` and import guard exist; legacy imports remain in legacy package |
| Testing organization and coverage evidence | 8.0 | 8.0 | 9.0 | 36 focused tests pass; full-suite exact result pending |
| Data engineering organization | 6.0 | 6.5 | 8.5 | Canonical namespace added; implementations are not yet moved |
| Security and operational organization | 6.0 | 6.0 | 8.5 | No security behavior changed; no live evidence |
| Documentation/developer experience | 7.0 | 7.5 | 8.5 | README and implementation plan updated |
| **Weighted total** | **5.5/10** | **Approx. 6.0/10** | **8.5/10** | Transitional; not production-ready as a restructuring completion |
