# PesaGuard API Repository Full Structure Audit and Restructuring Plan

**Audit date:** 2026-12-02
**Repository:** `Victor-Kipruto-Rop/api.pesaguard`
**Repository URL:** https://github.com/Victor-Kipruto-Rop/api.pesaguard
**Branch at audit:** `architecture/modular-monolith`
**Audited HEAD:** `914fdd4a9aa8b3200dfab4dd42938614ce32cf2d`
**Commit date:** 2026-12-01
**Commit subject:** `docs(architecture): publish stabilized deployment verification`
**Remote `main` resolved during audit:** `e0589d169c5c37696f17832ba10f3dde4e0c23ae`

> **Evidence convention**
>
> - **Verified** means confirmed by source, configuration, command or test output.
> - **Likely** means strongly supported by evidence but not fully operationally verified.
> - **Unverified** means repository evidence is insufficient.
> - **Not applicable** means the concern does not apply to this repository.

## Implementation update

This audit is also the implementation baseline for the restructuring work authorized after the audit. Implementation is proceeding incrementally and is not represented as a completed architecture.

Implemented foundation changes through 2026-12-02:

- repository ignore rules were extended for local SQLite databases, bytecode caches and tooling caches;
- a minimal `pyproject.toml` was added for package discovery and Ruff/Pytest configuration;
- proxy configuration was moved to `src/pesaguard/core/config/proxy_config.py`, with the legacy module retained as a compatibility import;
- canonical `src/pesaguard` modules were changed from bare legacy imports to package-qualified imports;
- `pesaguard_backend_pipeline.__init__` now aliases the normalization and workflow model modules to prevent duplicate SQLAlchemy module loading;
- an architecture guard and focused architecture tests were added.

## 1. Executive Summary

### Overall verdict

The repository is **functional but structurally transitional**. It should be scored as **5.5/10**: a professional API result is not achieved yet, but the repository contains substantial useful architecture and a credible modernization foundation.

The strongest qualities are:

- 1,540 tests pass locally, with 24 skipped.
- A canonical FastAPI composition root exists at `src/pesaguard/main.py`.
- There is a modern modular package under `src/pesaguard` for domains such as transactions, reconciliation, risk and organizations.
- A 132-revision Alembic migration history exists and resolves to a single current head.
- There are extensive security, reconciliation, data-quality, migration, observability and recovery tests.
- Flask is mounted behind FastAPI, giving a viable incremental migration seam.
- PostgreSQL, Redis, RQ, Redpanda/Kafka, R2, OTel, Prometheus and Sentry are represented by source/configuration.
- Documentation is extensive and includes architecture, domain, operation, audit and runbook material.

The most serious weaknesses are:

- Two application generations coexist: FastAPI under `src/pesaguard` and a large Flask generation under `pesaguard_backend_pipeline`.
- `pesaguard_backend_pipeline/app_4_advanced_features.py` is approximately 699 KB and 15,413 lines.
- The legacy package root contains 146 top-level Python modules, mixing routes, domain services, infrastructure, models and utilities.
- `pesaguard_backend_pipeline/api/dashboard_app.py` is a 6,000+ line Flask module containing many unrelated route families.
- Compatibility modules and bare imports obscure canonical ownership.
- Models, route logic, sessions and application initialization are mixed across legacy modules.
- The worktree contains many untracked local SQLite databases, cache directories and virtual environments.
- There is no conventional `pyproject.toml`; dependency/build/test configuration is spread across requirements and root configuration files.
- Documentation is duplicated and historical, with several restructuring/audit reports claiming status that may not match the current implementation.

A complete rewrite is **not justified**. The verified test suite and usable domain modules make controlled incremental migration the correct strategy.

## 2. Audit Scope and Methodology

The audit inspected:

- Git state, commit metadata and tracked file inventory.
- Repository root files and hidden configuration.
- `src/pesaguard`, `pesaguard_backend_pipeline`, `tests`, `docs`, `infra`, `monitoring`, `performance`, `.github/workflows` and scripts.
- Application entry points and WSGI/ASGI composition.
- SQLAlchemy models and Alembic migrations.
- Legacy compatibility modules.
- Test configuration and complete test execution.
- Dependency manifests and Docker/Render deployment configuration.
- Ruff, compile and migration-head checks.

Not verified as part of this audit:

- Live PostgreSQL, Redis, Kafka/Redpanda or R2 operation.
- Staging or production deployment.
- Restore/recovery success in a real environment.
- Live provider/Daraja callbacks.
- Live alert delivery.
- Production resource and one-million-record benchmarks.

## 3. Repository Baseline

| Item | Verified baseline |
|---|---|
| Repository | `api.pesaguard` |
| URL | https://github.com/Victor-Kipruto-Rop/api.pesaguard |
| Audited branch | `architecture/modular-monolith` |
| Audited HEAD | `914fdd4a9aa8b3200dfab4dd42938614ce32cf2d` |
| HEAD date | 2026-12-01 |
| HEAD subject | `docs(architecture): publish stabilized deployment verification` |
| Remote `main` at audit | `e0589d169c5c37696f17832ba10f3dde4e0c23ae` |
| Working tree | Dirty; modified and deleted tracked files, plus many untracked files |
| Tracked files | 1,084 |
| Total files found | 27,541 |
| Total directories found | 4,805 |
| Worktree size | 683 MB |
| Git object size | 13.73 MiB loose + 39.16 MiB pack |
| Main language | Python |
| Secondary languages | JavaScript/TypeScript in supporting/frontend-adjacent code, YAML, SQL and Markdown |
| ASGI framework | FastAPI |
| WSGI framework | Flask |
| ORM | SQLAlchemy 2.0 |
| Migration tool | Alembic |
| Database | PostgreSQL; SQLite used in tests/local modules |
| Cache | Redis |
| Queue | RQ |
| Messaging | Kafka-compatible / Redpanda |
| Storage | Cloudflare R2 via boto3-compatible S3 API |
| Runtime | Python 3.12 pinned for CI |
| Test framework | Pytest |
| CI/CD | GitHub Actions, GitLab CI, Docker and Render |

## 4. Current Repository Structure

### High-level current layout

```text
api.pesaguard/
├── src/pesaguard/
├── pesaguard_backend_pipeline/
├── tests/
├── docs/
├── infra/
├── monitoring/
├── performance/
├── scripts/
├── alerting/
├── .github/
├── alembic.ini
├── pytest.ini
├── render.yaml
├── conftest.py
├── environment manifests
└── hundreds of generated/local SQLite and cache artifacts
```

### Repository status

The working tree is not clean. Many source files are modified and a large set of `counter_*.db` files is untracked. This is a repository-hygiene P0/P1 concern because local state can influence scripts and make clean-reproduction evidence ambiguous.

## 5. Repository Inventory

| Area | Verified inventory |
|---|---|
| Core application | `src/pesaguard/main.py`, `src/pesaguard/bootstrap.py` |
| Modern domains | `src/pesaguard/modules/{identity,organizations,onboarding,transactions,reconciliation,risk,investigations,matching,platform_admin}` |
| Legacy application | 146 Python modules in `pesaguard_backend_pipeline` root |
| Legacy Flask entry points | `app.py`, `app_1.py`, `app_3_features.py`, `app_4_advanced_features.py`, `api/dashboard_app.py` |
| Database | `models.py`, migration versions, database engine/session modules |
| Workers | `src/pesaguard/workers`, legacy realtime/reconciliation/scheduled modules |
| Messaging | `event_bus.py`, `event_store.py`, `producer.py`, `event_consumer.py`, `topics.py` |
| Data quality | `data_quality.py`, `dq_rules.py`, `data_profiling.py`, `provenance.py` |
| Data/catalog/lineage | `data_catalog.py`, `data_lineage.py`, `lineage.py`, `transformation_store.py` |
| Data engineering | `core_data_engineering.py`, `batch_ingestion.py`, `etl_pipeline.py`, `partitioning.py`, `r2_storage.py` |
| Integrations | M-Pesa, R2, Redis, Kafka, email, FCM and provider adapters |
| Tests | 180 test modules across pipeline tests and `tests/` |
| Documentation | 328 Markdown/documentation files |
| Migrations | 132 Alembic revisions |
| Workflows | 14 GitHub workflow files |
| Infra | Docker Compose variants, Redpanda, Nginx, systemd, Render |
| Performance | reconciliation/fraud/Redis benchmarks and k6 configuration |

## 6. Directory-by-Directory Assessment

| Directory | Actual responsibility | Current condition | Problems | Recommendation |
|---|---|---|---|---|
| `src/pesaguard` | Canonical domain-oriented FastAPI composition and business modules | Good foundation | Incomplete migration; infrastructure and legacy imports remain | KEEP and complete as canonical package |
| `src/pesaguard/modules` | Domain application modules | Improving | Several modules are shallow or incomplete relative to legacy behavior | KEEP; deepen real domain use cases |
| `pesaguard_backend_pipeline` | Legacy monolith, data engineering and shared services | Overloaded | 146 flat modules, megamodules and mixed responsibilities | SPLIT, preserve, then retire compatibility modules |
| `pesaguard_backend_pipeline/alembic/versions` | Database migrations | Large but functional | 132 revisions require head/merge governance | KEEP history; add future migration conventions |
| `pesaguard_backend_pipeline/tests` | Main test suite | Strong | Broad test ownership under one package | KEEP temporarily; reorganize tests by purpose |
| `tests` | Additional provider tests | Small | Split from main test package | MERGE into purpose-oriented tests |
| `docs` | Architecture, domain and operational documentation | Extensive | Fragmented/historical/duplicate | Consolidate around authoritative indexes |
| `docs/adr` and `docs/decisions` | Architecture decisions | Mixed locations | Multiple naming conventions | MERGE into one ADR location |
| `infra` | Docker, Render-adjacent and service environment support | Strong | Duplicated Docker material in pipeline | Consolidate infrastructure roots |
| `pesaguard_backend_pipeline/infra` | Alternative infrastructure files | Duplicated | Risks two sources of truth | RELOCATE or remove after inventory |
| `monitoring` | Monitoring configuration | Clear | Separate from pipeline monitoring duplicates | MERGE after configuration ownership check |
| `performance` | Benchmarks and reports | Useful | Local reports excluded but benchmark evidence varies | KEEP; classify synthetic benchmark data clearly |
| `scripts` | Operational utilities | Clear | Mixed commands and package fallback behavior | Organize under scripts by purpose |
| `.github/workflows` | CI/deployment automation | Strong breadth | Many overlapping workflows | Consolidate without removing required gates |
| `alerting` | Alert configuration/templates | Clear | Ownership overlap with monitoring | Integrate with operations namespace |
| `counter_*.db` root files | Local/temporary SQLite artifacts | Poor | Untracked, potentially stale, 683 MB worktree | REMOVE from worktree after confirmed disposable |

## 7. File Organization Assessment

### Verified megamodule findings

| Finding | Evidence | Assessment |
|---|---|---|
| `app_4_advanced_features.py` | 15,413 lines / 699 KB | P1/P0 maintainability: authentication-adjacent, route, database and application setup concerns are concentrated together |
| `app_3_features.py` | 912 lines | Likely legacy feature layer; actual route ownership must be inventoried before removal |
| `app_1.py` | 10 KB | READ-only dashboard candidate; determine whether any route remains canonical |
| `api/dashboard_app.py` | 6,000+ route-bearing lines | SPLIT into presentation modules for dashboard, imports, reconciliation, providers and operations |
| `models.py` | 3,844 lines | Monolithic persistence model, but this is not automatically wrong; split only where domain ownership and migrations support it |
| `workflow_api.py` | 2,127 lines | Workflow API is cohesive but large; application services and route schemas should be separated |
| `public_contact_admin.py` | 1,891 lines | Request-management domain may belong in one module, but route/business/persistence layers should be distinct |

The large modules are not defective solely because they are large. The verified defect is that unrelated responsibilities are combined and route/modules import implementation globals directly.

### Compatibility and alias files

Verified compatibility examples include:

- `pesaguard_backend_pipeline/app_2.py`: replaces itself with `api/dashboard_app`.
- `pesaguard_backend_pipeline/workflow_scheduler.py`: aliases the canonical scheduled worker.
- `pesaguard_backend_pipeline/reconciliation_engine.py`: aliases the modern reconciliation engine.
- `src/pesaguard/modules/reconciliation/application/engine.py`: aliases legacy modules and helpers.

These shims can be useful during migration, but they are not stable target architecture.

## 8. Dependency and Import Analysis

### Verified mixed-import pattern

The audit found 502 lines or occurrences using mixed top-level/legacy import patterns across application and test code. Examples include:

- `from app_2 import SessionLocal`
- `from app_4_advanced_features import SessionLocal`
- `from models import ...`
- `from environment import ...`
- `from pesaguard_backend_pipeline import ...`

### Verified architectural effects

- Bare module imports depend on `pytest.ini` and runtime `PYTHONPATH` configuration.
- `src/pesaguard/main.py` imports legacy Flask applications before creating the ASGI composition.
- Legacy modules create database engines and Flask apps at import time.
- Several modules use `sys.modules` reassignment to act as compatibility aliases.
- The canonical ASGI app mounts legacy WSGI applications rather than migrating all routes.
- Test imports sometimes exercise compatibility names instead of canonical interfaces.

### Circular imports

No full circular-import report was produced by an import-linter in this audit. The repository should be checked with an import-linter or dependency graph tool before moves. Current evidence is that circular-import risk is substantial because modules import both top-level and package-qualified names.

## 9. Architecture Assessment

### Actual architecture

The repository is a **transitional modular monolith**:

```mermaid
flowchart LR
  FastAPI["src/pesaguard FastAPI composition"] --> Auth["Legacy Flask auth app"]
  FastAPI --> Webhook["Legacy Flask webhook app"]
  FastAPI --> Dashboard["Legacy Flask dashboard app"]
  FastAPI --> Admin["FastAPI platform-admin router"]
  Auth --> SQLAlchemy["Shared SQLAlchemy models"]
  Webhook --> SQLAlchemy
  Dashboard --> SQLAlchemy
  SQLAlchemy --> PostgreSQL[(PostgreSQL)]
  Workers[RQ workers] --> Redis[(Redis)]
  Workers --> PostgreSQL
  Events[Kafka/Redpanda] --> Workers
  Workers --> R2[(Cloudflare R2)]
  App --> OTel[Observability]
```

The architecture is not a clean modular monolith and is not yet a fully coherent layered architecture.

### Layer separation

| Layer | Status |
|---|---|
| API presentation | Partially separated |
| Validation/serialization | Mixed: Pydantic/FastAPI and Flask routes co-exist |
| Authentication/authorization | Partially centralized but legacy modules remain |
| Application use cases | Partially under `src/pesaguard/modules/application` |
| Domain rules | Mixed with route/workers and legacy modules |
| Persistence | Centralized mostly in SQLAlchemy, but sessions are imported globally |
| Integrations | Some clear modules; others import provider code directly |
| Messaging | Clear event modules exist, but legacy fallback imports remain |
| Background jobs | Splittable by worker/workflow/event responsibility |
| Configuration | Environment helpers exist, but import-time access remains |

## 10. Domain Boundary Assessment

| Domain | Current location | State | Main issue | Recommendation |
|---|---|---|---|---|
| Identity/auth | `src/pesaguard/modules/identity`, legacy Flask apps | Mixed | Authentication behavior also exists in `app_4` | Consolidate canonical identity module |
| Organizations/tenants | `src/pesaguard/modules/organizations`, legacy tenant modules | Mixed | Tenant context exists in many layers | Centralize trusted tenant context |
| M-Pesa/Daraja | `src/pesaguard/integrations/mpesa`, legacy integration modules | Mixed | Adapter code duplicated across Flask/worker entry points | Reuse one Daraja adapter |
| Transactions | `src/pesaguard/modules/transactions`, legacy event store | Mixed | Canonicalization exists twice conceptually | Define one transaction use-case module |
| Reconciliation | `src/pesaguard/modules/reconciliation`, legacy engine modules | Split | Compatibility aliases and result persistence coexist | Reconcile legacy/modern engine |
| Discrepancies | Legacy models/routes/workflows | Partial | Lifecycle is not formalized as a dedicated case domain | Create/canonicalize exceptions domain |
| Investigations/evidence | Route names and workflow foundations | Unverified/partial | Dedicated domain not verified | Create only after persisted requirements exist |
| Reversals | Legacy lifecycle modules | Implemented foundation | Pure adapter and persisted adapter are separate but testable | Keep adapter, create persistence domain |
| Risk/anomaly | `risk`, fraud and algorithm modules | Mixed | Advisory algorithms are not always connected to alert lifecycle | Create risk application service |
| Notifications | Communications package | Clearest major domain | Broad provider/template/outbox implementation | Retain and make package import canonical |
| Reporting | Legacy report/export/workflow modules | Partial | Reporting logic spans routes, worker and models | Create reporting application service |
| Workflow | `workflow_*` modules | Clear | Generic workflow payload allows domain overload | Introduce typed domains but avoid duplicate engine |
| Audit | action/event/audit modules | Mixed | Append-only evidence exists but centralization is incomplete | Create one audit application interface |
| Platform admin | `src/pesaguard/modules/platform_admin` | Improving | Legacy admin routes also exist | Complete one admin router |

## 11. API Layer Assessment

### Verified

- FastAPI has a composition root and direct routers.
- Flask application mounting preserves many route families.
- OpenAPI is generated and tested.
- Security headers and health endpoints are in the FastAPI composition.
- The dashboard module contains a route catalog for reconciliation, risk, reports, lineage and operations.

### Problems

- Route responsibility is split across FastAPI and Flask mounts.
- Flask dashboard routes contain substantial query and business logic.
- Mounted legacy routes are not in the generated FastAPI OpenAPI schema.
- Authentication/authorization differs across mounts.
- Route naming and versioning are inconsistent.
- Tests exercise legacy app objects directly.

### Target API rule

Thin routers should call application services. Routers must not create database engines, perform complex reconciliation or mutate cross-domain state directly.

## 12. Database and Persistence Assessment

### Verified

- SQLAlchemy 2.0 is used.
- Alembic is configured.
- One Alembic head is present: `20261243_import_submission_correlation`.
- Tenant constraints and idempotency constraints exist in migrations.
- PostgreSQL pool settings and SQLAlchemy instrumentation exist.
- Append-only audit/discrepancy event patterns exist.
- There are transaction, reconciliation, outbox, provenance and import models.

### Problems

- `models.py` contains 121 SQLAlchemy classes and extensive unrelated domains.
- Legacy and modern database modules initialize engines independently.
- Session factory and engine state are exposed as module globals.
- Migration files use feature-era names rather than a stable release baseline.
- There is no clearly maintained repository pattern; direct session queries are used in many modules.
- A 132-revision migration chain requires long-term merge/head governance.

### Recommendation

Do not add unnecessary repository abstractions for every model. First centralize engine/session setup and migrate domain-critical SQL into application services. Split `models.py` only after imports and migration ownership are safe.

## 13. Integration and Infrastructure Assessment

### M-Pesa

M-Pesa remains the sole external financial transaction provider in scope. Integration code is distributed through `integrations/mpesa`, legacy services and route modules. The target is one Daraja adapter behind a transaction-ingestion interface.

### Redis/RQ

Redis and RQ are used for caching and workers. Queue definitions and worker entry points are split across legacy and modern directories. The target keeps RQ and consolidates worker registration and queue ownership.

### Kafka/Redpanda

Event contracts and Kafka consumers/producers exist. External broker integration remains operationally unverified. Replay scripts and event outboxes need a durable run/checkpoint layer.

### R2

R2 has a streaming boto3-compatible adapter and test evidence. Live IAM/bucket/lifecycle and cross-worker access remain unverified.

### Observability

OTel, Prometheus, Grafana, Sentry and health modules exist. Live dashboards and alert thresholds are unverified.

### External authentication

OIDC/provider code exists. Configuration and secrets remain import/environment concerns and must be centralized through validated startup configuration.

## 14. Data Engineering Structure Assessment

| Capability | Current location | Assessment |
|---|---|---|
| Canonical processing | `core_data_engineering.py`, transaction modules | Foundations exist but implementations are split |
| Batch ingestion | `batch_ingestion.py`, transaction application service | Stream support exists; HTTP/batch entry points must be reconciled |
| Event processing | `event_bus.py`, `event_store.py`, producer/consumer | Clear foundations but external replay state incomplete |
| Quality | `data_quality.py`, `dq_rules.py`, migrations | Measured/unmeasured semantics exist |
| Catalog | `data_catalog.py`, JSON catalog | Useful source but no universal refresh mechanism |
| Lineage/provenance | `data_lineage.py`, `lineage.py`, provenance | Multiple representations require consolidation |
| Replay/backfill | operations script, event controller | Bounded foundations; durable resume manifest incomplete |
| R2 | `src/pesaguard/infrastructure/storage/r2.py` with legacy `r2_storage` adapter | Canonical adapter and focused fake-provider tests exist; durable shared-volume, live IAM/bucket, and cross-worker evidence remain unverified |
| ETL/ELT | `etl_pipeline.py` | Raw transform classes exist but Bronze/Silver/Gold publication is incomplete |
| Analytics | aggregation/service/report modules | Operational summaries exist, governed analytical warehouse is not verified |

No Spark or Flink should be introduced as part of restructuring. The VPS and existing workload should first justify any distributed analytical system.

## 15. Testing Structure Assessment

The complete suite was executed successfully:

- **1,540 passed**
- **24 skipped**
- **2 subtests passed**
- **2 warnings**
- Duration: **482.90 seconds**

Commands executed:

```bash
/tmp/pesaguard-docs-venv312/bin/pytest -q
```

Warnings:

- FastAPI TestClient deprecation for `httpx2`.
- SQLAlchemy 3.12 datetime adapter deprecation.

The test suite is broad and includes unit, API, database, migration, reconciliation, security, DQ, worker, performance and restore-adjacent tests.

### Problems

- Tests are split between `pesaguard_backend_pipeline/tests` and `tests`.
- Many tests import legacy names directly.
- Shared global app/database state is likely fragile.
- Test discovery is controlled by `pytest.ini`, which adds root and package paths.
- External/live integration tests are present but skipped or environment-dependent.
- The suite passing does not prove production infrastructure or 1M performance.

## 16. Security and Operational Structure Assessment

### Verified positive structures

- Tenant constraints and idempotency migrations.
- RBAC/authorization modules.
- Append-only audit and discrepancy event patterns.
- Webhook verification and signing-secret migrations.
- R2 streaming and production-local-storage guard.
- Health/liveness/readiness endpoints.
- OpenAPI, metrics and OTel integration.
- Secret environment templates without production values.

### Structural risks

- Security behavior is distributed across route decorators and legacy app modules.
- Authorization can differ between FastAPI and mounted Flask applications.
- Import-time app and database setup makes security/test initialization hard to reason about.
- Sensitive evidence and tenant object access require a centralized policy interface.
- Secret and environment validation should occur at one startup boundary.

No secret value is included in this audit.

## 17. Code Quality and Maintainability

### Strengths

- Ruff passes for fatal lint and undefined-name checks.
- Modules such as `core_data_engineering.py`, `data_quality.py` and `reversal_lifecycle_integration.py` have clear contracts and focused tests.
- Domain-oriented modules under `src/pesaguard` demonstrate a useful pattern.
- Data and financial helpers avoid floating-point money where implemented.

### Weaknesses

- `app_4_advanced_features.py` is a high-coupling, high-blast-radius module.
- The legacy root package is too flat.
- Two route frameworks coexist.
- Bare imports and top-level module fallback paths reduce import clarity.
- Database engines and session factories are initialized/imported in many places.
- Generic utility and compatibility modules complicate ownership.
- Documentation has several competing “current architecture” and restructuring reports.

## 18. Repository Scoring and Ratings

### Weighted score

| Category | Weight | Score /10 | Weighted score |
|---|---:|---:|---:|
| Directory and file organization | 15% | 4.5 | 0.675 |
| Architectural coherence | 15% | 5.5 | 0.825 |
| Separation of concerns | 10% | 5.0 | 0.500 |
| Domain organization | 10% | 5.5 | 0.550 |
| Code quality and maintainability | 10% | 5.0 | 0.500 |
| Dependency management | 10% | 4.0 | 0.400 |
| Testing organization and coverage evidence | 10% | 8.0 | 0.800 |
| Data engineering organization | 10% | 6.0 | 0.600 |
| Security and operational organization | 5% | 6.0 | 0.300 |
| Documentation/developer experience | 5% | 7.0 | 0.350 |
| **Total** | **100%** | | **5.5/10** |

### Category ratings

#### Directory and file organization: 4.5/10

- Strength: clear `src`, legacy pipeline and infrastructure directories exist.
- Weakness: flat package root, megamodules, generated artifacts and duplicate infrastructure.
- 10/10 requires: one canonical package root, shallow domain directories, no generated artifacts and a migration map.

#### Architectural coherence: 5.5/10

- Strength: canonical ASGI composition and strangler seams exist.
- Weakness: FastAPI/Flask generations and compatibility aliases are still competing.
- 10/10 requires: one application composition and route ownership model.

#### Separation of concerns: 5/10

- Strength: some modules isolate data quality, lineage and reversal behavior.
- Weakness: route/database/application concerns are combined in legacy modules.
- 10/10 requires: thin presentation, application use cases and infrastructure adapters.

#### Domain organization: 5.5/10

- Strength: `src/pesaguard/modules` is credible.
- Weakness: legacy domains remain scattered.
- 10/10 requires: every active domain owns its interface and implementation.

#### Code quality and maintainability: 5/10

- Strength: tests and focused primitives are high quality.
- Weakness: megamodules and import fallbacks.
- 10/10 requires: bounded module sizes and stable ownership.

#### Dependency management: 4/10

- Strength: runtime dependencies are single-sourced in `requirements.txt`.
- Weakness: no `pyproject.toml`, duplicate package paths and legacy import fallbacks.
- 10/10 requires: package metadata, lock/build policy and stable imports.

#### Testing organization and coverage evidence: 8/10

- Strength: 1,540 passing tests and broad domain coverage.
- Weakness: split ownership and 24 skipped/live tests.
- 10/10 requires: purpose-oriented test directories and no fragile global setup.

#### Data engineering organization: 6/10

- Strength: ingestion, quality, replay and catalog foundations.
- Weakness: lakehouse publication and run lineage are incomplete.
- 10/10 requires: durable Bronze/Silver/Gold and a governed run manifest model.

#### Security and operational organization: 6/10

- Strength: explicit security/tenant/health controls.
- Weakness: security is spread across legacy mounts.
- 10/10 requires: centralized startup, authorization and evidence policies.

#### Documentation/developer experience: 7/10

- Strength: extensive and generally detailed documentation.
- Weakness: historical conflict and duplicate architecture reports.
- 10/10 requires: one authoritative index and dated evidence status.

**Overall current rating: 5.5/10 — Functional but requires substantial improvement.**

## 19. Detailed Issue Register

| ID | Severity | Category | Affected files | Finding | Evidence | Recommendation | Dependencies |
|---|---|---|---|---|---|---|---|
| PGT-001 | P0 | Repository hygiene | root `counter_*.db`, `.env`, caches, virtualenvs | Local databases and generated state pollute the worktree | 683 MB worktree; many untracked DB/cache files | Remove only disposable local artifacts and strengthen ignore rules | File ownership confirmation |
| PGT-002 | P0 | Application entry point | `src/pesaguard/main.py`, `bootstrap.py`, legacy Flask apps | WSGI and ASGI generations are mounted together | Source composition imports Flask apps | Inventory every route and migrate with compatibility checks | Route inventory |
| PGT-003 | P1 | Megamodule | `pesaguard_backend_pipeline/app_4_advanced_features.py` | 15,413-line module combines unrelated concerns | Line/count inspection | Split by domain while preserving route contract tests | Route inventory and domain boundaries |
| PGT-004 | P1 | Flat package | `pesaguard_backend_pipeline/*.py` | 146 modules share an unowned package root | Root module inventory | Move modules into domain/infrastructure packages | Compatibility import update |
| PGT-005 | P1 | Route concentration | `pesaguard_backend_pipeline/api/dashboard_app.py` | 6,000+ line Flask route module | Source inspection | Split presentation routers and application services | API contract inventory |
| PGT-006 | P1 | Compatibility | `app_2.py`, `workflow_scheduler.py`, `reconciliation_engine.py` | Compatibility aliases obscure canonical implementation | `sys.modules` reassignment | Retain temporary shims, document removal gates | Dependants and tests |
| PGT-007 | P1 | Imports | all legacy/top-level modules | Bare and package imports are mixed | 502 mixed-import occurrences | Package imports only | Test discovery and scripts |
| PGT-008 | P1 | Persistence | `pesaguard_backend_pipeline/models.py` | One 121-class file owns too many domains | Class inventory | Split domain models incrementally; keep one migration ownership | Migration and FK analysis |
| PGT-009 | P1 | Migrations | `pesaguard_backend_pipeline/alembic/versions` | 132 dated revisions increase merge/baseline complexity | Alembic inventory, one head | Preserve history; enforce future naming/head checks | Supported deployment versions |
| PGT-010 | P1 | Test structure | `pesaguard_backend_pipeline/tests`, `tests` | Tests are split and some import legacy app globals | Test inventory and imports | Add purpose-oriented test structure | pytest discovery |
| PGT-011 | P2 | Tooling | repository root | No `pyproject.toml` | Dependency/config inspection | Add a minimal package metadata/tooling file | Requirements migration |
| PGT-012 | P2 | Infrastructure duplication | `infra/` and `pesaguard_backend_pipeline/infra/` | Two infrastructure locations | Directory inspection | Consolidate or declare separate ownership | Deployment references |
| PGT-013 | P2 | Documentation | 328 docs and historical restructuring reports | Competing architecture/status claims | File inventory | One authoritative doc index and dated evidence status | Documentation owner |
| PGT-014 | P1 | Import-time state | legacy app/model modules | Engines/apps are initialized during import | Source inspection | Centralize startup/config/session factories | FastAPI/Flask composition |
| PGT-015 | P1 | Data engineering split | pipeline data modules plus `src/pesaguard` | Canonical and legacy data implementations coexist | Module inventory | Create one canonical data-platform namespace | Migration compatibility |
| PGT-016 | P2 | Workflow/notifications | workflow and communications modules | Generic workflow payload overlaps domain concerns | Source inspection | Keep generic execution; type domain payloads | API contract migration |
| PGT-017 | P1 | Security reviewability | Flask/FastAPI mounts | Authorization behavior may differ across mounted apps | Composition/source inspection | Centralize policy dependencies and tenant context | All route inventory |
| PGT-018 | P3 | Naming | app_1/app_2/app_3/app_4; `src` legacy aliases | Names describe history rather than responsibility | File inspection | Retain only temporary compatibility names | Rename/deprecation plan |
| PGT-019 | P2 | Test warnings | FastAPI TestClient and SQLAlchemy datetime | Deprecated or deprecation-level behavior remains | Pytest warnings | Track and remediate in future test/tooling updates | Dependency upgrades |
| PGT-020 | P1 | Observability | monitoring and pipeline observability | Live production/alert evidence is not present | Source/CI evidence only | Add staging alert/dashboard acceptance tests | Staging access |

## 20. Recommended Target Architecture

Use a **modular monolith** with explicit domain packages and infrastructure adapters. Do not introduce microservices.

### Target principles

1. One ASGI composition root.
2. One import namespace: `pesaguard`.
3. One database/session ownership module.
4. One trusted tenant-context mechanism.
5. Thin FastAPI routers.
6. Application use cases behind domain interfaces.
7. SQLAlchemy persistence grouped by domain or a controlled shared model package.
8. External integrations behind adapters.
9. RQ workers, Kafka consumers and schedulers explicitly separated.
10. Test directories grouped by purpose, not implementation age.

## 21. Complete Proposed Directory Tree

```text
api.pesaguard/
├── pyproject.toml
├── README.md
├── GLOSSARY.md
├── pytest.ini                  # temporary until pytest moves to pyproject.toml
├── .env.example
├── .env.staging.example
├── .env.production.example
├── .gitignore
├── Dockerfile
├── compose.yaml
│
├── src/
│   └── pesaguard/
│       ├── main.py
│       ├── bootstrap.py
│       ├── api/
│       │   ├── v1/
│       │   ├── dependencies/
│       │   ├── middleware/
│       │   └── exception_handlers/
│       │
│       ├── core/
│       │   ├── config/
│       │   ├── security/
│       │   ├── logging/
│       │   └── observability/
│       │
│       ├── domains/
│       │   ├── identity/
│       │   ├── organizations/
│       │   ├── mpesa/
│       │   ├── transactions/
│       │   ├── reconciliation/
│       │   ├── exceptions/
│       │   ├── investigations/
│       │   ├── reversals/
│       │   ├── risk/
│       │   ├── notifications/
│       │   ├── reporting/
│       │   ├── audit/
│       │   └── platform_admin/
│       │
│       ├── data_platform/
│       │   ├── ingestion/
│       │   ├── quality/
│       │   ├── profiling/
│       │   ├── catalog/
│       │   ├── lineage/
│       │   ├── transformations/
│       │   ├── replay/
│       │   └── analytics/
│       │
│       ├── infrastructure/
│       │   ├── database/
│       │   ├── messaging/
│       │   ├── storage/
│       │   ├── cache/
│       │   ├── email/
│       │   ├── mpesa/
│       │   └── observability/
│       │
│       ├── workers/
│       ├── workflows/
│       └── shared/
│
├── migrations/
├── tests/
│   ├── unit/
│   ├── integration/
│   ├── api/
│   ├── contract/
│   ├── security/
│   ├── data/
│   ├── performance/
│   └── fixtures/
│
├── scripts/
├── deploy/
│   ├── docker/
│   ├── render/
│   └── redpanda/
│
├── docs/
│   ├── index.md
│   ├── architecture/
│   ├── api/
│   ├── domains/
│   ├── development/
│   ├── operations/
│   ├── runbooks/
│   ├── adr/
│   └── evidence/
│
├── performance/
└── tools/
```

## 22. Directory Responsibility Definitions

### `src/pesaguard/api`

- Owns HTTP presentation, route registration and request/response schemas.
- Must not create database engines or implement reconciliation/risk logic.

### `src/pesaguard/core`

- Owns validated configuration, security primitives, logging and observability setup.
- Must not own tenant business rules or provider-specific logic.

### `src/pesaguard/domains`

- Owns domain use cases and domain interfaces.
- Database and messaging implementations do not live here.

### `src/pesaguard/data_platform`

- Owns source, quality, transformation, replay and analytical publication orchestration.
- Must distinguish raw provider records from derived datasets.

### `src/pesaguard/infrastructure`

- Owns concrete PostgreSQL, Redis, Kafka, R2, email and OTel adapters.
- Domain code depends on abstractions or explicit ports, not concrete infrastructure globals.

### `migrations`

- Owns canonical Alembic history.
- Legacy migrations remain only through an explicitly documented migration path.

### `tests`

- Organized by purpose and public interface.
- Legacy tests move only after import and CI verification.

## 23. Current-to-Target File Mapping

| Current path | Proposed path | Action | Reason | Dependencies | Migration risk |
|---|---|---|---|---|---|
| `src/pesaguard/main.py` | `src/pesaguard/main.py` | KEEP | Canonical ASGI composition root | Bootstrap and dependencies | Low |
| `src/pesaguard/bootstrap.py` | `src/pesaguard/bootstrap.py` | SPLIT/REFINE | Composition should not own many application details | Mounted apps and health | Medium |
| `src/pesaguard/modules/identity/*` | `src/pesaguard/domains/identity/*` | MOVE | Domain organization | Auth, tenant and session models | High |
| `src/pesaguard/modules/organizations/*` | `src/pesaguard/domains/organizations/*` | MOVE | Domain organization | Tenant and IAM | Medium |
| `src/pesaguard/modules/transactions/*` | `src/pesaguard/domains/transactions/*` | MERGE | Consolidate transaction use cases | Event store, ingestion, models | High |
| `src/pesaguard/modules/reconciliation/*` | `src/pesaguard/domains/reconciliation/*` | MERGE | Canonical reconciliation domain | Legacy engine and workers | High |
| `src/pesaguard/modules/risk/*` | `src/pesaguard/domains/risk/*` | MOVE | Domain organization | Fraud engine and persistence | Medium |
| `src/pesaguard/modules/platform_admin/*` | `src/pesaguard/domains/platform_admin/*` | MOVE | Admin API is domain presentation | IAM and user models | Medium |
| `pesaguard_backend_pipeline/app.py` | `src/pesaguard/domains/mpesa/presentation` or adapter | SPLIT | Webhook and provider routes need domain ownership | Models, event store, auth | High |
| `pesaguard_backend_pipeline/app_2.py` | Compatibility shim then remove | INVESTIGATE/REMOVE | Replaces itself with dashboard app | Dashboard imports and tests | Medium |
| `pesaguard_backend_pipeline/app_4_advanced_features.py` | Domain packages | SPLIT | Verified megamodule | Many route/tests/models | Critical |
| `pesaguard_backend_pipeline/api/dashboard_app.py` | API presentation modules + services | SPLIT | Route/business/persistence concentration | Auth, models, dashboard frontend | Critical |
| `pesaguard_backend_pipeline/models.py` | Domain persistence packages + compatibility export | SPLIT/KEEP temporary | 121 classes mix domains | All migrations/routes | Critical |
| `pesaguard_backend_pipeline/reconciliation_engine.py` | `domains/reconciliation/application/engine.py` | MERGE | Compatibility alias into canonical implementation | Reconciliation modules | Medium |
| `pesaguard_backend_pipeline/event_store.py` | `domains/transactions/infrastructure/event_store.py` | MOVE | Transaction event persistence | PostgreSQL, outbox | High |
| `pesaguard_backend_pipeline/event_bus.py` | `infrastructure/messaging/event_bus.py` | MOVE | Kafka/outbox infrastructure | Producer/consumer | Medium |
| `pesaguard_backend_pipeline/core_data_engineering.py` | `data_platform/ingestion` | MOVE/MERGE | Canonical ingestion foundations | Models, lineage, repository | High |
| `pesaguard_backend_pipeline/data_quality.py` | `data_platform/quality/*` | MOVE | Data quality domain | Provenance, migrations | Medium |
| `pesaguard_backend_pipeline/data_lineage.py` | `data_platform/lineage/*` | MERGE | Multiple lineage representations | Provenance, catalog | Medium |
| `pesaguard_backend_pipeline/provenance.py` | `data_platform/lineage/provenance.py` | MOVE/MERGE | Provenance and lineage are related | Data quality and models | Medium |
| `pesaguard_backend_pipeline/data_catalog.py` | `data_platform/catalog/*` | MOVE | Catalog domain | JSON catalog | Medium |
| `pesaguard_backend_pipeline/etl_pipeline.py` | `data_platform/transformations/*` | MOVE | ETL/ELT implementation | R2, batch ingestion | Medium |
| `pesaguard_backend_pipeline/r2_storage.py` | `infrastructure/storage/r2.py` | MOVE | External storage adapter | Boto3/environment | Medium |
| `pesaguard_backend_pipeline/communications/*` | `domains/notifications/*` plus infrastructure email | SPLIT | Domain and provider boundaries | Email/FCM/RQ | Medium |
| `pesaguard_backend_pipeline/workflow_api.py` | `workflows/api.py` + domain application services | SPLIT | Generic API contains workflow domain behavior | Workflow models | High |
| `pesaguard_backend_pipeline/workflow_models.py` | `workflows/models.py` or domain-specific models | SPLIT/KEEP temporary | Generic workflow and domain payloads | Migration ownership | High |
| `pesaguard_backend_pipeline/workflow_scheduler.py` | `workers/scheduling/workflow.py` | MOVE/MERGE | Compatibility alias for worker | Database and RQ | Medium |
| `pesaguard_backend_pipeline/realtime_worker.py` | `workers/realtime.py` | MOVE | Worker boundary | Redis/Kafka | Medium |
| `pesaguard_backend_pipeline/reconciliation_job.py` | `workers/reconciliation/job.py` | MERGE | Modern/legacy worker ownership split | Reconciliation engine | High |
| `pesaguard_backend_pipeline/alembic/versions/*` | `migrations/versions/*` | MOVE | Single migration root | All migrations/deployments | Critical |
| `pesaguard_backend_pipeline/alembic/env.py` | `migrations/env.py` | MOVE | Canonical migration configuration | Database models | Medium |
| `pytest.ini` | `pyproject.toml` + minimal pytest config | MERGE/KEEP temporary | Unified package/tool configuration | Tests/CI | Medium |
| `requirements.txt` | `pyproject.toml`/lock strategy | INVESTIGATE/MERGE | Runtime dependency source currently clear | Docker/CI | Medium |
| `infra/docker/*` | `deploy/docker/*` | MOVE | Deployment ownership | Compose/Render | Medium |
| `.github/workflows/*` | `.github/workflows/*` | KEEP/CONSOLIDATE | CI breadth is useful | CI services/credentials | Medium |
| `docs/*` | `docs/*` by authority and date | SPLIT/MERGE | Extensive documentation can be made navigable | All docs | Medium |

## 24. Restructuring Implementation Phases

### Phase 0: Baseline and architectural documentation

- **Objective:** Freeze the current import/migration/test/deployment baseline.
- **Problems:** Ambiguous canonical ownership.
- **Affected:** inventory, ADR index, migration heads, route inventory.
- **Changes:** create import graph and route ownership registry.
- **Risks:** dirty worktree can obscure baseline.
- **Tests:** full suite, Alembic heads, route inventory tests.
- **Acceptance:** exact SHA, route inventory and baseline evidence are signed.
- **Rollback:** no source changes in this phase.
- **Evidence:** baseline commit and command log.

### Phase 1: Repository hygiene

- **Objective:** Clean local artifact pollution and establish ignore/package conventions.
- **Problems:** untracked SQLite, caches and virtual environments.
- **Affected:** root `.gitignore`, local test scripts, generated report locations.
- **Changes:** remove only verified disposable counter DBs/caches, not source docs or deployment config.
- **Risks:** accidentally deleting valid local test fixtures.
- **Tests:** clean-worktree check and fixture discovery.
- **Acceptance:** no generated DB/cache file is untracked and no source behavior changes.
- **Rollback:** restore removed disposable files from source only if proven needed.
- **Evidence:** before/after status and secret/database scans.

### Phase 2: Core application boundaries

- **Objective:** Make FastAPI the sole composition root and centralize startup.
- **Problems:** legacy app/globals and import-time initialization.
- **Affected:** `main.py`, `bootstrap.py`, legacy app composition, environment.
- **Changes:** stable app factory, validated config and mount compatibility wrappers.
- **Risks:** health/routes/session initialization regressions.
- **Tests:** app startup, health, route inventory and mount contract tests.
- **Acceptance:** one app factory owns middleware and mounts; legacy mounts remain explicit.
- **Rollback:** feature/route compatibility wrappers remain until tests pass.
- **Evidence:** OpenAPI diff and route test report.

### Phase 3: Domain organization

- **Objective:** Consolidate route/service/persistence ownership by domain.
- **Problems:** flat package and cross-domain imports.
- **Affected:** `modules`, legacy root modules and routes.
- **Changes:** move one domain at a time, beginning identity/tenant/transaction boundaries.
- **Risks:** import cycles and compatibility breakage.
- **Tests:** unit/API/security/domain tests.
- **Acceptance:** package imports use canonical package paths; route contract passes.
- **Rollback:** compatibility modules remain until the domain has no dependants.
- **Evidence:** import graph and deleted shim inventory.

### Phase 4: Persistence architecture

- **Objective:** Centralize database/session ownership and organize models.
- **Problems:** engine/session globals and large models module.
- **Affected:** `models.py`, engine/session modules, migrations.
- **Changes:** create infrastructure/database package; split models only by stable domain ownership.
- **Risks:** foreign keys/circular model imports.
- **Tests:** migration round trips and database concurrency tests.
- **Acceptance:** one session factory and no domain bypasses.
- **Rollback:** compatibility model exports remain; migrations are additive.
- **Evidence:** Alembic head/upgrade/downgrade report.

### Phase 5: Integration boundaries

- **Objective:** Consolidate Daraja, R2, Redis, Kafka and email adapters.
- **Problems:** duplicate provider adapters and direct infrastructure imports.
- **Affected:** integrations, communications, R2, event and cache modules.
- **Changes:** explicit adapters and configuration validation.
- **Risks:** provider callback mismatch.
- **Tests:** provider validation, R2 fake/live-staging, broker and failover tests.
- **Acceptance:** one adapter per external system or documented reason for multiple.
- **Rollback:** old adapter wrapper remains until production-like tests pass.
- **Evidence:** contract tests and staging integration evidence.

### Phase 6: Data engineering organization

- **Objective:** Establish one canonical data-platform package.
- **Problems:** ingestion/quality/lineage/ETL implementations are scattered.
- **Affected:** core data, quality, catalog, lineage, ETL and replay modules.
- **Changes:** organize under ingestion/quality/catalog/lineage/transformation/replay.
- **Risks:** duplicate canonicalization and replay data corruption.
- **Tests:** DQ, replay, partition, R2 and lineage tests.
- **Acceptance:** source object, run and output manifests are linked.
- **Rollback:** derived output re-run from preserved raw evidence.
- **Evidence:** data pipeline manifests and test report.

### Phase 7: Background processing

- **Objective:** Separate RQ workers, Kafka consumers and workflows.
- **Problems:** compatibility aliases and worker registration are unclear.
- **Affected:** worker, workflow, event and operations directories.
- **Changes:** canonical worker registration and one scheduler decision.
- **Risks:** duplicate queue processing.
- **Tests:** worker, retry, replay, concurrency and dead-letter tests.
- **Acceptance:** each queue/job has owner, retry, idempotency and run manifest.
- **Rollback:** disable scheduler/consumer, retain source event.
- **Evidence:** worker integration and replay report.

### Phase 8: Testing restructuring

- **Objective:** Organize tests by purpose while preserving discovery.
- **Problems:** split test roots and legacy app imports.
- **Affected:** tests and CI.
- **Changes:** migrate test packages incrementally, define fixtures and mark live tests.
- **Risks:** test discovery and import mode changes.
- **Tests:** full suite after each move.
- **Acceptance:** no test depends on bare implementation names without a compatibility reason.
- **Rollback:** keep compatibility test paths until CI succeeds.
- **Evidence:** pytest report and CI logs.

### Phase 9: Documentation and developer experience

- **Objective:** Make repository documentation authoritative and navigable.
- **Problems:** duplicate architecture/status claims.
- **Affected:** `docs`, README, ADR and runbook locations.
- **Changes:** one index, current/historical labels and ADR merge.
- **Risks:** stale links and historical report confusion.
- **Tests:** link/render/Markdown checks.
- **Acceptance:** every architectural claim is linked to a current evidence record.
- **Rollback:** retain old docs as archived references.
- **Evidence:** docs index and link report.

### Phase 10: Validation and certification

- **Objective:** Verify migration safety and operational compatibility.
- **Problems:** production readiness remains separate from structure.
- **Affected:** entire repository.
- **Changes:** run CI, migration, staging and recovery gates.
- **Risks:** live infrastructure unavailable or migrations incompatible.
- **Tests:** full suite, migration, staging, security, restore and benchmark.
- **Acceptance:** no P0/P1 architectural defect, exact baseline release and sign-off.
- **Rollback:** release rollback and migration compatibility plan.
- **Evidence:** CI, restore and approved release record.

## 25. Migration and Rollback Strategy

### Safe migration sequence

1. Add target package paths first.
2. Re-export legacy names temporarily.
3. Move implementation only after route/import tests exist.
4. Change imports in one domain at a time.
5. Remove aliases only after no dynamic or static references remain.
6. Move migrations only with deployment compatibility evidence.

### Rollback rules

- Keep compatibility wrappers in place until a domain migration gate passes.
- Never rewrite migration history for deployed databases.
- Roll back application code before removing compatibility modules.
- Preserve source records, outbox and raw objects across derived-data migration.
- Re-run, do not mutate, analytical datasets after a failed migration.

## 26. Testing and Acceptance Criteria

The restructuring gates are:

- Full pytest suite passes on exact SHA.
- Fatal Ruff check passes.
- Alembic has one documented head and upgrade/downgrade tests pass.
- OpenAPI contract diff is reviewed.
- Every moved route has an implementation and tenant-scope test.
- Every moved worker has idempotency/retry test.
- Every moved integration has contract/failure test.
- Cross-tenant access is negative-tested.
- No migration breaks existing deployed database state.
- No secret is committed or printed in test logs.
- Documentation links and Mermaid diagrams render.
- Live production verification remains separately gated.

## 27. Architecture Enforcement Rules

1. `src/pesaguard/domains/*` owns business rules.
2. `api/*` contains only presentation concerns.
3. Domain modules must not import concrete infrastructure implementations.
4. Infrastructure modules implement domain interfaces or explicit ports.
5. Tenant context is server-derived and may not come from payload fields alone.
6. Financial values use `Decimal` or integer minor units.
7. All external events include event/correlation/tenant/schema/run identifiers.
8. Database migrations are additive and reviewable.
9. No new top-level Python module may be created without a directory owner.
10. No duplicate service may exist without a documented migration reason.
11. Compatibility aliases require an owner and removal gate.
12. Shared modules may not become route/service dumping grounds.
13. Background jobs must be idempotent and bounded.
14. Tests must import canonical interfaces, not app internals when avoidable.
15. Synthetic data must be isolated from production data.
16. Documentation must distinguish verified, likely, unverified and proposed facts.
17. Architecture decisions require ADRs.
18. API changes require contract tests and OpenAPI review.
19. Migrations require upgrade/downgrade evidence.
20. File moves require route/import/deployment verification.

### Forbidden patterns

- Business logic directly in a route or Flask request handler.
- Infrastructure implementation imported throughout unrelated domain code.
- Bare module imports in new code.
- Recreating `utils.py` as a dumping ground.
- Empty speculative packages.
- Direct schema changes without Alembic.
- Import-time database or secret initialization.
- Deleting legacy modules before dependants are removed.
- Multi-provider or SMS implementations outside the approved M-Pesa scope.
- Claiming production readiness from unit tests alone.

## 28. Recommended Tooling

| Tool | Essential/optional | Problem | Configuration and CI |
|---|---|---|---|
| Ruff | Essential | Syntax, lint and formatting drift | `.ruff.toml`/`pyproject.toml`; run on every PR |
| Pytest | Essential | Test execution | `pyproject.toml`/pytest.ini; purpose-oriented test directories |
| Coverage | Essential | Weak test ownership | CI threshold and changed-domain report |
| Mypy or Pyright | Optional initially | Type safety in new/canonical modules | Add gradually to avoid overwhelming migration |
| Import Linter | Essential for restructuring | Dependency and cycle enforcement | CI import graph check after package move |
| Dependency graph tool | Optional | Visual coupling review | Quarterly/manual architecture review |
| Bandit | Essential | Security-sensitive code | PR CI, exclude only documented false positives |
| pip-audit | Essential | Dependency vulnerabilities | Release and dependency CI |
| Pre-commit | Essential | Local gate consistency | Ruff, trailing whitespace and secret scan |
| Architecture tests | Essential | Structural regression | Enforce forbidden imports and package ownership |
| Secret scan | Essential | Credential leakage | CI and pre-commit |

No tool was installed as part of this audit.

## 29. Risks and Unresolved Questions

| Risk/question | Evidence/status | Controlled by |
|---|---|---|
| Whether any route in `app_1.py`/`app_3_features.py` remains production-used | Unverified | Live route inventory/deployment configuration |
| Whether every import of legacy `app_2` or `app_4` has no external dynamic load | Likely relevant | Static/dynamic import and route inventory |
| Whether all 132 migrations are deployable from a common base | Unverified | Alembic upgrade/downgrade and staging |
| Whether R2 and live Kafka are production-tested | Unverified | Staging integration and restore evidence |
| Whether the dirty worktree corresponds to remote `main` | Unverified | Clean branch plus exact commit comparison |
| Whether large modules contain dead routes | Unverified | Route/audit and test inventory |
| Whether a one-shot models split would break foreign keys | Likely risk | Incremental model/migration move |
| Whether current documentation is authoritative | Likely fragmented | One index and evidence status |

## 30. Final Architectural Recommendation

### Is the current structure good?

**No, not yet.** It is a functioning transition state, but it is not a coherent professional target.

### Strongest qualities

- A canonical ASGI composition root exists.
- Domain-oriented modules have begun to emerge.
- Tests provide strong behavioral evidence.
- Alembic and SQLAlchemy are established.
- R2, RQ, Redpanda, OTel and Sentry are integrated.
- Legacy functionality can be migrated incrementally.

### Serious weaknesses

- FastAPI/Flask generations compete.
- Megamodules and flat root modules concentrate excessive responsibility.
- Bare imports and import-time state reduce predictability.
- Persistence and infrastructure responsibilities are mixed.
- Repository hygiene is poor.
- Documentation status is fragmented.

### Restructuring justification

A full rewrite is not justified. A controlled migration is justified because the repository has broad working behavior and established test coverage.

### Highest-priority improvements

1. Clean generated/local artifacts and establish a clean-worktree gate.
2. Inventory and migrate legacy route ownership into FastAPI.
3. Split `app_4_advanced_features.py` and `dashboard_app.py`.
4. Centralize database session and startup configuration.
5. Consolidate imports and dependency boundaries.

### Preserve

1. FastAPI composition root.
2. Modular monolith and domain package direction.
3. Alembic migration history.
4. Existing test suite and CI breadth.
5. RQ, Redpanda/Kafka, R2 and M-Pesa provider scope.

### Avoid

1. Microservices without independent deployment evidence.
2. A full rewrite that loses existing behavior.
3. Moving files without route/import tests.
4. Adding a generic `utils` package.
5. Claims of production readiness without live evidence.

### Recommended sequence

1. Baseline and clean repository.
2. FastAPI composition and route ownership.
3. Domain modules.
4. Database/session ownership.
5. Integration adapters.
6. Data platform.
7. Workers/workflows.
8. Tests and docs.
9. Staging and operational validation.

**Current rating:** 5.5/10.

**Recommended target rating:** 8.5/10 after restructuring and verification. The 8.5 target is aspirational, not achieved.

## 31. Final Checklist

- [x] Exact repository baseline recorded.
- [x] Tracked file and directory inventory measured.
- [x] Runtime/framework/deployment inventory recorded.
- [x] Current entry points inspected.
- [x] Megamodules inspected.
- [x] Import patterns inspected.
- [x] Migration heads verified.
- [x] Complete test suite executed.
- [x] Ruff fatal checks executed.
- [x] Target architecture documented.
- [x] Current-to-target mappings provided.
- [x] Restructuring phases include rollback and evidence.
- [x] Architecture rules and tooling are defined.
- [x] No application source code was modified.
- [ ] Live infrastructure verification remains.
- [ ] Route/migration/dependency inventory must be independently reviewed by maintainers.

## 32. Audit Evidence and Commands Executed

```bash
git --no-pager status --short --branch
git --no-pager show -s --format='commit=%H%ndate=%cs%nsubject=%s' HEAD
git remote get-url origin
git count-objects -vH
git ls-files | wc -l
du -sh .
find . -type f -not -path './.git/*' | wc -l
find . -type d -not -path './.git/*' | wc -l
find pesaguard_backend_pipeline -maxdepth 1 -type f -name '*.py' | wc -l
find src/pesaguard -type f -name '*.py' | wc -l
find pesaguard_backend_pipeline/tests tests -type f -name 'test_*.py' | wc -l
find pesaguard_backend_pipeline/alembic/versions -type f -name '*.py' | wc -l
/tmp/pesaguard-docs-venv312/bin/alembic heads
/tmp/pesaguard-docs-venv312/bin/ruff check --select E9,F821 pesaguard_backend_pipeline src/pesaguard
PYTHONPYCACHEPREFIX=/tmp/pesaguard-pycache /tmp/pesaguard-docs-venv312/bin/python -m compileall -q pesaguard_backend_pipeline src/pesaguard
/tmp/pesaguard-docs-venv312/bin/pytest -q
```

### Completion record

- **Audit date:** 2026-12-02
- **Repository branch:** `architecture/modular-monolith`
- **Audited commit SHA:** `914fdd4a9aa8b3200dfab4dd42938614ce32cf2d`
- **Files inspected:** 1,084 tracked files, plus a full directory and implementation/module inventory
- **Directories inspected:** root, source, pipeline, migrations, tests, docs, infrastructure, workflows, monitoring and performance
- **Test result:** 1,540 passed, 24 skipped, 2 subtests passed
- **Ruff result:** fatal lint/undefined-name checks passed
- **Compilation result:** passed with a temporary bytecode cache prefix
- **Migration result:** single Alembic head `20261243_import_submission_correlation`
- **Audit document path:** `docs/architecture/API_PESAGUARD_FULL_STRUCTURE_AUDIT_AND_RESTRUCTURING_PLAN.md`
- **Current repository rating:** 5.5/10
- **Recommended target rating:** 8.5/10, unachieved and aspirational
- **Application code modified:** **YES** for the audited restructuring foundation changes listed in the implementation update
- **Restructuring implemented:** **PARTIAL**; full legacy megamodule and migration moves remain
- **Remaining verification:** live route usage, migration staging/restore, live infrastructure, provider callbacks and production resource benchmarks
