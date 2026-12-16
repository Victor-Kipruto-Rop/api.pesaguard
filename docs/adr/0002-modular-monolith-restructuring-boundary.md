# ADR-0002: Modular Monolith Restructuring Boundary

**Status:** Accepted
**Date:** 2026-12-02

## Context

PesaGuard is currently a transitional modular monolith. FastAPI composition is
gaining canonical domain modules under `src/pesaguard`, while the Flask and
pipeline implementation remains in `pesaguard_backend_pipeline`.

A complete rewrite or microservice split is not justified by the inspected
repository, deployment profile or test evidence.

## Decision

- `src/pesaguard` is the canonical Python package for new implementation.
- FastAPI remains the canonical ASGI composition root.
- Legacy Flask applications are compatibility mounts until their routes are
  migrated and verified.
- Legacy modules remain temporarily importable through compatibility aliases.
- New code must use package-qualified imports and must not import bare legacy
  modules.
- Domain rules live under `src/pesaguard/domains` or a documented domain package.
- Infrastructure implementations live under infrastructure adapters.
- SQLAlchemy sessions and engines have one startup-owned configuration path.
- M-Pesa Daraja remains the only external business transaction provider.
- Spark, Flink, microservices and a new warehouse are not adopted by this
  restructuring without measured workload and deployment evidence.

## Consequences

- Route and domain migrations are incremental.
- Some compatibility modules remain temporarily and require removal gates.
- Package-qualified legacy imports are allowed only during migration.
- Bare imports are prohibited by the repository architecture guard.
- Full restructuring is complete only after route, migration, worker and test
  acceptance gates pass.

## Verification

- `scripts/check_architecture.py`
- `test_repository_architecture.py`
- `test_canonical_app_routes.py`
- full Pytest suite
- Alembic upgrade/downgrade and staging evidence
