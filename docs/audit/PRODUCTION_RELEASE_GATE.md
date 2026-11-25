# PesaGuard Production Release Gate

**Final release decision: NOT READY**

The Phase 8 workflow now has a fail-closed evidence-presence gate tied to the
exact source revision and scanned image digest that passed staging, and waits
for Render's production deployment status before health checks. This is release
control code only; it does not establish that the referenced approvals or
external evidence exist. The production environment must still be configured
with required reviewers and reviewed evidence references.

## Phase 8 external-gate recheck — 2026-11-24

Read-only inspection of the GitHub `production` environment found:

- No required reviewers in the environment protection rules.
- No production environment variables or secrets configured, including the
  release evidence JSON, Render deployment hook/API key, health URL, or service ID.
- A deployment branch policy limited to `main`.
- The latest recorded `PesaGuard Release` run (2026-11-06, commit
  `b3fc083c8df08ad8b99519ff6757e8d87500e61f`) failed in verification and
  integration job startup; staging, image publication, and production jobs were
  skipped. GitHub provided no failed-step logs for that run.

No production deployment was attempted. These environment configuration and
workflow failures remain release blockers; the old failed run is not evidence
about the current worktree revision.

## Mandatory gate matrix

| Gate | Result | Evidence |
|---|---|---|
| Repository baseline | PASS, with worktree changes | API `bf349b90447010d95f8ff13661fdb88caa7a5c5a`; tenant app `a405d8566aa7142dce02995599e31a46832b3b09` |
| Migration graph | PASS | Alembic reports one head: `20261127_merge_migration_heads` |
| PostgreSQL migration/upgrade/restore | PARTIAL | Disposable PostgreSQL 16 upgrade passed; onboarding evidence downgrade/reapply passed; production backup/restore still unverified |
| ORM schema consistency | PARTIAL | Critical email/evidence tables inspected in PostgreSQL; full model/schema comparison remains |
| Application startup | NOT VERIFIED | Canonical entrypoint identified, but complete startup check is not claimed |
| API route/runtime matrix | NOT VERIFIED | Mounts identified; full runtime route validation not run |
| Authentication/authorization | PARTIAL | Complete auth-lifecycle module passed 25/25; broader authorization suite remains |
| Tenant isolation | NOT VERIFIED | No complete cross-tenant suite |
| Onboarding resume/completion | PASS, focused | 2 targeted integration tests passed |
| Daraja callback/idempotency | NOT VERIFIED | No live or sandbox financial test |
| Reconciliation correctness | NOT VERIFIED | Independent finance/data-owner review required |
| Redis/Kafka resilience | NOT VERIFIED | No integration/outage/recovery run |
| Email/OTP/SMS/Firebase | NOT VERIFIED | External providers not verified live |
| Frontend build/typecheck/browser | PARTIAL | Node 22 container: 250 tests passed, 1 skipped; typecheck and build passed; browser journey remains |
| Security/dependency/container scans | PARTIAL | pip-audit clean; targeted Ruff passed; Bandit 0 high/medium; container build passed |
| Load/performance | NOT VERIFIED | No measured production-shaped workload |
| Backup/restore | NOT VERIFIED | No timed restore drill |
| Staging deployment | NOT VERIFIED | No staging promotion evidence |
| Rollback | NOT VERIFIED | No tested rollback |
| DNS/TLS/secrets | NOT VERIFIED | No external validation |
| Approvals | NOT VERIFIED | Engineering, security and financial sign-off required |

## Release blockers

1. PostgreSQL migration, upgrade and restore validation.
2. Complete backend test and frontend build/test gates.
3. Daraja and provider sandbox/live-configuration validation.
4. Redis/Kafka outage and recovery tests.
5. Dependency, static, secret and container scanning.
6. Load, backup/restore and rollback evidence.
7. Staging deployment and production approval.

## Next approved commands

```bash
cd api.pesaguard
python -m pytest
python -m ruff check .
python -m pip_audit -r pesaguard_backend_pipeline/requirements.txt
python -m bandit -r pesaguard_backend_pipeline
python -m alembic heads
python -m alembic upgrade head
```

```bash
cd app.pesaguard
npm ci
npm test
npm run typecheck
npm run build
```

Docker, staging and deployment commands require environment-specific approval and
must not expose or rotate production secrets.

## Required approvals

- Engineering lead
- Security reviewer
- Database/reliability owner
- Finance/data owner
- Operations/deployment owner
