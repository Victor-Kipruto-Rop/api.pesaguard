# PesaGuard Production Readiness Audit

**Status: NOT READY FOR PRODUCTION**

This is an evidence-based repository assessment. It is not a production certification,
provider certification, migration certification, or financial-data-owner approval.

## Scope and baseline

- API repository: `Victor-Kipruto-Rop/api.pesaguard`
- API commit: `bf349b90447010d95f8ff13661fdb88caa7a5c5a`
- Canonical application entrypoint: `pesaguard_backend_pipeline.fastapi_app:app`
- Tenant app commit: `a405d8566aa7142dce02995599e31a46832b3b09`
- Technology: FastAPI, mounted Flask compatibility apps, SQLAlchemy, Alembic,
  PostgreSQL, Redis, Kafka/Redpanda, Resend, SMTP, Textbee, Firebase and Daraja.

## Architecture overview

The FastAPI control plane mounts:

- `/auth` and `/api/v1/auth` to the legacy authentication Flask application.
- `/webhook` to the Daraja/webhook Flask gateway.
- `/` to the dashboard Flask application.

Root, liveness and readiness routes are implemented directly on FastAPI. Legacy Flask
routes are mounted and are not automatically represented in the FastAPI OpenAPI schema.

## Confirmed fixes

### Authentication security

- Verification and reset tokens are now returned only in explicit test/development
  environments. Staging no longer exposes those tokens.
- Refresh-token reuse now revokes the entire family immediately; the previous
  same-device replay grace path was removed.

### Onboarding lifecycle

Server-side draft payload and current-step persistence were added, and completion was
made transactional and idempotent. Tenant-scoped reviewer queue, detail,
evidence-download and approve/reject endpoints were implemented. SQLAlchemy JSON
change tracking now persists reviewer decisions explicitly.

### Migration graph

Alembic previously exposed three heads. The migration graph now reports one head:
`20261127_merge_migration_heads`.

### Email notification audit

The email notification migration no longer silently returns when a table exists. It now
repairs or validates the table shape, recipient nullability, tenant check constraint and
tenant-created index. Authentication write paths no longer use `"unknown"` as a
recipient.

## Database findings

The migration graph is unambiguous. A fresh isolated SQLite upgrade completed through
every migration revision to `20261127_merge_migration_heads`, with the merge graph
including status, Textbee/SMS, onboarding and active-OTP branches. This verifies migration
ordering and SQLite portability but is not PostgreSQL migration certification.

PostgreSQL migration, upgrade, rollback, restore, constraint, index and model/schema
comparison results remain unverified.

## Security and authorization findings

Reviewed code and tests confirm lifecycle route guards and tenant-scoped onboarding
reviewer routes exist. No unresolved claim can be made for the complete authentication,
authorization or vulnerability surface until the full suite, dependency scans and
security review are run in equipped CI.

## Integration findings

- OTP, mail, Textbee, Firebase and Daraja provider behavior remains external.
- No live provider call or live financial callback was executed.
- No live DNS, TLS, webhook or delivery event verification was performed.

## Test evidence

- Authentication lifecycle module: `25 passed`.
- Tenant frontend: `250 passed, 1 skipped`; typecheck passed; production build passed.
- Disposable PostgreSQL 16 fresh upgrade passed to the sole migration head.
- PostgreSQL onboarding-evidence downgrade/reapply passed.
- Focused security/onboarding tests: `4 passed, 21 deselected`.
- Changed Python modules compile successfully.
- Alembic reports one migration head.
- `pip-audit`: no known vulnerabilities after the OpenTelemetry 1.45.2/0.66b2 upgrade.
- Targeted Ruff `E9,F821`: passed.
- Bandit: 0 high, 0 medium, 62 low findings.
- API Docker image: baseline and patched builds passed.

## Infrastructure and operations findings

The target host, DNS/TLS, production secrets, Nginx, systemd, Render/Ubuntu cutover,
PostgreSQL, Redis, Kafka, backup, restore, alerting and monitoring remain unverified.

The release remains blocked by:

1. PostgreSQL migration and restore validation.
2. Complete backend and frontend test gates.
3. Live provider and webhook verification.
4. Security/dependency/container scans.
5. Load, recovery and backup drills.
6. Staging deployment and rollback approval.
