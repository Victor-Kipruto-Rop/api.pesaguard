# Database and migration readiness

Status: BLOCKED FOR PRODUCTION; MIGRATION ADDED TO PR #134

## Verified resources
- Staging PostgreSQL: `pesaguard-staging-db`, PostgreSQL 18, Free plan, Oregon, available.
- Staging database: `pesaguard_staging_db`.
- Expiry shown by Render: 2026-12-07.
- No production PostgreSQL instance appeared in the current workspace inventory.

## Migration work
- Added `20261119_public_submissions`.
- The migration creates `public_submissions` with database-enforced idempotency and reference uniqueness.
- The migration merges the two inspected Alembic heads: `20261113_textbee_two_way_sms` and `20261106_status_resend_events`.
- Alembic metadata now imports the public submissions model.

## Required next steps
1. Resolve GitHub Actions startup failures and run migration graph validation.
2. Run `alembic heads`, `alembic history`, and `alembic upgrade head` against the staging database only.
3. Verify the created table and constraints against the ORM model.
4. Confirm staging backup/restore procedure.
5. Obtain approval and provision a separate production PostgreSQL database before production migration.

No database migration was executed in staging or production during this work. No production database exists in the verified Render inventory. Do not use the staging database for production submissions.
