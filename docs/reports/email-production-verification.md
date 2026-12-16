# PesaGuard email production verification

Assessment date: 2026-12-04  
Repository: `api.pesaguard`  
Branch: `chore/pre-restructure-snapshot`  
Commit: `02e0d52`  
Current verdict: **PARTIAL**

## Baseline

The email reminder implementation, encrypted capability replay, transactional
outbox, Resend reconciliation, manual-resolution API, metrics, alert rules,
legacy-invitation report, and migration are present in the working tree.

The repository worktree contains extensive pre-existing and task-related changes.
No destructive reset or unrelated revert was performed.

## External verification status

| Requirement | Status | Evidence |
|---|---|---|
| Public API liveness | PASS | `GET https://api.pesaguard.co.ke/livez` returned HTTP 200 and `{"status":"alive"}` |
| Public API health | PASS | `GET https://api.pesaguard.co.ke/health` returned HTTP 200; database, Kafka, Redis, and Daraja checks were reported healthy |
| Resend signed webhook rejects invalid signature | PASS | A live POST with a current Svix timestamp and invalid signature returned HTTP 400 `invalid_signature` |
| Stale webhook replay protection | PASS | A live POST with timestamp `0` returned HTTP 400 `stale_webhook` |
| PostgreSQL migration upgrade | PASS | Disposable PostgreSQL 15 container completed upgrade to head |
| PostgreSQL migration rollback/re-upgrade | PASS | Downgraded to `20261251_stage_invitation_delivery_capabilities`, re-upgraded successfully |
| PostgreSQL backup/restore | PASS | Custom dump restored into a separate database; 155 public tables were present after restore |
| Resend controlled live delivery | BLOCKED | No authorized staging credentials/test recipient were available to this execution |
| Real provider lookup reconciliation | BLOCKED | Requires staging or authorized live Resend credentials and provider message ID |
| Real signed provider-generated webhook | PARTIAL | Live invalid/stale behavior verified; provider-generated delivery event not available |
| Encryption key deployment/rotation | BLOCKED | Production key and operator deployment/retirement were not available |
| Alert destination delivery/recovery | BLOCKED | No Alertmanager service was running locally; destinations and delivery cannot be externally verified |
| Production migration | BLOCKED | No production operator authorization, backup window, or production environment access |
| Production key rotation | BLOCKED | Requires authorized deployment and explicit old-key retirement verification |
| Staging end-to-end workflow | BLOCKED | Requires staging credentials and authorized test recipients |

## Automated tests

The relevant suite passed:

- 37 tests: Resend provider, secure capabilities, communications product,
  workflow scheduler, and OTP suites.
- 5 signed Resend webhook tests passed after adding the delivery-capability
  table to the public-status test fixture.
- 29 provider/reconciliation/reminder tests passed in the prior focused run.
- Ruff passed across communications and reminder implementation.
- Admin `tsc && vite build` passed.

The webhook test fix is in [test_public_status.py](/home/kipruto/Desktop/projects/pesaguard/api.pesaguard/pesaguard_backend_pipeline/tests/test_public_status.py):
the fixture now creates `CommunicationEmailDeliveryCapability.__table__`, matching
the webhook code's capability cleanup query.

## Migration evidence

Migration 20261252 was verified on PostgreSQL 15:

- Upgrade from previous revisions to
  `20261252_communication_manual_resolutions`.
- Downgrade to
  `20261251_stage_invitation_delivery_capabilities`.
- Re-upgrade to head.
- Final Alembic head:
  `20261252_communication_manual_resolutions`.

A backup of `pesaguard_test` was created as a PostgreSQL custom dump and restored
into `pesaguard_email_restore_check`. The restore preserved 155 public tables.
No production database was modified.

## Provider and webhook evidence

Official provider reconciliation uses persisted provider message IDs:

- `GET /emails/{id}` is implemented.
- Application idempotency keys are never used as lookup keys.
- Unknown outcomes remain explicit until provider/webhook evidence resolves them.
- The live production API rejected invalid/stale webhook submissions.

No live Resend API send or real provider-generated webhook event was performed.
The local shell did not have external Resend, webhook-secret, or delivery-key
environment variables configured, and no production secret values were used.

## Alerting

Prometheus alert rules and the Alertmanager route configuration exist. No local
Alertmanager was running during verification. Alert delivery, destination receipt,
deduplication, recovery notification, and secret-free alert payloads remain
BLOCKED until staging/production Alertmanager is available to an authorized operator.

## Deployment gates

The following deployment gate items remain external operator actions:

1. Confirm staging environment and approved test recipients.
2. Configure staging Resend API key and sender domain.
3. Configure staging `RESEND_WEBHOOK_SECRET`.
4. Configure dedicated email capability key and key version.
5. Send approved test emails and capture provider IDs.
6. Deliver signed provider-generated webhook events.
7. Verify application, provider, and webhook states.
8. Exercise timeout and reconciliation behavior.
9. Verify alert delivery/recovery notifications.
10. Run backup and migration in the approved production window.
11. Deploy key version support, re-encrypt or invalidate old capabilities, and
    retire old key only after no pending records depend on it.

## Final verdict

**PARTIAL**: local implementation, PostgreSQL migration/restore, unit/integration
tests, live health, and live invalid-signature rejection are verified. Controlled
Resend delivery, real provider-generated webhooks, staging end-to-end delivery,
deployed key rotation, alert destination delivery, and production deployment remain
blocked by missing authorized external environment access and operator execution.
