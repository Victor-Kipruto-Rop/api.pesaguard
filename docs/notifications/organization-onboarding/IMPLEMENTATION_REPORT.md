# Implementation report

## Scope delivered in this change

- Approval now persists a durable queued provisioning job and returns `202`; activation no longer runs inside the review request.
- Scheduled workflow worker executes bounded queued provisioning work using row locks and existing activation logic.
- Provisioning started notice is queued at worker claim; completion notice remains transactionally tied to activation.
- Operations retry now queues/requeues work and increments explicit cycle identity; repeated active retries are idempotent.
- Schema and API status include cycle number.

## Classification

- Email 16: **PARTIAL** — authorized internal catalog path exists; live delivery and full recipient assignment evidence unavailable.
- Email 17: **PARTIAL** — persisted encrypted requester-confirmation flow exists outside generic catalog by design; delivery unverified.
- Emails 18–24: **PARTIAL** — existing workflow/catalog/outbox integrations found; this change does not independently prove each provider delivery.
- Email 25: **PARTIAL** — now emitted on durable worker claim; worker deployment/health and live delivery unverified.
- Email 26: **PARTIAL** — activation transaction queues notification; deployment/provider delivery unverified.
- Email 27: **PARTIAL** — terminal precondition failure queues once per cycle; broader transient retry/dead-letter operational behavior depends on configured communications worker.
- Email 28: **PARTIAL** — lifecycle event/catalog integration exists; live delivery unverified.

## Verification

- Python syntax compilation passed for changed backend modules.
- `alembic history` resolves migration `20261249_provisioning_cycles` into the current single head `20261250_mpesa_callback_inbox`; the new migration passed an isolated SQLite upgrade check.
- `pytest pesaguard_backend_pipeline/tests/test_auth_lifecycle.py::test_queued_provisioning_worker_claims_once_and_preserves_optional_mpesa -q`: passed.
- `pytest pesaguard_backend_pipeline/tests/test_auth_lifecycle.py::test_application_review_decisions_queue_catalog_emails_transactionally -q`: passed.
- Dashboard `npm run typecheck`: passed.
- Dashboard `node --test tests/authPipeline.test.mjs`: passed.
- Full `test_auth_lifecycle.py`: 69 passed, 3 failed in onboarding authorization/document/email assertions (two admin queue requests expected 200 but returned 403; a communications delivery assertion expected `accepted` but observed `dead_letter`). These failures are outside the new provisioning worker path and remain unresolved.
- A full SQLite upgrade through the repository migration chain stops at predecessor migration `20261248_secure_email_reminder_delivery`, which uses unsupported direct constraint alteration on SQLite. The new migration itself was checked independently after stamping that predecessor.

No deployment, production provider send, worker health check, or database migration was performed.

## Release blockers

Apply migration `20261249_provisioning_cycles`; deploy the workflow worker with database access; verify worker health and Resend/webhook configuration in staging; execute focused tests and approved-recipient end-to-end delivery checks.
