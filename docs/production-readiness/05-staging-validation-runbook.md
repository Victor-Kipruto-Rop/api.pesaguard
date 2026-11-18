# Staging verification runbook: public website submissions

Status: RUNBOOK AND GUARDED SMOKE TEST IMPLEMENTED; EXECUTION BLOCKED UNTIL STAGING ENVIRONMENT IS RECONCILED

## What the smoke test verifies

`scripts/verify_public_submissions_staging.py` exercises the real HTTP contract for:
- CORS preflight from `https://pesaguard.co.ke`, including POST and `Idempotency-Key`.
- Contact submission.
- Sales enquiry submission.
- Demo request submission.
- Support ticket submission.
- Idempotent replay returning the original reference.

The script uses synthetic organization and message values. It sends real notification emails, so use only a mailbox controlled by the operator.

## Verified current staging state

- Render service `pesaguard-api-staging` exists at `https://pesaguard-api-staging.onrender.com`, but deploys from `fix/onboarding-daraja-integration`, has auto-deploy disabled, and is not currently on the public-submissions branch.
- The existing staging PostgreSQL is Free and expires 2026-12-07. The hosted Render query connection cannot access it because the database IP allowlist is empty. Do not open it to all IPs to work around this.
- No dedicated PesaGuard staging Key Value/Redis instance or communications worker appears in the current Render workspace inventory. The existing datasource Redis is a separate project's resource and must not be reused.
- The staging Render Blueprint in the API repository declares a larger staging stack with paid services. A Blueprint declaration is not evidence that those services exist or have been applied.

## Required staging configuration

Before deployment:
1. Resolve the staging API branch. Use a dedicated staging release branch containing the reviewed API code; do not point the staging service at a developer's onboarding branch without reconciling its intended code.
2. Confirm the exact staging PostgreSQL instance and use the same database URL on API and worker.
3. Provision or identify a dedicated PesaGuard staging Redis instance and configure `REDIS_URL` and any event-state Redis URL.
4. Configure `PESAGUARD_PUBLIC_SUBMISSIONS_NOTIFY_EMAIL` as an operator-controlled internal mailbox.
5. Configure `PESAGUARD_CORS_ALLOWED_ORIGINS` to include `https://pesaguard.co.ke`.
6. Apply the migration only after a database backup and a verified migration plan.
7. Deploy the communications worker against the same staging database.
8. Configure `RESEND_API_KEY` and `RESEND_FROM_EMAIL` using Render secrets and verify the sender domain in Resend.

## Run

From a checked-out API repository branch after the API and migration are deployed to staging:

```bash
export PESAGUARD_STAGING_API_URL="https://pesaguard-api-staging.onrender.com"
export PESAGUARD_STAGING_TEST_EMAIL="<operator-controlled-test-mailbox>"
export PESAGUARD_CONFIRM_STAGING_SUBMISSIONS=YES
python scripts/verify_public_submissions_staging.py
```

The script refuses non-HTTPS targets, known production domains, and hosts whose hostname does not visibly contain `staging`. It does not accept an authorization token or access production-only endpoints.

## Acceptance criteria

1. CORS preflight returns HTTP 200 or 204 and allows the configured public origin, POST and `Idempotency-Key`.
2. All four POST endpoints return HTTP 201, `status: received`, and a non-empty reference.
3. Replaying the contact request with the same idempotency key and same payload returns HTTP 200 and the same reference.
4. The four submission records exist in the staging database.
5. Two notification intents per submission exist in the communications outbox (internal and requester acknowledgement).
6. The communications worker processes the intents and Resend accepts delivery to the operator-controlled test mailbox and the configured internal mailbox.
7. No test records or secrets are written to production.

The HTTP smoke test does not itself prove delivery. Verify worker logs and Resend events separately.

## Current blockers

- GitHub Actions run #853 failed at startup before any jobs were created. Test status is not green.
- The API feature branch has not been merged or deployed to staging.
- The existing staging API service is on a different branch.
- The staging database has not been inspected or migrated; the hosted query connection is blocked by its empty IP allowlist.
- A dedicated PesaGuard staging Redis and communications worker are absent from the verified Render inventory.
- The staging internal notification recipient and Resend sender/credentials have not been verified.

## Rollback

The feature is not enabled in production. If staging validation fails, disable the public form release or roll back the staging API deployment. Do not delete submission or outbox rows to hide failed tests. A migration downgrade drops the submissions table and is destructive to staging test records; only use it when those records may be discarded and the rollback has been approved.
