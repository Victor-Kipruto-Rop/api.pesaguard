# Staging verification runbook: public website submissions

Status: RUNBOOK AND GUARDED SMOKE TEST IMPLEMENTED; EXECUTION BLOCKED UNTIL STAGING API IS UPDATED

## What the smoke test verifies

`scripts/verify_public_submissions_staging.py` exercises the real HTTP contract for:
- CORS preflight from `https://pesaguard.co.ke`, including POST and `Idempotency-Key`.
- Contact submission.
- Sales enquiry submission.
- Demo request submission.
- Support ticket submission.
- Idempotent replay returning the original reference.

The script uses synthetic organization and message values. It sends real notification emails, so use only a mailbox controlled by the operator.

## Required staging configuration

On the staging API service:
- `PESAGUARD_PUBLIC_SUBMISSIONS_NOTIFY_EMAIL`: internal operations mailbox approved for staging test notifications.
- Existing staging `DATABASE_URL`.
- Existing staging Redis `REDIS_URL` and any required event-state Redis configuration.
- `PESAGUARD_CORS_ALLOWED_ORIGINS` must include `https://pesaguard.co.ke`.
- The existing communications outbox tables and the public submissions migration must be applied.

On the staging communications worker:
- `DATABASE_URL` must point to the same staging PostgreSQL database as the API.
- `RESEND_API_KEY` and `RESEND_FROM_EMAIL` must be set using Render secrets.
- The sender domain must be verified in Resend.
- Worker must run the existing `python -m pesaguard_backend_pipeline.communications.worker` entrypoint.
- Worker and API must use the same staging database; never point either at production during this test.

The staging Render Blueprint now declares `PESAGUARD_PUBLIC_SUBMISSIONS_NOTIFY_EMAIL` as an unsynchronized secret input on the API service. Supply it in Render; do not commit an email address or Resend key.

## Run

From a checked-out API repository branch after the API and migration are deployed to staging:

```bash
export PESAGUARD_STAGING_API_URL="https://<staging-api-host>"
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

- GitHub Actions workflow startup currently fails before jobs are created; test status is therefore not green.
- The API feature branch has not been merged or deployed to staging.
- The new migration has not been applied.
- The staging internal notification recipient and Resend sender/credentials have not been verified.
- The Render staging Blueprint is configuration source; do not assume it has been synchronized or that its resources exist merely because the YAML declares them.

## Rollback

The feature is not enabled in production. If staging validation fails, disable the public form release or roll back the staging API deployment. Do not delete submission or outbox rows to hide failed tests. A migration downgrade drops the submissions table and is destructive to staging test records; only use it when those records may be discarded and the rollback has been approved.
