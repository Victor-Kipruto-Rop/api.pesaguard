# Onboarding Operations Runbook

1. Apply the latest Alembic migrations.
2. Verify the email provider, worker, database, Redis, and event broker.
3. Confirm the operator has the backend-enforced `platform-admin` role and `manage:all_tenants` permission.
4. Review public requests at `/onboarding/access-requests`; record duplicate-review rationale before converting flagged requests. Inspect the notification status panel, replay dead-lettered messages, and retry pre-outbox failures after correcting queue or recipient configuration. Older failures without an encrypted retry snapshot require an approved alternate channel.
5. Review submitted applications at `/onboarding`, and inspect uploaded files at `/onboarding/evidence?review=documents`.
6. For further verification, review the applicant's submitted files first, then resolve the request at `/onboarding/evidence?review=verification`. The API refuses `SATISFIED` while required documents are not individually verified.
7. Retry provisioning only for approved applications and confirm the resulting lifecycle state before telling the applicant access is active.
8. Revoke invitations and referrals through the lifecycle APIs.
9. Review structured logs using request, correlation, application, and job identifiers. Never treat queueing or provider acceptance as final email delivery; confirm delivery events and inbox receipt through the approved operational process.
