# Operations runbook

1. Confirm database migrations are current.
2. Confirm the scheduled workflow worker is deployed, healthy, and polling.
3. Inspect provisioning status through the authenticated operations endpoint; use safe job/cycle/error fields.
4. Correct verified prerequisites before retrying a failed cycle. Retry through the admin API/UI; do not edit rows manually.
5. Monitor communication outbox pending/retrying/dead-letter counts separately from provider delivery webhooks.
6. Replay only after checking idempotency and delivery state; replay actions must be audited.
7. Escalate persistent failures with correlation/job ID; never put raw provider errors or secrets into tenant communication.

No live service health or delivery status is asserted by this local implementation.
