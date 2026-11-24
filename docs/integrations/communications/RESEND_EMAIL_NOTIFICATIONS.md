# PesaGuard transactional email with Resend

## Scope

PesaGuard uses Resend as the email transport for the communications outbox. Email is queued in the same durable notification pipeline as SMS, delivered by the communications worker, and updated by signed Resend webhooks. The legacy public-status subscription sender also uses Resend and shares the existing `POST /webhooks/resend` endpoint.

This integration covers outbound transactional/account notifications and provider delivery lifecycle tracking. It does not create a human mailbox or implement inbound customer email replies; `RESEND_REPLY_TO` must point to a mailbox or alias that is actually monitored.

Organization onboarding submissions use the reusable `onboarding.application_submission_confirmation` email template. The submission worker queues it only after the application is persisted as submitted. The communications outbox handles Resend-primary delivery, SMTP failover, retries, and signed Resend delivery webhooks. Delivery errors do not roll back the application. The tracking link points to the authenticated `/onboarding/status` route and does not contain a session token.

## Sender identities

Use the verified `pesaguard.co.ke` sending domain.

- Default sender: `notifications@pesaguard.co.ke`
- Reply-to: `support@pesaguard.co.ke`
- Separate customer-facing aliases can be provisioned for `security@`, `onboarding@`, and `reports@`, but the current shared outbox uses the configured default sender.

The sender address must be verified in Resend. Create and monitor the support mailbox/alias before setting it as Reply-To. Do not change the root domain MX records for outbound-only Resend delivery.

## Runtime configuration

Set on both the API service (webhook receiver) and communications worker:

- `PESAGUARD_EMAIL_PROVIDER=resend`
- `RESEND_API_KEY`: server-side Resend API key with email-send permission
- `RESEND_FROM_EMAIL=notifications@pesaguard.co.ke`
- `RESEND_REPLY_TO=support@pesaguard.co.ke`

Set only on the API service:

- `RESEND_WEBHOOK_SECRET`: exact `whsec_...` signing secret for the Resend webhook.

Never put these values in frontend code, Git, public Cloudflare Pages variables, or request payloads. The email API does not accept caller-supplied sender addresses or provider selection.

## DNS and Resend setup

1. Add `pesaguard.co.ke` as a sending domain in Resend.
2. Publish the exact SPF and DKIM records Resend provides. Add/align DMARC for the domain after checking existing DNS policy; do not create conflicting SPF records.
3. Verify the domain in Resend.
4. Create a server-side API key restricted to sending email.
5. Configure the runtime variables above in Render. Do not paste secrets into GitHub or this document.
6. Register a Resend webhook pointing to `https://api.pesaguard.co.ke/webhooks/resend`.
7. Subscribe to `email.sent`, `email.delivered`, `email.delivery_delayed`, `email.opened`, `email.clicked`, `email.bounced`, `email.complained`, `email.failed`, and `email.suppressed`.
8. Copy the webhook signing secret into `RESEND_WEBHOOK_SECRET`.

The existing endpoint verifies Svix headers against the raw request body and rejects stale or invalid signatures. Webhook event IDs are deduplicated. It records public-status subscription events and updates matching tenant communications notifications in the same database transaction.

## Sending an email

Authenticated endpoint:

`POST /api/v1/communications/email`

Required permission: `send:communications`.

Example:

```http
POST /api/v1/communications/email
Authorization: Bearer <tenant-access-token>
Content-Type: application/json
Idempotency-Key: reconciliation-report-2026-11-13
```

```json
{
  "recipient": "finance@example.com",
  "subject": "PesaGuard reconciliation report",
  "message": "Your reconciliation report is ready. Sign in to PesaGuard to review it.",
  "priority": "normal",
  "template_id": "reconciliation.report_ready",
  "variables": {
    "tags": [
      {"name": "product", "value": "pesaguard"},
      {"name": "category", "value": "reports"}
    ]
  }
}
```

The endpoint returns HTTP 202 when the notification has been persisted to the outbox. This means queued, not delivered. The communications worker submits it to Resend. The Resend message ID is stored on the notification. The provider's delivery webhook is the source of truth for delivered, bounced, complained, opened and clicked states.

The request body cannot override the sender, select another provider, or inject raw HTML. The provider renders escaped text into the PesaGuard email shell. Use a stable idempotency key per business event and recipient.

## Event policy and fallback

The Kafka notification worker applies `NotificationPolicyEngine` before it queues email:

- Routine transaction received/pending/success events are suppressed by default.
- High-value transactions can produce email alerts.
- Fraud, provider degradation/outage and reconciliation escalations can produce policy-approved email.
- Where email is a configured fallback for SMS, it is queued only after the SMS attempt becomes terminal, not alongside every SMS retry.
- Email fallback requires an explicit `recipient_email` in the event or its context.
- Every email is tenant-scoped and idempotent.

## Delivery lifecycle

- Resend API acceptance -> `accepted` in PesaGuard. It is not described as delivered.
- `email.sent` -> sent.
- `email.delivered` -> delivered.
- `email.opened` / `email.clicked` -> engagement status.
- `email.bounced`, `email.complained`, `email.failed`, `email.suppressed` -> terminal failure/suppression state.
- Duplicate webhook deliveries are acknowledged idempotently.
- Out-of-order positive events do not regress a later delivered/opened state.
- Unknown provider message IDs are retained in the communications webhook inbox for investigation/replay.

## Operational verification

1. Confirm Resend shows the domain as verified.
2. Confirm API and communications worker have the same `RESEND_API_KEY`, `RESEND_FROM_EMAIL`, and `RESEND_REPLY_TO`.
3. Use the authenticated email endpoint with a controlled test recipient and a unique idempotency key.
4. Confirm the API responds 202 and a communications notification/outbox row is created.
5. Confirm the worker stores a Resend message ID and marks the notification accepted.
6. Confirm Resend emits `email.delivered` and the PesaGuard notification becomes delivered.
7. Send a controlled invalid/test recipient where appropriate to validate failure handling; do not test with real customer addresses without consent.
8. Verify a duplicate webhook does not create duplicate delivery reports or regress notification status.

Do not enable production sends until a staging send and webhook round trip are verified. Resend API acceptance alone is not proof that an email reached an inbox.
