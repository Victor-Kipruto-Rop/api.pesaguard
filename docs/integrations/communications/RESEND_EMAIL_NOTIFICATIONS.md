# PesaGuard transactional email with Resend

## Scope

PesaGuard uses Resend as the email transport for the communications outbox. Email is queued in the same durable notification pipeline as SMS, delivered by the communications worker, and updated by signed Resend webhooks. The legacy public-status subscription sender also uses Resend and shares the existing `POST /webhooks/resend` endpoint.

This integration covers outbound transactional/account notifications and provider delivery lifecycle tracking. It does not create a human mailbox or implement inbound customer email replies; `RESEND_REPLY_TO` must point to a mailbox or alias that is actually monitored.

Exception: scheduled verification-code and invitation-expiry reminders use dedicated
secure mailer reconstruction, but participate in the communications outbox and
encrypted delivery-capability lifecycle. They support transactionally created
outbox entries, worker leases, lifecycle validation, bounded retry, signed webhook
reconciliation, and provider-ID lookup. See [SECURE_REMINDER_DELIVERY.md](./SECURE_REMINDER_DELIVERY.md).

Organization onboarding submissions use the reusable `onboarding.application_submission_confirmation` email template. The submission worker queues it only after the application is persisted as submitted. The communications outbox handles Resend-primary delivery, SMTP failover, retries, and signed Resend delivery webhooks. Delivery errors do not roll back the application. The tracking link points to the authenticated `/onboarding/status` route and does not contain a session token.

## Notification catalog

`communications.email_catalog.EMAIL_CATALOG` contains the 93 event types in the PesaGuard email notification specification. `communications.email_catalog_spec.EMAIL_CONTENT_SPECS` stores the versioned subject, CTA, required and conditional fields, and product caveats for each type. The renderer creates matching plain-text and HTML, escapes all event details, and refuses to queue a message if required fields are missing. Every catalog message uses the shared, simplified PesaGuard branded shell with a consistent green palette, structured event details, and an event-specific CTA. Arbitrary HTML is never accepted.

The catalog renderer and notification-worker consumer are implemented. The current implementation audit identifies 50 of 93 catalog keys with production outbox producers; this is a partial integration, not end-to-end delivery verification. Producers either enqueue directly in the business transaction or publish an `email.catalog` notification event for the worker. Every producer must use its real business transition, tenant-scoped verified recipient, required detail fields, stable idempotency key, and durable retry behavior. Provider delivery and inbox receipt remain unverified; see [EMAIL_CATALOG_IMPLEMENTATION_AUDIT.md](./EMAIL_CATALOG_IMPLEMENTATION_AUDIT.md) for per-template status and blockers.

Backend workflows can publish one catalog event for each already-authorized recipient:

```python
event = build_notification_event(
    "email.catalog",
    tenant_id=tenant_id,
    recipient=authorized_user_id,
    context={
        "template_key": "report_generation_completed",
        "template_variables": {
            "organization_name": organization_name,
            "event_timestamp": occurred_at,
            "event_timezone": "Africa/Nairobi",
        },
        "event_details": {
            "report_id": report.id,
            "report_title": report.title,
            "report_category": report.category,
            "reporting_period": period_label,
            "generation_timestamp": occurred_at,
            "report_status": report.status,
            "file_format": report.file_format,
            "secure_download_link": "Open the report from your authenticated dashboard.",
            "link_expiration": expires_at,
            "access_instructions": "Sign in to PesaGuard to download the report.",
        },
    },
    event_id=report_event_id,
    delivery_channel="email",
)
publish_notification_event(event)
```

`event_details` uses the snake-case keys documented by the specification fields; `template_variables` supplies subject placeholders and event time data. The greeting and recipient address always come from the verified identity. The recipient is a user ID, never an email address supplied by the event. The notification worker resolves it against a verified identity in the same tenant, renders the email, and writes it to `communication_notifications` and `communication_outbox_entries` with a stable idempotency key and template version. Delivery remains asynchronous; provider acceptance is recorded as `accepted`, while signed Resend webhooks provide delivery status. A source workflow must retain/retry its event through its own outbox if event publication fails.

The existing communications preference endpoint accepts `email` and `push` channels. Opt-in digest/reminder templates are not queued unless the recipient has explicitly enabled email. Verification links, password-reset secrets, account-email changes, and invitation links stay on their existing dedicated flows. The scheduled verification-code and invitation-expiry reminders remain dedicated
secure senders but use the existing communications outbox and provider reconciliation
pipeline. Workspace activation has been reconciled with the catalog and queues the
`organization_provisioned_successfully` event through its tenant-scoped, idempotent
outbox; do not add a duplicate activation message. Billing templates remain disabled until billing is implemented. Every producer must be connected only to its documented business transition and authorized audience. Routine transaction events, callbacks, and ordinary background-job transitions must not be converted into email.

## Email Studio

The tenant and platform-admin dashboards use the same read-only 92-template
catalog and renderer; the message body is not copied into either frontend.
Templates are centrally managed (there is no UI editing, publishing, or approval
workflow). Catalog responses include category, audience, delivery timing,
required/optional fields, security notes, and the shared `PG-ORIGINAL` visual
design identifier.

Tenant endpoints are under `/api/v1/communications/email-studio`:

- `GET /catalog` requires `read:communications`.
- `POST /preview` requires `read:communications` and accepts only a template
  key. The server renders safe sample values; clients cannot provide recipient,
  tenant, HTML, or message details.
- `POST /test-send` requires `send:communications`, a verified active identity
  in the authenticated tenant, and an `Idempotency-Key`. It always targets
  that identity's own email. It queues a visibly marked sample through the
  durable outbox and respects existing email preferences and opt-in.

The platform-admin dashboard uses the corresponding
`/api/v1/admin/email-studio` endpoints. They require a live `platform-admin`
session with `manage:all_tenants`; the test-send recipient is still bound to
that authenticated administrator's verified identity. Developer-preview
sessions can browse the page but cannot call the protected admin endpoints or
send mail.

Secure authentication/invitation templates cannot be previewed or test-sent
through this module. Billing templates can be previewed but not sent until
billing is implemented. A successful test-send response means only that the
email was queued; it does not prove provider acceptance, delivery, or inbox
receipt. Test sends are not production workflow publishers and do not mean the
92 catalog events are all wired to business transitions.

## Sender identities

Use the verified `pesaguard.co.ke` sending domain. The centralized mailer selects
the sender from the notification purpose: verification uses `otp@`, account
security uses `security@`, onboarding uses `onboarding@`, alerts and
reconciliation use `alerts@`, and billing uses `billing@`. These identities can
be overridden with the matching `RESEND_FROM_OTP`, `RESEND_FROM_SECURITY`,
`RESEND_FROM_ONBOARDING`, `RESEND_FROM_ALERTS`, and `RESEND_FROM_BILLING`
settings. The catalog passes its event-specific purpose into this routing; it
does not force every message to use `RESEND_FROM_EMAIL`.

Reply-to is `support@pesaguard.co.ke`. Create and monitor that mailbox/alias
before using it. Every configured sender must be verified in Resend. Do not
change the root domain MX records for outbound-only Resend delivery.

## Runtime configuration

Set on both the API service (webhook receiver) and communications worker:

- `PESAGUARD_EMAIL_PROVIDER=resend`
- `RESEND_API_KEY`: server-side Resend API key with email-send permission
- `RESEND_FROM_EMAIL=notifications@pesaguard.co.ke`
- `RESEND_REPLY_TO=support@pesaguard.co.ke`

Set only on the API service:

- `RESEND_WEBHOOK_SECRET`: exact `whsec_...` signing secret for the Resend webhook.
- `RESEND_CONTACT_WEBHOOK_SECRET`: optional exact signing secret for the separate `POST /api/v1/webhooks/resend` public-contact endpoint. Set this when that URL has its own Resend webhook; otherwise the contact endpoint falls back to `RESEND_WEBHOOK_SECRET`.

Never put these values in frontend code, Git, public Cloudflare Pages variables, or request payloads. The email API does not accept caller-supplied sender addresses or provider selection.

## DNS and Resend setup

1. Add `pesaguard.co.ke` as a sending domain in Resend.
2. Publish the exact SPF and DKIM records Resend provides. Add/align DMARC for the domain after checking existing DNS policy; do not create conflicting SPF records.
3. Verify the domain in Resend.
4. Create a server-side API key restricted to sending email.
5. Configure the runtime variables in the active deployment profile. For the VPS, use the [deployment runbook](../../operations/VPS_DEPLOYMENT.md). Keep secrets out of GitHub, tickets and logs.
6. Register a Resend webhook pointing to `https://api.pesaguard.co.ke/webhooks/resend`.
7. Isolate the production webhook from unrelated applications before enabling it. Review suppression handling and tracking policy, then subscribe to `email.sent`, `email.delivered`, `email.delivery_delayed`, `email.opened`, `email.clicked`, `email.bounced`, `email.complained`, `email.failed`, and `email.suppressed`.
8. Copy the webhook signing secret into `RESEND_WEBHOOK_SECRET`.

The existing endpoint verifies Svix headers against the raw request body and rejects stale or invalid signatures. Webhook event IDs are deduplicated. It records public-status subscription events and updates matching tenant communications notifications in the same database transaction.

Resend assigns a unique signing secret to each webhook endpoint. If public-contact delivery events or inbound replies are enabled through `POST /api/v1/webhooks/resend`, configure that endpoint's secret as `RESEND_CONTACT_WEBHOOK_SECRET`; do not reuse the shared communications endpoint's secret.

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

The request body cannot override the sender, select another provider, or inject raw HTML. Catalog HTML is generated by the central event-specific renderer; other notification messages continue through the centralized mailer. Use a stable idempotency key per business event and recipient.

## Event policy and fallback

The Kafka notification worker applies `NotificationPolicyEngine` before it queues email:

- Routine transaction received/pending/success events are suppressed by default.
- High-value transactions can produce email alerts.
- Fraud, provider degradation/outage and reconciliation escalations can produce policy-approved email.
- Where email is a configured fallback for SMS, it is queued only after the SMS attempt becomes terminal, not alongside every SMS retry.
- Email fallback requires an explicit `recipient_email` in the event or its context.
- Every email is tenant-scoped and idempotent.
- If a Resend timeout, network failure, 5xx, or invalid success response leaves acceptance uncertain, do not immediately send the same message through SMTP. Keep the delivery retryable on Resend with the same logical idempotency key; the worker's bounded backoff is well inside Resend's documented 24-hour idempotency-key retention window ([Resend send-email API](https://resend.com/docs/api-reference/emails/send-email)). A definite provider rejection or missing Resend configuration can still use the configured SMTP failover. Never claim exactly-once delivery at the provider boundary.

## Delivery lifecycle

- Resend API acceptance -> `accepted` in PesaGuard. It is not described as delivered.
- `email.sent` -> sent.
- `email.delivered` -> delivered.
- `email.opened` / `email.clicked` -> engagement status.
- `email.bounced`, `email.complained`, `email.failed`, `email.suppressed` -> terminal failure/suppression state.
- Duplicate webhook deliveries are acknowledged idempotently.
- Out-of-order positive events do not regress a later delivered/opened state.
- An exact Resend message ID links a notification or authentication email. A status subscription can only be suppressed by its current provider message ID. A recipient address alone cannot establish ownership. An older event cannot revoke a newer confirmation.
- When a webhook arrives before the sender commits its provider ID, the receiver keeps a minimal pending record for a configured sender. It keeps the event type, email ID, event time when available, and a hash of the original body. It omits the recipient, subject, links and tags. Unknown IDs with an unrecognized or missing sender are acknowledged as ignored without storage. Use a dedicated production team and verify the API sees the worker's configured sender addresses before rollout.
- A status-only receipt does not create an unmatched tenant notification. Platform operators with communications permissions can review unassigned Resend receipts. Ordinary tenant users cannot list, replay or dismiss them.
- The handler returns a retryable 503 for failed database transactions. A processed duplicate requires a matching tenant delivery report. A conflict in event identity requires investigation. Status publication follows a successful commit and remains best effort.

## Recovery after webhook disablement

Keep production delivery paused until the cause is understood. Obtain explicit approval before configuration changes, test sends, replays, re-enablement and data repair. Preserve redacted provider attempts and origin logs first.

### Check the origin before changing the webhook

A Cloudflare 522 means Cloudflare timed out reaching the origin. Review [Origin Analytics](https://developers.cloudflare.com/support/troubleshooting/http-status-codes/cloudflare-5xx-errors/error-522/) for the exact path. Compare the assigned host address with proxied DNS privately. On the authorized VPS, use read-only GETs to compare the API, local HTTPS listener and public edge. These checks send no mail and never POST to the receiver.

```bash
curl --silent --show-error --max-time 15 --output /dev/null --write-out 'API %{http_code}\n' http://127.0.0.1:5001/readyz
curl --silent --show-error --max-time 20 --output /dev/null --write-out 'Nginx %{http_code}\n' --resolve api.pesaguard.co.ke:443:127.0.0.1 https://api.pesaguard.co.ke/readyz
curl --silent --show-error --max-time 30 --output /dev/null --write-out 'Edge %{http_code}\n' https://api.pesaguard.co.ke/readyz
```

For an origin-only CA use its approved trust bundle for the local TLS check. Keep certificate verification enabled. Check public readiness independently from outside the VPS.

| Observation | Next evidence to inspect |
|---|---|
| API unavailable or unready | Host power and resource history, container state, PostgreSQL and Redis readiness |
| API healthy, local HTTPS fails | Listener, certificate chain, Nginx upstream and error log |
| Both local checks healthy, edge returns 522 | DNS target, origin overrides, provider firewall, Cloudflare source ranges and host packet drops |
| Edge healthy, signed requests rejected | Exact route and secret, unchanged raw body, Svix headers, time synchronization and transaction errors |

### Reconcile missed receipts without resending messages

1. Include an overlap before the earliest failing event through confirmed recovery. Page through provider history, including successes, failures and the disabled interval. Review sends, suppressions and local pending records separately. Re-enablement alone cannot prove completeness.
2. Compare the provider event ID with the inbox and report, and the provider email ID with the correct tenant's communication and authentication records. Separate status-only messages and SMTP. Exclude other applications and hold ambiguous matches. With a restricted read-only database role, the following parameterized PostgreSQL query checks one candidate without returning personal content. Bind the Svix event ID as `$1` and the Resend email ID as `$2`.

```sql
SELECT 'receipt' AS source, tenant_id, processing_status AS state
FROM communication_webhook_events
WHERE provider = 'resend' AND provider_event_id = $1
  AND COALESCE(payload->'data'->>'email_id', payload->'data'->>'id') = $2
UNION ALL
SELECT 'report', tenant_id, status FROM communication_delivery_reports
WHERE provider = 'resend' AND provider_event_id = $1
UNION ALL
SELECT 'notification', tenant_id, status FROM communication_notifications
WHERE provider = 'resend' AND provider_message_id = $2
UNION ALL
SELECT 'auth', tenant_id, delivery_status FROM email_notifications
WHERE provider = 'resend' AND provider_message_id = $2
UNION ALL
SELECT 'public-status', NULL, event_type FROM public_status_email_webhook_events
WHERE provider_event_id = $1 AND provider_email_id = $2;
```

3. Skip already committed matches. Review complaints, suppressions and hard bounces first. For a verified pending communications receipt with a newly confirmed local owner, use the authorized inbox replay with the **local row ID**. It reprocesses communications only. For a missing, attributable callback use [Resend webhook replay](https://resend.com/docs/webhooks/retries-and-replays) after enabling the healthy endpoint. Never replay an outbound dead letter for delivery reconciliation. Never fabricate a signature or repeat an OTP or onboarding action.
4. Check one approved canary before small batches. Validate exactly one report and the intended tenant state, including the effects of a duplicate. Record provider event time separately from local processing time. Keep unavailable history unresolved until independently evidenced. Stop on recurrence of 522, 503, signature failure, unexpected pending records, conflicting ownership or duplicate effects. Preserve the last verified checkpoint and use the approved rollback plan.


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
