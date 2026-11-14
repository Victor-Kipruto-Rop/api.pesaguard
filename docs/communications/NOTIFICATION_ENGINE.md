# PesaGuard notification engine

## Architecture

The notification subsystem is asynchronous. Transaction and reconciliation producers publish events to the existing Kafka notification topic. The communications consumer resolves tenant-scoped verified identities, applies policy, creates in-app inbox records, queues channel notifications in the communications outbox, and records digest membership. Provider delivery remains the responsibility of the communications outbox worker.

The worker enforces tenant/channel hourly quotas with an atomic Redis Lua counter before contacting Resend, TextBee or the webhook dispatcher. Quota deferrals release the lease and do not consume the provider retry budget. When Redis is unavailable, ordinary delivery fails closed and is deferred; critical notifications can proceed so security escalation is not silently suppressed.

## Tenant preferences API

- `GET /api/v1/notification-settings`
- `PATCH /api/v1/notification-settings`

Both endpoints derive tenant and user identity from the authenticated session. They never accept a tenant identifier from the request body. Read access requires `view:settings` or `manage:settings`; updates require `manage:settings`.

Supported settings:
- Digest cadence: realtime, hourly, daily or weekly.
- IANA timezone (default `Africa/Nairobi`).
- Exact decimal high-value threshold and ISO currency code.
- In-app, email, SMS and webhook channel toggles (webhook is opt-in).
- Per-tenant email, SMS and webhook hourly limits.
- Quiet-hours start/end and tenant-wide notification enablement.

## Digest processing

`record_digest_event` stores a tenant-scoped immutable event membership row with a unique (tenant, event, recipient) key. Digest windows are calculated in the tenant timezone and persisted as UTC boundaries. Amounts use PostgreSQL NUMERIC / Python Decimal; a digest cannot combine currencies. Duplicate event delivery does not increase counts or totals.

The communications worker calls `queue_due_digests` on its normal polling loop. Closed digest windows are rendered into one email and enqueued through the existing `NotificationService` and durable communications outbox. The digest stores the communication notification ID. Provider callbacks update digest delivery state. Enqueue/configuration failures leave the digest retryable.

Digest events are currently collected from the supported transaction lifecycle event types when a verified, active, tenant-owned email identity is resolved. High-value events bypass the digest stream and remain eligible for immediate policy evaluation.

## Delivery and failure behavior

- The communications outbox is durable and leased; workers can recover expired leases.
- Provider retry limits and dead-letter state remain in the communications outbox.
- Redis quotas are shared across worker processes and isolated by tenant and channel.
- Quota deferrals do not consume provider attempt limits.
- Critical events can override quiet hours and Redis unavailability; this is deliberately narrow.
- Routine successful transactions do not create one tenant inbox entry each. They remain visible in the ledger and can be summarized in digests.
- Unsupported event types fail closed rather than defaulting to email.

## Migrations and deployment

Apply the Alembic migration after the notification inbox migration:
`20261115_notification_engine` follows `20261114_user_notification_inbox`.

Webhook fan-out uses the existing tenant-owned WebhookConfig records and WebhookManager from the communications worker, not the transaction request path. Endpoint registration continues to use the existing webhook API. The dispatcher revalidates HTTPS destinations, pins public DNS resolution, signs payloads with HMAC, protects audit payloads and records per-endpoint delivery attempts. Only a bounded allowlist of event context fields is included in notification webhook payloads. Webhook delivery failures remain visible in the existing webhook delivery history.

Required runtime dependencies:
- PostgreSQL with the new migration applied.
- Existing Redis service exposed through `REDIS_URL`.
- Existing Kafka notification topic and communications consumer.
- Existing Resend credentials and verified sender for email.
- Existing TextBee API key and tenant-owned default SMS device for SMS.

No provider secret belongs in the dashboard or in a source-controlled environment file. Configure secrets in the deployment platform.

## Operational checks before enabling

1. Run the notification-engine unit tests and the full communications test suite.
2. Confirm migration upgrade and downgrade on an isolated database.
3. Confirm the Redis rate limiter from multiple worker processes.
4. Publish duplicate events and verify digest membership is idempotent.
5. Verify timezone boundaries, currency separation and digest arithmetic.
6. Stop a worker mid-delivery and verify lease recovery.
7. Simulate Resend and TextBee outages and verify retries / DLQ.
8. Verify provider callbacks update communication and digest states.
9. Test tenant A cannot read or mutate tenant B preferences, digests or delivery history.
10. Run a multi-tenant load test before enabling high-volume digest schedules.

## Known integration boundary

Webhook notifications are queued through the communications outbox and dispatched by the background worker. The webhook toggle is off by default and only active subscriptions matching the event type receive signed callbacks. Verify webhook delivery history and provider quotas during staging.

## Event ingestion and consumer operations

The Kafka notification consumer runs as a dedicated worker process, separate from the communications outbox delivery worker. It consumes `PESAGUARD_NOTIFICATION_TOPIC` with manual per-record offset commits. The database transaction commits before the corresponding Kafka offset is acknowledged; processing failures leave the offset uncommitted and restart the consumer with backoff.

Malformed JSON and invalid event envelopes are persisted to `notification_event_dead_letters` before their offsets are acknowledged. Delivery failures remain in the communications outbox dead-letter state. The two queues serve different failure domains and must both be monitored.

The dedicated Render worker and local Compose service are included in the Blueprint. Adding the Render worker creates an additional billable service when the Blueprint is synchronized; review the plan and cost before syncing. The release workflow and PowerShell staging deploy script deploy the same immutable image digest to this consumer as to the API and other workers.
