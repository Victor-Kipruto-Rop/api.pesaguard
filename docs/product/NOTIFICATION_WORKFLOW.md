# Notification Workflow

> Design and operating reference for **Product / Notification Workflow**.

## Purpose

This document defines the role of **Notification Workflow** within PesaGuard. It provides a durable reference for customer outcomes, scope boundaries, workflows, roles, and product decisions, with enough detail for implementation, review, operations, and future change.

## Current position

PesaGuard currently runs a Flask and SQLAlchemy backend with PostgreSQL as the production store, Redis and RQ for asynchronous work, Kafka for event transport, and Alembic for schema migration. M-Pesa/Daraja is the active payment scope. Capabilities described here must be marked as implemented, in progress, or planned rather than implied.

## Design principles

- **Tenant isolation:** every query, mutation, export, cache key, event, audit record, and replay operation carries an authorized tenant and provider-account scope.
- **Durability first:** acknowledge work only after the required durable state or idempotency record is written.
- **Explicit contracts:** validate input, normalize provider data, return stable error shapes, and version public interfaces.
- **Safe failure:** retry transient failures with bounded backoff; dead-letter malformed or exhausted work; never silently discard financial events.
- **Evidence by default:** correlation IDs, structured logs, metrics, append-only audit events, and operator actions must explain what happened.
- **Migration discipline:** use Alembic revisions, backfill safely, and keep compatibility paths deliberate.

## Scope

### Included

- The responsibilities and interfaces implied by this document.
- PostgreSQL persistence and tenant-aware data access.
- Authentication, authorization, validation, observability, and recovery controls.
- Focused tests for normal paths, boundary conditions, isolation, retries, and failure recovery.

### Excluded

- Unscoped cross-tenant access or undocumented administrative bypasses.
- Production schema creation through `Base.metadata.create_all()`.
- Storing plaintext credentials, API keys, tokens, or provider secrets.
- Expanding payment rails beyond the approved product scope without a separate decision.

## Reference workflow

1. Authenticate the caller or verify the provider signature.
2. Resolve tenant and provider-account identity from trusted context.
3. Validate and normalize the request or event.
4. Enforce idempotency before performing a side effect.
5. Persist the durable record and audit event in a transaction.
6. Publish or enqueue work through the outbox or worker boundary.
7. Reconcile, notify, measure, and expose a traceable result.

## Interfaces and invariants

- Public API routes belong under `/api/v1` unless a documented compatibility alias exists.
- IDs are not globally trusted: detail lookups must include tenant and account predicates.
- A retry must be safe to run more than once.
- A successful response must not claim durable processing when the required persistence step failed.
- Audit entries are append-only and must not contain secret material.

## Security and privacy

Use least privilege, short-lived credentials, hashed API keys, explicit scopes, expiry, revocation, rotation, and last-used metadata. Redact sensitive fields at logging boundaries. Apply retention and archival policies by tenant, legal hold, and residency requirements.

## Operations

Monitor request success and latency, reconciliation health, database pool health, Kafka and outbox lag, retry and dead-letter rates, provider errors, audit delivery, and backup freshness. Every alert should identify an owner, a runbook, a severity, and a recovery target.

## Validation

At minimum, validate syntax and imports, focused unit behavior, cross-tenant isolation, migration compatibility, API contract behavior, and failure/retry paths. For integration changes, run the PostgreSQL, Redis, and Kafka checks when those services are available and record unavailable dependencies explicitly.

## Open work

- Replace this design baseline with implementation-specific diagrams, schemas, examples, and measured SLOs as the capability matures.
- Link the final implementation, migration revision, tests, dashboards, and runbook from this document.
- Review this document whenever the public contract, ownership boundary, or recovery behavior changes.

## Firebase Cloud Messaging implementation (Android push)

### Implemented delivery path

- Authenticated device registration uses `POST /auth/devices/{device_id}/push-token`; revocation uses `DELETE /auth/devices/{device_id}/push-token`.
- FCM tokens are encrypted at rest in `user_devices.fcm_token_encrypted`; they are never returned by device-list APIs. Device revocation clears the token.
- Alembic revision `20261104_add_device_fcm_tokens` adds the encrypted token and update timestamp columns.
- `push` is a first-class communications channel backed by `FirebaseMessagingProvider`.
- Push notifications are persisted as `CommunicationNotification` records and queued through the existing `CommunicationOutboxEntry` lease/retry/dead-letter mechanism. Firebase is called by the communications worker, never by an M-Pesa callback handler.
- Kafka notification events are eligible for FCM only when they include an explicit `recipient` user ID. There is no implicit tenant-wide broadcast.
- `build_notification_event` now assigns a stable event ID and accepts an explicit recipient; `publish_notification_event` refuses to publish without tenant, recipient and event ID. Transaction, reconciliation and fraud event builders accept a recipient argument. Source workflows must publish only after the business transaction commits and should retain/retry failed publication through their durable source outbox.

Example source-workflow contract (the user ID must come from the authenticated tenant membership/recipient policy, never from untrusted callback data):

```python
event = transaction_notification_event(
    transaction_summary,
    tenant_id=authorized_tenant_id,
    recipient=authorized_user_id,
)
session.commit()  # commit the business event first
if not publish_notification_event(event):
    # Persist/retry this event through the source workflow's durable outbox.
    record_notification_publish_retry(event)
```

The sample's `record_notification_publish_retry` represents the source workflow's existing durable retry mechanism; it must be implemented by that workflow before treating event publication as lossless.
- Supported domain-event mappings are transaction received/pending/failed, reconciliation exception/mismatch/completed, report ready, suspected/confirmed/blocked fraud, MFA-required security events, and provider degraded/failed. Provider messages are fixed templates, not caller-supplied text.
- FCM payloads are data-only and contain only `event_type`, stable `event_id`, generic `title`, and generic `body`. No transaction amount, customer details, phone number, account reference, Daraja payload, or other financial PII is sent.
- The Android app persists accepted events in its local notification center and displays system notifications subject to Android notification permission.

### Required runtime configuration

- `PESAGUARD_FIREBASE_SERVICE_ACCOUNT_JSON` must be configured as a Render backend secret containing the Firebase Admin service-account JSON. Never commit this JSON, add it to Android resources, or print it in logs.
- `PESAGUARD_PAYLOAD_ENCRYPTION_KEY` must be configured and stable across deployments so stored device tokens remain decryptable.
- Apply Alembic revision `20261104_add_device_fcm_tokens` before enabling token registration in the deployed backend.
- The Android Firebase project must register every application ID used by the Gradle build variants and the matching `google-services.json` must be supplied to the Android build. The config file is intentionally absent from source control until the real project config is supplied.
- Enable Firebase Cloud Messaging in the same Firebase project, verify Android app signing fingerprints for the distribution build, and use a physical device or emulator with Google Play services.
- Run the communications worker continuously with access to the same database and the FCM service-account secret.

### Operations and acceptance

1. Register a device after authenticated login; verify only the caller's active device row receives the encrypted token.
2. Rotate the FCM token; verify the stored ciphertext changes and no plaintext token is returned.
3. Enqueue a push notification with an explicit tenant and user recipient; verify the outbox lease is claimed and the FCM provider is invoked by the worker.
4. Verify transient send failures retry with bounded backoff and exhausted entries dead-letter; verify replay is possible through the existing outbox replay operation.
5. Revoke the device or log out; verify its FCM token is cleared and it receives no future notifications.
6. Test foreground, background, and process-killed delivery, notification permission denied/granted, token rotation, invalid token cleanup, duplicate Kafka delivery, and cross-tenant/user isolation.
7. Monitor queued, retrying, completed, and dead-letter outbox counts plus FCM provider errors. Never log token values or service-account JSON.

### Remaining production gates

The implementation is not production-active until the migration is applied, the real Firebase project configuration and server secret are supplied, the worker is deployed, the event producers publish recipient-addressed notification events, and end-to-end delivery passes on a real Android device. The current Kafka consumer supports recipient-addressed notification events; source workflows that publish these events must set the authenticated recipient explicitly. Do not infer recipients by broadcasting to every member of a tenant.

### Durable FCM delivery worker

The FCM transport now has a dedicated PostgreSQL outbox:
- Migration: `20261104_add_fcm_push_outbox` (after `20261104_add_device_fcm_tokens`).
- Enqueue from the same SQLAlchemy transaction as the originating business event using `communications.fcm_outbox.enqueue_fcm_push(session, tenant_id=..., user_id=..., event_type=..., event_id=...)`.
- The caller must supply an explicit, authorized user recipient. Do not infer recipients from a tenant ID or broadcast sensitive operational events to every tenant member.
- Idempotency is enforced by `(tenant_id, user_id, event_id)`; reusing an event ID with a different event type is rejected.
- Worker command: `python -m pesaguard_backend_pipeline.communications.fcm_worker`.
- The worker claims rows with database row locks, uses expiring leases, retries with bounded exponential backoff, and dead-letters exhausted entries. A worker crash leaves a lease that becomes reclaimable after expiry.
- The sender emits fixed, data-only templates. Transaction amounts, customer identifiers, phone numbers, callback payloads, and credentials are not included in push data.
- FCM delivery is best-effort transport, not a financial state transition. The database remains authoritative.

### Deployment checklist

1. Apply Alembic migrations through the new FCM outbox revision.
2. Set `PESAGUARD_FIREBASE_SERVICE_ACCOUNT_JSON` as a secret on the backend and FCM worker. The value is the Firebase service-account JSON string. Never add it to Git, Android resources, build logs, or the APK.
3. Deploy a separate Render Background Worker from the same backend image/repository with command `python -m pesaguard_backend_pipeline.communications.fcm_worker`. Give it the same database connectivity and Firebase secret as the API. Set `PESAGUARD_FCM_POLL_SECONDS` and `PESAGUARD_FCM_BATCH_SIZE` only if defaults need adjustment.
4. Configure each Android application ID in Firebase and supply the matching `app/google-services.json` to the Android build. The app currently supports the package variants documented in its README.
5. Wire each business event producer to enqueue for the exact user IDs authorized to receive that event in the same database transaction. Do not call the FCM sender directly from a Daraja callback or reconciliation request.
6. Verify token rotation, explicit token revocation, tenant/user isolation, duplicate event suppression, retry/dead-letter recovery, Android 13+ notification permission, and foreground/background/killed-app delivery on physical devices.

### Current integration boundary

The durable outbox, worker, authenticated token endpoints, encrypted token storage, and fixed-template sender are implemented. The outbox deliberately exposes an explicit-recipient enqueue API; individual transaction, reconciliation, report, and security event producers still need to pass their authorized recipient user IDs at their own commit boundary. FCM is not production-active until those producer hooks, the migration, Firebase secrets/configuration, worker deployment, and real-device checks are complete.

