# Secure reminder delivery

## Failure mode and scope

Verification and invitation-expiry reminders previously used an audit/deduplication
marker but sent directly from the scheduler. A crash after writing the marker, or a
Resend timeout after submission, could leave the reminder unresolved. The database
held only OTP HMAC digests and invitation-token SHA-256 digests, so a later worker
could not reconstruct the original message safely.

This implementation extends the existing communication notification and outbox
pipeline. The scheduler transaction commits the notification, outbox row, audit
marker, and encrypted delivery capability together. Outbox metadata contains only
IDs, purpose, lifecycle timestamps, and non-secret message context.

## Replay architecture

The worker-only delivery capability uses AES-256-GCM. It stores only the short-lived
material needed by the existing mailer: a six-digit OTP for a verification reminder
or an invitation token for an invitation-expiry reminder. The authentication domain
continues to store only its existing verifier (OTP HMAC or invitation-token digest).

Authenticated associated data binds ciphertext to capability ID, notification ID,
tenant, normalized recipient, purpose, associated OTP/invitation, expiry, and key
version. A wrong binding, unavailable key, expired capability, or authentication
failure prevents delivery. Capabilities are deleted after provider acceptance,
verified provider outcome, or expiry. They are separate from audit history and are
never returned by API or operations routes.

The key is dedicated to email delivery capabilities; do not reuse an OTP pepper,
JWT, webhook, provider, or general application encryption key. Configure a random
32-byte key as base64:

```text
PESAGUARD_EMAIL_DELIVERY_ENCRYPTION_KEY=<base64-encoded-32-random-bytes>
PESAGUARD_EMAIL_DELIVERY_KEY_VERSION=1
```

For rotation, deploy the new current key and version while retaining the prior key
and its version in `PESAGUARD_EMAIL_DELIVERY_ENCRYPTION_KEY_PREVIOUS` and
`PESAGUARD_EMAIL_DELIVERY_KEY_PREVIOUS_VERSION`. Keep the prior key available until
all pending capabilities using it have been delivered, invalidated, or expired.
Do not remove the previous key based only on elapsed deployment time; verify the
capability table first. Missing or malformed production key material fails closed.

## Lifecycle and delivery rules

* Verification reminder scheduling issues one OTP for that explicit reminder event,
  under the existing cooldown, attempt, and five-minute expiry rules. A retry reuses
  that OTP; it does not issue another. Delivery rechecks account/email state, the
  current challenge, expiry, consumption, attempts, and event identity.
* Invitation issuance stores a separate, event-bound encrypted capability alongside
  the token digest. When the expiry reminder is scheduled, the transaction attaches
  that original capability to the reminder notification and creates its audit,
  notification, and outbox records. Scheduling and delivery retries never replace
  the invitation token or change its digest/expiry. A deliberate invitation resend
  is a new issuance event: it invalidates the prior capability and stores a new one
  in the same transaction as the updated invitation token digest and expiry.
  Delivery checks that the invitation remains pending and current for its
  organization/recipient, and uses the captured organization, inviter, role, and
  expiry snapshot.
* Extending an invitation invalidates any staged reminder capability. Since an
  expiry extension does not itself issue a new token, use the explicit resend
  operation to create a fresh invitation issuance before expecting a later
  expiry reminder.
* Acceptance, revocation, replacement, expiry, email/account changes, or token
  invalidation suppress delivery. An invalid reminder is cancelled; it is not
  silently given a replacement credential.
* Invitations issued before delivery-capability storage was deployed cannot be
  reconstructed from their one-way token digest. Their reminder is marked
  unrecoverable and dead-lettered; operators must use the normal explicit resend
  flow rather than silently minting a token during reminder scheduling.
* Provider acceptance is not delivery. Verified Resend webhook events update the
  existing notification and its audit record idempotently; later delivery status is
  not inferred from the send response.

## State and recovery policy

The existing outbox states remain `pending`, `leased`, `retrying`, `completed`, and
`dead_letter`. The notification's provider outcome distinguishes
`not_submitted`, `submission_rejected`, `outcome_unknown`, `accepted`, `delivered`,
`bounced`, `complained`, and `failed`. Attempt records retain per-attempt status,
provider ID, safe error code, and timestamps.

Workers claim outbox rows under row locks and a lease. An expired lease is treated
conservatively as `outcome_unknown`, because a worker may have submitted before it
crashed. For Resend, retries of an uncertain submission retain the same logical
notification, content, and idempotency key and are bounded to 23 hours, below
Resend's documented 24-hour idempotency-key retention. The application does not
claim that Resend guarantees idempotency beyond its documented window.

If no provider message ID or webhook establishes the outcome, PesaGuard does not
search by application idempotency key. When a provider message ID exists, the
worker can retrieve the official Resend email record and reconcile its last event.
Otherwise it preserves uncertainty and dead-letters the item after the safe replay
window rather than blindly sending a second copy. An authorized operator may also
inspect provider logs and webhook evidence. Do not manually replay an
`outcome_unknown` event unless provider evidence establishes the original was not
accepted. The generic dead-letter replay path cannot make an expired or ambiguous
credential valid.

Resend webhook signature verification remains at the existing Svix/raw-body
boundary. Repeated event IDs are idempotent; known events reconcile the same
notification by provider message ID, and unknown events remain available in the
existing webhook inbox for investigation. Out-of-order status events do not regress
delivery state.

## Sequence diagrams

Successful delivery:

```mermaid
sequenceDiagram
    participant S as Reminder scheduler
    participant DB as Database
    participant W as Outbox worker
    participant R as Resend
    participant H as Resend webhook
    S->>DB: Begin transaction
    S->>DB: Create audit marker, notification, outbox, encrypted capability
    S->>DB: Commit
    W->>DB: Claim row with lease; record attempt; commit
    W->>DB: Validate live token/invitation lifecycle and decrypt capability
    W->>R: Submit exact message with stable idempotency key
    R-->>W: Accepted + provider message ID
    W->>DB: Mark accepted, complete outbox, delete capability; commit
    R->>H: Signed delivery event
    H->>DB: Verify signature and update same notification idempotently
```

Uncertain provider outcome:

```mermaid
sequenceDiagram
    participant W as Outbox worker
    participant R as Resend
    participant DB as Database
    participant H as Resend webhook
    W->>DB: Claim row and persist attempt
    W->>R: Submit exact message with stable idempotency key
    R--xW: Timeout; acceptance is unknown
    W->>DB: Mark outcome_unknown; schedule bounded retry; preserve capability
    alt Provider webhook establishes original outcome
        R->>H: Signed event with message ID
        H->>DB: Verify and reconcile existing notification
    else Still within Resend idempotency retention
        W->>R: Retry identical request and same idempotency key
        R-->>W: Existing or new submission response
        W->>DB: Persist provider outcome
    else Outcome remains unknown after safe window
        W->>DB: Dead-letter; preserve explicit uncertainty
        Note over W,DB: No blind resend after idempotency retention expires
    end
```

## Migration and operations

The schema changes are migrations
`20261248_secure_email_reminder_delivery` and
`20261251_stage_invitation_delivery_capabilities`. Apply them with the repository's
normal Alembic deployment process:

```bash
alembic upgrade head
```

Rollback of only the latest schema change is
`alembic downgrade 20261250_mpesa_callback_inbox`. Returning to
`20261247_merge_mpesa_heads` also removes encrypted capabilities and
provider-outcome columns. Either rollback must only be done after the application
has stopped creating/processing these records and the impact on pending reminders
has been reviewed. Migration execution and rollback against production are
deployment operations and have not been performed as part of code validation.

For an incident:

1. Inspect outbox status, attempt timestamps, provider message IDs, and the webhook
   inbox using the existing authorized communications operations surface.
2. Do not expose ciphertext, decrypted OTPs/tokens, or full URLs in diagnostics.
3. If an event is `outcome_unknown`, establish provider acceptance from Resend or
   signed webhook evidence. If it cannot be established, leave it unresolved and
   dead-lettered; do not force a resend after the idempotency window.
4. For unrecoverable/expired capabilities, initiate a new verification or
   invitation issuance through the normal business flow.
5. After key rotation, verify no pending capability references the old key version
   before removing the previous key.

## Verification status and known limitations

Automated tests cover encrypted capability authentication/binding, tampering,
missing keys, expiry, key rotation, reminder enqueueing, duplicate scheduler
execution, OTP reuse after an uncertain result, and invitation expiry preservation.
Tests use mocked mailers and do not send live email.

The authorized dead-letter view exposes provider outcome/message ID without
capability contents; replay rejects unresolved `outcome_unknown` records. Provider
lookup is supported only by persisted Resend provider message ID, not by application
idempotency key. Signed Resend webhooks remain the delivery source of truth.
Production migration/rollback, deployed secret provisioning, real webhook delivery,
alert destination delivery, and provider-side uncertain-outcome recovery remain
external verification items.
