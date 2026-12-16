# Organization onboarding notification failures

## Triage

1. Find the application/reference and notification ID.
2. Check outbox status, attempt count, provider message ID, and provider outcome.
3. Inspect the signed webhook inbox before replay.
4. Never replay `OUTCOME_UNKNOWN` from a timeout without evidence.
5. For expired/consumed authentication capability, require a new explicit business event.
6. For provisioning failure, use sanitized stage/error classification and do not expose secrets.

## Recovery

- Retry only transient provider failures or a supported reconciliation result.
- Dead-letter permanent failures and terminal invalid lifecycle events.
- Reissue invitations or verification credentials through normal business flows.
- Preserve audit history and do not resend due solely to a duplicate queue message.
