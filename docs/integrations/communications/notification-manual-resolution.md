# Notification manual resolution

Only `platform-admin` principals may resolve provider outcomes. Tenant users remain
tenant-scoped and cannot resolve platform-wide records. The API requires
`manage:communications`.

`POST /api/v1/communications/provider-outcomes/{notification_id}/resolve`
requires an idempotency key, reason (at least 10 characters), evidence reference,
and explicit confirmation for delivered/failed/rejected actions. Terminal
delivery confirmation requires a provider message ID.

Resolution history is immutable and stores a recipient hash, previous/new states,
operator ID, reason, evidence reference, provider message ID, and timestamp. It
does not store credentials or secret-bearing links.
