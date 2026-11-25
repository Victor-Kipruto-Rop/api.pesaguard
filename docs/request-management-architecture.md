# PesaGuard Request Management Architecture

## Unified record

The existing `public_contact_enquiries` table is the unified request record. It is extended with optional tenant, requester, category, request-type and assignment metadata. The public tracking implementation continues to use the same record instead of duplicating request storage.

No department table or department routing is introduced.

## Persistence added

- `request_categories`
- `request_types`
- `request_assignments`
- `request_attachments`
- `request_approvals`
- `request_escalations`
- `request_sla_policies`
- `request_sla_events`
- `request_resolution_records`

The existing append-only `public_contact_status_history`, `public_contact_messages`, `public_contact_internal_notes`, `public_contact_activities` and public tracking session records remain authoritative supporting entities.

## Lifecycle

The server state engine supports:

- draft
- submitted/new
- received/open
- under review
- assigned
- in progress
- awaiting information
- approved
- on hold
- escalated
- resolved
- awaiting confirmation
- reopened
- closed
- rejected
- cancelled

Every transition must use `record_status_transition()`, which validates the source/target pair and records an append-only status event. Direct arbitrary status updates remain prohibited.

## Central processing

All incoming requests use the PesaGuard administrator queue. Individual staff assignment uses `request_assignments` and does not remove administrator oversight.

## Security

- Tracking requires a verified email OTP and short-lived bearer session.
- Internal notes use the existing administrator-only model.
- Customer-visible messages use `PublicContactMessage`.
- Attachments use restricted visibility metadata and a private object key; production storage must remain private and tenant-scoped.
- Administrative endpoints retain `manage:all_tenants` authorization.
- Tenant context must be verified on every authenticated customer mutation.

## Notifications and SLA

Existing public submissions enqueue customer confirmation and administrator notification records. Existing support SLA calculation uses UTC-aware business-time deadlines. The new migration records configurable policy fields and SLA events, but scheduled warning/breach workers and automatic confirmation closure are not yet complete.

## Remaining implementation

- Authenticated `/requests` center and wizard
- Tenant-scoped customer API
- Attachment upload/download endpoints
- Multi-step approval UI and workflow engine
- Complete category/type configuration UI
- Reports, CSV exports and audit UI
- Scheduled SLA/notification workers
- End-to-end tenant cross-access tests
