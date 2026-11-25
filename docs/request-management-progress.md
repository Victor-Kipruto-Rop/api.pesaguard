# PesaGuard Request Management Implementation Progress

## Current baseline

Repository baseline before request implementation work:

- Public repository baseline: `e659262222eeabb071aeefb83fa6b81b28524e7a`
- Existing worktree modifications were preserved.

## Implemented and verified

### Migration

- Added `20261230_request_management`
- Added no department tables.
- Added configurable category/type foundation.
- Added optional assignment records.
- Added private attachment records.
- Added approval, escalation, SLA event and resolution records.
- Seeded the 15 requested initial categories.
- Confirmed Alembic sees the migration as the sole migration head.

### Backend

- Extended `PublicContactEnquiry` with tenant, requester, category and request-type fields.
- Added SQLAlchemy models for categories, types, assignments, attachments, approvals, escalations, SLA policies/events and resolutions.
- Extended the server-side status policy with draft, submitted/received compatibility, assigned, under review, awaiting information, approved, on hold, escalated, resolved, awaiting confirmation, reopened, closed, rejected and cancelled states.
- Added centralized admin blueprint endpoints for:
  - Category listing/creation
  - Central queue
  - Accept
  - Assign
  - Request information
  - Hold
  - Resume
  - Approve
  - Reject
  - Escalate
  - Resolve
  - Close
- Added public resolution confirmation and request-review reopening through the existing tracking session.

### Frontend

- Existing public `/track-request` flow remains integrated.
- Added `/api/request-tracking/confirm-resolution`.
- Added resolution-confirm and request-review controls to the tracked request details UI.
- Added `/admin/requests*` route aliases.
- Added admin sidebar request routes.
- Reused the existing Contact Inbox as the central request dashboard/queue.
- Added lifecycle action controls to the existing contact workspace.
- Added typed dashboard API wrappers for accept, assign, information, hold, resume, approve, reject, escalate, resolve and close.

### Tests

- Python lifecycle/request suites: 19 passing tests.
- Public Next.js TypeScript check: passing.
- Dashboard TypeScript check: passing.
- Dashboard isolated Vite build: passing.
- Alembic migration head check: passing.

## Verification not yet completed

- Database migration execution against a real PostgreSQL test database was not executed.
- The attached full UI specification is not complete.
- Customer `/requests`, `/requests/new`, `/requests/:requestId` and `/requests/history` pages are not implemented.
- Customer authenticated tenant-center APIs are not implemented.
- Draft persistence is not implemented.
- Attachment upload/download endpoints are not implemented.
- Approval center, escalation center, SLA management, category administration and reports remain frontend/backend partial.
- Scheduled SLA warning/breach jobs are not implemented.
- Notification events for all lifecycle actions are not complete.
- Full tenant cross-access and attachment authorization tests are not complete.
- Production staging/deployment was not performed.

## Remaining blockers

1. Complete the authenticated customer request API and tenant context.
2. Implement private attachment upload, scan and signed/object-key access.
3. Extend the admin workspace with dedicated detail, approvals, SLA and audit routes.
4. Implement scheduled SLA workers and notification event idempotency.
5. Add end-to-end tenant isolation and lifecycle tests.
6. Run PostgreSQL migration and full application build checks in the authorized environment.
