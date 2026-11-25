# PesaGuard Centralized Request Management Audit

## Existing foundations reused

- `public_contact_enquiries` is the existing persisted request record for sales, support and general website requests.
- `public_contact_status_history` is append-only and already stores actor, previous state and new state.
- `public_contact_messages` separates customer-visible communication from other message types.
- `public_contact_internal_notes` provides administrator-only notes.
- `public_contact_activities` provides administrative activity records.
- `public_request_tracking_sessions` provides OTP-verified, short-lived public tracking access.
- `public_sales_support.py` provides idempotent submission, reference generation, SMTP/Resend notification enqueueing and support SLA deadlines.
- `support_sla.py` provides UTC business-time SLA calculation, priority targets, business days and holidays.
- `public_contact_admin.py` provides statistics, queue filters, assignment, reply, notes, escalation, resolution and notification retry.
- `app.pesaguard` already contains a `Contact Inbox` route protected by `manage:all_tenants`.
- `public.pesaguard` already contains `/track-request` and secure public request tracking APIs.
- R2 and existing onboarding evidence storage support secure private objects.

## Architectural decisions

- PesaGuard uses one centralized administrator request queue.
- Departments are not created or required.
- Individual staff assignment remains optional and is represented by `request_assignments`.
- `PublicContactEnquiry` is the unified request record. Separate request and enquiry tables are not created.
- `PublicContactStatusHistory` remains the append-only status history.
- Public tracking does not expose private customer data from a reference alone; email OTP and a short-lived bearer session are required.
- Settlement and transaction requests remain reconciliation/investigation requests. PesaGuard does not implement financial settlement execution.

## Implementation gaps found

- The existing public request record does not yet provide authenticated organization membership on every request mutation.
- Request draft persistence is not implemented.
- The customer `/requests` center and request wizard are not implemented.
- Request attachments do not yet have working upload/download endpoints.
- Approval, escalation and assignment need dedicated workflow records and UI actions; foundation tables exist, but not all admin endpoints are complete.
- Dedicated SLA instance/pause/resume policies are only partially represented.
- Categories and types are persisted, but the customer/admin configuration UI is incomplete.
- Request reporting exports and audit reporting pages are incomplete.
- Background SLA warnings, breaches and automatic confirmations are not implemented.
- Full multi-step approvals and configurable workflow transitions are not implemented.
