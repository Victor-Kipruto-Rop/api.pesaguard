# PesaGuard Request Tracking Implementation Report

**Updated:** 2026-11-24  
**Scope:** Public Contact, Sales, and Support request tracking. Assisted onboarding remains on its existing separate workflow.

**Current workspace status:** The embedded Next.js dashboard has been removed from the public website. The API request-tracking functionality remains, but there is no public-site Contact Inbox UI.

## Summary

Implemented a secure request-tracking flow over the existing `PublicContactEnquiry` records. The public website uses email verification and a server-held tracking cookie; the API serves only data for the verified request; customer messages and lifecycle transitions are persisted and staff notifications use the existing communications outbox. The implementation snapshot extended the then-existing Contact Inbox; that UI has since been removed from the public website.

This is not a complete specialist service-management rollout. Request attachments are unavailable until private durable storage and malware scanning are implemented. Staff authorization remains platform-admin-only, and `operations.pesaguard` remains an orchestration repository rather than application source. No staging/production migration or deployment was performed.

## Pages and customer journey

| Route | Implementation |
|---|---|
| `/assistance/confirmation` | Shows the reference returned by an intake submission, copy action, and secure tracking link. Existing contact and typed-intake success views link here with the actual returned reference. |
| `/track-request` | Collects request reference and submission email, normalizes both at the API boundary, and requests an email code. |
| `/track-request/verify` | Accepts the one-time code and establishes the tracking session. Reference and email stay in memory between pages; a refresh requires starting verification again. |
| `/track-request/[reference]` | Displays request details, current customer-facing status, status history, dates, and a resolution/reopen state. |
| `/track-request/[reference]/messages` | Displays customer-visible messages and sends authenticated customer replies. |

The tracking UI does not offer attachments. It explicitly communicates that customer-visible attachments are unavailable rather than suggesting uploads/downloads work.

## API and BFF endpoints

API endpoints under `/api/v1/public/requests/track`:

| Method | Path | Purpose |
|---|---|---|
| POST | `/verification` | Start email verification; response text does not disclose whether the reference/email matched. |
| POST | `/confirmation` | Verify the six-digit code, revoke previous active sessions for the request, and mint a 15-minute request-scoped session. |
| GET | `/request` | Read request details, customer-visible messages, and status history for the authorized request. |
| POST | `/messages` | Persist an idempotent customer reply and queue staff notification. |
| POST | `/reopen` | Reopen an eligible resolved request and queue a staff notification. |
| DELETE | `/session` | Revoke the current tracking session. |

The Next.js BFF provides corresponding routes under `/api/request-tracking`. It forwards the bearer token from a host-only HttpOnly cookie and returns private/no-store responses. Mutating BFF routes enforce same-origin requests. Email/reference are not written to the URL or browser persistent storage.

## Lifecycle and operations

- Added a central transition policy for Submitted, Received, Under Review, Assigned, In Progress, Awaiting Customer Response, Escalated, Resolved, Closed, Reopened, Rejected, and Cancelled. Existing internal names remain storage-compatible and map to customer-facing labels.
- Initial statuses are recorded for new Contact, Sales, and Support submissions. Admin status changes, assignment, escalation, resolution, replies, inbound customer email replies, customer replies, and customer reopen use the lifecycle policy.
- Status history is append-only at the database layer for SQLite and PostgreSQL. Customer responses omit internal notes and staff identifiers; staff response history remains available through the API. The authenticated Contact Inbox UI has since been removed.
- Staff authorization is still the existing `platform-admin` plus `manage:all_tenants` gate. This change does not claim specialist Support/Security/Fraud/Compliance roles or per-department permissions.
- `operations.pesaguard` contains orchestration/deployment code, not a Contact Inbox application. There is currently no frontend Contact Inbox integration.

## Notifications and security controls

- OTP delivery uses the centralized PesaGuard mailer and event-specific tracking email; customer replies/reopen use the existing communication notification/outbox pipeline and provider workers.
- Existing OTP controls are reused: salted HMAC code storage, six digits, five-minute expiry, 60-second cooldown, five-attempt limit, one-time verification, and invalidation of prior active codes.
- Tracking sessions store a keyed HMAC digest, are request-scoped, expire after 15 minutes, and support revocation. Production/staging use the existing `OTP_HMAC_SECRET` requirement unless a dedicated `PESAGUARD_REQUEST_TRACKING_SESSION_SECRET` is configured.
- The status-history table rejects mutation/deletion in PostgreSQL and SQLite. Staff mutations remain covered by the existing audit paths.
- Attachments are intentionally not exposed until request-level authorization, durable shared private storage, bounded uploads, malware quarantine/scanning, and retention are implemented.

## Migrations

1. `20261228_public_request_tracking_sessions` creates expiring, revocable request-scoped sessions.
2. `20261229_public_contact_status_history` creates append-only status history and expands the enquiry status constraint.

The full Alembic chain was upgraded on an isolated temporary SQLite database; the repository reports `20261229_public_contact_status_history` as its sole head. Migration execution did not touch staging or production. Existing records are not assigned fabricated historical transitions; their prior status history is therefore unavailable.

## Modified files

### API repository

- `pesaguard_backend_pipeline/public_request_tracking.py`
- `pesaguard_backend_pipeline/public_contact_lifecycle.py`
- `pesaguard_backend_pipeline/public_contact.py`
- `pesaguard_backend_pipeline/public_sales_support.py`
- `pesaguard_backend_pipeline/public_contact_admin.py`
- `pesaguard_backend_pipeline/public_contact_webhooks.py`
- `pesaguard_backend_pipeline/communications/mailer.py`
- `pesaguard_backend_pipeline/models.py`
- `pesaguard_backend_pipeline/api/dashboard_app.py`
- `pesaguard_backend_pipeline/alembic/versions/20261228_public_request_tracking_sessions.py`
- `pesaguard_backend_pipeline/alembic/versions/20261229_public_contact_status_history.py`
- `pesaguard_backend_pipeline/tests/test_public_request_tracking.py`
- `pesaguard_backend_pipeline/tests/test_public_contact_lifecycle.py`
- `pesaguard_backend_pipeline/tests/test_public_contact_status_migration.py`
- `pesaguard_backend_pipeline/tests/test_public_contact.py`

### Public website repository

- `app/assistance/confirmation/page.tsx`, `components/assistance/AssistanceConfirmation.tsx`
- `app/track-request/layout.tsx`, `page.tsx`, `verify/page.tsx`, `[reference]/page.tsx`, `[reference]/messages/page.tsx`
- `app/api/request-tracking/{route.ts,verification/route.ts,confirmation/route.ts,messages/route.ts,reopen/route.ts}`
- `components/request-tracking/{RequestTrackingContext.tsx,RequestTrackingStart.tsx,RequestTrackingVerify.tsx,RequestTrackingDetails.tsx,RequestTrackingMessages.tsx,RequestTracking.module.css}`
- `lib/request-tracking/server.ts`, `lib/formatters.ts`
- `components/contact/ContactForm.tsx`, `components/contact/TypedEnquiryForm.tsx`
- Former Contact Inbox UI (removed from the public website; no longer an active file)
- `tests/routes.test.ts`

### Documentation

- `docs/request-management/REQUEST_MANAGEMENT_AUDIT.md`
- `docs/request-management/REQUEST_MANAGEMENT_ARCHITECTURE.md`
- `docs/request-management/REQUEST_MANAGEMENT_IMPLEMENTATION_PLAN.md`
- `docs/request-management/REQUEST_TRACKING_IMPLEMENTATION_REPORT.md`

## Verification evidence

Record only checks actually run:

- API focused request tracking/contact/lifecycle/migration tests: 44 passed after the final lifecycle locking and request-scoped authorization regression coverage.
- Public website: TypeScript `tsc --noEmit` passed; targeted ESLint passed; public route-contract test passed (28 tests); complete Vitest suite passed (60 tests).
- Next.js production build passed using `NEXT_DIST_DIR=.next-request-tracking-check`; all tracking and confirmation routes appeared in the build output. The build-generated TypeScript include was removed afterward.
- Full Alembic chain upgrade passed on isolated SQLite; the migration-specific test verified append-only enforcement; Alembic reports one head.
- Browser smoke checks rendered the confirmation, direct verification, and messages pages. An unauthenticated messages request returned 401 and the UI requested email re-verification. A real submission-to-email-code-to-tracking journey was not exercised against a running API or real mail provider.
- A default Next build using the shared `.next` directory failed on a pre-existing root-owned cache file. The isolated-output build succeeded.

## Security review

A bounded review of the request-tracking changes found no exploitable vulnerabilities in the reviewed scope. This is code-review evidence, not a penetration test or production verification.

| # | Severity | File | Lines | Vulnerability | Confidence |
|---|----------|------|-------|---------------|------------|
| — | ⚪ LOW | — | — | No vulnerabilities found in the reviewed changes. | — |

## Outstanding defects and deployment requirements

1. Implement safe private request attachments only after malware scanning/quarantine, durable shared storage, size/signature validation, download authorization, and retention are approved.
2. Implement specialist staff roles and department routing if Support/Security/Fraud/Compliance must be isolated from the current platform-admin API authorization.
3. Decide and document retention/deletion policy; do not infer one from the current schema.
4. Validate the PostgreSQL migration path and trigger/privilege behavior in isolated staging before release. The SQLite migration run is not PostgreSQL or production evidence.
5. Configure `OTP_HMAC_SECRET` in each production environment (or a dedicated request-tracking session secret); validate Resend/outbox worker configuration and provider delivery there.
6. Deploy API/migrations and public frontend as a coordinated release, then exercise OTP issue/expiry/replay, message idempotency, reopen, session revocation, and internal-note isolation using controlled staging records.
7. Do not claim staging, provider delivery, restore, or production verification until those checks are run and their environment is recorded.
