# PesaGuard Request Tracking Implementation Report

**Updated:** 2026-12-03
**Scope:** Public Contact, Sales, and Support request tracking. Assisted onboarding remains on its existing separate workflow.

**Current workspace status:** The public tracker is implemented across the API and same-origin Next.js BFF. The embedded Contact Inbox remains removed. Attachment uploads require the API's private ClamAV service and R2 configuration; uploads fail closed if scanning is not configured or available. A browser journey through the BFF and an isolated API test database now covers OTP, request access, messages, and documents using test-only email, scanner, and storage adapters.

## Summary

Implemented a secure request-tracking flow over the existing `PublicContactEnquiry` records. The public website uses email verification and a server-held tracking cookie; the API serves only data for the verified request; customer messages and lifecycle transitions are persisted and staff notifications use the existing communications outbox. The customer flow includes OTP resend/expiry feedback, status and decision review, notifications, and private document upload/download. Customer resolution decisions are idempotent and queue one staff notification.

This is not a complete specialist service-management rollout. Staff authorization remains platform-admin-only, and `operations.pesaguard` remains an orchestration repository rather than application source. The local browser journey does not verify staging/production migrations, a live ClamAV daemon, R2 durability, or provider delivery.

## Pages and customer journey

| Route | Implementation |
|---|---|
| `/assistance/confirmation` | Shows the reference returned by an intake submission, copy action, and secure tracking link. Existing contact and typed-intake success views link here with the actual returned reference. |
| `/track-request` | Collects request reference and submission email, normalizes both at the API boundary, and requests an email code. |
| `/track-request/verify` | Accepts the one-time code and establishes the tracking session. Reference, email, and absolute expiry/cooldown timestamps are stored in tab-scoped `sessionStorage` to survive refresh; the OTP and tracking token are never stored there. |
| `/track-request/[reference]` | Displays request details, current customer-facing status, status history, dates, and a resolution/reopen state. |
| `/track-request/[reference]/messages` | Displays customer-visible messages and sends authenticated customer replies. |
| `/track-request/[reference]/documents` | Lists evidence requests and uploaded-document review; uploads are scanned before private storage and downloads are authorized to the tracked request. |
| `/track-request/[reference]/notifications` | Displays customer-facing notifications and supports marking them read. |
| `/track-request/[reference]/decision` | Displays the latest decision/update and allows the customer to confirm a resolution or request additional review. |

Verification details are persisted only for the current browser tab; refresh recovery does not store the OTP or tracking token. OTP resend observes the server's 60-second cooldown and five-minute expiry using absolute timestamps. Duplicate submissions are guarded, and tracker pages offer a path back to email verification when the session expires. Same-origin BFF checks use the external request host/protocol so legitimate requests continue to work behind a TLS-terminating proxy.

## API and BFF endpoints

API endpoints under `/api/v1/public/requests/track`:

| Method | Path | Purpose |
|---|---|---|
| POST | `/verification` | Start email verification; response text does not disclose whether the reference/email matched. |
| POST | `/confirmation` | Verify the six-digit code, revoke previous active sessions for the request, and mint a 15-minute request-scoped session. |
| GET | `/request` | Read request details, customer-visible messages, and status history for the authorized request. |
| POST | `/messages` | Persist an idempotent customer reply and queue staff notification. |
| GET | `/notifications` | Read customer-visible notifications for the verified request. |
| POST | `/notifications/read` | Mark request-scoped notifications read. |
| GET/POST | `/documents` | List evidence requests and uploads; accept a bounded, signature-checked attachment only after a clean scan and before private R2 storage. |
| GET | `/documents/<attachment_id>` | Download an attachment after request-scoped authorization. |
| POST | `/confirm-resolution` | Record a customer decision, transition to Closed or Reopened, and enqueue a staff notification. Exact retries are idempotent. |
| POST | `/reopen` | Reopen an eligible resolved request and queue a staff notification. |
| DELETE | `/session` | Revoke the current tracking session. |

The Next.js BFF provides corresponding routes under `/api/request-tracking`. It forwards the bearer token from a host-only HttpOnly cookie and returns private/no-store responses. Mutating BFF routes enforce same-origin requests. Email is never written to a URL; reference/email and expiry metadata are kept only in tab-scoped `sessionStorage` during verification. The tracking token is not exposed to JavaScript.

## Lifecycle and operations

- Added a central transition policy for Submitted, Received, Under Review, Assigned, In Progress, Awaiting Customer Response, Escalated, Resolved, Closed, Reopened, Rejected, and Cancelled. Existing internal names remain storage-compatible and map to customer-facing labels.
- Initial statuses are recorded for new Contact, Sales, and Support submissions. Admin status changes, assignment, escalation, resolution, replies, inbound customer email replies, customer replies, and customer reopen use the lifecycle policy.
- Status history is append-only at the database layer for SQLite and PostgreSQL. Customer responses omit internal notes and staff identifiers; staff response history remains available through the API. The authenticated Contact Inbox UI has since been removed.
- Customer decisions are stored with the resolution record; repeating the same decision does not add another history transition or notification. A different or stale decision is rejected.
- Staff authorization is still the existing `platform-admin` plus `manage:all_tenants` gate. This change does not claim specialist Support/Security/Fraud/Compliance roles or per-department permissions.
- `operations.pesaguard` contains orchestration/deployment code, not a Contact Inbox application. There is currently no frontend Contact Inbox integration.

## Notifications and security controls

- OTP delivery uses the centralized PesaGuard mailer and event-specific tracking email; customer replies/reopen use the existing communication notification/outbox pipeline and provider workers.
- Existing OTP controls are reused: salted HMAC code storage, six digits, five-minute expiry, 60-second cooldown, five-attempt limit, one-time verification, and invalidation of prior active codes.
- Customer uploads are limited to 10 MB and supported PDF/JPEG/PNG signatures, scanned through ClamAV INSTREAM, and only then persisted to private R2 storage. Detected threats return a safe 422 rejection; unavailable or misconfigured scanning returns 503. Neither case stores an attachment or object. Scanner errors/signatures are not exposed in logs or responses.
- Tracking sessions store a keyed HMAC digest, are request-scoped, expire after 15 minutes, and support revocation. Production/staging use the existing `OTP_HMAC_SECRET` requirement unless a dedicated `PESAGUARD_REQUEST_TRACKING_SESSION_SECRET` is configured.
- The status-history table rejects mutation/deletion in PostgreSQL and SQLite. Staff mutations remain covered by the existing audit paths.

## Migrations

1. `20261228_public_request_tracking_sessions` creates expiring, revocable request-scoped sessions.
2. `20261229_public_contact_status_history` creates append-only status history and expands the enquiry status constraint.

The full Alembic chain was upgraded on an isolated temporary SQLite database; the repository reports `20261229_public_contact_status_history` as its sole head. Migration execution did not touch staging or production. Existing records are not assigned fabricated historical transitions; their prior status history is therefore unavailable.

## Implementation update

This update adds fail-closed ClamAV scanning before request-attachment storage, idempotent customer resolution decisions with staff outbox notifications, OTP resend/expiry behavior, decision-page actions and recovery, clearer document-scan errors, and browser regression coverage. Earlier onboarding/contact work remains in its originating files.

## Verification evidence

Record only checks actually run:

- Focused API coverage: 14 tracker/scanner tests and 15 Google OAuth MFA tests passed (29 total across the three selected files); this is not the full API suite.
- Public website: `tsc --noEmit`, changed-file ESLint, and the isolated production build passed. Full Vitest suite: 59 tests passed.
- Tracker UI Playwright tests: 9 passed, including resend/expiry, duplicate-submit protection, session expiry, service retry, messages, documents, and refresh recovery.
- The dedicated local integration journey passed through the public Next BFF and API routes with an isolated SQLite database, test-only email sink, in-memory R2 adapter, and clean-scan adapter. It verified the tracking cookie, OTP confirmation, request reads, message persistence, and document upload/listing. It did not use Resend, production R2, or a live ClamAV daemon.
- Tenant-app auth-page/pipeline tests and typecheck passed for Google OAuth MFA challenge handling. Enterprise OIDC/SSO configuration and UI remain removed by the earlier product direction.
- No staging/production journey, live mailbox delivery, provider callback, or inbox receipt was executed.

## Security review

The previous report's bounded review predates the scanner and customer-decision changes in this update. No penetration test or production security verification was performed for this update.

## Outstanding defects and deployment requirements

1. Configure a private, reachable ClamAV daemon and `PESAGUARD_CLAMD_HOST` (optional port/timeout) alongside durable shared R2 storage in each target API environment. Verify scan health and clean/infected test files before enabling uploads.
2. Implement specialist staff roles and department routing if Support/Security/Fraud/Compliance must be isolated from the current platform-admin API authorization.
3. Decide and document retention/deletion policy; do not infer one from the current schema.
4. Validate the PostgreSQL migration path and trigger/privilege behavior in isolated staging before release. The SQLite migration run is not PostgreSQL or production evidence.
5. Configure `OTP_HMAC_SECRET` in each production environment (or a dedicated request-tracking session secret); validate Resend/outbox worker configuration and provider delivery there.
6. Deploy API/migrations and public frontend as a coordinated release, then exercise OTP issue/expiry/replay, message idempotency, evidence upload/review/download, customer decisions, session revocation, and internal-note isolation using controlled staging records. The local browser journey is not a substitute for this deployment check.
7. Do not claim staging, provider delivery, restore, or production verification until those checks are run and their environment is recorded.
