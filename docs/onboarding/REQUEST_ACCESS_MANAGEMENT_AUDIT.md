# Request Access management audit

Date: 2026-12-05

## Existing implementation

- The public `/request-access` route reuses `AssistedOnboardingRequestForm` and submits new-organization `access_application` requests to `POST /auth/onboarding/public/assisted-requests` (the onboarding blueprint is mounted under `/auth/onboarding`). Existing-organization `membership_access` is a separate flow.
- `AssistedOnboardingRequest` and its append-only `AssistedOnboardingRequestEvent` are the existing persistence and audit model. `AssistedOnboardingCase` links an approved request to the existing organization invitation workflow. No second request, invitation, or notification system is needed.
- The API already exposes Super Admin list/detail, status changes, notification retry, duplicate review, conversion to a case, assisted communications, and invitation sending. All admin routes use `manage:all_tenants` authorization and mutations lock the request row.
- `admin.pesaguard` already has a Public access requests workspace and navigation entry, wired to those APIs. Requester/admin email enqueueing already uses the shared notification catalog and outbox.

## Gaps found

- The public access form did not collect or persist a requested tenant role.
- The current receipt and platform-admin email templates did not match the requested access-specific messages or expose all access-request fields.
- The management queue only filtered by status, request type, duplicate flag, and reference. It did not expose live status totals, applicant/org search, role/date filters, sort controls, reviewer assignment, or internal notes.
- Detail history omitted event details; invitation detail only exposed status; no request-specific assignment or internal-note API existed.
- Existing status approval is distinct from membership activation: the existing case/invitation flow must remain the only way to grant membership, and the UI must make that distinction clear. Invitation acceptance did not advance the originating request to a fulfilled state.
- The request workspace was linked from User Management rather than an Onboarding Management navigation group. It had no access-request overview or invitation register.
- A Super Admin email notification was queued through the shared catalog/outbox, but no access-request-specific in-app notification was queued.

## Implementation plan

1. Keep `/request-access` as a new organization onboarding application. The first invited workspace role is Owner; analyst/auditor access remains in the separate team-member invitation flow.
2. Improve the existing Super Admin request workspace with backend-backed overview totals, practical search/filters/sorting, and detail sections for requested role, reviewer, private notes, audit history, communications, and full invitation status. Add navigation entries by reusing existing pages and invitation APIs.
3. Extend the existing assisted-request API with validated filters, reviewer assignment and private-note actions, richer event/invitation serialization, and atomic/idempotent updates. Reuse append-only request events rather than adding parallel audit storage.
4. Add access-specific requester and platform-admin templates to the existing email catalog/outbox, plus in-app notices using the existing notification model. Use environment-aware public/admin links and preserve notification idempotency.
5. Connect membership activation from the existing invitation acceptance transaction back to the originating request, so invitation acceptance—not Super Admin approval or provider acceptance—marks the request fulfilled.
6. Connect the public form and dashboard to those APIs, verify authorization/transitions/invitation boundaries and email payloads with focused automated tests, then review for regressions.

## Scope and constraints

- The public `/request-access` workflow submits a new organization `access_application`; its first invitation uses the organization `owner` role. Analyst/auditor access uses the separate organization membership request and invitation flows. `super_admin` is never an organization membership role.
- Super Admin approval records a decision; it does not directly create membership. The existing invitation acceptance flow remains the activation boundary.
- No production migration or provider delivery is implied by local implementation or tests.

## Implementation completed

- The public `/request-access` form submits `access_application` requests for a new organization and its first Owner administrator. Submission requires authorization acknowledgement and is reviewed by PesaGuard Super Admins; an invitation is used after approval and membership becomes active only on acceptance. Analyst/Auditor team access remains in its separate membership flow.
- Added the live overview endpoint at `GET /auth/onboarding/admin/assisted-requests/overview`. It aggregates real request records into status totals, actionable workload, reviewer workload, recent submissions, and administrative activity.
- Extended the existing Super Admin request queue and details workspace with applicant/organization search, status/type/role/date/reviewer filters, sorting and pagination; request history/event details; communication delivery state and eligible retry; reviewer assignment; private internal notes; and explicit audited reopening. Private notes are excluded from applicant tracking data.
- Added the Onboarding Management overview and invitation register to the existing admin navigation. Invitation creation, resend, extension, revocation, expiry and acceptance continue to use the existing invitation APIs and records; no second invitation mechanism was introduced.
- Invitation acceptance now updates the originating approved request to `FULFILLED` in the same database transaction as membership activation and writes the corresponding request event with invitation, organization, user, and role references. Approval itself still does not grant membership.
- Request inactivity expires after 30 days in `RECEIVED`, `CONTACT_PENDING`, `CONTACTED`, `IN_PROGRESS`, or `ON_HOLD`. The workflow scheduler processes bounded batches, locks requests while expiring, stores `expired_at`, appends an audit event, and queues the requester email. Approved requests rely on invitation expiry. Super Admins can reopen expired/cancelled/closed/rejected requests with a reason and audit event.
- `CANCELLED` is now an explicit state; the legacy `CLOSED` value remains readable. The access-request list/detail/overview include cancelled and expired totals, and detail displays the current inactivity deadline or expiration date.
- Repeated and similar applications are retained and marked for operations duplicate review, preserving the existing application behavior and a traceable audit record.
- Added migration `20261265_access_request_lifecycle` for `CANCELLED`, `EXPIRED`, `expired_at`, and a status/activity index. Migration graph branches are merged at `20261268_merge_lifecycle_heads`, the single Alembic head. Its downgrade refuses to discard cancelled/expired state. Deployment application has not been run.
- Email actions use the centralized environment-aware URL helpers. The admin action resolves to the configured admin application, and applicant-facing public-site links use the configured public-site URL. URL tests cover local, staging, production, unsafe origins, and URL encoding.

### API routes integrated

The onboarding blueprint is mounted at `/auth/onboarding`. The relevant routes include:

| Purpose | Route |
|---|---|
| Public request submission | `POST /auth/onboarding/public/assisted-requests` |
| Public request status/tracking | `POST /auth/onboarding/public/assisted-requests/status` |
| Public tracking-link request | `POST /auth/onboarding/public/assisted-requests/tracking-link` |
| Applicant additional information | `POST /auth/onboarding/public/assisted-requests/additional-information` |
| Super Admin request queue | `GET /auth/onboarding/admin/assisted-requests` |
| Super Admin overview | `GET /auth/onboarding/admin/assisted-requests/overview` |
| Request details | `GET /auth/onboarding/admin/assisted-requests/<request_id>` |
| Status/action update | `PATCH /auth/onboarding/admin/assisted-requests/<request_id>` |
| Reviewer assignment / private note | `POST /auth/onboarding/admin/assisted-requests/<request_id>/reviewer`, `/notes` |
| Audited reopen / notification retry | `POST /auth/onboarding/admin/assisted-requests/<request_id>/reopen`, `/notifications/<notification_id>/retry` |
| Existing invitation register / summary | `GET /auth/onboarding/admin/invitations`, `/admin/invitations/summary` |
| Existing invitation details/actions | `GET /auth/onboarding/admin/invitations/<invitation_id>`; `POST` revoke/resend/extend subroutes |
| Invitation-based membership activation | `POST /auth/invitations/accept` |
| Organization owner access-request list | `GET /auth/onboarding/team` |
| Organization owner decision | `POST /auth/onboarding/team/access-requests/<request_id>/decision` |

### Verification

- Full `test_public_contact.py`: 87 passed after the expiration-policy changes.
- Email catalog and environment-aware URL tests: 40 passed.
- Schema/migration checks: 26 passed, with one SQLite datetime deprecation warning.
- Public app tests: 59 passed. Super Admin app tests: 4 passed. Public and Super Admin TypeScript checks and the Super Admin production build passed.
- Workflow scheduler checks: 15 passed. Expiration regression coverage verifies the cutoff, applicant notification queueing, audit event, repeat safety, and worker-cycle integration.
- Public Request Access Playwright scenario: 1 passed locally; it submits an `access_application` as an Owner and verifies the organization-application confirmation.
- The invitation-acceptance lifecycle check passed (1), and Python syntax compilation passed for changed onboarding, invitation-acceptance, worker, and email-design modules.
- Tests use local fixtures and captured/outbox behavior; no real user email was sent.
- `alembic heads` reports `20261268_merge_lifecycle_heads` as the single head. Migration application against staging/production has not been run.

## Remaining release blockers and limits

- The 30-day expiry job is wired into the durable workflow worker, but production worker deployment and operation are unverified.
- The Operations production env file and VPS deployment target are missing in this workspace, and no approved PesaGuard production Compose containers are running in the available Docker context. The checked-out API's production-mode config points to a Compose database hostname. Therefore deployment migrations were not run.
- Live email-provider delivery and production browser verification are unverified. Local email tests validate catalog payloads and outbox queueing without sending a real message. The read-only public health/page requests were inaccessible from this environment.

## Public application and separate membership-access behavior

The public form collects the applicant's contact information, organization name and registration number, Owner administrator role, and organization setup details. It requires privacy/contact consent, Terms of Service acknowledgement, and confirmation the applicant is authorized to submit the organization application. This is new-organization onboarding and is reviewed by PesaGuard Super Admins.

Before creating a new-organization request, the API validates its required details and consent, rate-limits and idempotently stores the application, flags possible duplicates for Super Admin review, and queues applicant/Super Admin notifications. The separate `membership_access` flow performs organization matching and tenant-scoped eligibility checks.

Super Admin approval and conversion use the existing organization invitation workflow. Invitation acceptance validates account status, verification, tenant, email, and organization state, then creates membership and marks the originating request fulfilled atomically. Administrative decisions and lifecycle changes are recorded in the existing request event history.

Regression checks include all 87 `test_public_contact.py` tests, 40 email catalog/URL tests, 26 migration checks, 15 scheduler tests, 59 public unit tests, 4 admin tests, TypeScript checks, the invitation acceptance test, and the public Request Access Playwright scenario. Live provider delivery, deployment, and actual production migration execution remain unverified.
