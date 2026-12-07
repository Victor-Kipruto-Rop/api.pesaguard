# PesaGuard email CTA and URL audit

Audit date: 2026-12-05  
Scope: transactional, authentication, onboarding, notification, security, and operational email links

## Inventory

The canonical inventory is the 94-entry catalog in
[`email_catalog.py`](../../pesaguard_backend_pipeline/communications/email_catalog.py).
Each row records the email key, audience, trigger/timing, action route, sender event,
and applicable opt-in or secure-flow requirement. Dedicated mailers in
[`mailer.py`](../../pesaguard_backend_pipeline/communications/mailer.py) cover
verification and request-tracking codes, password reset links/codes, login and
security alerts, onboarding welcome/reminders, invitation and expiry notices, and
application submission confirmation. Operational status notifications are rendered
by [`status_email_templates.py`](../../pesaguard_backend_pipeline/status_email_templates.py)
and queued by [`public_status.py`](../../pesaguard_backend_pipeline/public_status.py).

| Email family | Template/trigger inventory |
|---|---|
| Account and authentication | Registration/email verification, resend and recovery codes, password reset/change, email change, new device/sign-in, MFA, account status and security alerts |
| Onboarding and invitations | Assisted onboarding requests, application submission/review/decision, document events, provisioning, organization status, team invitation/acceptance/expiry |
| Integrations and data | M-Pesa configuration/connection/callback alerts, uploads/imports, validation, data quality and source freshness |
| Reconciliation and risk | Reconciliation lifecycle/digests/exceptions/backlogs, investigation and risk events, webhook failures |
| Reports and operations | Report/export readiness and failures, billing, support, maintenance, service incidents, platform/security operations |
| Public status | Subscription confirmation/preferences/unsubscribe, incident and maintenance changes |

This is the code-defined inventory. Catalog registration is not by itself evidence
that every event is enabled in a deployed environment or accepted by an external
mail provider.

## Destination and behavior audit

| Item | Result |
|---|---|
| Email template | Identified: 94 catalog entries plus dedicated authentication and operational renderers |
| CTA button | Identified and rendered through shared catalog/status/email-shell renderers |
| Application destinations | Verified against the app route map: `/dashboard`, onboarding/application routes, `/reconciliation`, `/reset-password`, `/accept-invite`, and invitation-expiry routes |
| Application withdrawal | Verified: cancellation is persisted as `WITHDRAWN`, review/provisioning work is cancelled, withdrawal details and audit history are retained, and a linked restart draft is created. Applicant and Super Admin notifications use environment-aware routes; authorized reopening requires an audited reason |
| Approval and dashboard access | Verified: approved/provisioning applications remain on application status; dashboard access is available only after the workspace reaches `ACTIVE` |
| Administration destinations | Verified against admin routing: onboarding access requests/evidence review and `/contact-inbox`; customer-facing contact inbox links now use the environment-aware admin origin |
| Public destinations | Verified against public-site routes: `/privacy`, `/terms`, support, assisted-onboarding tracking, and customer request document tracking at `/track-request/{reference}/documents` |
| Status destinations | Verified against deployed static route files: `/`, `/incidents.html`, and `/maintenance.html`; confirmation/manage/unsubscribe capabilities are retained in URL fragments |
| Secure tokens | Reset/invitation query tokens and assisted-tracking reference/token values are preserved and URL-encoded; invalid origins, paths, token shapes, and expired/reset tokens are rejected by the existing flow |
| Secondary/footer links | Generated from the shared URL configuration; mailto support links remain explicit |
| Responsive rendering | Existing shared shell, viewport/layout assertions, and catalog rendering tests pass |
| Local URLs | Tested: app `127.0.0.1:5173`, public `:3000`, admin `:5174`, docs `:4173`, status `:4174`, API `:5001`; development email output is checked for production-host leakage, including document request/review CTAs |
| Production URLs | Tested: app, public canonical `www`, admin, API, docs, and status domains; production output is checked for localhost leakage, including document request/review CTAs |
| Staging URLs | Tested: configured app/public/admin/API staging origins. No distinct staging docs or status hosts were configured, so those targets use their canonical docs/status hosts |
| Redirect/auth behavior | Route definitions and auth guards were inspected; reset, invitation acceptance/expiry, and auth redirect behavior have focused backend regression coverage |
| Live accessibility/provider delivery | Not run. No production/staging site was probed and no real email was sent |

The public website is configured with `https://www.pesaguard.co.ke` as its
canonical host; the apex redirects there. URL generation is centralized in
[`urls.py`](../../pesaguard_backend_pipeline/communications/urls.py), and local,
staging, and production origins are documented in the API environment examples.

## Automated verification

| Verification | Result |
|---|---|
| URL generation, catalog/templates, status renderer, SMTP/Resend renderers, reset flows | Pass: 87 tests |
| Application withdrawal and cancellation email | Pass: focused backend lifecycle/email rendering and frontend API/UI tests; applicant email confirms stopped review and clarifies that the user account remains active |
| Status, scheduled reminders, notification/communications producers | Pass: 80 tests |
| Authentication, invitation acceptance/expiry, security and reset lifecycle selections | Pass: 10 tests |
| Email delivery aliases and public onboarding tracking | Pass: 17 tests |
| Public-contact document request/review email CTAs | Pass: 2 focused tests for local/production URL generation and both queued email destinations |
| Public-contact inbox and operations CTAs | Pass: local/production contact-inbox URL tests, assisted-onboarding admin route/origin tests, and local CTA output assertions |
| Complete public-contact module | Pass: 71 tests |
| Google OAuth redirect selections | Pass: 18 tests; one unrelated role-expectation test excluded |
| Ruff on modified Python files | Pass |
| Python compilation of modified modules | Pass |
| Real email delivery, external route reachability, browser click-through | Not run; no real messages or live service requests were made |

## Known verification blockers

- The full Google OIDC test file has one existing assertion expecting the legacy
  `admin` role where the current canonical account role is `owner`; its redirect
  assertion passes.
- An older assisted-invitation acceptance test still submits a client-controlled
  `tenant_id`, which the registration endpoint intentionally rejects. A separate
  valid team-invitation acceptance/expiry path passes.
- The broad workflow API suite has existing test fixtures inserting legacy
  `admin`/`finance` roles rejected by current schema constraints. Those setup
  failures are unrelated to email URL generation.

No CTA is marked live-accessible based solely on a successful HTTP status. Final
live route reachability, authenticated browser click-through, and provider
acceptance/delivery remain deployment checks.

## Final status

**Code and automated tests pass for the audited changes.** Centralized URL
generation and CTA tests pass, including local and production document-request,
document-review, contact-inbox, and operations destinations. Live service/browser
reachability and provider acceptance/delivery remain unverified deployment checks.
