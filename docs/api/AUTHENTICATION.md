# Authentication and identity routes

## Status and source of truth

The canonical FastAPI app mounts the authentication Flask application at both `/auth` and `/api/v1/auth`. Therefore the code exposes unversioned and versioned aliases for the authentication routes below; the aliases do not imply different permissions or behavior.

**Important documentation gap:** the checked-in `docs/api/openapi.implemented.json` was generated before recent authentication and lifecycle changes and currently omits these mounted routes. The docs repository's route/OpenAPI generator is being updated to enumerate the FastAPI app and its WSGI mounts. Until regeneration succeeds, do not treat the current generated OpenAPI snapshot as a complete route inventory. Confirm exact request schemas, response codes, security requirements, and permissions in the deployed `/openapi.json` before production use.

## Credential schemes

The checked-in contract defines bearer JWT authentication and an API-key scheme through `X-API-Key`. The backend verifier accepts tenant API-key prefixes `pk_` and `pgk_`; a prefix does not establish validity, environment, tenant binding, or permissions.

Use the scheme documented for each operation. Do not send bearer and API-key credentials together. The backend explicitly rejects the compatibility case where a `pgk_` value is sent as a bearer token while `X-API-Key` is also present; do not rely on mixed-credential behavior for other combinations.

Browser sign-in also issues a short-lived access-session cookie and a rotating refresh cookie. Both are HttpOnly, use `Path=/`, and are scoped to `.pesaguard.co.ke` with Secure and SameSite=Lax in production. Send browser requests with credentials enabled. Refresh tokens are not returned in auth response bodies; the refresh route accepts the refresh cookie, not a refresh token supplied in JSON. Cookie-authenticated state-changing requests require an Origin from the configured trusted-origin list. The frontend keeps the short-lived access JWT in memory for compatibility with the bearer API and does not persist it in localStorage or sessionStorage.

## Registered route inventory

The following paths are registered in the authentication Flask application. Unless a deployment explicitly disables a mount, each path is exposed both as written and with the `/api/v1` prefix prepended (for example, `POST /auth/login` and `POST /api/v1/auth/login`). This is a code-level route inventory, not a guarantee that a production deployment has the same revision or configuration.

### Login, credentials, and sessions

| Method | Route |
|---|---|
| POST | `/auth/register` |
| POST | `/auth/login` |
| POST | `/auth/refresh` |
| POST | `/auth/logout` |
| POST | `/auth/logout-all` |
| GET | `/auth/verify` |
| POST | `/auth/revoke` |
| POST | `/auth/revoke/refresh` |
| POST | `/auth/revoke/device` |
| POST | `/auth/revoke/user` |
| POST | `/auth/security/global-revoke` |
| POST | `/auth/client-token` |
| GET | `/auth/sessions` |
| POST | `/auth/sessions/{session_id}/renew` |
| POST | `/auth/sessions/{session_id}/revoke` |
| POST | `/auth/password/change` |
| POST | `/auth/password-reset/request` |
| POST | `/auth/password-reset/confirm` |
| POST | `/auth/passwordless/challenge` |
| POST | `/auth/passwordless/verify` |
| POST | `/auth/verify-email` |
| POST | `/auth/verify-email/resend` |

The API enforces a 30-minute idle limit and a 12-hour absolute limit for standard sessions, and a 15-minute idle limit and an 8-hour absolute limit for workspace owners, workspace administrators and platform administrators. The absolute window starts at sign-in. Device trust does not extend either window. Previously stored session windows are clamped to these limits; a shorter existing window remains in effect.

Reads, polling and token refresh do not count as browser activity. To renew idle time for the current session, the dashboard sends `POST /auth/sessions/{session_id}/renew` with `{"activity":"user_interaction"}` after deliberate foreground activity. Renewal cannot move the absolute deadline. Auth and renewal responses expose `session_idle_expires_at`, `session_absolute_expires_at`, and `session_deadlines_observed_at` so clients can warn before either limit. Once a session expires, the user signs in again and completes their enrolled MFA when required.

Positive values in `PESAGUARD_SESSION_STANDARD_IDLE_TIMEOUT_MINUTES`, `PESAGUARD_SESSION_STANDARD_ABSOLUTE_TIMEOUT_HOURS`, `PESAGUARD_SESSION_ADMIN_IDLE_TIMEOUT_MINUTES`, and `PESAGUARD_SESSION_ADMIN_ABSOLUTE_TIMEOUT_HOURS` can shorten these windows. Larger legacy settings are clamped; the former trusted-device session timeout settings are no longer used.

### Workspace onboarding and access

- `POST /auth/onboarding/start` saves completion of Welcome without creating a blank organization. Reloading resumes the server-saved step.
- A verified first-time Google identity starts or resumes an onboarding draft, not a workspace session with financial access. A matching team invitation can be explicitly accepted. An isolated Google-only account can join the invitation’s active tenant; existing workspace or draft accounts are not automatically moved.
- Submit an organization application using `POST /auth/onboarding/submissions`. This queues review and the submission confirmation. While waiting for review or provisioning, sign-in stays available and returns the applicant to Application Status. The older `POST /auth/onboarding/complete` route reports completion for existing applications only; it cannot activate a draft.
- A structured information request authorizes edits to the requested sections. Optional M-Pesa configuration may be skipped and completed after activation. No financial access is granted before authoritative approval and activation or an active membership in an already-active workspace.

See [Onboarding email events](../domains/communications/ONBOARDING_EMAIL_EVENTS.md) for email recipients, CTAs, and delivery checks.

### Registration behavior for existing accounts

`POST /auth/register` normalizes email addresses before looking up an account. A new account is created unverified and returns `201` with status `NEW_REGISTRATION`. An existing unverified account returns `200` with status `UNVERIFIED_ACCOUNT_RESUMED`; registration updates are staged until the latest verification code is accepted. An existing verified account returns `409` with error code `EMAIL_ALREADY_VERIFIED` and does not change the account. Clients should keep the user on the registration form and offer sign-in and password-reset links for that conflict.

Verification codes are single-use, expire after five minutes, allow at most five attempts, and are subject to a 60-second resend cooldown. An unverified account remains unverified until a valid code is submitted. A login attempt with valid credentials for an unverified account returns `403 email_verification_required`, status `LOGIN_REQUIRES_VERIFICATION`, and a `/verify-email` redirect; clients should show the contextual verification message and preserve the challenge identifier and validated `next` destination. After successful verification, the API issues an authenticated session and routes the user to onboarding unless onboarding is already complete.

### Organization onboarding and applications

| Method | Route |
|---|---|
| GET | `/auth/onboarding` |
| POST | `/auth/onboarding/progress` |
| GET | `/auth/onboarding/verification` |
| POST | `/auth/onboarding/verification/submit` |
| GET, POST | `/auth/onboarding/verification-documents` |
| DELETE | `/auth/onboarding/verification-documents/{document_id}` |
| GET | `/auth/onboarding/verification-documents/{document_id}/download` |
| GET | `/auth/onboarding/review/{organization_id}` |
| POST | `/auth/onboarding/submissions` |
| GET | `/auth/onboarding/submission/{application_reference}` |
| POST | `/auth/onboarding/complete` |

Onboarding review and submission are scoped to the authenticated owner, tenant, and organization. The review response contains only masked M-Pesa identifiers and does not return provider credentials. Submission requires uploaded verification evidence and the exact versions of all currently required agreements. Clients must send a fresh `Idempotency-Key` for a new submission; reuse the same key when retrying that submission. Queue acceptance is reported as `queued`, not as completed review or delivery.

After the submission worker persists the application as `submitted`, it queues an idempotent application-confirmation email in the communications outbox. Provider delivery happens asynchronously; provider failure retries do not roll back the submitted application. The authenticated `/onboarding/status` page is the tracking destination and contains no bearer token in its URL. When signed out, users must sign in before viewing status. `needs_information` includes a bounded `review_message`; the owner may update the saved application and evidence, then submit it again. A repeated request while that resubmission is already queued does not create another submission email. Submission, onboarding completion, and administrator approval are separate states. Email verification and OTP verification never grant workspace access. An applicant may use only the authentication, onboarding, application-status, and recovery routes while awaiting review. Customer dashboard and protected workspace API access require an administrator-approved application that has completed provisioning (`application_status=ACTIVE` and `provisioning_status=ACTIVE`) with an active organization and membership, or an explicit legacy administrator activation record for an already-active workspace. Invited members require an active membership in an already-active organization. Pending, rejected, action-required, approved-but-not-yet-provisioned, suspended, and unassigned accounts must not be routed to the dashboard.

The application review is intentionally blocked until authoritative, versioned legal documents are published and configured. Set the following backend environment variables from the approved legal publication and secret/configuration workflow:

- `PESAGUARD_ONBOARDING_TERMS_VERSION` and `PESAGUARD_ONBOARDING_TERMS_URL`
- `PESAGUARD_ONBOARDING_PRIVACY_VERSION` and `PESAGUARD_ONBOARDING_PRIVACY_URL`
- `PESAGUARD_ONBOARDING_DPA_VERSION` and `PESAGUARD_ONBOARDING_DPA_URL`

Each URL must use HTTPS on `pesaguard.co.ke` or `www.pesaguard.co.ke`; the backend reports the agreement unavailable and prevents submission if a version or valid URL is missing. Do not invent versions or point these values at draft documents.

### API keys, devices, and administrative controls

| Method | Route |
|---|---|
| POST | `/auth/api-keys` |
| POST | `/auth/api-keys/{key_id}/revoke` |
| POST | `/auth/api-keys/{key_id}/rotate` |
| GET | `/auth/devices` |
| POST | `/auth/devices/{device_id}/logout` |
| POST | `/auth/devices/{device_id}/rename` |
| POST | `/auth/devices/{device_id}/revoke` |
| POST | `/auth/devices/{device_id}/trust` |
| GET | `/auth/users` |
| GET | `/auth/account/lockouts` |
| POST | `/auth/account/unlock` |
| POST | `/auth/admin/users/{user_id}/password-reset` |
| POST | `/auth/admin/users/{user_id}/emergency-credential-rotation` |
| POST | `/auth/service-credentials/{credential_id}/revoke` |

### Multi-factor authentication and WebAuthn

| Method | Route |
|---|---|
| POST | `/auth/mfa/challenge` |
| POST | `/auth/mfa/email/request` |
| POST | `/auth/mfa/email/verify` |
| POST | `/auth/mfa/enroll` |
| POST | `/auth/mfa/enroll/verify` |
| GET | `/auth/mfa/factors` |
| POST | `/auth/mfa/factors/{factor_id}/revoke` |
| GET | `/auth/mfa/policy` |
| PUT | `/auth/mfa/policy` |
| POST | `/auth/mfa/recovery-codes/regenerate` |
| POST | `/auth/mfa/reset/request` |
| POST | `/auth/mfa/reset/confirm` |
| POST | `/auth/mfa/verify` |
| POST | `/auth/mfa/webauthn/enroll/options` |
| POST | `/auth/mfa/webauthn/enroll/verify` |
| POST | `/auth/mfa/webauthn/login/verify` |
| POST | `/auth/mfa/webauthn/step-up/options` |
| POST | `/auth/mfa/webauthn/step-up/verify` |

### Single sign-on and OIDC

| Method | Route |
|---|---|
| GET | `/auth/google` |
| GET | `/auth/google/callback` |
| GET | `/auth/sso/oidc/authorize` |
| GET, POST | `/auth/sso/oidc/callback` |
| GET | `/auth/sso/oidc/config` |
| POST | `/auth/sso/oidc/token` |
| POST | `/auth/sso/oidc/validate` |
| GET, POST | `/auth/sso/policy` |
| POST | `/auth/sso/policy/review` |
| GET, POST | `/auth/sso/providers` |

Google sign-in uses a ten-minute signed, HttpOnly OAuth cookie plus a server-side one-use state record. The callback validates Google RS256 ID tokens against the Google JWKS, normalizes and links verified email identities, and creates a PesaGuard session. Configure `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, and `GOOGLE_REDIRECT_URI` in the backend secret store; production and staging startup fail when these values are missing or the callback URI is not HTTPS. The dashboard starts the flow at `/api/v1/auth/google`. Successful sign-in redirects incomplete accounts to `/onboarding`, otherwise to a validated internal `next` path or `/dashboard`. OAuth and session responses are marked `Cache-Control: no-store`; session cookies are HttpOnly, SameSite=Lax, and shared across `.pesaguard.co.ke` in production.

## Do not infer request or response schemas

This list is derived from route decorators in the current backend source. It intentionally does not invent request fields, success payloads, status codes, or permission names. Those details must be taken from the regenerated OpenAPI contract and verified against the deployed revision. In particular, use the actual paths `/auth/password-reset/request`, `/auth/password-reset/confirm`, `/auth/password/change`, and `/auth/sessions`; older drafts used incorrect singular or hyphenated paths.

## Credential handling

- Obtain credentials only through the authorized provisioning and identity workflow.
- Store secrets in a managed secret store or protected runtime configuration.
- Never expose credentials in browser bundles, URLs, source control, logs, screenshots, or telemetry.
- Rotate or revoke credentials through the supported endpoint or operator workflow.
- Confirm token expiry, key status, tenant binding, and operation-specific permissions before troubleshooting an authorization failure.

See [Lifecycle reminders and optional email](../domains/communications/LIFECYCLE_REMINDERS.md) for scheduling, unsubscribe, and rollout.


### Versioned account signup agreements

`GET /api/v1/auth/signup-agreements` (also mounted on the legacy auth prefixes)
is an unauthenticated, non-cacheable disclosure endpoint. When the policy is
disabled it returns `{"required":false,"terms":null,"privacy_notice":null}`. This
keeps existing clients compatible without recording a receipt for an old checkbox
or backfilling any account. In enforced mode the same endpoint returns
`required: true` and two `{version, url}` objects. The privacy action is a notice
acknowledgment, not consent to optional processing or marketing.

After a responsible operator has approved and published the exact documents at
public, version-specific HTTPS URLs, set all five deployment variables together.
The allowed hosts are the PesaGuard apex, www, app, and docs origins. The generic
public Website Terms, Privacy, and Cookies pages are not valid account document
versions; URLs may not include credentials, a port, query parameters, or a fragment.

- `PESAGUARD_REQUIRE_SIGNUP_AGREEMENTS=true`
- `PESAGUARD_ACCOUNT_TERMS_VERSION` and `PESAGUARD_ACCOUNT_TERMS_URL`
- `PESAGUARD_ACCOUNT_PRIVACY_NOTICE_VERSION` and `PESAGUARD_ACCOUNT_PRIVACY_NOTICE_URL`

Use distinct stable IDs when documents change, and retain the exact published
versions under the applicable internal retention policy. The API validates the
configuration format, not the legal content or ownership of the documents.
Roll out the new signup client before enabling the flag. Never populate sample
versions or URLs as if they were approved terms.

For enforced `POST /api/v1/auth/register`, send `terms_accepted: true`,
`terms_version`, `privacy_notice_acknowledged: true`, and
`privacy_notice_version`. Missing or non-Boolean acknowledgments return
`signup_agreements_required` (400); mismatched versions return
`signup_agreements_stale` (409, re-fetch and re-present the documents); missing
or unsafe server configuration returns `signup_agreements_unavailable` (503).
If a pending legacy signup has no evidence when enforcement starts, restart
registration using the current disclosure rather than retroactively accepting it.
Previously verified accounts can continue signing in. In enforced mode Google
cannot create or verify a new/unverified identity because that callback cannot
present these agreements.

The server stages the chosen versions and a server UTC submission time on the
pending identity, carries them through verification resends, and records one
append-only `registration.signup_agreements_recorded` authentication audit event
only when that account's email OTP is verified. The same transaction clears
the staged data and activates the local identity. The event records the user ID,
document versions and URLs, and server verification time; it contains no OTP,
password, or email address. This does not create a public export/deletion API or
change workspace onboarding agreements.
