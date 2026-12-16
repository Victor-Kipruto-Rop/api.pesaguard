# Authentication and identity routes

## Status and source of truth

The canonical FastAPI app mounts the authentication Flask application at both `/auth` and `/api/v1/auth`. Therefore the code exposes unversioned and versioned aliases for the authentication routes below; the aliases do not imply different permissions or behavior.

**Important documentation gap:** the checked-in `docs/api/openapi.implemented.json` was generated before recent authentication and lifecycle changes and currently omits these mounted routes. The docs repository's route/OpenAPI generator is being updated to enumerate the FastAPI app and its WSGI mounts. Until regeneration succeeds, do not treat the current generated OpenAPI snapshot as a complete route inventory. Confirm exact request schemas, response codes, security requirements, and permissions in the deployed `/openapi.json` before production use.

## Credential schemes

The checked-in contract defines bearer JWT authentication and an API-key scheme through `X-API-Key`. The backend verifier accepts tenant API-key prefixes `pk_` and `pgk_`; a prefix does not establish validity, environment, tenant binding, or permissions.

Use the scheme documented for each operation. Do not send bearer and API-key credentials together. The backend explicitly rejects the compatibility case where a `pgk_` value is sent as a bearer token while `X-API-Key` is also present; do not rely on mixed-credential behavior for other combinations.

Browser sign-in also issues a short-lived access-session cookie and a rotating refresh cookie. Both are HttpOnly, use `Path=/` and `SameSite=Lax`; they are Secure in production and staging. Production cookies use the configured PesaGuard domain (`.pesaguard.co.ke`). Staging cookies are host-only by default so they are not sent to production subdomains; configure an exact staging-only domain only when required. Local HTTP development is host-only and non-Secure. Send browser requests with credentials enabled. Refresh tokens are not returned in auth response bodies; the refresh route accepts the refresh cookie, not a refresh token supplied in JSON. Cookie-authenticated refresh and other state-changing requests require an Origin from the configured trusted-origin list. The session cookie expires with the short-lived access token (15 minutes by default, configurable up to 15 minutes). The refresh cookie has a browser Max-Age of up to 30 days, but the JWT and persisted session may expire sooner. Google OAuth state uses a separate host-only HttpOnly cookie that expires after 10 minutes. The frontend keeps the short-lived access JWT in memory for compatibility with the bearer API and does not persist it in localStorage or sessionStorage.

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
| GET, PATCH | `/auth/account/profile` |
| GET, PATCH | `/auth/account/preferences` |
| GET | `/auth/account/activity` |
| GET, POST | `/auth/account/lifecycle-requests` |
| POST | `/auth/account/lifecycle-requests/{request_id}/cancel` |
| POST | `/auth/account/email/change/request` |
| POST | `/auth/account/email/change/verify` |
| POST | `/auth/password/change` |
| POST | `/auth/reset-password` |
| POST | `/auth/password-reset/request` |
| POST | `/auth/password-reset/confirm` |
| POST | `/auth/passwordless/challenge` |
| POST | `/auth/passwordless/verify` |
| POST | `/auth/verify-email` |
| POST | `/auth/verify-email/resend` |

Session idle and absolute limits are enforced by the API: standard roles default to 30 minutes idle and 12 hours absolute; administrators and workspace owners default to 15 minutes idle and 8 hours absolute. An MFA-verified trusted device may use up to 7 days idle and 30 days absolute, with trust itself expiring after 30 days. The configured limits cannot exceed those maximums. Authenticated read requests do not extend idle expiry. A successful refresh during page restoration and `POST /auth/sessions/{session_id}/renew` after observed user activity extend the idle deadline; neither operation extends the absolute expiry. This lets a refreshed page restore an active session while idle expiry continues to be enforced by the API.

## Runtime authorization

User access tokens are checked against the persisted active account, authorization version, and session on every authenticated request. Email verification and onboarding state are enforced server-side. Workspace requests additionally require an active organization, completed provisioning, and an active membership in the organization selected for that session. The membership's current role is authoritative; stale account or token role snapshots cannot preserve permissions after a role change. Organization role bindings are synchronized when roles change, and role changes or membership revocation revoke the affected user's active sessions.

Authenticated routes without an explicit decorator permission must have a permission mapping or a narrowly scoped session/public/service exemption in `authorization_policy.py`. A route without either classification fails closed with `503 authorization_policy_unavailable`; a mapped permission that the current principal lacks is denied. Session-only exemptions are not substitutes for resource ownership or assignment checks in the route handler.

The API currently has no persisted subscription-entitlement source of truth or endpoint-to-entitlement policy. Subscription-gated access therefore remains an integration blocker; do not infer entitlements from plan labels or claim that subscription access is enforced until an authoritative entitlement source and route policy exist.

The profile routes are scoped to the authenticated user and tenant. Personal names and an optional E.164 phone number can be changed through the profile route; email changes continue to use the verified, MFA-protected two-step email-change workflow. The activity feed returns a bounded list of that user's audit summaries and does not include raw audit details. Product announcement email consent is optional and is recorded through the existing communications preference and consent records; account-security, verification, and recovery emails remain enabled.

Account deactivation and deletion endpoints create a single outstanding, auditable lifecycle request. Submitting or cancelling a request does not change account access or delete data; deletion remains review-gated and requires a separate authorized execution workflow. Requests are tenant- and user-scoped, rate-limited, and cannot be duplicated while one is awaiting review.

The lifecycle request queue is available to platform administrators through `GET /auth/admin/account-lifecycle-requests`. Reviewing or completing a request requires `manage:all_tenants` and a verified MFA session, and each mutation requires a documented reason. Approval of a deactivation request changes the account to `deactivated` and revokes its sessions. Approval of a deletion request changes it to `deletion_pending`; `POST /auth/admin/account-lifecycle-requests/{request_id}/complete` marks it `deleted` without physically deleting the account or its audit and financial evidence. An authorized administrator can restore suspended, disabled, deactivated, or deletion-pending accounts; restoring a deletion-pending account cancels its approved request. Deleted accounts are terminal. An account cannot be restricted while it is the only active organization owner; transfer ownership first.

Pending verification becomes active only after successful email verification. Login protection may set an account to `locked`; expiry, a verified password reset, or an authorized administrator unlock can recover that lock. Manual unlock requires `manage:users`, privileged-operation MFA, and a reason of 8–512 characters; it invalidates existing sessions and a verified user receives a queued account-restored notice.

Password-reset flows normally apply to active and locked accounts. An authorized administrator can mark a suspension as a confirmed compromise by sending `compromise_confirmed: true`, `reason_category: "security_review"`, and a reason of 8–512 characters to the suspend route. This revokes access and creates a credential-reset hold. The suspended account can then use the existing email-verified password-reset flow; the reset rotates credentials, revokes sessions, notifies the verified address, and clears the hold without activating the account. Restoration remains a separate `manage:all_tenants` and privileged-MFA action, and is rejected with `credential_reset_required` until the reset succeeds. Ordinary suspended, disabled, deactivated, deletion-pending, and deleted accounts cannot use self-service password reset to regain access.

Administrator password resets and emergency credential rotations require an 8–512 character reason, privileged-operation MFA, and are audited. Resetting a compromise-held suspended account clears the credential-reset hold but does not restore access. An authorized reviewer must separately restore it after reviewing the account; deleted accounts remain terminal. Account owners can review their bounded audit summary through `GET /auth/account/activity`; authorized platform administrators can review the security audit feed through `GET /api/v1/admin/activity`.

Configure role-specific limits with `PESAGUARD_SESSION_STANDARD_IDLE_TIMEOUT_MINUTES`, `PESAGUARD_SESSION_STANDARD_ABSOLUTE_TIMEOUT_HOURS`, `PESAGUARD_SESSION_ADMIN_IDLE_TIMEOUT_MINUTES`, `PESAGUARD_SESSION_ADMIN_ABSOLUTE_TIMEOUT_HOURS`, `PESAGUARD_SESSION_TRUSTED_IDLE_TIMEOUT_HOURS`, and `PESAGUARD_SESSION_TRUSTED_ABSOLUTE_TIMEOUT_DAYS`. Values must be positive integers within the defaults/maximums shown above.

### Registration behavior for existing accounts

`POST /auth/register` normalizes email addresses before looking up an account. A new account is created unverified and returns `201` with status `NEW_REGISTRATION`. An existing unverified account returns `200` with status `UNVERIFIED_ACCOUNT_RESUMED`; registration updates are staged until the latest verification code is accepted. An existing verified account returns `409` with error code `EMAIL_ALREADY_VERIFIED` and does not change the account. Clients should keep the user on the registration form and offer sign-in and password-reset links for that conflict.

When first-party registration allocates a new tenant, its identifier is generated as `TD` followed by six random digits. Treat tenant IDs as public identifiers, not authorization secrets.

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

### Platform Operations onboarding review

The following cross-tenant routes require the authenticated `platform-admin` role and `manage:all_tenants` permission. They are used by the separate `admin.pesaguard` application; do not expose them in tenant navigation.

All cross-tenant administration also requires the current persisted user session to
have `mfa_verified=true`; an MFA-capable account alone is not sufficient. When a
Super Admin session has not completed MFA, the API returns `403 admin_mfa_required`.
Support-only identities do not receive platform-admin access. No impersonation or
platform-admin privilege-management endpoint is currently implemented.

| Method | Route |
|---|---|
| GET | `/auth/onboarding/admin/document-reviews` |
| GET | `/auth/onboarding/admin/organizations/{organization_id}/documents/{document_id}/download` |
| POST | `/auth/onboarding/admin/documents/{document_id}/review` |
| GET | `/auth/onboarding/admin/verification-requests` |
| POST | `/auth/onboarding/admin/verification-requests/{request_id}/review` |

Evidence queues are paginated. The document download response is `private, no-store`, verifies the stored content hash, and is available only through the authenticated Operations route. Document review accepts `verify` or `request_reupload`, requires a reason, and requires an `Idempotency-Key`. Application review can request further evidence by sending one or more `evidence_required` document types. A further-verification request can be marked `SATISFIED` only when every required type has a current, securely stored document with status `VERIFIED`; otherwise the API returns `409 verification_evidence_not_verified` and the missing types. Marking a request satisfied returns the application to `UNDER_REVIEW`; it does not approve or activate the organization.

Organization lifecycle changes (`suspend`, `deactivate`, `terminate`, and
`reactivate`) require a non-empty operator reason and a matching confirmation
phrase in the request body: `"<ACTION> <organization_id>"` (for example,
`"SUSPEND org_123"`). The status update, lifecycle event, and immutable action
audit record are persisted together. There is no organization deletion route.

The Super Admin email test-send endpoint requires a reason of 8–512 characters;
it stores that reason with the audited, idempotent queue request. The
`GET /api/v1/admin/activity` feed combines immutable action-ledger and legacy
business-audit records, paginates them in timestamp order, and does not return
raw audit details; only allowlisted summary fields such as intervention reason
and previous/new status are exposed.

Application submission requires acceptance of the published Terms of Use and Privacy Policy. The backend defaults to the current published documents at `https://www.pesaguard.co.ke/terms` and `https://www.pesaguard.co.ke/privacy`, using their published effective date (`2026-10-11`) as the version. In development and test, the corresponding links use `http://localhost:3000/terms` and `http://localhost:3000/privacy`; local HTTP links are rejected in staging and production.

The public Terms and Privacy pages do not replace a customer service agreement or data processing agreement. Do not process live personal data until separate customer terms are agreed. A DPA is shown as a separate request while no published version is configured; it becomes required for application submission only after both `PESAGUARD_ONBOARDING_DPA_VERSION` and `PESAGUARD_ONBOARDING_DPA_URL` point to an approved publication. Do not point the DPA setting at the sales request page.

The Terms and Privacy values can be overridden with `PESAGUARD_ONBOARDING_TERMS_VERSION` / `PESAGUARD_ONBOARDING_TERMS_URL` and `PESAGUARD_ONBOARDING_PRIVACY_VERSION` / `PESAGUARD_ONBOARDING_PRIVACY_URL`. Configured production URLs must use HTTPS on `pesaguard.co.ke` or `www.pesaguard.co.ke`; development/test may use HTTP localhost URLs. Do not invent versions or point these values at draft documents. The customer DPA request link is `https://www.pesaguard.co.ke/contact/sales` (localhost equivalent in development/test).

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
| POST | `/auth/admin/accounts/{tenant_id}/{user_id}/suspend` |
| POST | `/auth/admin/accounts/{tenant_id}/{user_id}/disable` |
| POST | `/auth/admin/accounts/{tenant_id}/{user_id}/restore` |
| GET | `/auth/admin/account-lifecycle-requests` |
| POST | `/auth/admin/account-lifecycle-requests/{request_id}/review` |
| POST | `/auth/admin/account-lifecycle-requests/{request_id}/complete` |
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

### Google sign-in and login email OTP

Google sign-in is disabled by default, even when legacy Google credentials remain configured. Stale Google links redirect to email/password sign-in. Existing accounts and sessions remain available; a Google-only account can use password reset with the same email. Enable the flow only through `PESAGUARD_GOOGLE_SIGN_IN_ENABLED=true` with complete provider configuration.

| Method | Route |
|---|---|
| GET | `/auth/google` |
| GET | `/auth/google/callback` |
| POST | `/auth/google/link` |
| POST | `/auth/login/email-otp/resend` |
| POST | `/auth/login/email-otp/verify` |

Google login and registration share one Authorization Code + PKCE flow. A signed HttpOnly cookie is paired with a one-use server state record holding the encrypted verifier, nonce, intent, and validated internal `next`. The callback validates Google RS256 ID tokens against Google JWKS, including issuer, audience, expiry, nonce, and verified email, then resolves accounts by Google issuer and subject. Login does not create accounts; registration refuses an existing canonical email rather than silently linking it. A signed-in user can link a Google identity with `POST /auth/google/link`; matching email alone never links an account. Account and Google identity changes are committed transactionally, and database uniqueness constraints protect canonical emails and provider identities. Authenticator enrollment is optional at sign-in for every role, including administrator roles. Accounts that already have an enrolled factor still complete the configured MFA challenge before session issuance; risk-based step-up can use email OTP when no authenticator is enrolled. `PESAGUARD_MFA_ADMIN_ENFORCED` does not block sign-in solely because enrollment is incomplete; factor-management and sensitive operations can retain their own MFA requirements. Configure `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, and the exact `GOOGLE_REDIRECT_URI` in the backend secret store; production and staging startup fail when required settings are missing or the callback URI is not HTTPS. The dashboard starts login at `/api/v1/auth/google?intent=login` and registration at `/api/v1/auth/google?intent=register`. Successful sign-in redirects incomplete accounts to `/onboarding`, otherwise to a validated internal `next` path or `/dashboard`. OAuth and session responses are `Cache-Control: no-store`; production session cookies are HttpOnly, SameSite=Lax, Secure, and shared across `.pesaguard.co.ke`.

Enterprise SSO and tenant-managed OIDC provider configuration are disabled. The API does not expose provider registration, trust-policy, authorization, callback, or token routes. Google sign-in remains a separate supported flow. Local Google OAuth tests use controlled provider responses; live provider callbacks, OTP delivery, and mailbox receipt require authorized staging credentials.

## Do not infer request or response schemas

This list is derived from route decorators in the current backend source. It intentionally does not invent request fields, success payloads, status codes, or permission names. Those details must be taken from the regenerated OpenAPI contract and verified against the deployed revision. In particular, use the actual paths `/auth/password-reset/request`, `/auth/password-reset/confirm`, `/auth/password/change`, and `/auth/sessions`; older drafts used incorrect singular or hyphenated paths.

## Credential handling

- Obtain credentials only through the authorized provisioning and identity workflow.
- Store secrets in a managed secret store or protected runtime configuration.
- Never expose credentials in browser bundles, URLs, source control, logs, screenshots, or telemetry.
- Rotate or revoke credentials through the supported endpoint or operator workflow.
- Confirm token expiry, key status, tenant binding, and operation-specific permissions before troubleshooting an authorization failure.
