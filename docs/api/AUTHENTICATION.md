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

Session idle and absolute limits are enforced by the API: standard roles default to 30 minutes idle and 12 hours absolute; administrators and workspace owners default to 15 minutes idle and 8 hours absolute. An MFA-verified trusted device may use up to 7 days idle and 30 days absolute, with trust itself expiring after 30 days. The configured limits cannot exceed those maximums. Authenticated read requests do not extend idle expiry; clients renew it through `POST /auth/sessions/{session_id}/renew` after observed user activity. Renewal never extends the absolute expiry.

Configure role-specific limits with `PESAGUARD_SESSION_STANDARD_IDLE_TIMEOUT_MINUTES`, `PESAGUARD_SESSION_STANDARD_ABSOLUTE_TIMEOUT_HOURS`, `PESAGUARD_SESSION_ADMIN_IDLE_TIMEOUT_MINUTES`, `PESAGUARD_SESSION_ADMIN_ABSOLUTE_TIMEOUT_HOURS`, `PESAGUARD_SESSION_TRUSTED_IDLE_TIMEOUT_HOURS`, and `PESAGUARD_SESSION_TRUSTED_ABSOLUTE_TIMEOUT_DAYS`. Values must be positive integers within the defaults/maximums shown above.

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

After the submission worker persists the application as `submitted`, it queues an idempotent application-confirmation email in the communications outbox. Provider delivery happens asynchronously; provider failure retries do not roll back the submitted application. The authenticated `/onboarding/status` page is the tracking destination and contains no bearer token in its URL. When signed out, users must sign in before viewing status. `needs_information` includes a bounded `review_message`; the owner may update the saved application and evidence, then submit it again. A repeated request while that resubmission is already queued does not create another submission email. Submission and onboarding completion are distinct from administrator approval: completed applicants may open the dashboard with pending-review limitations, and approval does not occur merely because the owner verified their email.

### Platform Operations onboarding review

The following cross-tenant routes require the authenticated `platform-admin` role and `manage:all_tenants` permission. They are used by the separate `admin.pesaguard` application; do not expose them in tenant navigation.

| Method | Route |
|---|---|
| GET | `/auth/onboarding/admin/document-reviews` |
| GET | `/auth/onboarding/admin/organizations/{organization_id}/documents/{document_id}/download` |
| POST | `/auth/onboarding/admin/documents/{document_id}/review` |
| GET | `/auth/onboarding/admin/verification-requests` |
| POST | `/auth/onboarding/admin/verification-requests/{request_id}/review` |

Evidence queues are paginated. The document download response is `private, no-store`, verifies the stored content hash, and is available only through the authenticated Operations route. Document review accepts `verify` or `request_reupload`, requires a reason, and requires an `Idempotency-Key`. Application review can request further evidence by sending one or more `evidence_required` document types. A further-verification request can be marked `SATISFIED` only when every required type has a current, securely stored document with status `VERIFIED`; otherwise the API returns `409 verification_evidence_not_verified` and the missing types. Marking a request satisfied returns the application to `UNDER_REVIEW`; it does not approve or activate the organization.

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

### Google sign-in and login email OTP

| Method | Route |
|---|---|
| GET | `/auth/google` |
| GET | `/auth/google/callback` |
| POST | `/auth/google/link` |
| POST | `/auth/login/email-otp/resend` |
| POST | `/auth/login/email-otp/verify` |

Google login and registration share one Authorization Code + PKCE flow. A signed HttpOnly cookie is paired with a one-use server state record holding the encrypted verifier, nonce, intent, and validated internal `next`. The callback validates Google RS256 ID tokens against Google JWKS, including issuer, audience, expiry, nonce, and verified email, then resolves accounts by Google issuer and subject. Login does not create accounts; registration refuses an existing canonical email rather than silently linking it. A signed-in user can link a Google identity with `POST /auth/google/link`; matching email alone never links an account. Account and Google identity changes are committed transactionally, and database uniqueness constraints protect canonical emails and provider identities. Accounts requiring PesaGuard MFA use the existing email OTP step-up before session issuance. Configure `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, and the exact `GOOGLE_REDIRECT_URI` in the backend secret store; production and staging startup fail when required settings are missing or the callback URI is not HTTPS. The dashboard starts login at `/api/v1/auth/google?intent=login` and registration at `/api/v1/auth/google?intent=register`. Successful sign-in redirects incomplete accounts to `/onboarding`, otherwise to a validated internal `next` path or `/dashboard`. OAuth and session responses are `Cache-Control: no-store`; production session cookies are HttpOnly, SameSite=Lax, Secure, and shared across `.pesaguard.co.ke`.

Enterprise SSO and tenant-managed OIDC provider configuration are disabled. The API does not expose provider registration, trust-policy, authorization, callback, or token routes. Google sign-in remains a separate supported flow. Local Google OAuth tests use controlled provider responses; live provider callbacks, OTP delivery, and mailbox receipt require authorized staging credentials.

## Do not infer request or response schemas

This list is derived from route decorators in the current backend source. It intentionally does not invent request fields, success payloads, status codes, or permission names. Those details must be taken from the regenerated OpenAPI contract and verified against the deployed revision. In particular, use the actual paths `/auth/password-reset/request`, `/auth/password-reset/confirm`, `/auth/password/change`, and `/auth/sessions`; older drafts used incorrect singular or hyphenated paths.

## Credential handling

- Obtain credentials only through the authorized provisioning and identity workflow.
- Store secrets in a managed secret store or protected runtime configuration.
- Never expose credentials in browser bundles, URLs, source control, logs, screenshots, or telemetry.
- Rotate or revoke credentials through the supported endpoint or operator workflow.
- Confirm token expiry, key status, tenant binding, and operation-specific permissions before troubleshooting an authorization failure.
