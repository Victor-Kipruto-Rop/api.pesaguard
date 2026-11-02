# Authentication API

## POST /api/v1/auth/login

Authentication:
Bearer JWT or session token

Permissions:
None

Request body:

```json
{
  "email": "user@example.com",
  "password": "secret"
}
```

Validation:
- Email is required and must be a valid address.
- Password is required and must satisfy configured policy.

Response:

```json
{
  "access_token": "<jwt>",
  "refresh_token": "<jwt>",
  "token_type": "bearer",
  "expires_in": 900,
  "user": {
    "id": "<uuid>",
    "name": "<name>",
    "email": "<email>",
    "role": "admin"
  },
  "permissions": ["dashboard:read", "transactions:read"]
}
```

Errors:
- 401 invalid credentials, including temporary account lockout and failed-sign-in throttles
- 401 `LOGIN_EMAIL_MFA_REQUIRED` when an enrolled MFA account needs email verification; no session tokens are issued
- 403 `email_verification_required` when the password is valid but the account email is unverified; no session tokens are issued
- 429 endpoint-wide request throttling

Failed sign-ins are rate limited independently by account, source IP, and device. These authentication-specific denials use the same generic 401 response as invalid credentials, so throttle state is not exposed to unauthenticated callers. Endpoint-wide request throttling may return 429. Production deployments must configure Redis for distributed limiter state; if Redis is unavailable or not configured, login fails closed. A device ID may be supplied by the client; otherwise a short-lived limiter identity is derived from the request's user-agent and source address.

Public password registration is enabled only when a server-side registration tenant is configured. New accounts are assigned a dedicated tenant derived from the normalized registration email; the configured tenant is retained as a lookup fallback for existing accounts. Login and email-based authentication requests may omit `tenant_id`; when doing so, provide the account email so the service can resolve its tenant. A supplied `tenant_id` scopes only the unauthenticated lookup and does not override the tenant in a successfully authenticated session.

Credential failures use the same 401 response whether the account is unknown, the password is incorrect, the account is temporarily locked, or an account/IP/device authentication throttle is active. Account-specific lockout, progressive-backoff, and throttle details are not returned to unauthenticated callers.

An `email_verification_required` response is returned only after valid credentials have been supplied. The client should route the user to email verification and use the resend-verification endpoint if the original code is no longer available. The login response does not issue access or refresh tokens until verification is complete.

### Email OTP sign-in

When account policy, an enabled MFA factor, or a risk step-up requires verification, a password-verified sign-in receives a six-digit code at its verified email address. The login response is `401` with `error.code` set to `LOGIN_EMAIL_MFA_REQUIRED` and includes `loginChallengeId`, `loginChallengeTenantId`, `loginChallengeExpiresAt`, `loginChallengeResendAvailableAt`, and a masked email address. No session or refresh token is created at this step. Authenticator and recovery codes are not accepted as a substitute for the email code during sign-in.

`POST /api/v1/auth/login/email-otp/verify` accepts:

```json
{
  "challenge_id": "<loginChallengeId>",
  "tenant_id": "<loginChallengeTenantId>",
  "code": "123456"
}
```

The tenant identifier scopes the challenge lookup; a challenge belonging to a different tenant is not visible or verifiable with that identifier. Codes expire after 5 minutes, allow at most five attempts, and can be resent by submitting the valid email and password to the login endpoint after the 30-second cooldown represented by `loginChallengeResendAvailableAt`. Exhausting attempts blocks replacement challenges until the current challenge expires. A successful verification consumes the challenge and returns the normal access/refresh session response. Invalid, expired, exhausted, and already-used challenges do not issue a session. Ten verification requests per minute are allowed per client; failed attempts are additionally bounded per challenge.

Account lockout is temporary and configurable with `PESAGUARD_LOGIN_FAILURE_LIMIT`, `PESAGUARD_LOGIN_FAILURE_WINDOW_MINUTES`, `PESAGUARD_LOGIN_PROGRESSIVE_DELAY_BASE_SECONDS`, `PESAGUARD_LOGIN_PROGRESSIVE_DELAY_MAX_SECONDS`, `PESAGUARD_ACCOUNT_LOCKOUT_MINUTES`, `PESAGUARD_ACCOUNT_LOCKOUT_MAX_MINUTES`, and `PESAGUARD_ACCOUNT_LOCKOUT_ESCALATION_RESET_HOURS`. Repeated failures receive increasing account-level backoff and repeated lockouts increase their duration up to the configured cap. Successful authentication, verified password recovery, or an authorized administrator unlock clears the active lockout. Verified account recovery revokes existing sessions.

Security administrators with `manage:users` can view current-tenant lockouts through `GET /auth/account/lockouts`. `POST /auth/account/unlock` unlocks a tenant-scoped account and requires a valid session-bound MFA proof when privileged-operation MFA enforcement is enabled. Login lockouts and detection of repeated failures or multi-account attempts are written to authentication audit records and emitted as security events.

## Google and Microsoft social authentication

`GET /api/v1/auth/google` and `GET /api/v1/auth/microsoft` start the provider flow. Pass `mode=signin` or `mode=register`; the sign-in and registration pages supply their mode so registration can provision a workspace while sign-in only accepts an existing account. The application requires a provider-verified email claim (`email_verified` must be the boolean `true`) before linking or provisioning an account. New social registrations are marked as onboarding-required and follow the normal onboarding check before dashboard access.

Configure `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `MICROSOFT_CLIENT_ID`, and `MICROSOFT_CLIENT_SECRET`. `PESAGUARD_BASE_URL` must identify the API origin used for the registered provider callback URIs (`/api/v1/auth/google/callback` and `/api/v1/auth/microsoft/callback`). `PESAGUARD_APP_BASE_URL` identifies the trusted frontend origin for success and error redirects; it defaults to `https://app.pesaguard.co.ke` and must use HTTPS outside local development.

The server binds the authorization response to the initiating request with an encrypted, short-lived HttpOnly state cookie and validates OIDC state, nonce, PKCE, signature, issuer, audience, and expiry. Provider errors return to `/login` or `/register` with an allowlisted `error` code. On success, a two-minute HttpOnly handoff cookie is scoped to `POST /api/v1/auth/sso/exchange`; the frontend calls this endpoint with credentials included. The one-time handoff is consumed before the existing bearer access/refresh session contract is returned. The client then loads onboarding status before dashboard data.

## Email verification

`POST /api/v1/auth/verify-email` accepts an email and its verification token. Verification codes expire 15 minutes after issue, matching the expiry stated in the branded email. An expired token returns `400` with `verification_token_expired`; an incorrect token returns a generic `400` with `invalid_verification_token`. Five incorrect tokens lock verification for that account for 15 minutes. While locked, verification returns `429` with `email_verification_locked`, a `retry_after` duration in seconds, and a matching `Retry-After` header. The resend endpoint keeps its generic accepted response and does not issue a new token during the lockout; once the lockout expires, users can request a fresh token.

Successful verification issues the current bearer access/refresh session and the client must check onboarding status before loading dashboard data. Resend responses do not reveal whether an email address is registered.

For local development with Mailpit, configure SMTP at `127.0.0.1:1025`, set `PESAGUARD_EMAIL_PROVIDER=smtp`, `SMTP_USE_TLS=false`, `SMTP_USE_SSL=false`, and explicitly set `PESAGUARD_ALLOW_LOCAL_MAILPIT=true`. This exception is accepted only in development or test, on the literal loopback address and Mailpit's port, without SMTP credentials. It must not be enabled in production; normal SMTP delivery still requires TLS.

## Password recovery

`POST /api/v1/auth/check-email` accepts an email address and returns only `{"exists": true}` or `{"exists": false}` for an active account in the requested tenant. This endpoint intentionally reveals whether an account exists to support the two-step recovery experience; it is limited to five requests per minute per client and tenant. Production and staging require the configured shared Redis limiter and fail closed if it is unavailable.

The client should show an inline message when `exists` is false. When `exists` is true, it may call `POST /api/v1/auth/password-reset/request`; that endpoint sends recovery instructions and retains its generic accepted response. Avoid displaying the full address in either step.

## Onboarding status and completion

New public registrations start with onboarding required. After login, email verification, MFA, or passkey authentication returns a session, the client must call the authenticated onboarding status endpoint before loading dashboard data:

### GET /api/v1/auth/onboarding

Requires the session's bearer access token. The response is scoped to the authenticated user and tenant:

```json
{
  "onboarding_required": true,
  "current_step": "organization",
  "data": {
    "organization_name": "",
    "organization_type": "",
    "organization_type_other": "",
    "industry": "",
    "industry_other": "",
    "legal_registered_name": "",
    "registration_status": "In progress",
    "registration_number": "",
    "registration_country": "Kenya",
    "registration_authority": "",
    "incorporation_date": "",
    "employee_count": "",
    "branch_count": "",
    "business_size": "",
    "finance_user_count": "",
    "country": "Kenya",
    "region": "",
    "city": "",
    "physical_address": "",
    "postal_address": "",
    "postal_code": "",
    "business_email": "",
    "contact_phone": "",
    "business_website": "",
    "primary_contact_name": "",
    "primary_contact_title": "",
    "primary_contact_email": "",
    "primary_contact_phone": "",
    "preferred_display_name": "",
    "workspace_name": "",
    "workspace_slug": "",
    "default_currency": "KES",
    "time_zone": "Africa/Nairobi",
    "use_cases": [],
    "monthly_volume": "",
    "reconciliation_method": "Spreadsheets",
    "terms_accepted": false,
    "payment_source": "M-Pesa",
    "record_source": "Spreadsheet / CSV"
  },
  "user": {
    "display_name": "Example User",
    "email": "user@example.com",
    "email_verified": true
  }
}
```

If `onboarding_required` is true, route to the returned wizard step and hydrate it from `data`. Do not request dashboard resources or navigate to the dashboard. Accounts without an onboarding marker retain their existing sign-in flow.

### POST /api/v1/auth/onboarding/progress

Requires a bearer access token. Save allowlisted setup fields before advancing; `current_step` identifies the wizard step to resume:

```json
{
  "current_step": "use",
  "data": {
    "organization_name": "Example Finance",
    "organization_type": "Other",
    "organization_type_other": "Community savings cooperative",
    "industry": "Other",
    "industry_other": "Community-based financial services",
    "country": "Kenya",
    "business_email": "accounts@example.co.ke",
    "workspace_name": "Example Finance",
    "workspace_slug": "example-finance",
    "default_currency": "KES",
    "time_zone": "Africa/Nairobi",
    "use_cases": ["M-Pesa transaction reconciliation"],
    "terms_accepted": true
  }
}
```

The allowlisted fields also include `selected_source_ids`, `selected_service_ids`, `financial_source_configurations`, and `reconciliation_draft`. These selections and configuration values are saved with the onboarding draft; they do not connect providers or activate services. The server returns a derived `volume_recommendation` alongside onboarding data. It estimates a daily average from `monthly_volume` over 30 days and always reports `capacity_status: "not_benchmarked"`; the estimate is not a throughput guarantee. Do not submit the server-derived recommendation as an onboarding field.

The supported source and service catalogs are returned by authenticated `GET /providers`. Source entries expose `ingestion_methods` (`provider_events`, `file_import`, or both). Provider-event support does not imply a direct provider connection; registration, credentials, and connection checks remain separate. Service availability and limitations in the catalog are authoritative, and services marked in development or coming soon are interest-only. Selecting an available or limited service records onboarding preferences only; it does not activate the service or require every `required_source_id` to be connected during onboarding. Required sources must be configured before the corresponding service can process financial data. Reconciliation drafts may use the built-in `csv` workspace-ledger mapping even when file import is not yet a configured provider source.

The other allowlisted fields are `organization_name`, `legal_registered_name`, `organization_type`, `organization_type_other`, `industry`, `industry_other`, `registration_status`, `registration_number`, `registration_country`, `registration_authority`, `incorporation_date`, `employee_count`, `branch_count`, `business_size`, `finance_user_count`, `country`, `region`, `city`, `physical_address`, `postal_address`, `postal_code`, `business_email`, `contact_phone`, `business_website`, `primary_contact_name`, `primary_contact_title`, `primary_contact_email`, `primary_contact_phone`, `preferred_display_name`, `workspace_name`, `workspace_slug`, `default_currency`, `time_zone`, `use_cases`, `monthly_volume`, `reconciliation_method`, `terms_accepted`, `payment_source`, and `record_source`. When `organization_type` or `industry` is `Other`, the matching `_other` field must contain the user's specification before advancing.

The organization-type selector offers: Sole Proprietorship, Partnership, Limited Liability Partnership (LLP), Private Limited Company, Public Limited Company, Cooperative Society, SACCO, Non-Governmental Organization (NGO), Nonprofit Organization, Trust or Foundation, Government Agency, Educational Institution, Healthcare Institution, Financial Institution, and Other.

The industry selector offers: SACCOs and Credit Cooperatives, Retail and Wholesale, Fintech Companies, Payment Service Providers, E-commerce and Online Marketplaces, Supermarkets and Multi-Branch Retailers, Distribution and FMCG, Transport and Logistics, Hospitality and Tourism, Education, Healthcare, Microfinance, Real Estate and Property Management, Utilities and Service Providers, NGOs and Nonprofit Organizations, Manufacturing, Restaurants and Food Services, Pharmacies, Fuel Stations, Insurance, Banking, Digital Lending, Agriculture and Agribusiness, Professional Services, and Other.

Organization name, type, industry, registration status, employee and branch counts, business size, business email and phone, primary contact name and email, country, region, city, and physical address are required. Legal name, registration number, registration country, and authority are required when the registration status is `Yes`. Finance-user count, incorporation date, postal details, website, primary contact title and phone, monthly volume, and reconciliation method are optional. `current_step` accepts `organization`, `verification`, `sources`, `reconciliation`, `security`, `review`, `workspace`, or `use`. Updates are validated server-side; registration dates must be real calendar dates and organizations need at least one operating location.

Registration-number duplicates are checked case-insensitively within the authenticated tenant both when advancing and when completing onboarding. A matching organization in another tenant does not block setup. Completion persists the profile and creates an organization-verification case in the same transaction. Its status reflects the available checks; entering a registration number does not verify an organization. Supporting-document and logo uploads are not part of this flow.

### POST /api/v1/auth/onboarding/complete

Requires a bearer access token and accepts an empty JSON object. The service validates saved organization, workspace, intended-use, and Terms acceptance data, checks for duplicate registration numbers and workspace slugs, then atomically creates the organization, sets the tenant workspace metadata, creates the owner's membership, and marks onboarding complete. The response includes `onboarding_required: false` and the created `organization_id`. Completion is idempotent. Only after this response is confirmed may the client resume dashboard loading. A progress or completion error must not be treated as dashboard authorization.

## Organization verification

Workspace creation completes onboarding and does not wait for organization verification. Verification status is separate from email verification and is always determined by the backend. Local document integrity, OCR, metadata, entity-name, and tax-checksum results are review signals only. The current deployment has no configured authoritative business-registry, email/SMS challenge, or website-domain challenge providers. Those provider checks remain unavailable or require review; provider outages and self-reported registration details never count as verification.

### GET /api/v1/auth/onboarding/registry-lookup

Requires a bearer access token and an in-progress onboarding profile with a saved registration number. Looks up only that saved number using the server-side registry datasource credentials; caller-supplied identifiers are ignored. The response includes a limited set of imported organization fields and states whether a candidate record was found. Imported records are non-authoritative review evidence: a match does not verify an organization, and no match does not prove invalidity or non-registration. This endpoint never changes verification status.

### GET /api/v1/auth/onboarding/verification

Requires a bearer access token. Returns the authenticated owner's organization status, policy version, check statuses, user-facing messages, and update time. It does not return evidence references, evidence hashes, or reviewer notes. If the owner has not completed workspace setup, it returns `not_started`.

### POST /api/v1/auth/onboarding/verification/submit

Requires a bearer access token and an empty JSON object or no request body. Creates a verification case if one does not exist, or returns the existing case. An optional `Idempotency-Key` may be supplied (up to 255 characters). Client-supplied identity evidence or verification decisions are rejected; callers cannot mark their organization verified.

### GET /api/v1/auth/review/organization-verification

Requires `manage:security` and returns review cases only for the authenticated reviewer's tenant. The optional `limit` query parameter must be a positive integer; results are capped at 100. Reviewer results include organization details and check evidence metadata needed for review.

### POST /api/v1/auth/review/organization-verification/{case_id}

Requires `manage:security`, tenant ownership of the case, and a 1–255 character `Idempotency-Key` header. The JSON body accepts `decision` (`approve`, `reject`, or `request_changes`), a required reason, and optional `evidence_source` and `evidence_reference`. Approvals and rejections require both evidence fields. Submitters cannot review their own cases. Review decisions are recorded in an append-only audit table; reviewers must independently validate evidence before making a decision.

The review endpoint records the reviewer's evidence source and reference but does not independently validate the referenced evidence. Do not treat a reference string as proof by itself. Evidence uploads, malware scanning, private evidence storage, retention/deletion workflows, risk scoring, and duplicate-entity detection are not implemented.

### Current financial-operation enforcement

Unverified organizations are blocked from direct transaction writes, Safaricom API and signed Daraja callback ingestion, transaction imports, per-transaction reconciliation requests, reconciliation scheduling/backfills, the scheduled reconciliation worker, and ledger posting/voiding. These checks are server-side and tenant-scoped. A signed Daraja callback receives HTTP 503 while verification blocks processing so the provider can retry; do not acknowledge a callback as processed in that state. Configuration operations such as workspace setup and ledger/account creation remain available. Legacy tenants without organization records retain their prior behavior.

## Device management

Device identities are scoped to both tenant and user. A device ID is a client-provided stable identifier; it is not accepted as proof of identity. On successful login the service records a bounded user-agent string, parsed browser and operating system, first/last seen timestamps, last IP, session count, trust state, and revocation state. Device history is visible to the owner; users with `manage:users` can list and manage devices within their tenant.

| Endpoint | Purpose |
|---|---|
| `GET /auth/devices` | List the caller's devices, or tenant devices for `manage:users`. |
| `POST /auth/devices/{device_id}/rename` | Rename a device owned by the caller or managed in the caller's tenant. |
| `POST /auth/devices/{device_id}/trust` | Mark an owned device trusted after valid MFA. |
| `POST /auth/devices/{device_id}/logout` | End all active sessions on one device without permanently revoking it. |
| `POST /auth/devices/{device_id}/revoke` | Permanently revoke a device and invalidate its sessions and refresh-token families. |
| `POST /auth/logout-all` | End every active session for the caller across all devices. |

Revoked device identities remain recorded for investigation and cannot authenticate again. Trust does not bypass MFA or risk policy. Device list and mutation operations are tenant-scoped; a device belonging to another user is not addressable without `manage:users`.

## Risk-based authentication

Successful-password attempts are scored using new device, new location, impossible travel, unusual login time, multiple failed attempts, credential-compromise indicators, suspicious IP, high-risk device/session history, and privileged-operation signals. Risk weights, medium/high thresholds, and actions are configurable through `PESAGUARD_AUTH_RISK_POLICY` or a tenant's `authentication_risk_policy` setting. Medium risk defaults to MFA step-up; high risk defaults to block. Supported actions are `allow`, `require_mfa`, `block`, and `review` (where applicable); a `review` outcome remains blocked pending the approved review workflow. Privileged operations require fresh session-bound MFA by default.

Geo country/coordinate headers are ignored unless `PESAGUARD_TRUST_GEO_HEADERS=1` is set. Enable this only when the application is behind a trusted ingress that strips client-supplied copies and writes authoritative `X-Geo-Country`, `X-Geo-Latitude`, and `X-Geo-Longitude` values. Without trusted geo data, location and impossible-travel signals remain unavailable rather than inferred from untrusted input. Configure suspicious network ranges and compromised addresses in the risk policy; malformed controls are logged and safely ignored or replaced by bounded defaults.

## POST /api/v1/auth/logout

Authentication:
Bearer JWT

Permissions:
None

## POST /api/v1/auth/refresh

Authentication:
Refresh token

Refresh tokens are single-use, rotated on success, and stored only as hashes. Reuse revokes the token family. A refresh token remains bound to its originating session: replacement access and refresh tokens retain that session binding, and revoking or expiring the session invalidates tokens issued from it. Session-state lookup failures reject authentication rather than falling back to an unchecked legacy session flag. Access tokens expire within 15 minutes; `PESAGUARD_ACCESS_TOKEN_TTL_MINUTES` accepts values from 1 through 15.

## POST /auth/client-token

Exchange an IAM service identity ID or confidential API-client identifier and its one-time-issued secret for a short-lived bearer access token.

```json
{
  "tenant_id": "tenant-id",
  "client_id": "client-identifier-or-service-identity-id",
  "client_secret": "<one-time-issued-secret>",
  "scopes": ["transactions:read"]
}
```

`scopes` is optional; when omitted, the token receives all scopes assigned to that identity. Requested scopes cannot exceed the identity grant. Secrets are stored as keyed hashes, and tokens are checked against current identity status and grants on every request. Rotate or revoke service and API-client credentials through the tenant-scoped IAM endpoints.

## POST /api/v1/auth/password-reset

## POST /api/v1/auth/password-change

Authentication:
Bearer JWT

Permissions:
users:write

## GET /api/v1/auth/session

Authentication:
Bearer JWT

Returns current authenticated session and permission set.
