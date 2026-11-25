# Initial Authentication Audit

## Scope and evidence boundary

The audit traced the frontend in `app.pesaguard` through the API client, the FastAPI
mounts, the Flask authentication handlers, SQLAlchemy persistence, the centralized
mailer, and the Resend webhook receiver. Source and automated tests were available;
production logs, user records, runtime secrets, provider dashboards, and delivery
events were not.

The local shell had no `DATABASE_URL`, `RESEND_API_KEY`, `RESEND_FROM_SECURITY`,
`RESEND_WEBHOOK_SECRET`, or `OTP_HMAC_SECRET`. These are local-process observations,
not evidence that staging or production is missing the settings.

## Authentication paths traced

| Operation | Path |
| --- | --- |
| Login | `AuthPages.tsx` → `src/lib/api.ts` → `/api/auth/login` → FastAPI mount → `app_4_advanced_features.login` → tenant-scoped account lookup, password verification, account/risk checks, and session creation |
| Email verification | Frontend six-digit input → verification API → `/auth/verify-email` → `CommunicationOtpChallenge` lookup by tenant, recipient and purpose → HMAC verification and attempt/expiry checks → account state update and challenge consumption |
| Password recovery | Frontend recovery form → `requestPasswordReset` → `/api/auth/forgot-password` → normalized email and rate limits → hashed reset-token persistence → synchronous centralized mailer call → neutral `202 {"status":"accepted"}` |
| Password reset | Frontend reset form → `resetPassword` → `/api/auth/reset-password` → one-time token hash lookup and expiry check → Argon2id credential rotation → token consumption, authorization-version increment and active-session revocation |
| Email delivery events | Resend/Svix callback → `/webhooks/resend` on the API service → signature/timestamp verification → event inbox and delivery report → auth `EmailNotification` update by provider message ID |

`/api/auth` is an intentional FastAPI mount, alongside `/api/v1/auth`; the frontend
path is not an alias mismatch.

## Findings confirmed by source and regression tests

1. **The frontend did not validate the recovery response body.** Any successful
   2xx response could be interpreted as a completed request/reset even when the
   backend response did not satisfy the endpoint contract. The recovery API helper
   now requires `status: "accepted"` for a request and `status: "success"` for a
   reset.
2. **Auth-email delivery could not be reconciled with Resend callbacks.** The auth
   audit record did not persist provider/message identifiers, while the callback
   processor looked up provider messages in the communications outbox. The added
   fields and lookup now connect a password-reset audit record to its Resend event.
3. **Resend event persistence discarded top-level callback fields.** The processor
   stored only `type` and `data`; a regression test failed when `created_at` was
   missing. It now stores the complete parsed callback and a hash of the exact raw
   request bytes.
4. **Recovery messaging must distinguish request acceptance from delivery.** The
   public response is intentionally neutral for account-enumeration resistance.
   The frontend's wording remains neutral; provider acceptance is recorded
   separately and is not represented as final delivery.

## Areas not confirmed as production defects

- **Correct-password login rejection:** local login and credential tests pass.
  Production identity records, tenant ambiguity, lockout state, deployed Redis
  health and authentication audit events were unavailable. Login intentionally
  fails closed with `503` when production distributed rate limiting is not
  configured; this is a deployment check, not a reason to bypass the limiter.
- **Valid verification code rejection:** local OTP lifecycle tests pass. No
  production challenge rows, email samples, clock state or deployment pepper were
  available to reproduce the reported failure.
- **No recovery email received:** local provider configuration was absent and no
  provider account or production webhook events were available. Code now records
  provider outcomes and correlates delivery events, but live sending and recipient
  delivery remain unverified.

## Corrections proposed and completed

- Enforce frontend response contracts without changing the backend's neutral
  public recovery response.
- Persist provider outcome, message ID, correlation ID and lifecycle timestamps on
  auth-email audit rows; update those rows from verified Resend callbacks.
- Preserve the full parsed Resend event and raw-body hash; test signed delivery,
  duplicate callbacks and out-of-order status events.
- Add an additive migration and document the runtime configuration and staging
  verification gates.

