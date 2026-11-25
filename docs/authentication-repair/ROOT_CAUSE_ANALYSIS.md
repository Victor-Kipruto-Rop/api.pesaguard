# Authentication Repair: Root-Cause Analysis

## Confirmed causes and fixes

| Finding | Evidence | Correction |
| --- | --- | --- |
| Recovery/reset client treated arbitrary 2xx response bodies as success. | The API helper did not require the backend's response status field; the regression was red with an unexpected 2xx body. | `requestPasswordReset` now accepts only `{status: "accepted"}` and `resetPassword` only `{status: "success"}`. Unexpected payloads become safe API errors. |
| Auth recovery messages had no durable provider-message link for delivery callbacks. | Auth audit rows lacked provider/message identifiers; Resend processing searched the communications notification table and could not match an auth-only email. | Persist provider, provider message ID, delivery state, correlation ID and lifecycle timestamps on `EmailNotification`; process callbacks against that record when no communications-outbox row matches. |
| Auth Resend callback evidence omitted top-level event fields. | A focused test failed because a `created_at` field was absent from the persisted callback. | Persist the full parsed callback object and SHA-256 hash of the original request body. |
| Invalid reset-link configuration diagnostics named the wrong setting. | The code read `PESAGUARD_APP_URL` but reported `PESAGUARD_APP_BASE_URL`. | The validation error now names `PESAGUARD_APP_URL`. |

The frontend's normal recovery result is deliberately an enumeration-safe request
acknowledgement, not a provider-delivery confirmation. The server returns
`202 {"status":"accepted"}` for eligible, ineligible, per-email-throttled and
provider-failed requests; a global IP rate-limit can return `429`. Internal audit
state distinguishes recovery outcomes.

## Reported production symptoms not attributed

The available workspace does **not** establish why a specific production user with
the correct password was rejected, why a particular emailed OTP was rejected, or
why a particular reset email was not received. No production database, deployment
environment, provider account, raw failure trace or recipient delivery event was
available. Local unit/integration tests cannot prove the state of production
records or services.

The following checks are therefore deployment diagnostics, not confirmed causes:

- Production login fails closed if `ENABLE_REDIS_RATE_LIMITING` is false. Verify
  `REDIS_URL`, Redis availability and the limiter's health before investigating a
  password mismatch. Do not disable the fail-closed control.
- Login uses normalized email, tenant-aware unique account selection, active
  password credentials and account/lockout/risk controls. Review sanitized
  authentication audit reasons for `invalid_password`,
  `distributed_rate_limiter_not_configured`, `account_unavailable`,
  `account_locked`, `progressive_backoff`, or tenant ambiguity.
- OTP generation and verification depend on the same database and
  `OTP_HMAC_SECRET` (or its documented legacy alias). Confirm the deployed value is
  present and stable, clocks are UTC-synchronized, and the code is submitted as a
  six-character string with the latest challenge/session identifier.
- Reset delivery depends on the Resend key, configured sender identity, provider
  response, and the SMTP fallback. Check the correlated server audit and provider
  dashboard for accepted, rejected, bounced or delivered state.

Production investigation must use authorized, redacted event data. Never collect
plaintext passwords, OTPs, reset tokens, API keys, or raw provider credentials.

## Non-causes ruled out in the inspected code

- The frontend's `/api/auth` path is mounted by the canonical FastAPI service and
  reaches the same Flask authentication app as `/api/v1/auth`.
- The reset endpoint exists; its route is tested through the FastAPI mount.
- The reset-token implementation stores a SHA-256 hash, expires tokens after
  15 minutes, consumes tokens once and revokes existing sessions after a
  successful password change.

