# Authentication Repair: Deployment Checklist

## Before deploying

- [ ] Review the production release and database backup/restore gates.
- [ ] Confirm production `DATABASE_URL` points to the same primary database used
  by authentication and the dashboard-mounted Resend webhook.
- [ ] Confirm production `REDIS_URL` is configured and Redis is healthy.
  Production login intentionally fails closed if distributed rate limiting is
  unavailable; do not disable that check.
- [ ] Confirm `OTP_HMAC_SECRET` is present and consistent across API instances.
  Keep the existing secret stable for outstanding OTP challenges.
- [ ] Confirm `RESEND_API_KEY` is a valid secret with send permission.
- [ ] Confirm `PESAGUARD_EMAIL_PROVIDER=resend` and
  `RESEND_FROM_SECURITY` identifies the approved PesaGuard sender. Verify the
  sender/domain in Resend; the repository cannot establish provider-dashboard
  verification.
- [ ] Confirm the SMTP fallback has valid credentials, sender and reply-to. It is
  sequential fallback, not concurrent delivery.
- [ ] Confirm `RESEND_WEBHOOK_SECRET` matches the Resend/Svix endpoint secret and
  has the expected `whsec_` format.
- [ ] Confirm `PESAGUARD_APP_URL` is the canonical HTTPS application origin
  (`https://app.pesaguard.co.ke` in the production example), with no path/query.
- [ ] Confirm application logs, restricted email audit records and webhook
  records are retained and accessible to authorized operators without logging
  credentials, OTPs or reset tokens.

## Migration and release

- [ ] Deploy the additive migration
  `20261234_auth_email_delivery_tracking` through the approved migration
  pipeline. Do not run it against production without the normal approval,
  backup and rollback gates.
- [ ] Verify the migration is applied and that
  `email_notifications` has provider/message ID, delivery-state, correlation and
  lifecycle timestamp fields and indexes.
- [ ] Deploy the API and frontend changes together. Preserve the existing
  `/api/auth` and `/api/v1/auth` mounts.
- [ ] Register `https://api.pesaguard.co.ke/webhooks/resend` (or the approved
  production API origin plus `/webhooks/resend`) with Resend for sent, delivered,
  delayed, bounced, complained, failed and suppressed events.
- [ ] Confirm the webhook resolves to the same API/database deployment that
  creates auth `EmailNotification` rows.

## Staging verification

Use seeded accounts and an approved test mailbox only; do not send test recovery
messages to real customers.

- [ ] Valid active user: verify correct credentials create a session, enforce
  account/RBAC/tenant rules, and load a protected resource.
- [ ] OTP: verify a newly issued code succeeds once; wrong, expired, replayed,
  cross-user and over-attempt codes fail; resend cooldown and rate limits remain
  active.
- [ ] Recovery success: request recovery; correlate the request ID, reset audit
  row, Resend message ID and signed delivery callback; reset the password; verify
  old password rejection, new password acceptance, session revocation and
  single-use token behavior.
- [ ] Delivery failure: simulate provider and fallback failure; verify the
  public response remains generic, the audit state is `failed`, and authorized
  operators can diagnose the result from correlation ID and sanitized error code.
- [ ] Provider rejection/SMTP fallback: confirm content is unchanged and providers
  are attempted sequentially, not concurrently.
- [ ] Confirm provider acceptance is shown only as request acceptance; final
  delivery is shown only after a valid delivery callback.

## Production monitoring and rollback

- [ ] Monitor authentication audit reasons, rate-limiter health, email provider
  outcomes, unmatched webhook events and delivery/bounce/complaint states.
- [ ] Alert on missing production Resend/webhook configuration and sustained
  `failed`/`unprocessed` outcomes.
- [ ] If delivery tracking fails, preserve authentication safeguards and the
  generic recovery response. Roll back through the normal application release
  procedure; do not discard audit rows or user data.
- [ ] Record the deployment environment, migration revision, provider message ID
  and webhook outcome for each controlled staging/production verification.

## Current blockers

Production credentials, production database state, Redis health, verified Resend
sender/domain, registered webhook and actual delivery callbacks were not available
in this workspace. The local process had no `DATABASE_URL`, `RESEND_API_KEY`,
`RESEND_FROM_SECURITY`, `RESEND_WEBHOOK_SECRET` or `OTP_HMAC_SECRET`. The
production example documents required settings but is not evidence that the live
environment is configured.

