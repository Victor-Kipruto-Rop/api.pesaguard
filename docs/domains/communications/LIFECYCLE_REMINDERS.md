# Lifecycle reminders and optional email

The communications worker plans reminders from committed PostgreSQL state, using the existing email outbox and provider retry path. No separate paid scheduler is required. The planner uses bounded keyset pages, a PostgreSQL transaction advisory lock, deterministic message IDs, and a rolling seven-day cap per account on non-invitation lifecycle reminders. The worker rechecks the underlying state before every provider attempt. Ordinary transactional/security messages do not depend on this planner or on the marketing switch.

| Event | When to send | Stop or suppress | CTA |
|---|---|---|---|
| Team invitation pending | Once, no earlier than 48 hours after the last accepted send, and at least one hour before expiry | Old email not accepted by provider, wrong purpose, inactive workspace, acceptance, revocation, expiry, or intervening manual resend | Open invitation page; explains that the secure link/code is in the original invitation email |
| Onboarding draft unfinished | Once per saved draft after three days without a save or account activity; never after 14 days of qualifying inactivity | Resumed activity, submitted/closed application, inactive or unverified account | Resume onboarding |
| Application needs action | Once per outstanding applicant/business decision after three days; reminder window ends at day 21 | Action completed, representative-only request, review state changed, closed application | View requested updates |
| Getting started | Once, starting seven days after explicit consent; window ends at day 21 | No active workspace, no known authenticated activity, consent removed or email changed, bounce/complaint | Open reconciliation |
| Inactive active-workspace user | Once in days 30–44 and once in days 60–74, counting from the later of most recent authenticated activity or consent | Signs in or resumes activity, no active workspace, invalid recipient, unsubscribes, bounce/complaint | Open dashboard |

Missing activity is not treated as inactivity. Dormancy alone does not lock an account, change a role, disable background processing, or delete data. Security, verification, password reset, and existing application and activation notices are unchanged. There is no recurring blast; late jobs outside a window are skipped.

Optional email is off by default. Users opt in under **General settings → Personal email preferences**. Authenticated GET/PATCH at `/api/v1/auth/email/preferences` accepts only a boolean `marketing_email`; workspace roles/API keys cannot set preferences for someone else. Marketing emails include a signed, account- and consent-version-bound link and List-Unsubscribe headers. Clicking the link opens a confirmation page without changing state; the POST works without signing in. Re-enrolling creates a new consent version. Marketing uses Resend only, so it cannot bypass suppression by falling back to SMTP.

## Rollout

1. Keep `PESAGUARD_LIFECYCLE_REMINDERS_ENABLED=false` in production until staging checks pass. Enable it only for the existing communications worker in an environment backed by a staging database with test inboxes, not a copy containing real recipients.
2. Make the same environment-specific `JWT_SECRET_KEY` available to the API and communications worker, with at least 32 bytes. Set `PESAGUARD_LIFECYCLE_API_ORIGIN` and `PESAGUARD_LIFECYCLE_APP_ORIGIN` on the worker to the trusted HTTPS staging hosts under `pesaguard.co.ke`. Use the correct account and matching staged auth/API routes. Configure Resend test delivery; monitor the outbox and delivery webhook.
3. Exercise opt-in and unsubscribe, pending and accepted invites, fresh and returning Google logins, required second factor, active and inactive accounts, and one application from draft to activation. Verify that both plain text and HTML point to the correct environment. Do not point a staging planner at production recipient data.
4. Turn the worker flag off to stop planning and cancel pending automatic reminders on their next dispatch. Already accepted provider deliveries cannot be recalled. No database migration is required.
