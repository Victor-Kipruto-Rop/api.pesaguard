# Lifecycle reminders and optional email

The communications worker plans reminders from committed PostgreSQL state, using the existing email outbox and provider retry path. No separate paid scheduler is required. The planner uses bounded keyset pages, a PostgreSQL transaction advisory lock, deterministic message IDs, and a rolling seven-day cap per account on non-invitation lifecycle reminders. The worker rechecks the underlying state before every provider attempt. Ordinary transactional/security messages do not depend on this planner or on the marketing switch.

| Event | When to send | Stop or suppress | CTA |
|---|---|---|---|
| Team invitation pending | Once, no earlier than 48 hours after the last accepted send, and at least one hour before expiry | Old email not accepted by provider, wrong purpose, workspace activation no longer confirmed, acceptance, revocation, expiry, or intervening manual resend | Open invitation page; explains that the secure link/code is in the original invitation email |
| Onboarding draft unfinished | Once per saved draft after three days without a save or account activity; never after 14 days of qualifying inactivity | Resumed activity, submitted/closed application, inactive or unverified account | Resume onboarding |
| Application needs action | Once per outstanding applicant/business decision after three days; reminder window ends at day 21 | Action completed, representative-only request, review state changed, application closed or superseded | View requested updates |
| Getting started | Once, starting seven days after explicit consent; window ends at day 21 | No confirmed active workspace, no known authenticated activity, consent removed or email changed, bounce/complaint | Open reconciliation |
| Inactive active-workspace user | Once in days 30–44 and once in days 60–74, counting from the later of most recent authenticated activity or consent | Signs in or resumes activity, no confirmed active workspace, invalid recipient, unsubscribes, bounce/complaint | Open dashboard |

Missing activity is not treated as inactivity. Dormancy alone does not lock an account, change a role, disable background processing, or delete data. Security, verification, password reset, and existing application and activation notices are unchanged. There is no recurring blast; late jobs outside a window are skipped.

Optional email is off by default. Users opt in under **General settings → Personal email preferences**. Authenticated GET/PATCH at `/api/v1/auth/email/preferences` accepts only a boolean `marketing_email`; workspace roles/API keys cannot set preferences for someone else. Marketing emails include a signed, account- and consent-version-bound link and List-Unsubscribe headers. Clicking the link opens a confirmation page without changing state; the POST works without signing in. Re-enrolling creates a new consent version. Marketing uses Resend only, so it cannot bypass suppression by falling back to SMTP.

### Destination contracts

If not overridden, development and test point to the locally served app
(http://localhost:5173) and API (http://localhost:5001); staging points
only to the staging app and API; production points only to the production
app and API. Explicit lifecycle origin overrides are checked against the
same environment-specific origin policy as other email CTAs. Wrong-origin
configuration suppresses affected reminders instead of silently linking
to another environment. Before dispatch, the worker also checks the
recorded CTA against current configuration. A queued legacy reminder
without destination metadata, or a reminder whose destination no longer
matches, is cancelled rather than forwarded or automatically resent.

## Rollout

1. Keep `PESAGUARD_LIFECYCLE_REMINDERS_ENABLED=false` in production until staging checks pass. Enable it only for the existing communications worker in an environment backed by a staging database with test inboxes, not a copy containing real recipients.
2. Provide the same environment-specific `PESAGUARD_LIFECYCLE_UNSUBSCRIBE_KEY` (at least 32 random bytes) only to the API and communications worker. Never share the API's JWT signing key with the communications worker. No key means optional marketing remains inactive; existing security and transactional messages are unaffected. Key rotation invalidates old links; account preferences remain available. The staging hosts are selected by runtime; if you set explicit origin overrides, they must match the same staging surfaces. Use the correct account and matching staged auth/API routes. Configure Resend test delivery; monitor the outbox and delivery webhook.
3. Exercise opt-in and unsubscribe, pending and accepted invites, fresh and returning Google logins, required second factor, active and inactive accounts, and one application from draft to activation. Verify that both plain text and HTML point to the correct environment. Do not point a staging planner at production recipient data.
4. Turn the worker flag off to stop planning and cancel pending automatic reminders on their next dispatch. Already accepted provider deliveries cannot be recalled. No database migration is required.

### Render staging worker cutover

The staging communications worker has its own allowlisted configuration and
must not inherit the shared staging runtime group. No other service's group
or database/Redis/Kafka/API reference changes. Use the API image containing
the worker-only bootstrap, which does not require a JWT key.

1. **Stop before sync.** Obtain explicit approval for a staging maintenance
   window. Pause or suspend only the communications worker, and verify the
   staging database and its outbox use fictional recipients. Do not drain or
   process any existing queue until this is confirmed. Keep automatic
   reminders off.
2. **Prepare worker-local values before restart.** For an existing Render
   service, Blueprint `sync: false` does not provision missing values. Enter
   staging-only delivery credentials from the secure operator store into the
   worker, not the shared group. Supply `RESEND_API_KEY` only for an approved
   staging delivery setup; use a controlled SMTP catch-all for `SMTP_HOST`
   and its scoped username/password when SMTP fallback is tested. The
   listener's port/TLS settings must match the catch-all. Set
   `PESAGUARD_STATUS_HEARTBEAT_TOKEN` to the token used by the staging API
   heartbeat receiver. The Blueprint generates the dedicated unsubscribe
   key on the staging API only if absent. The worker references that exact
   API variable, not the broad runtime group. No raw key is in the Blueprint.
   Do not enter or retain a separate worker-local copy; after approved sync,
   verify the reference is effective. If a worker previously used a different
   manual key, existing staging links can become invalid at cutover. Keep
   reminders off and use a new synthetic email to verify signing and redemption.
   Do not share the key across environments or re-enter JWT, OTP, admin,
   payment keys or copy secret files.
3. **Keep the worker paused through the configuration check.** Have an
   operator sync the approved configuration, verify the old
   `pesaguard-staging-runtime` group is **unlinked** from the worker, and
   remove any manually set legacy sensitive variables or secret files from
   the worker's Environment page. Render preserves omitted service
   variables; removing entries from YAML is not a cleanup guarantee. Check
   names only, never reveal values. If inherited keys, unrelated receivers,
   or unseeded credentials remain, stop; do not restart or reattach the broad
   group as a shortcut.
4. **Verify before enabling anything.** Start only the staging worker,
   observe heartbeats and the isolated email sink, verify no permissions or
   config changed on unrelated services, and verify the API/worker sign
   and accept the same test unsubscribe URL if optional mail is separately
   enabled. Render refreshes the worker's referenced value on Blueprint sync;
   if the key is ever rotated, coordinate API and worker sync/restart with
   reminders off. Do not compare or print secret values. To roll back, pause the worker and preserve the isolated key
   set with a compatible worker-only image. Leave it paused if a compatible
   image or safe credentials are unavailable. Production configuration is
   outside this cutover.

See Render's [Blueprint YAML reference](https://render.com/docs/blueprint-spec#setting-environment-variables)
and [Environment Variables and Secrets](https://render.com/docs/configure-environment-variables).

### Optional email and the unsubscribe action

The optional lifecycle inventory is **getting started**, **30-day check-in** and
**60-day check-in**. The existing email campaign queue uses the same visible
unsubscribe button, plaintext link and one-click headers whenever it is used.
This does not turn on campaign scheduling or turn a public sales enquiry into
a mailing-list entry. Security, account, application, support, billing and
incident mail do not gain a marketing footer; independently opted-in public
status announcements keep their own status subscription controls.

Marketing requires a verified active account, confirmed workspace access and
the user's personal opt-in. Campaigns also require an approved matching
campaign and explicit recipient consent for marketing. The worker checks these
facts, the current destination and the same consent-bound unsubscribe URL
again before delivery and retry. Withdrawal, consent replacement or a stale or
incomplete envelope cancels delivery. Transactional SMTP is not a marketing
fallback. Marketing cannot be submitted through the generic transactional
email endpoint.

[RFC 8058](https://www.rfc-editor.org/rfc/rfc8058.html#section-3.1) requires
HTTPS and DKIM coverage of both unsubscribe headers. The local HTTP unsubscribe
landing remains usable for route tests but cannot appear in outgoing one-click
email; use a synthetic HTTPS origin and stub provider in tests. The link in the
message opens a confirmation page; pressing unsubscribe there or sending the
receiver's one-click POST revokes optional email without signing in. Opening a
GET does not unsubscribe. Before any separately approved real deployment that
enables optional email, verify the delivered DKIM signature covers
`List-Unsubscribe` and `List-Unsubscribe-Post` in a controlled test mailbox.
