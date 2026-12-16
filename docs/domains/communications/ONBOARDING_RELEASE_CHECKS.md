# Onboarding and authentication release checks

The App hides the Google buttons on sign-in and registration. The API also
disables the Google sign-in, callback and Google MFA paths by default, even
when legacy Google client credentials are present. Keep
`PESAGUARD_GOOGLE_SIGN_IN_ENABLED=false` in staging and production for this
release; verify the effective deployment value as well as the App buttons.
Existing accounts can sign in with email and password or set a password
through account recovery. Do not substitute older OAuth-enablement drafts.
Scheduled optional mail stays off until staging confirms behavior and delivery.

## Expected behavior

- **Invited new accounts:** Use the invitation to bind registration to the
  correct workspace. Verify the specified email before offering explicit
  acceptance. Until then the account cannot start an unrelated onboarding
  application or open workspace resources. Acceptance applies the assigned
  role, revokes the provisional session, and starts a fresh workspace session.
  An existing account connected to another tenant is not silently moved.
- **Workspace approval:** All workspace roles use the same activation check.
  The latest canonical application must have verification recorded as verified
  or not required, active provisioning, and a latest staff approval by
  someone other than the workspace owner. An active label, completion flag,
  or old staff marker is not a substitute. Audit historical active workspaces
  before rollout and route records without canonical evidence to staff
  reconciliation; keep those workspaces closed until independently approved
  and provisioned.
- **Further verification:** Every replacement belongs to the correct applicant,
  application and current verification request. The status page shows
  requested and received documents. A rejection goes back to Action required;
  it queues a correction notification and supports a fresh replacement round.
  Provisioning retries target the latest application or reject a stale
  application reference instead of changing an older application.
- **Authentication:** Account verification and emailed risk step-up are
  distinct from enrolled MFA. Honor authenticator, recovery, or enrolled
  passkey policy when signing in. For expired sessions, start a fresh sign-in;
  email alone never restores an MFA session. Logout only reports success
  when the API confirms revocation, and offers a retry on failure.
- **Rate limiting:** Production and staging both require Redis for request
  protection. Auth routes retain existing per-account and OTP controls and
  have explicit request budgets for signup, verification, invitations, MFA,
  and session management. Exhaustion returns 429 and Retry-After; loss of
  the distributed limiter returns a retryable 503 rather than falling back
  to per-worker limits. Local route budgets are isolated.

## Staging matrix

1. Use an isolated database and test inboxes. Test fresh signup and repeated
   sign-in with and without enrolled MFA, password reset, recovery code,
   physical passkey, idle and absolute expiry, refresh rotation across tabs,
   current-session logout and logout-all.
2. Register a first-time invited user; verify the correct inbox, accept the
   invite, assert the old session no longer works, and verify the assigned
   role. Repeat with revoked/expired invitations and an email mismatch.
3. Start an independent application, request documents, reject a replacement,
   resubmit, approve and activate. Confirm the applicant sees Action required
   and the email CTA opens their own application. Retry provisioning after a
   reapplication and roll back the test data.
4. Repeat selected checks on two worker replicas using staging Redis and
   PostgreSQL. Observe 429, 503 during a Redis outage, and recovery.
5. Inventory historical active workspaces before rollout. For each affected
   workspace, confirm a canonical application, qualifying staff decision and
   finished provisioning using the approved staff workflow. Record unresolved
   cases for staff follow-up; never fabricate, bulk-approve or infer evidence
   from a status label. Confirm legacy accounts without canonical review are
   denied access, then test a separately reconciled synthetic record.
6. With Google disabled, verify legacy Google links and callbacks cannot open
   a session, the App does not offer the Google button, and a synthetic
   Google-only account can set a password and recover access to the same account.

This work improves the current five-screen wizard. It does not create separate
Reconciliation Configuration or Security & Access steps, or set an automatic
expiry policy for applications.

### Environment-specific email links

Provision the isolated App origin `https://app.staging.pesaguard.co.ke` before enabling
staging account emails, and set the API's `PESAGUARD_APP_URL` to exactly that HTTPS
origin. It is a release requirement, not confirmation that DNS or hosting is live.
Staging invites and resets reject a production or unknown origin, before token
creation or rotation. Production accepts only `https://app.pesaguard.co.ke`.
Set the staging lifecycle App and API origins if exercising reminders; use approved
synthetic recipients and a staging-only catch-all, never a production mailbox.
