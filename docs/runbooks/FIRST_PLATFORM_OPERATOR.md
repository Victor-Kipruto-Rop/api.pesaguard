# First PesaGuard Super Admin enrollment

Use this one-time procedure only when the **target Core database** has no
Super Admin. It does not promote an existing user, create an organization, or
approve an onboarding application. Do not repurpose the local fixture or
write a role/password/factor directly with SQL.

## Release and staging checks

1. Record the named authorizer and change reference. Verify the target host,
   Core API, database primary and deployment environment from the deployment
   inventory, not just the container name or public DNS. Use an authenticated
   operator shell with OS/bastion audit logging. The CLI stores the operator's
   declared authorizer and change reference in the append-only audit ledger.
2. Apply migration `20261286_first_platform_operator` and deploy Core using the
   normal rollout. Test a fresh **isolated staging** target first, with a
   disposable mailbox that is not a real customer or operator.
3. Confirm Core and Admin are healthy and Admin has the correct Core origin
   and exact-origin credentialed CORS. In staging these are
   `https://api.staging.pesaguard.co.ke` and
   `https://staging-admin.pesaguard.co.ke`. Production uses
   `https://api.pesaguard.co.ke` and `https://admin.pesaguard.co.ke`.
4. In **only** the target Core Dashboard API runtime environment set
   `PESAGUARD_FIRST_OPERATOR_ENABLED=1` and
   `PESAGUARD_FIRST_OPERATOR_EMAIL=<approved mailbox>`. The canonical
   `PESAGUARD_PUBLIC_API_BASE_URL` and `PESAGUARD_ADMIN_APP_URL` must match the
   selected deployment. Existing production authentication configuration and
   MFA policy must support encrypted TOTP and recovery codes. Configure
   Resend to send from `security@pesaguard.co.ke`; verify tracking is off for
   the sending domain. Keep request body, cookie and response logging disabled
   for `/platform-setup` and its subpaths.
5. Recreate only the Core Dashboard API service with the scoped environment.
   Run the preflight below. Stop if it finds any Super Admin, a reused email,
   an active setup, a migration mismatch, or an environment mismatch. It does
   not send an email. Never use the staging shell as proof of production state.

Run the command in the verified Core Dashboard API container (the Compose
service is `dashboard_api`, not psql or the web frontend):

```sh
docker compose exec -T dashboard_api python -m pesaguard.modules.platform_admin.first_operator \
  check --environment staging --email '<approved-staging-mailbox>'
```

## Send and verify

After approving the exact recipient and setup email, use the same deployment
context as the preflight, and use `production` only after staging sign-off:

```sh
docker compose exec -T dashboard_api python -m pesaguard.modules.platform_admin.first_operator \
  send-approved --environment staging --email '<approved-staging-mailbox>' \
  --authorized-by '<named-authorizer>' --change-ref '<approved-change-reference>'
```

The operation checks again under a lock. Resend acceptance does not establish
inbox delivery. On an ambiguous send the tool invalidates the pending link;
never redistribute an old link. A setup link expires after 20 minutes. A
mail scanner GET does not consume it. The recipient opens the link, enters
the separate setup code from the same email, enters a new password, adds the
displayed time-based setup key to their authenticator, and enters a current
six-digit authenticator code. Enrollment grants the single operator role in
the same transaction as storing the encrypted MFA factor and audit event.
The recipient saves the one-time recovery codes privately and uses the
next authenticator code to sign in to Admin with the password they chose.

Staging acceptance must show that correct password and enrolled factor reach
the real `/api/v1/admin/session`, password-only or email MFA cannot grant
access, a second invite and replay fail, and the audit record contains the
expected authorizer and change reference. Save evidence without any tokens,
passwords, setup codes, authenticator keys, or recovery codes.

## Disable and verify

Unset the two setup variables, recreate only Dashboard API, and verify the
setup endpoint now returns 404 and Admin still signs in with enrolled MFA.
Disabling setup leaves the completed account, audit records and permanent
single-use latch intact. If enrollment needs to stop before completion, run
`revoke` (same environment and email flags) while the feature is still
enabled, then disable it. Do not clear the latch or re-enable it as an
account recovery mechanism.
