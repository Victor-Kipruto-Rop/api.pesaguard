# Google authentication implementation

## Flow and account resolution

Login and registration use the same backend Authorization Code + PKCE callback. The
start route accepts only `intent=login|register`; account linking starts with an
authenticated `POST /api/v1/auth/google/link`. OAuth state is random, one-use, expires
after ten minutes, and is bound to a signed HttpOnly browser cookie. The server stores
the nonce digest and encrypted PKCE verifier with the intent, linking account IDs, and
validated internal `next` route. Callback processing consumes state before token
exchange, validates issuer, audience, signature, expiration, nonce, and verified email,
then resolves the identity by `(issuer, sub)`.

Login never creates an account. Registration never overwrites a password account and
does not auto-link a matching email. An existing user must authenticate and explicitly
start account linking. Account restrictions are checked before session creation. New
Google-only accounts receive the least-privileged `read-only` role, remain incomplete
for onboarding, and do not gain organization or platform-admin privileges from an
email domain. Account and local identity projection writes share one transaction.
Database unique indexes are the final concurrency guard; token/session issuance failure
revokes the just-created session record and refresh token.

## Migration and data preflight

Migration `20261253_harden_google_auth_identity` adds canonical email and Google issuer
keys, unique indexes, and PKCE/linking fields on ephemeral OAuth state. Existing Google
subjects are assigned Google's canonical issuer. Existing OAuth state is deleted because
pre-PKCE handshakes cannot safely resume. Canonical emails are backfilled using
`lower(trim(email))`.

The migration deliberately stops if duplicate non-empty canonical emails exist. It does
not merge accounts: an operator must review ownership, memberships, and credentials and
resolve each duplicate before retrying. Run a read-only duplicate audit against the
target database before rollout. Do not apply this migration to production until that
audit and a database backup are recorded. Downgrade removes the added fields/indexes;
it does not restore expired OAuth state or undo account changes made after upgrade.

## Deployment and rollback

1. Confirm exact Google Cloud authorized origin and callback URI match the deployment.
2. Configure server-only `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, and
   `GOOGLE_REDIRECT_URI`; do not expose them to the frontend.
3. Back up the database and inspect duplicate canonical emails. Resolve any collisions
   using the account ownership process before applying the migration.
4. Apply the migration, deploy API and frontend together, and verify HTTPS, cookie
   domain/security attributes, rate limiting, callback routing, and sanitized logs.
5. Roll back application code before considering migration downgrade. Downgrade removes
   new schema support and is safe only if no new Google identity data depends on it;
   restore from backup if account data must be reverted.

## Verification record

Local verification uses controlled Google keys and provider responses; it does not
prove Google Cloud settings, outbound provider access, production callbacks, or email
delivery. Record the deployed revision, environment, callback URL, migration result,
cookie inspection, and successful staging login/link/registration before marking the
production release verified. Those live checks have not been performed by this change.

Focused local commands:

```sh
.venv/bin/python -m pytest pesaguard_backend_pipeline/tests/test_google_oidc.py pesaguard_backend_pipeline/tests/test_google_oauth_client.py -q
```

Frontend authentication regressions:

```sh
node --test tests/authPipeline.test.mjs tests/authPages.test.mjs
```
