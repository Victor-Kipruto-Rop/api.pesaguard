# PesaGuard backend environment configuration

In development, the backend can load `.env` from the backend checkout root using
the existing `python-dotenv` dependency. The default path is resolved from the
installed backend source, not the shell's current directory. Package startup
loads it before legacy compatibility imports; database consumers also import the
shared loader. Docker services receive explicitly configured values through
Compose `env_file`, never through an image layer.

## Precedence and required values

- Process environment values take precedence, even when explicitly empty.
- Set `PESAGUARD_ENV_FILE` to an absolute path to choose another deployment file.
  An empty value leaves the default/environment-only behavior in effect; a
  missing non-empty explicit path fails with a value-free error.
- Set `PYTHON_DOTENV_DISABLED=1` for environment-only deployment or testing.
- Production and staging do not load the implicit checkout `.env`; inject their
  values from the approved deployment secret store. The API image defaults to
  `PESAGUARD_ENVIRONMENT=production`, which makes Redis and Kafka readiness gates
  required unless an explicit environment override is supplied.
- An absent default file is permitted when configuration is injected externally.
- Values are literal: `${NAME}` interpolation is disabled. Write complete URLs.
- `DATABASE_URL` must be supplied; backend modules no longer embed database
  username/password defaults. `PESAGUARD_API_URL` is required by RuntimeConfig.
- Existing JWT validation remains in place. Do not use example secrets in service.
- The test conftest disables deployment-file loading. Do not run tests from a
  shell containing production credentials or production connection URLs.

Use `c:\Users\kipru\pesaguard\.env.example` as the configuration template.
Keep real secrets only in the ignored local file or your deployment secret store.
Do not copy credentials into Python, frontend code, Compose YAML, or documentation.
`.gitignore` protects environment files from Git and `.dockerignore` excludes them
from Docker build contexts. Shell workers no longer print Redis connection URLs.

## Docker validation

From PowerShell, validate without starting services or displaying resolved secrets:

```powershell
docker compose --env-file 'c:\Users\kipru\pesaguard\.env' -f 'c:\Users\kipru\pesaguard\infra\docker\docker-compose.yml' config --quiet
```

Compose interpolation needs `--env-file` as well as the service-level `env_file`.
Supply `DATABASE_URL_DOCKER` for the intended container-accessible database;
Compose no longer supplies embedded database credentials. Do not assume local
Postgres is the same database as an external managed instance. Match the selected
URL, user, database, TLS settings, and deployed service ports before starting.
Backup scripts now depend on the shared backend environment module and its dotenv
dependency; deploy them with the backend, not as a copied standalone Python file.

## Important limits

Loading a key does not implement its feature. Settings for integrations that have
no backend consumer remain unused; this change does not add AWS Secrets Manager,
new payment adapters, or change financial matching, retention, or authentication
rules. Existing non-secret local-service defaults and provider protocol constants
remain where not specifically changed.

The local deployment file still requires operator review: replace unresolved
placeholders, remove duplicate keys, confirm Redis/S3 formats, confirm CORS origins
and listening ports, and reconcile declared data-residency regions with actual
hosting. No production connections, migrations, payments, backups, or service
startup are needed to validate dotenv parsing.

Credentials exposed in tool output must be treated as compromised. Revoke/rotate
through the approved operational process and audit their use. Encryption-key
rotation needs a recovery/migration plan; do not discard keys needed to decrypt
existing financial records. This code change does not rotate credentials or
remove them from existing logs or previously built images.

## Transactional and alert email

Authentication verification email is sent through the centralized mailer:
Resend is primary and authenticated SMTP is attempted only if Resend is
unavailable or rejects the send. Both attempts use the same OTP and
idempotency key. Configure both transports in the deployment secret store:

```dotenv
PESAGUARD_EMAIL_PROVIDER=resend
RESEND_API_KEY=
RESEND_VERIFIED_DOMAINS=pesaguard.co.ke
RESEND_FROM_OTP="PesaGuard Verification <otp@pesaguard.co.ke>"
RESEND_REPLY_TO=support@pesaguard.co.ke
SMTP_HOST=
SMTP_PORT=587
SMTP_USERNAME=
SMTP_PASSWORD=
SMTP_FROM_NAME=PesaGuard
SMTP_FROM_EMAIL=support@pesaguard.co.ke
SMTP_USE_SSL=false
SMTP_USE_TLS=true
SMTP_STARTTLS=true
SMTP_TIMEOUT_SECONDS=10
SMTP_REPLY_TO=support@pesaguard.co.ke
OTP_HMAC_SECRET=
RESEND_FROM_WELCOME="PesaGuard <welcome@pesaguard.co.ke>"
RESEND_FROM_SECURITY="PesaGuard Security <security@pesaguard.co.ke>"
RESEND_FROM_ONBOARDING="PesaGuard Compliance <onboarding@pesaguard.co.ke>"
RESEND_FROM_ALERTS="PesaGuard Alerts <alerts@pesaguard.co.ke>"
RESEND_FROM_BILLING="PesaGuard Billing <billing@pesaguard.co.ke>"
RESEND_FROM_SUPPORT="PesaGuard Support <support@pesaguard.co.ke>"
RESEND_REPLY_TO=support@pesaguard.co.ke
```

Set `SMTP_FROM_EMAIL` to the authenticated Google account or an authorized
alias; `SMTP_FROM_NAME` controls its display name. `SMTP_USE_TLS` controls
STARTTLS and takes precedence over the legacy `SMTP_STARTTLS` setting. Verify
the Resend domain and sender identities in Resend and never expose its API key
to the website. Run `python3 scripts/diagnose_mail.py --diagnose` inside the
API runtime to inspect sanitized runtime configuration and verify SMTP; add
`--send-live` only when explicitly authorizing one test email to
`kiprutovictor39@gmail.com`. OTP challenges store salted HMAC-SHA256 hashes, expire after five
minutes, allow five attempts, and enforce a 60-second resend cooldown using
persisted `last_sent_at`. Apply migrations with `python -m alembic upgrade head`.

For active-process diagnostics, `GET /health/mail-config` is available only in
development/test unless `PESAGUARD_MAIL_DIAGNOSTICS_TOKEN` is configured. In
that case, send it in the `X-PesaGuard-Mail-Diagnostics-Token` header. The
response reports sender/configuration presence, an SMTP verification result,
and the latest sanitized Resend/SMTP errors from registration or resend in the
current API process. It never returns keys, passwords, raw recipients, or OTPs.

The gated 21-event live check sends to `kiprutovictor39@gmail.com`. SMTP mode
loads the selected sender and SMTP credentials from the backend environment:

```bash
python3 scripts/verify_resend_live.py --provider smtp --send-live
```

To test the explicit Resend API instead, use
`python3 scripts/verify_resend_live.py --provider resend --send-live`; it
requires a valid `RESEND_API_KEY` and a verified sender domain. Both modes are
gated by `--send-live`, fix the destination in code, print a per-event message
ID or sanitized provider error, and exit nonzero if any send fails. Do not run
against an unintended provider account or with credentials outside the approved
secret store.

The report, daily-summary, account-security, and public status subscription
messages use an inline-styled, table-based PesaGuard email layout with a
plain-text alternative. Discrepancy alert messages use the same brand palette
and escape provider-supplied values before rendering HTML. The layout uses an
in-message wordmark and requires no externally hosted images. Email-client
rendering still needs a real inbox/client review before production sign-off.

Discrepancy alerts use the same mailer and the `alerts@pesaguard.co.ke`
sender. Set `PESAGUARD_ALERT_EMAIL_RECIPIENTS` for permanent webhook-failure
alerts; `ALERT_EMAIL_RECIPIENTS` remains supported for discrepancy notifications.
Automated tests mock the transport; they do not prove live delivery or inbox
placement.
