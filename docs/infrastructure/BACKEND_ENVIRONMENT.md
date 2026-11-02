# PesaGuard backend environment configuration

The backend loads `c:\Users\kipru\pesaguard\.env` using the existing
`python-dotenv` dependency. The default path is relative to the installed backend
source, not the shell's current directory. Package startup loads it before the
legacy compatibility imports; database consumers also import the shared loader.
Docker services receive the file through Compose `env_file` rather than through
an image layer.

## Precedence and required values

- Process environment values take precedence, even when explicitly empty.
- Set `PESAGUARD_ENV_FILE` to an absolute path to choose another deployment file.
  A missing explicitly selected file fails with a value-free error.
- Set `PYTHON_DOTENV_DISABLED=1` for environment-only deployment or testing.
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

## Resend email delivery

Resend is the default email provider for development and production. Add the
provider key to the repository-root `c:\Users\kipru\pesaguard\.env` file loaded
by the backend, or inject it through the deployment secret manager:

```dotenv
PESAGUARD_EMAIL_PROVIDER=resend
RESEND_API_KEY=
PESAGUARD_EMAIL_FROM=no-reply@pesaguard.co.ke
PESAGUARD_EMAIL_REPLY_TO=support@pesaguard.co.ke
```

Keep the key empty in templates and out of source control. Resend must have the
`pesaguard.co.ke` sender domain verified, and the configured sender must belong
to that domain. Account-verification, password-reset, MFA, password-expiration,
discrepancy-alert, and communications-outbox emails use the configured Resend
provider. Configure `ALERT_EMAIL_RECIPIENTS` for discrepancy alert recipients.
The application sends these messages in development as well as production when
the provider is configured; only test runtime suppresses external email and
allows test-only verification/reset/MFA codes in API responses.

The backend loads its email provider configuration during process startup.
Restart it after changing `.env` or the deployment environment. A missing key,
invalid sender, provider rejection, or network failure is reported as a failed
delivery; it is not treated as successful delivery. Local unit tests use a
mocked transport and do not verify live Resend acceptance or inbox placement.

### Optional SMTP provider

SMTP is available as an explicitly selected alternative. Set
`PESAGUARD_EMAIL_PROVIDER=smtp` and configure:

```dotenv
SMTP_HOST=
SMTP_PORT=587
SMTP_USERNAME=
SMTP_PASSWORD=
SMTP_FROM_EMAIL=no-reply@pesaguard.co.ke
SMTP_FROM_NAME=PesaGuard
SMTP_USE_TLS=true
SMTP_USE_SSL=false
```

For implicit TLS (usually port 465), set `SMTP_USE_TLS=false` and
`SMTP_USE_SSL=true`. Certificate and hostname verification are enabled; plaintext
delivery is rejected. Authenticated SMTP requires both credentials. Explicit
constructor arguments take precedence, then canonical `SMTP_*` keys, then legacy
`EMAIL_*` aliases. Explicitly empty values do not fall back. SMTP credentials are
never embedded in source.
