# API environment inventory

The tracked templates are the supported configuration surface:

- [`.env.example`](../../.env.example): local development settings, including
  optional integrations and local Sandbox Daraja.
- [`.env.production.example`](../../.env.production.example): API production
  settings and the values consumed by the VPS Compose/deployment tooling.
- The populated `.env` is local/private, ignored by Git, and must remain mode
  `0600`. Production source files must be owned by the dedicated service account
  and remain mode `0600`; `infra/configure.py` verifies this and writes scoped
  runtime files under a mode-`0700` directory.

## Production startup requirements

| Domain | Required values / enforced policy |
| --- | --- |
| Runtime and domains | `PESAGUARD_ENVIRONMENT=production`, `PESAGUARD_API_AUTH_REQUIRED=1`, `PESAGUARD_API_URL=https://api.pesaguard.co.ke`, `PESAGUARD_PUBLIC_API_BASE_URL=https://api.pesaguard.co.ke`, `PESAGUARD_APP_URL=https://app.pesaguard.co.ke`, and `PESAGUARD_WEBAUTHN_ORIGIN=https://app.pesaguard.co.ke`. |
| Browser and session security | `PESAGUARD_COOKIE_DOMAIN=.pesaguard.co.ke`; production cookies are secure, HttpOnly, and SameSite=Lax in code. `PESAGUARD_CORS_ALLOWED_ORIGINS` must contain HTTPS origins including the app. |
| Data services | Compose injects a PostgreSQL `DATABASE_URL`, Redis `REDIS_URL`, and `KAFKA_BOOTSTRAP_SERVERS`; startup rejects absent or wrong-scheme database/cache URLs. |
| Authentication | `JWT_SECRET_KEY` (at least 32 bytes), `OTP_HMAC_SECRET` (at least 32 bytes). Google is off by default; `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, and HTTPS `GOOGLE_REDIRECT_URI` are required only when `PESAGUARD_GOOGLE_SIGN_IN_ENABLED=true`. |
| Encryption | `MPESA_CREDENTIALS_ENCRYPTION_KEY` (32 bytes for AES-256-GCM), its version, `PESAGUARD_PAYLOAD_ENCRYPTION_KEY`, and `PROVIDER_ENCRYPTION_KEY` with valid rotation metadata. |
| Daraja | `DARAJA_BASE_URL=https://api.safaricom.co.ke`, optional live `DARAJA_OAUTH_URL` on that host, and a non-empty public IP/CIDR `DARAJA_ALLOWED_IPS`. Sandbox base URLs and credentials belong only in the local template. |
| Proxy trust | Positive `PESAGUARD_TRUSTED_PROXY_COUNT`; `PESAGUARD_TRUSTED_PROXY_CIDRS` must identify only the observed immediate peer, and `PESAGUARD_TRUSTED_FORWARDED_PROXY_CIDRS` must identify any trusted proxy hops present at the right of `X-Forwarded-For`. Uvicorn header rewriting is disabled. Never use wildcard proxy trust. |
| Email | Resend is primary and its API key plus event-specific PesaGuard senders are required. Gmail SMTP at `smtp.gmail.com:587` with STARTTLS is the sequential fallback; diagnostic provider pinning is prohibited in production. |
| Operations | `API_SERVER_NAME`, database role credentials, Redis/Kafka endpoint variables, and Nginx rate limits are consumed by deployment tooling. The source template distinguishes these from per-service runtime values. |

Validation errors name the missing setting or expected format, never the supplied
secret or URL value. Production validation is invoked from API authentication
configuration before the application serves requests. Database, JWT, Redis,
Kafka, Daraja allowlist, encryption, identity-provider, and email checks are
separate so an optional integration is not confused with a core dependency.
`PESAGUARD_RUNTIME_ENV_DIR` and `PESAGUARD_COMPOSE_ENV_FILE` are temporary
deployment-wrapper values. `infra/configure.py` creates and passes them for each
production Compose invocation; they are not persistent secrets in the source file.

## Runtime settings documented in `.env.example`

In addition to the production set above, the local template documents the
optional connector, dataset, anomaly, outbox, import, FCM, R2, backup, status,
rate-limit, observability, tracing, and worker settings referenced by API
runtime code. Notable direct-reference settings added or explicitly listed are:

| Group | Variables |
| --- | --- |
| API/worker runtime | `PESAGUARD_API_RATE_LIMIT_PER_MINUTE`, `PESAGUARD_REFRESH_ROTATION_GRACE_SECONDS`, `OUTBOX_MAX_ATTEMPTS`, `QUEUE_BACKLOG_THRESHOLD`, `WEB_CONCURRENCY`, `PROMETHEUS_MULTIPROC_DIR`, `PESAGUARD_SHARED_METRICS`. |
| Anomaly and provenance | `ANOMALY_LARGE_AMOUNT_KES`, `ANOMALY_CALLBACK_DELAY_MIN`, `ANOMALY_SCORE_THRESHOLD`, `ANOMALY_OFF_HOURS_START`, `ANOMALY_OFF_HOURS_END`, `ANOMALY_OFF_HOURS_PENALTY`, `DATA_SCHEMA_VERSION`, `DATA_PIPELINE_VERSION`, `DATA_SUPPORTED_SCHEMA_VERSIONS`. |
| Connectors | `PESAGUARD_LEDGER_CONNECTORS_JSON` or `INTERNAL_LEDGER_DATABASE_URL`, plus `INTERNAL_LEDGER_TENANT_ID`, `INTERNAL_LEDGER_RECORDS_TABLE`, and `INTERNAL_LEDGER_POSTGRES_MAPPING` for the single-tenant option. These secrets are restricted to reconciliation workers. |
| File imports | `PESAGUARD_IMPORT_STORAGE_BACKEND`, `PESAGUARD_IMPORT_MAX_BYTES`, `PESAGUARD_IMPORT_MAX_RECORDS`; production and staging also require private `CLOUDFLARE_R2_*` settings on the API and RQ worker. |
| Daraja health | `DARAJA_OAUTH_URL` is optional and, when set, must match the configured environment's OAuth host. If unset, the health check derives its OAuth URL from `DARAJA_BASE_URL`. |
| Legacy entrypoints | `DASHBOARD_API_PORT` and `FLASK_DEBUG` apply only to legacy standalone Flask entrypoints; the canonical API uses `PORT` and production debug is off. |
| Communication flags | `PESAGUARD_FLAG_AFRICASTALKING_USSD`, `PESAGUARD_FLAG_AFRICASTALKING_VOICE`, `PESAGUARD_FLAG_AFRICASTALKING_WHATSAPP`, `PESAGUARD_FLAG_PROVIDER_FAILOVER`, `PESAGUARD_FLAG_SMART_ROUTING`, `PESAGUARD_FLAG_AI_COMMUNICATIONS`, and `PESAGUARD_FLAG_CAMPAIGNS`. SMS-related flags are not supported. |

`API_SERVER_NAME` is an Nginx/deployment input rather than an application
setting. `PYTHON_DOTENV_DISABLED` and `PESAGUARD_ENV_FILE` control environment
loading; production images disable dotenv loading and use injected values.

## Variables intentionally not in deployment templates

The API source also references environment names that are test or one-shot
operations inputs. They should not be copied into production service files:

| Purpose | Variables |
| --- | --- |
| Isolated test databases | `USE_IN_MEMORY_TEST_DB`, `PESAGUARD_POSTGRES_TEST_URL`. |
| Load/performance tests | `PESAGUARD_AUTH_LOAD_APPROVED`, `PESAGUARD_AUTH_LOAD_BASE_URL`, `PESAGUARD_AUTH_LOAD_ENV`, `PESAGUARD_AUTH_LOAD_USERS_JSON`, `PESAGUARD_LOAD_TEST_APPROVED`, `PESAGUARD_LOAD_TEST_ENV`, `PESAGUARD_LOAD_TEST_HEADERS_JSON`, `PESAGUARD_LOAD_TEST_URL`, `PESAGUARD_PERF_DATABASE_URL`. |
| Smoke/restore/staging operations | `PESAGUARD_AUTHENTICATED_READ_PATH`, `PESAGUARD_BASE_URL`, `PESAGUARD_HEALTH_PATH`, `PESAGUARD_LIVEZ_PATH`, `PESAGUARD_PUBLIC_STATUS_PATH`, `PESAGUARD_REQUIRE_OTEL`, `PESAGUARD_SMOKE_BEARER_TOKEN`, `PESAGUARD_SMOKE_TIMEOUT_SECONDS`, `RESTORE_DATABASE_URL`, `STAGING_TENANT_ID`, `PGDATA`. |
| Compatibility aliases | `PESAGUARD_ENV`, `ENVIRONMENT`, and `FLASK_ENV` are accepted only to read older environments. Prefer `PESAGUARD_ENVIRONMENT` and do not set conflicting values. |

The private local `.env` also contains `APP_NAME`, `APP_ENV`, `DEBUG`,
`ALLOWED_HOSTS`, `JWT_ALGORITHM`, `ACCESS_TOKEN_EXPIRE_MINUTES`,
`REFRESH_TOKEN_EXPIRE_DAYS`, `WORKER_CONCURRENCY`, `REDIS_URL_HOST`, and
legacy M-Pesa `MPESA_SHORTCODE`, `MPESA_CALLBACK_URL`,
`MPESA_C2B_VALIDATION_URL`, `MPESA_C2B_CONFIRMATION_URL`, and
`MPESA_STK_CALLBACK_URL` entries. These are not consumed by the canonical API
or are superseded by current settings. `ENVIRONMENT` and `PESAGUARD_ENV` are
compatibility aliases; `APP_ENV` is not an environment-loader alias. Tenant
callbacks are generated from `PESAGUARD_PUBLIC_API_BASE_URL`. Keep these local
values out of production deployment files.

SMS delivery is disabled. No SMS/TextBee credentials, recipients, retries, or
feature flags are supported in the environment templates. The legacy helper
now requires explicit constructor arguments rather than loading SMS secrets
from the process environment.
