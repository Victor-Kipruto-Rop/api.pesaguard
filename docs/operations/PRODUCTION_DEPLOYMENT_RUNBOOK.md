# PesaGuard Production Deployment Runbook

This runbook assumes Ubuntu 24.04, an existing SSH/key-only host and the existing Render
deployment until replacement infrastructure is independently validated.

## Target

- API host: `65.98.29.136`
- Application directory: `/opt/pesaguard/app`
- Public API: `api.pesaguard.co.ke`
- Canonical entrypoint: `pesaguard_backend_pipeline.fastapi_app:app`

Do not perform DNS, production migration, secret rotation or production deployment
without explicit authorization.

## Server prerequisites

- Ubuntu 24.04 LTS
- Python 3.12 virtual environment
- Unprivileged systemd service account
- UFW unchanged except approved rules
- Nginx with TLS
- External managed PostgreSQL
- External Redis
- External Kafka/Redpanda when enabled
- Off-server log/backup storage
- Systemd health and restart configuration

## Secrets and environment

Load only required production secrets through systemd `EnvironmentFile` or a secret
manager. Required classes include:

- `DATABASE_URL`
- `JWT_SECRET_KEY`
- encryption/provider keys
- Resend credentials and sender configuration
- SMTP fallback credentials/TLS
- Daraja credentials
- Textbee credentials and callback secrets
- Firebase service credentials
- Redis/Kafka endpoints
- Sentry/OTLP endpoints

Never log or put these values in this repository or in command output.

## Migration gate

From the API repository:

```bash
python -m alembic heads
python -m alembic history -r base:head
python -m alembic upgrade head
python -m alembic current
```

Only run migrations against the approved deployment database. Require:

- Disposable PostgreSQL migration test.
- Upgrade and rollback/restore evidence.
- Schema inspection.
- Model metadata comparison.
- One Alembic head.

## Service

Use one Uvicorn worker initially unless measured resource data supports more. Start
gracefully, stop with timeout, and restart only after health verification.

## Nginx

- Terminate TLS.
- Forward `Host` and `X-Forwarded-For`; the API only trusts the chain when the
  immediate socket peer matches the configured proxy-peer CIDRs. It does not
  use `X-Real-IP` or `CF-Connecting-IP` as fallback inputs.
- Apply bounded request sizes.
- Proxy to the local API port only.
- Keep internal ports private.
- Preserve webhook-compatible timeout and body settings.
- Redirect HTTP to HTTPS.

## Health verification

```text
GET /livez
GET /health
GET /health/mail-config
```

`/livez` must remain independent of external dependencies. `/health` must report
PostgreSQL, Redis, Kafka and Daraja readiness without exposing secrets. Do not expose
mail diagnostics publicly.

## Deployment

1. Run tests and migration checks in CI.
2. Build and scan the release artifact.
3. Deploy to staging.
4. Run migrations and smoke tests.
5. Verify logs, metrics and health.
6. Require engineering, security and finance/data-owner approvals.
7. Promote to production using a documented, reversible release mechanism.
8. Verify health and business-critical flows.
9. Monitor for rollback thresholds.

## Rollback

- Roll back application code or artifact first if a code-only issue is confirmed.
- Do not roll back a migration that destroys data unless the migration was explicitly
  validated for downgrade.
- Restore the database only to an isolated environment or by the approved DR procedure.
- Preserve operational logs and evidence.

## Monitoring

At minimum monitor API availability/latency/error rate, database connectivity, Redis,
Kafka lag, worker backlog, reconciliation failures, callback failures, OTP/email/SMS
delivery failures, disk usage, memory pressure and request timeouts.
