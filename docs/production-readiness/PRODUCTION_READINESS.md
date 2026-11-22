# PesaGuard API production readiness

## Verified in this workspace

- Full repository test run: 1,272 passed, 7 skipped, 1 upstream deprecation warning.
- Alembic revision graph has one head: `20261207_mpesa_operations`.
- PostgreSQL 16 migration round-trip (`upgrade head`, `downgrade -1`, `upgrade head`)
  passed in an isolated, temporary container; no production database was contacted.
- Docker Compose production configuration was rendered with isolated test values;
  PostgreSQL and Redis are not host-published, Redis authentication is enabled,
  and the PostgreSQL exporter is configured with a distinct metrics identity.
- PostgreSQL role provisioning passed against an isolated container; the metrics
  identity is non-superuser and has `pg_monitor` plus API database connect.
- The systemd unit prepares mode-0600 service environment files from a mode-0600
  source file and validates Compose configuration before starting services.
- Local Redpanda was restored and the stale API/migration image rebuilt from
  this checkout. The migration service completed successfully; local `/livez`,
  `/readyz`, and `/health` returned HTTP 200, and Docker reported the API
  healthy using its `/readyz` healthcheck.
- Public `api.pesaguard.co.ke` DNS resolved and TLS certificate verification
  succeeded; the public `/livez` endpoint returned HTTP 200. Public `/readyz`
  and `/health` did not return within 15 and 20 seconds, respectively.
- The root repository `.env` file had mode `0600`; no values were read.

- Canonical ASGI entry point: `pesaguard_backend_pipeline.fastapi_app:app`
- `/livez`, `/readyz`, and `/health` are implemented.
- FastAPI security headers and existing Flask CORS/security handling are active.
- SMS runtime paths are disabled; transactional email remains Resend-first.
- Production Docker Compose override binds PostgreSQL and Redis to the private Compose network.
- VPS systemd startup regenerates service-scoped environment files without printing secrets.
- VPS Nginx template proxies only `127.0.0.1:5001`.

## Not verified / release blockers

The production VPS runtime directory (`/opt/pesaguard/runtime`) and its service environment
files are not provisioned on this host. No production deployment or migration was run.
The public readiness/health timeout needs investigation in the production proxy/API logs.
The worktree has 140 changed or untracked entries, including unrelated changes, so deploy
only from a reviewed release commit—not directly from this workspace.

Before declaring production ready, provision the VPS and verify DNS/TLS and firewall rules,
start the full production Compose stack, check all required service health states, execute
migrations against the intended production database, verify Daraja production configuration
without exposing credentials, and test encrypted off-site backup plus an isolated restore.
Resend delivery, restart recovery, and external health checks also remain environment-dependent.

The VPS backup script now pipes PostgreSQL output directly through `age`, uploads
the encrypted artifact with `rclone`, verifies the remote copy, and fails closed
without the encryption recipient, remote target, or private rclone configuration.
The systemd service/timer are repository configuration only; the VPS still needs
its root-owned backup environment and rclone configuration, followed by an
isolated restore drill. Local tests used stand-in `age` and `rclone` executables;
no production remote or real encryption identity was exercised.

The Nginx per-client limit is now configurable with
`PESAGUARD_NGINX_RATE_LIMIT_PER_MINUTE` (default 60 requests per minute). No
approved partner traffic profile or staging workload was available here, so
the policy still needs measured validation before opening production traffic.
Configure `PESAGUARD_TRUSTED_PROXY_COUNT` and
`PESAGUARD_TRUSTED_PROXY_CIDRS` only after observing the actual Nginx-to-
container peer and forwarded chain. Uvicorn forwarded-header rewriting is
disabled; the application resolver is authoritative.

No Daraja production provider request was made. DNS/TLS validation and the
public liveness request are not evidence that the production API is ready.
The seven skipped tests are opt-in integration checks and do not replace those VPS-level
release gates. Local readiness is verified after restoring Redpanda; none of
these local results certify the production environment.
