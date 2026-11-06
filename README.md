# PesaGuard

Real-time M-Pesa reconciliation and anomaly detection for SACCOs, e-commerce operators, and small fintechs.

## Current status

The repository contains the production application, migrations, Docker deployment, readiness checks, backup tooling, and CI/CD workflows. It must still pass the staging deployment gate before live payment traffic is enabled.

## Technology stack

- Python 3.12
- Flask API mounted behind a FastAPI control plane
- PostgreSQL 15+
- Redis 7+
- Redpanda/Kafka-compatible event streaming
- RQ background workers
- Docker and GitHub Actions
- Safaricom Daraja integrations

## Local verification

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r pesaguard_backend_pipeline/requirements-dev.txt
cp .env.example .env

export PYTHONPATH=.
pytest -v --tb=short --durations=10
python -m compileall -q pesaguard_backend_pipeline
```

## Local datasource registry integration

The server-side registry lookup client and tenant-scoped endpoint are documented in [Local datasource registry integration](docs/integrations/LOCAL_DATASOURCE_REGISTRY.md). This is a read-only lookup against imported datasource records; it does not by itself connect to BRS/KRA or verify an organization.

For local Windows testing, start the datasource from the `pesaguard-datasource` repository first:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\scripts\start-windows-local.ps1
$env:PESAGUARD_DATASOURCE_API_KEY = '<local-only datasource key>'
.\scripts\test-pesaguard-local-integration.ps1
```

Then configure the backend's local `.env` (never frontend/Vite variables):

```dotenv
PESAGUARD_DATASOURCE_BASE_URL=http://host.docker.internal:8000
PESAGUARD_DATASOURCE_API_KEY=<same local-only datasource key>
PESAGUARD_DATASOURCE_CONNECT_TIMEOUT_SECONDS=2
PESAGUARD_DATASOURCE_READ_TIMEOUT_SECONDS=5
```

Use `http://127.0.0.1:8000` if the backend runs directly on the same host outside Docker. Restart the backend after changing environment variables. Run focused checks from the backend repository root:

```powershell
$env:PYTHONPATH = "."
pytest -q pesaguard_backend_pipeline/tests/test_registry_datasource_client.py
python -m compileall -q pesaguard_backend_pipeline
```

After creating or identifying a local test organization and obtaining a local PesaGuard bearer token with `read:settings`, call `POST /api/v1/organizations/{organization_id}/registry-lookup` with exactly one `registration_number` or `tax_pin`. Do not use production credentials/data. Keep the PR in draft until CI, the datasource smoke test, and a full local request through the backend all pass.

## Local services (Windows Docker Desktop)

Create an isolated local environment and start the complete API stack:

```powershell
.\\scripts\\setup-local-docker.ps1
# Edit .env and add Safaricom Daraja SANDBOX credentials.
.\\scripts\\test-local-docker.ps1
# Strict integration check after adding valid sandbox credentials:
.\\scripts\\test-local-docker.ps1 -RequireDaraja
```

The default Compose project starts PostgreSQL, Redis, Redpanda, Alembic migrations, the Flask webhook gateway, FastAPI dashboard/API, reconciliation consumer, workflow scheduler, RQ worker, communications worker, Prometheus, Grafana, Alertmanager, OpenTelemetry Collector and Jaeger. It binds published ports to loopback only. Use `docker compose --env-file .env -f infra/docker/docker-compose.yml ps` and `logs` to inspect service state. Stop without deleting data using `docker compose --env-file .env -f infra/docker/docker-compose.yml down`. Never use `down -v` unless you deliberately intend to delete all local databases and broker data.

The root `.gitlab-ci.yml` defines the GitLab test, Compose validation and full Docker smoke-test pipeline. Import or mirror this repository into GitLab and enable a Docker-in-Docker-capable runner to execute it. See [Local Docker testing](docs/operations/LOCAL_DOCKER_TESTING.md) for the complete service list, commands, integration boundaries and pass criteria.

The Docker container health checks are process-liveness checks. The API's `/health` endpoint separately reports PostgreSQL, Redis, Kafka/Redpanda and Daraja dependency readiness. CI uses synthetic local secrets and expects Daraja to report `degraded` because it has no Safaricom credentials. A real local end-to-end Daraja test requires your own sandbox consumer key and secret. No production credentials or real payments should be used.

The KRA/BRS registry path is separate: the API repository currently supports a read-only lookup against imported records in the PesaGuard datasource service. It does not directly call KRA or validate a PIN against KRA. Run the separate `pesaguard-datasource` repository locally and configure `PESAGUARD_DATASOURCE_BASE_URL=http://host.docker.internal:8000` plus its local API key in this repository's ignored `.env` if you want to test that registry lookup. Do not describe that as a live KRA integration.

OpenTelemetry tracing setup, collector configuration, Jaeger UI, and production verification are documented in [docs/operations/OPENTELEMETRY.md](docs/operations/OPENTELEMETRY.md).

## Render staging deployment

The Docker-first Render staging stack is defined in [render.yaml](render.yaml). It deploys the API and four background workers from the same immutable GHCR image, with managed PostgreSQL and Key Value plus a private, disk-backed Redpanda broker. It is staging-only and does not modify the existing production service or production data. See [Render deployment operations](docs/operations/RENDER_DEPLOYMENT.md) for the Blueprint sync, secrets, GitHub environment variables, and rollout checks.

The staging release workflow applies migrations, deploys the same scanned image digest to every application service, polls each Render deployment, and verifies dependency readiness at `/health`. Do not sync billable Render resources until pricing and the staging-only data scope are approved.

## Production release gates

A release must satisfy all of the following:

1. Full CI passes, including migrations and tests.
2. The production image builds and passes the vulnerability scan.
3. Staging deploys using the immutable image digest.
4. Staging /health reports status: ok.
5. Database backup and restore validation succeeds.
6. Production deployment is approved through the protected production environment.
7. Production /health reports status: ok after deployment.

Do not commit .env or production credentials. Generate secrets outside Git and provide them through the deployment environment.

## Documentation

Operational, security, database, testing, and recovery procedures are under docs/ and infra/README.md.

## Public status service and email subscriptions

The status website uses these public API routes:

- GET /public/status publishes current API/dependency health and HTTP reachability for the public website, dashboard, docs, and status site.
- GET /public/status/history publishes persisted 5-minute monitoring samples, time-weighted uptime, per-period measured coverage (`periodCoverage`), service-specific daily history, and observed outage intervals. Unknown periods, maintenance, and gaps longer than ten minutes are excluded. Operational and degraded intervals count as available; outages count as unavailable. A percentage is returned only after at least 80% of the requested period has measured coverage (daily percentages require 50%).
- POST /public/status/subscriptions starts a double-opt-in subscription.
- POST /public/status/subscriptions/confirm confirms the email address.
- POST /public/status/subscriptions/unsubscribe removes a subscription using its signed link.
- POST /public/status/monitor sends change notifications to confirmed subscribers. The scheduled GitHub Actions workflow calls this endpoint with a bearer token.

If GitHub Actions scheduled runners are unavailable, the same monitor can be
run by a scheduler outside GitHub using `scripts/run_public_status_monitor.sh`.
For a Render Cron Job, use the command `bash scripts/run_public_status_monitor.sh`,
schedule `*/5 * * * *` (Render schedules are UTC), and set
`PESAGUARD_API_URL=https://api.pesaguard.co.ke` plus the same
`PESAGUARD_STATUS_MONITOR_TOKEN` secret used by the backend. The command sends
one authenticated request and exits. Render Cron Jobs are separately billable;
review the current plan and cost before creating one. Do not run both schedulers
unless you intentionally want duplicate polling.

### Production prerequisites

1. Before merging the backend change, configure the production runtime: SMTP_HOST, SMTP_PORT, SMTP_FROM_EMAIL, TLS (SMTP_USE_TLS or SMTP_USE_SSL), and both SMTP_USERNAME/SMTP_PASSWORD when the provider requires authentication. The mail transport requires TLS.
2. Keep the existing production JWT_SECRET_KEY configured; it signs unsubscribe links. Do not rotate it solely for this feature.
3. Set PESAGUARD_STATUS_MONITOR_TOKEN to a newly generated random value of at least 32 characters in the backend runtime and set the same value as the GitHub Actions repository secret. Never commit the token or expose it in logs.
4. Set PESAGUARD_CORS_ALLOWED_ORIGINS to include https://api.pesaguard.co.ke, https://app.pesaguard.co.ke, and https://status.pesaguard.co.ke. An explicit value replaces defaults; retain every other origin required by connected clients. The tenant dashboard calls the public status endpoint from the browser, so omitting the app origin will cause browser CORS failures.
5. Back up the database, then run migrations from the backend checkout root with production DATABASE_URL configured, before deploying the code. This includes the `20261106_public_status_history` migration that creates `public_status_snapshots`:

   ```powershell
   python -m alembic upgrade head
   ```

   This creates public_status_subscriptions as well as any other pending schema changes. The release workflow validates migrations against CI but does not apply them to production.
6. Confirm the protected production GitHub environment has RENDER_PRODUCTION_DEPLOY_HOOK and PRODUCTION_HEALTH_URL configured. Merge the reviewed change to main only after these prerequisites are ready; the release workflow builds and deploys on main.
7. The .github/workflows/public-status-monitor.yml workflow runs on the default branch every five minutes and can also be manually dispatched.

### Production smoke checks

After deployment, verify:

1. GET https://api.pesaguard.co.ke/public/status returns a valid verified payload and the expected service IDs. HTTP 503 can carry a real degraded/outage payload; inspect the payload as well as the HTTP code.
2. GET https://api.pesaguard.co.ke/public/status/history returns the history contract. It initially reports unavailable percentages until the monitor has accumulated sufficient coverage; do not seed sample uptime values.
3. A browser request from the status-site origin passes CORS preflight for the status and history GETs and subscription POST.
4. A controlled test address receives the opt-in email, confirms successfully, and can unsubscribe. Avoid using real subscribers for the test.
5. A manual monitor workflow run succeeds. Its first run establishes a status baseline and begins storing samples; it does not send a change notification.
6. Remove the test subscription and test data and review sanitized logs.

Email notifications are poll-based: a change can take up to five minutes to trigger a message, and an incident that begins and recovers between polls may not be observed. Production delivery is unverified until these checks pass against the deployed service.

## Conflicting provider replay protection

The event store compares canonical transaction facts for an already-seen tenant/provider/account-scoped transaction ID. A semantically identical retry returns DUPLICATE; a reused transaction identity with changed or unverifiable facts returns CONFLICT and persists a deduplicated transaction event plus audit event marked QUARANTINED. The M-Pesa webhook acknowledges a quarantined conflict to avoid retry storms; authenticated API ingestion returns HTTP 409. The conflicting payload is not inserted as a second financial transaction. This guard is still subject to full CI and staging concurrency/tenant-isolation verification.

## Smart reconciliation algorithms

The additive, deterministic algorithm primitives and their safety/rollout contract are documented in docs/algorithms/SMART_RECONCILIATION_ALGORITHMS.md. They provide tenant-scoped duplicate fingerprints, explainable candidate ranking, ambiguity detection, robust amount outlier detection, rule-based risk triage, rolling-window velocity checks, and transaction-quality findings. They are not yet the authoritative production decision path; run shadow evaluation against approved ground truth before enabling decision-path changes.

## Reconciliation algorithm evaluation

The ground-truth evaluation helper reports automatic-match precision, recall, F1, false-positive rate, exact-decision accuracy, automatic-match coverage, review rate, and unmatched rate against reviewed labels. See docs/algorithms/RECONCILIATION_GROUND_TRUTH_EVALUATION.md. These metrics are a validation tool, not production certification; no policy is enabled by adding the evaluator.

The current implementation inventory and remaining production-integration gates are tracked in docs/algorithms/ALGORITHM_COVERAGE_AND_PRODUCTION_GAPS.md. It distinguishes existing helper functions from durable, tenant-safe production integration and calibration work.

### Reconciliation scope safety

The live reconciliation matcher has a fail-closed second-line guard for explicit tenant, provider, provider-account, and currency conflicts in candidate records. A conflict returns needs_review with a critical scope-conflict signal instead of auto-matching. This does not replace tenant-scoped database queries, database constraints, or authorization checks; missing scope metadata is not treated as proof of a conflict. Regression tests are in pesaguard_backend_pipeline/tests/test_reconciliation_scope_guard.py. This change is not a production-readiness certification: run the full suite and staging isolation tests before release.

## Live reconciliation quality gate

`ReconciliationEngine.reconcile` now applies the normalized transaction-quality algorithm before candidate selection. Missing/ambiguous timestamps and non-positive amounts fail closed as `EXCEPTION`, with structured quality findings in reconciliation evidence. This prevents these malformed records from being treated as ordinary matching candidates. The gate is covered by `pesaguard_backend_pipeline/tests/test_reconciliation_quality_gate.py`; alternate ingestion/legacy paths, persistence of findings, full CI, and staging behavior still require verification.

## Reversal lifecycle validation

The additive transaction lifecycle algorithm checks reversal/original linkage, tenant/provider/account/currency conflicts, timestamp ordering, duplicate reversal IDs, and cumulative confirmed reversal amounts. It is advisory-only and always returns `can_auto_post=false`; it is not connected to the authoritative posting path. See docs/algorithms/TRANSACTION_LIFECYCLE_ALGORITHMS.md. Live integration still requires transaction-scoped database locking, provider-confirmed states, idempotency, audit persistence, and concurrency tests.

## Advanced analytics primitives

The new advanced_reconciliation_algorithms.py module provides seasonal amount assessment and distribution-shift detection. These are advisory-only helpers, not enabled in the live matching/risk decision path. See docs/algorithms/ADVANCED_RECONCILIATION_ALGORITHMS.md for scope, safety boundaries, and test commands. Production activation requires tenant-scoped history, finance-reviewed holdout evaluation, false-positive analysis, monitoring, and an approved rollout.
