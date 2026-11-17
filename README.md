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

The Docker container health checks are process-liveness checks. `GET /livez` and
`GET /health/live` never contact dependencies. `GET /readyz`, `/health`, and
`/health/ready` check required PostgreSQL, Redis, and Kafka/Redpanda dependencies
and return 503 when any required dependency is unavailable. Responses expose
dependency classifications but not hosts or diagnostics. A separately
authenticated, read-only `GET /internal/health` provides bounded diagnostics;
configure its dedicated `PESAGUARD_HEALTH_MONITOR_TOKEN` (minimum 32 characters)
only in approved server-side secret stores. CI uses synthetic local secrets and
expects Daraja to report `not_configured` when it has no Safaricom credentials.
A real local end-to-end Daraja test requires your own sandbox consumer key and
secret. No production credentials or real payments should be used.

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

## Public status, incidents, maintenance and worker monitoring

The central status API is the authoritative source for current health, persisted uptime, public incidents and planned maintenance. The static site at `https://status.pesaguard.co.ke` reads these routes directly; its local JSON files are unverified offline fallbacks only.

### Public read-only routes

- `GET /public/status` returns current API/dependency health, external HTTP reachability, worker heartbeat state, active public incidents and active/upcoming maintenance.
- `GET /public/status/history` returns persisted monitoring samples, time-weighted uptime, per-period measured coverage (`periodCoverage`), service-specific daily history and observed outage intervals. Unknown periods, maintenance and gaps longer than ten minutes are excluded. Uptime percentages are withheld until at least 80% of the requested period has measured coverage; daily percentages require 50%.
- `GET /public/status/incidents` returns the public incident timeline, including resolved incidents and public updates.
- `GET /public/status/maintenance` returns public scheduled, in-progress, completed and cancelled maintenance windows.
- `POST /public/status/subscriptions`, `/confirm`, and `/unsubscribe` implement double-opt-in status email subscriptions.
- `GET/POST /public/status/subscriptions/preferences` reads and updates the three subscriber-selected categories using a signed, subscriber-specific management token.
- `POST /webhooks/resend` verifies Resend/Svix signatures against the raw request body, rejects stale/replayed messages, records provider events and suppresses confirmed status subscriptions after a complaint, suppression or hard bounce.


### Status email delivery and notification templates

The status subscriber pipeline uses the shared `EmailService`. Set `PESAGUARD_EMAIL_PROVIDER=resend` to use Resend; SMTP remains available only when explicitly selected. Resend configuration is server-side only:

- `RESEND_API_KEY`: private API key with email-send permissions.
- `RESEND_FROM_EMAIL`: sender identity verified in Resend for `pesaguard.co.ke`.
- `RESEND_REPLY_TO`: optional monitored support address.
- `RESEND_WEBHOOK_SECRET`: the `whsec_...` signing secret for the webhook endpoint.
- `PESAGUARD_EMAIL_PROVIDER=resend`.

The status site never receives or stores provider credentials. Subscription is double opt-in; email addresses are normalized and hashed for lookup; only confirmed subscribers receive status updates. Each subscriber can independently enable service-state, incident and maintenance notifications. Preferences are read or changed with a signed link, and every message includes both a visible unsubscribe link and RFC 8058 one-click unsubscribe headers.

The status email templates live in `pesaguard_backend_pipeline/status_email_templates.py` and use the same PesaGuard light email shell. Separate event templates cover:
- subscription confirmation;
- service status changes;
- incident opened, updated and resolved;
- maintenance scheduled, started, completed and cancelled;
- notification preference and unsubscribe notices (available for future account lifecycle messaging).

Every template contains a plain-text alternative, escaped user-controlled content, a concise preheader, and a status-page action link. Resend submissions use a stable idempotency key per subscriber and status fingerprint. Provider responses are not logged; only provider message IDs are stored.

The configured webhook endpoint is `https://api.pesaguard.co.ke/webhooks/resend`. Register it in Resend with these events: `email.sent`, `email.delivered`, `email.delivery_delayed`, `email.bounced`, `email.complained`, `email.failed`, and `email.suppressed`. Copy its signing secret into `RESEND_WEBHOOK_SECRET`. The webhook checks the `svix-id`, `svix-timestamp`, and `svix-signature` headers using the raw request bytes, applies a five-minute replay window, and deduplicates event IDs. Complaints, provider suppression and hard bounces disable the affected status subscription; soft bounces are recorded without automatically suppressing it.

The webhook deliberately does not treat a successful Resend API submission as proof of inbox delivery. Delivery, bounce and complaint events are the authoritative provider feedback. Monitor the Resend dashboard and application logs for delivery failures.

### Authenticated operator and service routes

These routes are not browser-public. Use a dedicated high-entropy token of at least 32 characters in the `Authorization: Bearer` header. Every write must also include `X-Operator-Reason` (8-1,000 characters); `X-Operator-Id` identifies the operator. Operator identity, reason, action and timestamp are stored in a private audit log and are never returned by public routes.

- `GET /internal/status/incidents` and `GET /internal/status/maintenance` return operator inventories including private audit history.
- `POST /internal/status/incidents` creates an incident.
- `PATCH /internal/status/incidents/{id}` edits incident title, summary, severity, state, affected services and visibility.
- `POST /internal/status/incidents/{id}/updates` appends a timestamped incident update and can transition the lifecycle.
- `POST /internal/status/maintenance` schedules a maintenance window with timezone-aware start/end timestamps and affected service IDs.
- `PATCH /internal/status/maintenance/{id}` reschedules or edits a maintenance window, changes its state and visibility.
- `POST /internal/status/maintenance/{id}/updates` appends a timestamped maintenance update.
- `POST /internal/status/heartbeat` accepts an authenticated heartbeat for an allowlisted worker service and instance.

Use separate secrets:
- `PESAGUARD_STATUS_OPERATIONS_TOKEN` for incident and maintenance operator actions.
- `PESAGUARD_STATUS_HEARTBEAT_TOKEN` for approved service heartbeats.
- `PESAGUARD_STATUS_MONITOR_TOKEN` for the central monitor scheduler.

The monitor automatically opens or updates an incident when the measured overall service state becomes degraded/outage, and resolves the monitor-owned incident when measured services recover. Manual incidents remain operator-owned. Incident and maintenance changes are included in the status-change fingerprint, so confirmed subscribers receive email updates for those lifecycle changes as well as service-health changes. Automated monitor transitions are recorded in the private audit history with the `status-monitor` actor.

### Continuous monitoring architecture

The existing Render workflow-scheduler worker owns the central monitor loop. It calls `POST /public/status/monitor` every 60 seconds using `PESAGUARD_STATUS_MONITOR_TOKEN`; this avoids creating a separate billable Cron Job. The GitHub Actions monitor workflow is manual-only as an emergency trigger and does not poll on a schedule.

The Render staging Blueprint wraps the existing reconciliation, RQ transaction/webhook/background, communications and workflow-scheduler workers with `scripts/run_status_monitored_worker.py`. Each wrapper sends a heartbeat every 30 seconds. A heartbeat expires after 120 seconds; missing/stale workers are never presented as operational. The worker IDs are `transaction-processing`, `reconciliation`, `notifications-email`, `workflow-scheduler`, `background-processing` and `webhooks`. Only the IDs explicitly allowlisted by the API are accepted.

External HTTP probes cover:
- `https://api.pesaguard.co.ke/health` and the API's internal dependency readiness;
- `https://pesaguard.co.ke/`;
- `https://app.pesaguard.co.ke/`;
- `https://developers.pesaguard.co.ke/`;
- `https://docs.pesaguard.co.ke/`;
- `https://status.pesaguard.co.ke/`.

The API also reports database, Redis, Kafka-compatible broker and Safaricom Daraja health. A website HTTP probe confirms reachability, not every feature inside that website. Services without a direct heartbeat or health check remain unknown.

The 23-row public service catalog separates:
- core API and infrastructure (core-api, database, redis, kafka, daraja);
- API response availability/latency and public website surfaces (api-performance, public-website, tenant-dashboard, developer-platform, documentation, status-site);
- authenticated process heartbeats (transaction-processing, reconciliation, notifications-email, background-processing, workflow-scheduler, webhooks);
- business capabilities that remain unknown until dedicated probes are wired (developer-api, authentication-access, organization-onboarding, risk-fraud, reports-exports, transaction-ingestion).
 When the exact developer backend origin is configured in `PESAGUARD_STATUS_DEVELOPER_API_BASE_URL`, the central API also reads the developer portal's public `/api/v1/status/incidents` and `/api/v1/platform/status` routes. This merges its public incident history and runtime maintenance mode into the central status pages and subscriber notifications; it never copies private operator notes. The optional `PESAGUARD_STATUS_DEVELOPER_API_URL` can override the inferred `/health/ready` probe path.

### Production prerequisites

1. In Resend, verify the `pesaguard.co.ke` sending domain and publish the exact SPF/DKIM records shown for that domain. Create a server-side API key with email-send permission. On the production API service set `PESAGUARD_EMAIL_PROVIDER=resend`, `RESEND_API_KEY`, `RESEND_FROM_EMAIL` (an address under the verified domain), optional `RESEND_REPLY_TO`, and `RESEND_WEBHOOK_SECRET`. Keep the existing production `JWT_SECRET_KEY`; it signs status unsubscribe and preference links. Never place Resend credentials on Cloudflare Pages.
2. Generate and configure three independent random secrets (each at least 32 characters): `PESAGUARD_STATUS_MONITOR_TOKEN`, `PESAGUARD_STATUS_OPERATIONS_TOKEN`, and `PESAGUARD_STATUS_HEARTBEAT_TOKEN`. Configure the monitor token on the API and workflow-scheduler worker, and the heartbeat token on the API and monitored workers. Configure the operations token on the API service and copy it into the trusted Operations CLI secret store; do not share it with worker containers. Never commit or log these values.
3. Set `PESAGUARD_STATUS_MONITOR_INTERVAL_SECONDS=60` on the workflow-scheduler worker.
4. The developer portal's frontend API client is configured to use `https://api.pesaguard.co.ke`; the staging Blueprint now uses that same API origin for its public `/api/v1/status/incidents` and `/api/v1/platform/status` integration. Confirm that the production reverse proxy routes those Spring Boot paths and `/health/ready` to the developer-platform backend before enabling the same value in production. Set `PESAGUARD_STATUS_DEVELOPER_API_URL` only if its readiness route differs from `/health/ready`.
5. Set `PESAGUARD_CORS_ALLOWED_ORIGINS` to include `https://api.pesaguard.co.ke`, `https://pesaguard.co.ke`, `https://app.pesaguard.co.ke`, `https://developers.pesaguard.co.ke`, `https://docs.pesaguard.co.ke`, and `https://status.pesaguard.co.ke`. An explicit value replaces defaults, so preserve any other origins used by connected clients. The status-site origin is also allowed on `/public/status` and its subroutes when omitted from this list, but this exception does not apply to other API routes.
6. Back up production PostgreSQL, then run `python -m alembic upgrade head` from the backend checkout before deploying. This includes public status history, incident/maintenance, worker heartbeat, subscription preferences and Resend webhook event migrations. Do not apply migrations to production until the backup and change window are approved.
7. Update the production worker start commands to use the same monitored wrapper as staging, with their matching service IDs. Keep the API web service's own `/livez` health check.
8. In Resend, configure the webhook URL `https://api.pesaguard.co.ke/webhooks/resend` with `email.sent`, `email.delivered`, `email.delivery_delayed`, `email.bounced`, `email.complained`, `email.failed`, and `email.suppressed`; copy its signing secret to `RESEND_WEBHOOK_SECRET` on the API service and send a test event.
9. Configure the Cloudflare Pages project `status-pesaguard`, bind `status.pesaguard.co.ke`, and verify DNS, TLS, CORS and API route availability before the status-site cutover.

### Production smoke checks

1. `GET https://api.pesaguard.co.ke/public/status` returns a verified payload containing the API edge, all configured website probes, dependencies and worker services. HTTP 503 can legitimately carry an outage payload.
2. `GET /public/status/history`, `/public/status/incidents` and `/public/status/maintenance` return their documented contracts.
3. A worker heartbeat returns HTTP 202 and becomes stale/outage after its 120-second expiry if heartbeats stop.
4. Create a controlled incident and maintenance window through the internal routes; confirm they appear on the public status pages and are included in subscriber change emails.
5. Confirm the workflow-scheduler worker records a sample every 60 seconds and that historical percentages remain unavailable until coverage thresholds are reached.
6. Test status email double opt-in, category preferences, incident/maintenance notifications, RFC 8058 one-click unsubscribe and browser unsubscribe with a controlled address.
7. Send a Resend test webhook and verify signature acceptance, duplicate-event idempotency, delivery-event recording and hard-bounce/complaint suppression. Review sanitized logs and remove test records.

The monitor loop, public endpoints and worker instrumentation are committed source changes; production deployment, migration application, secret configuration, domain cutover and live verification remain deployment steps.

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


### Transactional email notifications (Resend)

The communications outbox uses Resend for tenant email notifications. The authenticated endpoint `POST /api/v1/communications/email` persists messages to the durable outbox; the communications worker submits them and the signed `POST /webhooks/resend` endpoint updates delivery lifecycle state. Resend acceptance is not treated as inbox delivery. Configure the API key and sender on both API and communications worker, and configure the webhook secret on the API only.

Recommended sender identities are `notifications@pesaguard.co.ke` with replies directed to a monitored `support@pesaguard.co.ke` mailbox. Verify the domain and DNS records in Resend before enabling sends.

See [Resend email notifications setup and operations](docs/integrations/communications/RESEND_EMAIL_NOTIFICATIONS.md).
