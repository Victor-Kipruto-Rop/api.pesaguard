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

## Transactional email

- All application email uses the centralized mailer; SMTP is selected by default (`PESAGUARD_EMAIL_PROVIDER=smtp`), and Resend remains available when explicitly selected. Configure `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, and `SMTP_PASSWORD`, use SSL or STARTTLS, and configure event sender identities (`RESEND_FROM_OTP`, `RESEND_FROM_WELCOME`, `RESEND_FROM_SECURITY`, `RESEND_FROM_ONBOARDING`, `RESEND_FROM_ALERTS`, `RESEND_FROM_BILLING`, `RESEND_FROM_SUPPORT`, and `RESEND_REPLY_TO`). These sender variable names are retained for compatibility across transports. `OTP_HMAC_SECRET` is also required. If selecting Resend, configure `RESEND_API_KEY` and verify `pesaguard.co.ke` in Resend. See `.env.example`; keep credentials in the deployment secret store.
- OTP challenges store only a salted HMAC, expire after five minutes, allow five attempts, and use a persisted `last_sent_at` timestamp for the 60-second cooldown. Apply migrations with `python -m alembic upgrade head`.
- Login alerts include trusted proxy IP and country data when `PESAGUARD_TRUSTED_PROXY_COUNT` and `PESAGUARD_TRUST_GEO_HEADERS` are correctly configured; untrusted or unavailable geo data is reported as `Unknown`.
- The explicitly authorized 21-event delivery runner targets only `kiprutovictor39@gmail.com`. To test the configured SMTP credentials in `.env`, run `python3 scripts/verify_resend_live.py --provider smtp --send-live`; for the explicit Resend API, run `python3 scripts/verify_resend_live.py --provider resend --send-live`. It prints a per-event message ID or sanitized error and returns nonzero if any email fails.

## Documentation

Operational, security, database, testing, and recovery procedures are under docs/ and infra/README.md.

## Public contact form

- `POST /contact` (also available at the legacy `POST /public/contact`) stores each enquiry with a unique public reference and queues a team notification plus submitter acknowledgement in the existing transactional communications outbox. The communications worker delivers queued messages through Resend; worker acceptance is not proof of final delivery.
- Requests require a UUID `Idempotency-Key`; retries are bound to an HMAC fingerprint of the trusted visitor IP and normalized email address, and Resend idempotency keys prevent repeat deliveries. `PESAGUARD_CONTACT_IDEMPOTENCY_SECRET` may be set for a dedicated HMAC key of at least 32 bytes; otherwise the existing `JWT_SECRET_KEY` is used.
- The endpoint allows up to five accepted submissions per rolling hour for each visitor IP and email address, with a separate distributed burst limit of 30 requests per minute. Invalid submissions and honeypot hits do not consume the hourly allowance.
- The exact `https://pesaguard.co.ke` origin is allowed only on public enquiry submission routes, even when `PESAGUARD_CORS_ALLOWED_ORIGINS` is explicitly set. Other origins remain subject to the configured allowlist.
- A confirmed contact response includes a stable `PG-<year>-<reference>` value. Sales and Support receive type-prefixed references. Apply all migrations through `20261122_sales_support_workflows` before deploying these routes.
- Messages are limited to 10,000 characters and JSON request bodies to 32 KiB. Server-side validation enforces the required fields, email format, and allowed subject values.
- Configure `PESAGUARD_CONTACT_RECIPIENT` with the contact-team inbox, `PESAGUARD_SALES_RECIPIENT` with the sales-team inbox, and `PESAGUARD_SUPPORT_RECIPIENT` with the support-team inbox. Their `CONTACT_NOTIFICATION_EMAIL`, `SALES_NOTIFICATION_EMAIL`, `SUPPORT_NOTIFICATION_EMAIL`, and `SECURITY_NOTIFICATION_EMAIL` aliases are also supported. Security-related Contact selections require a separately configured security recipient. Configure the existing `RESEND_API_KEY` and a verified `@pesaguard.co.ke` sender; team notifications link to the authenticated PesaGuard contact inbox. Never expose email credentials to the website.
- Configure `PESAGUARD_TRUSTED_PROXY_COUNT` to match the trusted ingress chain so the visitor-IP allowance uses the real client address. Do not trust forwarded headers from untrusted proxies. The hourly and burst limits fail closed if shared Redis is unavailable, including in staging.
- `POST /api/v1/webhooks/resend` verifies Resend/Svix signatures, rejects stale events, stores delivery events idempotently, and updates notification status. Configure `RESEND_WEBHOOK_SECRET` from a Resend webhook subscribed to delivery events.
- Administrative routes under `/api/v1/admin/contact` require both `manage:all_tenants` and a `platform-admin` user principal.
- The authenticated enquiry list supports `page`, `page_size`, `type`, `status`, `priority`, `assigned_to` (including `unassigned`), `unread`, `search`, `date_from`, `date_to`, `email_status`, `sort`, and `order`. Supported sort fields are `created_at`, `updated_at`, `priority`, `status`, and `reference`.
- Resend `email.received` events are fetched using the server-side `RESEND_API_KEY`, threaded by the per-enquiry `Reply-To` alias or a matching `In-Reply-To` header, and persisted in the existing conversation tables. Customer senders must match the email address on the enquiry. Unmatched messages are quarantined in the communications webhook inbox; matched replies notify the assigned active platform administrator when configured, otherwise the relevant contact, Sales, Support, or Security recipient.
- To enable inbound replies, configure a Resend receiving domain (including its MX records), set `PESAGUARD_CONTACT_INBOUND_DOMAIN` to that domain, and subscribe the authenticated `POST /api/v1/webhooks/resend` endpoint to both `email.received` and outbound delivery events. Reply routing is inactive until the receiving domain and webhook events are configured.
- Run `python -m alembic upgrade head` before deploying this endpoint so the contact reference, conversation, and idempotency-fingerprint schema is present. The release workflow validates migrations but does not apply them to production.
- Contact records currently have no automated retention/deletion rule; agree and implement an approved retention period before treating the personal-data lifecycle as complete. Support-role-specific inbox permissions are also not configured; access remains limited to platform administrators.

## Public Sales and Support intake

- `POST /sales/enquiries` and `POST /sales/demo-requests` create typed Sales enquiries in the same PostgreSQL source and transactional email outbox as Contact. Demo requests are marked with source `request_demo`; a lead moves to `demo_scheduled` only when an administrator schedules a demonstration.
- `POST /support/tickets` creates a typed Support enquiry with its category, requested priority, and safe customer-provided references. Customer-supplied tenant references are stored as text only and are never used to grant tenant access.
- These routes require a UUID `Idempotency-Key`, use the trusted client IP and normalized email for independent five-per-hour rolling limits, and fail closed when Redis or required recipient configuration is unavailable.
- Sales fields are persisted in the typed details column, and the Sales stage is stored separately. Authenticated administrators can schedule demos and record calls, emails, meetings, notes, and follow-ups at `/api/v1/admin/contact/enquiries/{id}/schedule-demo` and `/sales-activities`. Activities, demo dates, and follow-up dates are persisted and audited.
- Contact and Sales use configurable first-response targets (`PESAGUARD_CONTACT_SLA_MINUTES` and `PESAGUARD_SALES_SLA_MINUTES`, each defaulting to 480 business minutes); Support defaults to 8 business hours for low/normal, 2 hours for high, and 30 minutes for critical. Business time defaults to Africa/Nairobi, Monday-Friday, 09:00-17:00. Configure `PESAGUARD_SLA_TIMEZONE`, `PESAGUARD_BUSINESS_DAYS`, `PESAGUARD_BUSINESS_START_TIME`, `PESAGUARD_BUSINESS_END_TIME`, `PESAGUARD_BUSINESS_HOLIDAYS` (comma-separated ISO dates), and `PESAGUARD_SUPPORT_SLA_{LOW,NORMAL,HIGH,CRITICAL}_MINUTES` as needed. Invalid calendar configuration blocks new submissions with a safe service-unavailable response.
- The existing workflow scheduler checks overdue unanswered enquiries and transactionally queues one idempotent email alert to the assigned active platform administrator, falling back to the configured enquiry team. The inbox exposes per-type overdue counts; reply timing starts only after a signed Resend delivery event confirms delivery. Administrators can escalate a Support ticket at `/api/v1/admin/contact/enquiries/{id}/escalate` (priority is raised, activity audited, and a support email is queued transactionally) or resolve it at `/resolve`. Configure `PESAGUARD_WORKFLOW_SCHEDULER_INTERVAL_SECONDS` for the worker cadence; on-call escalation policy must still be configured operationally.
- Administrative access currently remains restricted to platform administrators with `manage:all_tenants`.
- Public website requests may originate only from the exact site origin on the public submission routes; browser requests to administrative routes remain subject to authentication and the ordinary CORS allowlist.
- Apply all migrations with `python -m alembic upgrade head`; the release workflow does not apply migrations in production. Verify sales/support mailbox routing and Resend delivery in staging before production configuration.
- Secure file uploads and malware scanning, and specialist Sales/Support RBAC remain unimplemented. No production deployment or live email delivery was independently verified by this intake extension.

## Public status service and email subscriptions

The status website uses these public API routes:

- GET /public/status publishes API/dependency health and HTTP reachability for the public website, dashboard, docs, and status site.
- GET /public/status/history, /public/status/incidents, and /public/status/maintenance return explicit feed contracts; each remains unverified until its data source is connected.
- POST /public/status/subscriptions starts a double-opt-in subscription.
- POST /public/status/subscriptions/confirm confirms the email address.
- POST /public/status/subscriptions/unsubscribe removes a subscription using its signed link.
- POST /public/status/monitor sends change notifications to confirmed subscribers. The scheduled GitHub Actions workflow calls this endpoint with a bearer token.

### Production prerequisites

1. Before deploying public contact, status, or authentication email, configure `RESEND_API_KEY` and the verified `@pesaguard.co.ke` sender identities described above. The API key must be stored as a deployment secret. Contact also requires `PESAGUARD_CONTACT_RECIPIENT` and the communications outbox worker to be running. Application email delivery is centralized on Resend.
2. Keep the existing production JWT_SECRET_KEY configured; it signs unsubscribe links. Do not rotate it solely for this feature.
3. Set PESAGUARD_STATUS_MONITOR_TOKEN to a newly generated random value of at least 32 characters in the backend runtime and set the same value as the GitHub Actions repository secret. Never commit the token or expose it in logs.
4. Set `PESAGUARD_CORS_ALLOWED_ORIGINS` to include `https://api.pesaguard.co.ke`, `https://app.pesaguard.co.ke`, and `https://status.pesaguard.co.ke`. An explicit value replaces defaults; retain every other origin required by connected clients. The exact public website origin is permitted only on contact submission routes, and the status origin is permitted only on `/public/status` routes, even when omitted from the list. Local status development should allow the `localhost` and `127.0.0.1` origins on ports 4174 and 4175; the API adds these automatically only in development/test when no explicit allowlist is configured.
5. Keep the shared staging and production `REDIS_URL` rate-limiter dependency reachable. Requests fail closed with HTTP 503 when distributed rate limiting is unavailable.
6. Back up the database, then run migrations from the backend checkout root with production DATABASE_URL configured, before deploying the code:

   ```powershell
   python -m alembic upgrade head
   ```

   This creates `public_contact_enquiries`, `public_status_subscriptions`, and any other pending schema changes. The release workflow validates migrations against CI but does not apply them to production.
7. Confirm the protected production GitHub environment has RENDER_PRODUCTION_DEPLOY_HOOK and PRODUCTION_HEALTH_URL configured. Merge the reviewed change to main only after these prerequisites are ready; the release workflow builds and deploys on main.
8. The .github/workflows/public-status-monitor.yml workflow runs on the default branch every five minutes and can also be manually dispatched.

### Production smoke checks

After deployment, verify:

1. GET https://api.pesaguard.co.ke/public/status returns a valid verified payload and the expected service IDs. HTTP 503 can carry a real degraded/outage payload; inspect the payload as well as the HTTP code.
2. The history, incident, and maintenance endpoints return their documented contracts. They may report `verified: false` until real data sources are configured; clients must continue to label those feeds unavailable.
3. A browser request from the status-site origin passes CORS preflight for status, history, incident, maintenance GETs, and subscription POST.
4. A controlled test address receives the status opt-in email through the configured transport, confirms successfully, and can unsubscribe. Avoid using real subscribers for the test.
5. A manual monitor workflow run succeeds. Its first run establishes a status baseline; it does not send a change notification.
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
