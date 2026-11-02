# Local Docker development and verification

This is the first deployment target. It is isolated from every Render production service and uses only local volumes, generated development secrets, synthetic records and Safaricom Daraja sandbox credentials.

## Services in the default Compose stack

| Service | Purpose | Local endpoint |
|---|---|---|
| postgres | PostgreSQL 16 application database | 127.0.0.1:5433 |
| redis | Queue/cache/event state | 127.0.0.1:6379 |
| redpanda | Kafka-compatible transaction/event broker | 127.0.0.1:19092 |
| migrate | One-shot Alembic schema upgrade | Compose job |
| webhook_receiver | Flask webhook gateway, including Daraja callbacks | http://127.0.0.1:5000 |
| dashboard_api | FastAPI control plane and dashboard routes | http://127.0.0.1:5001 |
| reconciliation_job | Kafka transaction consumer and reconciliation loop | Compose worker |
| workflow_scheduler | Scheduled and queued reconciliation orchestration | Compose worker |
| rq_worker | Redis RQ background jobs | Compose worker |
| communications_worker | Notification outbox processing | Compose worker |
| prometheus | Metrics scraping and alert rules | http://127.0.0.1:9090 |
| grafana | Metrics dashboards | http://127.0.0.1:3000 |
| alertmanager | Alert routing | http://127.0.0.1:9093 |
| otel_collector | OTLP trace/metric ingestion | 127.0.0.1:4317 and :4318 |
| jaeger | Distributed trace UI | http://127.0.0.1:16686 |

All published ports bind to loopback. Containers use Docker DNS names such as `postgres`, `redis`, `redpanda`, and `dashboard_api`; host-run tools use loopback ports. Do not put `localhost` in container-to-container URLs.

## Windows setup

Prerequisites: Docker Desktop running in Linux-container mode, Docker Compose v2, Git, and Python 3.12+ on PATH.

From the repository root:

```powershell
git switch staging
git pull --ff-only origin staging
.\scripts\setup-local-docker.ps1
```

The setup script refuses to overwrite an existing `.env`. It generates local-only PostgreSQL, JWT, Fernet and Alertmanager secrets and writes the Alertmanager secret into ignored `.local-secrets\`. It never prints secret values.

Edit `.env` and enter only your Safaricom Daraja **sandbox** consumer key and consumer secret. Leave production credentials out. The default sample intentionally leaves those two values blank so the health endpoint reports Daraja as degraded rather than pretending that a placeholder credential is valid.

Start and verify the complete stack:

```powershell
.\scripts\test-local-docker.ps1
```

That script validates Compose, builds the API/worker images, starts all services, waits for PostgreSQL/Redis/Redpanda, waits for the one-shot migration to exit successfully, checks the API and webhook liveness endpoints, checks monitoring endpoints, and verifies the database, Redis and Kafka dependency status.

Run the host-side application test suite against the local PostgreSQL, Redis and Redpanda ports:

```powershell
.\\scripts\\test-local-python.ps1
```

This creates a local Python virtual environment, installs the development requirements, compiles modules, runs fatal Ruff checks, applies idempotent migrations and executes pytest against the local Docker dependencies.

Once valid sandbox credentials are present, require Daraja OAuth readiness too:

```powershell
.\scripts\test-local-docker.ps1 -RequireDaraja
```

The API readiness response is available at `http://localhost:5001/health`; API docs at `http://localhost:5001/docs`. Liveness at `/livez` deliberately checks only the process, so a provider outage does not cause Docker to restart a healthy process. Readiness reports each dependency separately.

## Useful commands

```powershell
# Service state and health
docker compose --env-file .env -f infra/docker/docker-compose.yml ps --all

# Follow all logs
docker compose --env-file .env -f infra/docker/docker-compose.yml logs -f

# Follow an individual worker
docker compose --env-file .env -f infra/docker/docker-compose.yml logs -f reconciliation_job
docker compose --env-file .env -f infra/docker/docker-compose.yml logs -f rq_worker
docker compose --env-file .env -f infra/docker/docker-compose.yml logs -f communications_worker

# Restart services after changing .env
docker compose --env-file .env -f infra/docker/docker-compose.yml up -d

# Stop containers but retain database, Redis and Redpanda volumes
docker compose --env-file .env -f infra/docker/docker-compose.yml down
```

**Do not run `docker compose down -v`** during normal development. It deletes local database, Redis and broker volumes.

## Daraja testing boundary

Daraja integration is part of the API/webhook application, not a separate Safaricom container. Test OAuth connectivity and callback validation against the sandbox. Use synthetic callback payloads and a test shortcode. Do not trigger real payment flows or claim that an inbound callback proves payment settlement.

## KRA / BRS registry boundary

This repository does not currently implement a direct KRA API client. Its registry lookup client reads imported records from the separate PesaGuard datasource service; the integration documentation explicitly says that this does not itself connect to KRA/BRS or verify an organization.

To test that path, start the separate `Victor-Kipruto-Rop/pesaguard-datasource` repository locally, then configure the backend's ignored `.env` with the datasource's local URL and API key. From inside Docker Desktop, a host process on port 8000 is normally reached as `http://host.docker.internal:8000`. Use the datasource repository's own setup and test instructions. Do not add a fake KRA container or label imported-record lookup as live KRA verification.

## GitLab CI

The root `.gitlab-ci.yml` defines:
- Python compilation, Ruff fatal-error checks, Alembic migration and pytest against isolated PostgreSQL, Redis and Redpanda services.
- Compose configuration validation for the base, full, staging, AWS and tunnel variants.
- A Docker-in-Docker smoke job that builds and starts the complete local Compose stack, verifies migrations, containers, liveness, observability endpoints and core dependency readiness.

Import or mirror this repository into GitLab and enable a runner that supports Docker-in-Docker/privileged services for the Compose smoke job. The GitLab file is committed configuration; it is not evidence that a GitLab pipeline has already run. Inspect the first pipeline and fix runner-specific issues before treating CI as green.

GitHub Actions workflows remain in the repository too. They do not need to publish a cloud image or provision Render resources for local development.

## What must pass before considering local validation complete

- Compose config validation passes.
- Both Docker images build.
- The migration container exits with code 0.
- PostgreSQL, Redis and Redpanda report healthy.
- API and webhook processes stay running and answer `/livez`.
- All four worker processes stay running and their dependency probes are healthy.
- Prometheus, Grafana, Alertmanager, OpenTelemetry Collector and Jaeger endpoints respond.
- `/health` reports database, Redis and Kafka as `ok`.
- With valid sandbox credentials, Daraja reports `ok`.
- Unit, integration, schema migration, reconciliation idempotency and backup/restore tests pass.

Passing container startup is not proof that every financial workflow is correct. Reconciliation correctness still needs controlled synthetic M-Pesa transactions, callback replay/idempotency tests, discrepancy cases, worker retry/dead-letter checks and a reviewed ground-truth dataset.
