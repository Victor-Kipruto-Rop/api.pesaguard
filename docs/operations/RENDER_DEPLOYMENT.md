# PesaGuard Docker-first Render deployment

## Scope and safety

The root `render.yaml` defines a **staging-only** Render project. It creates new, distinctly named staging resources and does not modify the existing production API service, production database, production domains, or production credentials.

Do not sync a production Blueprint or point this staging environment at production data. Use synthetic/test tenant records and Safaricom Daraja sandbox credentials.

The Blueprint currently uses Render's Oregon region to keep the new services in the same region as the existing PesaGuard Render API and allow private-network communication. Oregon is not Kenya. The staging deployment must not be used for real customer/payment data. Confirm the legally approved production region and data-transfer basis before provisioning production resources.

The Blueprint provisions billable Render resources: a Starter API (0.5 CPU/512 MB), a Standard Redpanda broker (1 CPU/2 GB), four Starter workers (0.5 CPU/512 MB each), a Basic-1GB PostgreSQL instance with 15 GB storage, and Starter Key Value (256 MB). The Blueprint uses legacy plan aliases because the current Render JSON Schema still lists those aliases; Render confirms they map to the same current compute sizes and prices. Check current pricing and the workspace's plan before syncing it. No resources are created by committing this file. At currently published Render rates, this layout is roughly $98/month before taxes, bandwidth, optional observability, and other add-ons; check the live pricing page before syncing.

## What the Blueprint deploys

| Render resource | Type | Container/image |
|---|---|---|
| `pesaguard-staging-api` | Web service | GHCR PesaGuard API image; FastAPI control plane |
| `pesaguard-staging-reconciliation` | Background worker | Same PesaGuard image; reconciliation job |
| `pesaguard-staging-rq` | Background worker | Same PesaGuard image; RQ worker entrypoint |
| `pesaguard-staging-communications` | Background worker | Same PesaGuard image; communications worker |
| `pesaguard-staging-scheduler` | Background worker | Same PesaGuard image; workflow scheduler |
| `pesaguard-staging-redpanda` | Private service | Redpanda container with persistent disk |
| `pesaguard-staging-postgres` | Managed PostgreSQL | PostgreSQL 16 |
| `pesaguard-staging-redis` | Managed Key Value | Redis-compatible queue/cache |

The API's FastAPI application mounts the Flask dashboard and webhook gateway. Therefore, the Compose-only `dashboard_api` and `webhook_receiver` processes are represented by the single Render API service in this deployment shape; do not deploy duplicate public APIs unless a later scaling/isolation decision requires it.

The Redpanda service uses a 1 CPU/2 GB plan and a 20 GB persistent disk mounted at the broker data directory. Only data written under this mount persists; the disk is not shared with other services and cannot be accessed by build/pre-deploy commands or one-off jobs. Its automatic deploy is disabled after initial creation to avoid restarting the stateful broker on every application release; manually deploy it when its Dockerfile or entrypoint changes. The API and each background worker use 0.5 CPU/512 MB; the API is explicitly limited to one Uvicorn process. These are explicit staging starting sizes, not production capacity recommendations. Adjust them after measuring real staging load.

The following Compose services are deliberately not part of the initial Render application stack: Prometheus, Grafana, Alertmanager, Jaeger, and the OpenTelemetry Collector. Use managed observability (for example, Sentry and a hosted OTLP/Grafana backend) initially. The application already supports optional Sentry and OTLP configuration. Deploying the complete self-managed monitoring stack is a separate, costed operations change.

## Network design

- All staging resources belong to the same Render project environment and region.
- Services communicate over Render's private network. Project-level network isolation is not enabled, so treat other services in the same workspace as potential network peers and keep application-level authentication enabled.
- PostgreSQL and Key Value are connected using Blueprint-generated internal connection strings.
- Redpanda is a private service with no public listener; application services receive its internal host and port through `fromService`.
- The local Windows Docker Desktop broker is not used by Render. Local addresses such as `localhost:19092` and Compose DNS names such as `redpanda:9092` must never be configured in Render.
- The Redpanda disk is mounted at `/var/lib/redpanda/data`. Do not remove or replace it without a planned broker backup/recovery operation.
- Redpanda is a single-node staging broker. Its 20 GB disk is attached to that one private service instance; it cannot be scaled horizontally. Redeploys briefly interrupt the broker because Render must stop the disk-backed instance before starting its replacement. It is not a high-availability production Kafka design.

## Client IP and trusted proxy configuration

The application disables Uvicorn's independent forwarded-header rewriting and
resolves client IPs in one Flask request helper. It uses the socket peer as-is
unless that address is in `PESAGUARD_TRUSTED_PROXY_CIDRS`. Only then does it
accept a complete `X-Forwarded-For` chain. `PESAGUARD_TRUSTED_PROXY_COUNT`
counts all trusted hops including the socket peer;
`PESAGUARD_TRUSTED_FORWARDED_PROXY_CIDRS` applies only to trusted proxy
addresses represented at the right side of the header. The peer and forwarded
proxy lists are separate by design. `X-Real-IP` and `CF-Connecting-IP` are
never fallback inputs.

Render's [web-service documentation](https://render.com/docs/web-services)
states that its load balancer terminates inbound TLS and forwards requests to
the service over HTTP. Render's published
[outbound IP ranges](https://render.com/docs/outbound-ip-addresses) describe
service egress, not the source addresses that connect to a web service. The
published web-service documentation does not specify a stable inbound proxy
CIDR or an exact `X-Forwarded-For` rewrite contract. Cloudflare documents
`CF-Connecting-IP` as a Cloudflare-edge-to-origin header and documents how it
builds `X-Forwarded-For`; neither establishes Render's immediate peer.

Before setting these Render `sync: false` variables, obtain a protected
staging observation of the app's actual socket peer and the exact forwarded
chain with Cloudflare enabled. Do not expose a diagnostic endpoint or log
untrusted header values publicly. Put only the observed Render-side socket
peer in `PESAGUARD_TRUSTED_PROXY_CIDRS`; put a Cloudflare address in the
forwarded-proxy list only if it actually appears as a trusted hop in the
observed chain. Do not copy Cloudflare ranges or Render outbound ranges into
the immediate-peer list by assumption. Configure the count to match the
observed chain. The service intentionally fails startup for missing,
malformed, incomplete, wildcard, or inconsistent proxy settings, and it
rejects malformed or incomplete request chains. Until the observation is
recorded, correct Render client-IP resolution is unverified and the service
must not be deployed.

## One-time Render setup

1. Build and publish the staging image before the first Blueprint sync. If GitHub Actions billing prevents the image workflow from running, use the local Windows script from the repository root:

   ```powershell
   .\scripts\publish-render-image.ps1 -Tag staging
   ```

   It builds for `linux/amd64`, prompts for a GitHub Container Registry token with `write:packages`, and pushes both the `staging` and commit-SHA tags. It does not write the token to the repository. The GHCR package must exist before Render can pull the initial image.
2. In Render Workspace Settings, add a Container Registry Credential:
   - Name: `pesaguard-ghcr`
   - Registry: GitHub Container Registry (`ghcr.io`)
   - Username: the GitHub account that owns the package
   - Personal access token: a GitHub token with `read:packages` access
3. Do not put the token in the repository, Dockerfile, Blueprint, or GitHub Actions logs.
4. Validate the Blueprint with Render CLI (`render blueprints validate render.yaml`) and connect the GitHub repository to Render Blueprints. Select the `staging` branch with Blueprint path `render.yaml`. Validation is static; it does not create resources.
5. Review the resources and pricing before confirming the Blueprint sync. The Blueprint creates a new staging PostgreSQL database, Key Value instance, Redpanda private service/disk, API service, and four workers.
6. During initial Blueprint creation, provide:
   - No manual API URL is required; `PESAGUARD_API_URL` is wired from Render's `RENDER_EXTERNAL_URL`.
   - `PESAGUARD_CORS_ALLOWED_ORIGINS`: the comma-separated staging frontend origins. Do not use production origins unless intentionally shared.
   - `DARAJA_CONSUMER_KEY` and `DARAJA_CONSUMER_SECRET`: Safaricom sandbox credentials only.
   - `DARAJA_ALLOWED_IPS`: Safaricom's current source IP ranges for inbound C2B callbacks. Daraja does not send a custom shared-secret header.
   - `DARAJA_SHARED_SECRET`: the staging-only shared-secret check for webhook routes that support a custom header; it does not replace the Daraja IP allowlist.
   - `PESAGUARD_TRUSTED_PROXY_COUNT`, `PESAGUARD_TRUSTED_PROXY_CIDRS`, and `PESAGUARD_TRUSTED_FORWARDED_PROXY_CIDRS`: values from the protected proxy-chain observation above. These settings are required before the service starts.
7. Render generates the JWT, payload-encryption, admin API, and status-monitor secrets. Keep the generated values private. Blueprint `sync: false` values are prompted only on initial creation; later additions/rotations must be made in the Render Dashboard.

The managed PostgreSQL resource is intentionally externally reachable for the current GitHub-hosted migration job. Its external URL must use TLS (`sslmode=require`) and a strong staging-only password. This is staging-only access. The external endpoint is needed because the current migration job runs on GitHub-hosted runners outside Render. After moving migrations to an in-network Render job, restrict external database access. Key Value is private-only.

## GitHub Actions configuration

The `PesaGuard Release` workflow builds and scans one immutable GHCR image digest. The staging job deploys that exact digest to the API and all four worker services, then polls Render deploy status and checks API readiness.

Configure the GitHub Actions **staging environment**:

### Secrets

- `STAGING_DATABASE_URL`: Render PostgreSQL **external** URL, including `?sslmode=require`.
- `STAGING_JWT_SECRET_KEY`: exactly the same value as the Render staging `JWT_SECRET_KEY`.
- `PROVIDER_ENCRYPTION_KEY`: exactly the same value as the Render staging `PESAGUARD_PAYLOAD_ENCRYPTION_KEY`.
- `PESAGUARD_PAYLOAD_ENCRYPTION_KEY`: exactly the same value as the Render staging payload-encryption key.
- `PESAGUARD_STATUS_MONITOR_TOKEN`: same value as the generated Render staging status-monitor token, for the public-status monitor workflow.
- `RENDER_API_KEY`: Render API key with permission to read deployment status for the staging services.
- `RENDER_STAGING_API_DEPLOY_HOOK`
- `RENDER_STAGING_RECONCILIATION_DEPLOY_HOOK`
- `RENDER_STAGING_RQ_DEPLOY_HOOK`
- `RENDER_STAGING_COMMUNICATIONS_DEPLOY_HOOK`
- `RENDER_STAGING_SCHEDULER_DEPLOY_HOOK`
- `STAGING_HEALTH_URL`: `https://<staging-api-host>/health`.

The deployment hook URLs are found in each service's Render Dashboard Settings page. Keep them in GitHub environment secrets.

### Variables

Set these GitHub environment variables to the exact Render service IDs shown in the dashboard:

- `RENDER_STAGING_API_SERVICE_ID`
- `RENDER_STAGING_RECONCILIATION_SERVICE_ID`
- `RENDER_STAGING_RQ_SERVICE_ID`
- `RENDER_STAGING_COMMUNICATIONS_SERVICE_ID`
- `RENDER_STAGING_SCHEDULER_SERVICE_ID`

The Render API key is used only to poll the deployment IDs returned by the deploy hooks. The workflow fails if any hook is missing, any deployment reaches a failed state, or the API does not report `status=ok` and the expected Git commit SHA.

If GitHub Actions billing is unavailable, run `.\scripts\deploy-render-staging.ps1` from a clean, pushed `staging` branch. It prompts for the staging-only database URL, signing/encryption keys, Render API key, deploy hooks, and service IDs; builds and pushes the image; applies migrations in a disposable Docker container; deploys the same immutable digest to all five application services; polls their Render deployment states; and checks `/health`. It does not touch production. The shorter `.\scripts\publish-render-image.ps1 -Tag staging` command only builds and pushes the image.

The release workflow's migration step uses the external staging database URL from GitHub Actions. It runs before deploying the application image. The local PowerShell deployment script performs the same migration step inside a disposable container using the same image digest. The staging branch must be pushed to GitHub before running the local script because Render builds the Redpanda container from that branch. The app services themselves use the internal Render database URL. Do not omit `sslmode=require` from the GitHub Actions external URL.

## Release and verification sequence

1. CI verifies Python modules, migrations, tests, PostgreSQL concurrency, Redis shared state, and live Kafka lag behavior.
2. The release job builds the Docker image for Linux/amd64, tags it with the commit SHA and the stable `staging` tag, and scans the immutable digest.
3. The staging job applies Alembic migrations to the staging database.
4. The same scanned image digest is sent to the five Render application service deploy hooks.
5. The workflow polls every Render deploy until all five report `live`.
6. The workflow checks `/health` until the API reports `status: ok` and the expected release SHA.
7. Test Daraja callbacks, reconciliation, queue processing, communications, scheduler behavior, and database restore before approving any production design.

Render's `/livez` check is process liveness only. The release workflow's `/health` request is the dependency-readiness gate. A live container alone is not evidence that Kafka, Redis, PostgreSQL, or Daraja is ready.

## Optional integrations after the base stack is healthy

The datasource integration is intentionally unset in this Blueprint. The existing `pesaguard-datasource` Render backend tracks `main`, so do not point this staging API at that service. The existing `pesaguard-datasource-staging-frontend` is a static frontend, not a datasource API. Provision a separate staging datasource backend with synthetic registry data before configuring `PESAGUARD_DATASOURCE_BASE_URL`.

Add these only when the provider accounts and staging credentials are ready:

- `SENTRY_DSN` for error reporting.
- `OTEL_EXPORTER_OTLP_ENDPOINT` and the provider's required auth headers for traces.
- SMTP settings for email.
- Africa's Talking sandbox username/API key/sender configuration for SMS.
- Slack webhook for operational notifications.
- `PESAGUARD_DATASOURCE_BASE_URL` and `PESAGUARD_DATASOURCE_API_KEY` for the separate datasource service.
- Customer-specific ledger connector URLs and credentials.

Never expose these secrets through frontend/Vite variables. Use separate staging and production credentials.

## Rollback

For an application rollback, select the last known-good GHCR image digest and deploy that exact digest to all five application services using their staging deploy hooks. Do not roll back only the API while leaving workers on a different release unless the release is explicitly backward-compatible. Re-run the /health check and a small reconciliation smoke test after rollback.

Database migrations are not automatically reversed by an application rollback. Require backward-compatible expand/contract migrations, retain a pre-migration backup, and restore a database snapshot only after confirming the impact on staging data. Do not run destructive downgrade or restore commands against production as part of this staging procedure.

The Redpanda disk is persistent and single-instance. Do not delete or replace it as part of an application rollback.

## Production is a separate change

This Blueprint intentionally does not define production resources or attach to the existing production API. Before creating a production Blueprint:

- Confirm the approved hosting jurisdiction and cross-border data-transfer basis.
- Confirm the production PostgreSQL, Redis, Kafka, backup and log residency design.
- Define the production Kafka topology and broker authentication/network policy.
- Complete staging restore tests and customer-ledger/Daraja verification.
- Plan migration of any existing production database without changing or overwriting its data.
- Decide how the existing Render API service will be cut over, including DNS, callback URLs, health checks and rollback.
- Obtain explicit approval for any billable resources and production deployment.

Do not merge this deployment change into `main` until the existing Render production service's automatic deployment behavior has been reviewed. The current production service must remain protected during staging validation.

## Existing production service protection

The existing Render service `api.pesaguard.victorkipruto.com` (service ID `srv-danb7bbtqb8s73ba9bcg`) was inspected on 2026-11-02. It currently tracks the `main` branch with automatic deploys enabled and uses the Free plan. Its HTTP health-check path is not configured. This implementation does not modify that service.

**Do not merge this pull request into `main` until the staging stack has been validated and the production auto-deploy behavior has been deliberately reviewed.** A merge to `main` will trigger the existing production service's automatic deploy. The new Render Blueprint is staging-only and must be synced from the `staging` branch.
