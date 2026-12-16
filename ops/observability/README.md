# PesaGuard centralized observability

This directory owns the independently deployable VPS monitoring configuration in the API repository. Run the commands below from `ops/observability`. The stack runs in its own Docker Compose project and keeps checking PesaGuard even when the API process is down. The stack does not connect directly to the ledger or transaction database, but it will store any sensitive information that an application emits into logs or traces; source-side redaction is mandatory.

## Components

| Component | Responsibility |
|---|---|
| Prometheus | Infrastructure metrics, synthetic checks, alert rules, 15-day retention (5 GB cap) |
| Grafana | Central dashboards and exploration |
| Loki | Container and application logs, 7-day retention |
| Tempo | Distributed traces, 7-day retention |
| Grafana Alloy | Docker log collection and OTLP gateway |
| Node Exporter | VPS CPU, memory, filesystem and network metrics |
| PostgreSQL Exporter (opt-in) | PostgreSQL health and database metrics |
| Redis Exporter (opt-in) | Redis health and cache metrics |
| cAdvisor | Container resource metrics |
| Blackbox Exporter | VPS-originated HTTPS availability, latency and TLS expiry probes |
| Alertmanager | Alert grouping and optional Resend SMTP or Better Stack delivery |

The Compose stack is separate from Terraform's AWS-managed observability modules. Running it does not create AWS resources or alter AWS Terraform state. It is intended for the Linux VPS deployment path. Existing AWS modules remain available for a future AWS environment and are not connected to this stack by default.

## Production integration gate

The API's lean `infra/docker/docker-compose.vps.yml` overlay profiles out its bundled development Prometheus, Grafana, Alertmanager, Jaeger and OTEL Collector. It also sets `OTEL_EXPORTER_OTLP_ENDPOINT` to an empty value on the API and workers and does not attach them to `pesaguard-telemetry`. Deploying this monitoring stack alone therefore does **not** produce API application traces or OTLP metrics. Host and public endpoint probes can still run, but application panels remain unverified.

Before claiming application telemetry in production, measure the VPS capacity with both stacks. The opt-in `infra/docker/docker-compose.vps-observability.yml` overlay attaches the API and worker containers to `pesaguard-telemetry` and sets their OTLP endpoint to `http://alloy:4317`. Apply it after `docker-compose.vps.yml` only when that network exists and the host has capacity; update the API systemd Compose command consistently for config, up and down. Verify a real request and worker job arrive in Prometheus, Loki and Tempo. Keep the lean profile's disabled OTLP setting until this workload and capacity check passes.

## Deployment

Run from `ops/observability` on the VPS. The stack requires Docker Compose v2.33.1 or newer for deterministic default-gateway selection on the isolated egress network:

```bash
cp monitoring/.env.example monitoring/.env
python3 -c 'import secrets; print(secrets.token_urlsafe(48)); print(secrets.token_urlsafe(48))'
# Use the first value for GRAFANA_ADMIN_PASSWORD and the second for
# GRAFANA_SECRET_KEY. They must be different.
# Set GRAFANA_ADMIN_USER to a unique, non-default username.
# Keep GRAFANA_SECRET_KEY backed up and stable; rotating it can make
# previously encrypted Grafana data-source credentials unreadable.
# Set the three Resend values together to enable email alerts.
chmod 600 monitoring/.env
python3 scripts/monitoring/validate-env.py
bash scripts/monitoring/validate.sh
bash scripts/monitoring/up.sh
```

When migrating an existing VPS checkout from the infrastructure repository, copy its private `monitoring/.env` and `monitoring/.env.external` into this directory's `monitoring/` with mode 0600. Keep `GRAFANA_SECRET_KEY` unchanged. The Compose project name remains `pesaguard-observability`, so the existing named data volumes remain attached when this directory runs `make up`. Verify the volume names and create a backup before switching source directories. Do not run `down -v`. After the new stack is healthy, remove the old checkout's private credentials through the approved secret-rotation process.

Grafana is bound to `127.0.0.1:3000` on the host and also joins the operations stack's private `pesaguard_edge` network. In the integrated VPS deployment, the operations Nginx container proxies `monitoring.pesaguard.co.ke` directly to Grafana over that private network; the supplied host-Nginx example remains available for standalone deployments. Do not publish Prometheus (9090), Alertmanager (9093), Loki (3100), Tempo (3200), cAdvisor (8080), Node Exporter (9100), Blackbox Exporter (9115), or Alloy's UI (12345) to the public internet.

The stack separates three network zones. The `observability` backplane is an internal-only Docker network for Prometheus, Grafana, Loki, Tempo, Alloy, exporters and cAdvisor. The `public-egress` network is attached only to Blackbox Exporter (which must probe public HTTPS endpoints) and Alertmanager (which must send SMTP alerts). The startup script creates the external `pesaguard-telemetry` network; only Alloy, optional database exporters and trusted application containers join it. Applications send telemetry to Alloy and cannot directly reach Prometheus, Grafana, Loki or Tempo through this network. If enabling database exporters, provide a private network path to the relevant database service and restrict membership to the monitoring components that need it. Do not attach unrelated workloads.

## Application integration

Instrument each application with OpenTelemetry SDKs and export OTLP to Alloy. The six HTTPS probes across five sites originate from this VPS; they are not independent external uptime monitoring. Configure a separate external uptime provider and point it at those public sites so a complete VPS/network outage can still be detected:

- OTLP gRPC: `http://alloy:4317`
- OTLP HTTP: `http://alloy:4318`

Set service identity through resource attributes, for example:

```text
OTEL_SERVICE_NAME=pesaguard-api
OTEL_RESOURCE_ATTRIBUTES=deployment.environment.name=production,service.namespace=pesaguard
OTEL_EXPORTER_OTLP_ENDPOINT=http://alloy:4317
OTEL_EXPORTER_OTLP_PROTOCOL=grpc
OTEL_EXPORTER_OTLP_METRICS_TEMPORALITY_PREFERENCE=cumulative
```

For a containerized app in a separate Compose project, attach its service to the pre-existing external telemetry-ingest network:

```yaml
networks:
  pesaguard-telemetry:
    external: true
    name: pesaguard-telemetry

services:
  api:
    networks:
      - default
      - pesaguard-telemetry
```

Use the official language SDKs/instrumentation for FastAPI, Flask and Java. Emit JSON application logs with a bounded `service` value, a bounded `level` value, and optional `trace_id`/`span_id` fields so Alloy can index service/level and retain trace IDs as structured metadata. Example:

```json
{"timestamp":"2026-11-21T12:00:00Z","level":"info","service":"pesaguard-api","message":"Request completed","trace_id":"0123456789abcdef0123456789abcdef","span_id":"0123456789abcdef"}
```

Browser error reporting must go through an authenticated backend relay or a separately secured ingest gateway; never expose Alloy's OTLP listener publicly. Propagate W3C Trace Context across HTTP and asynchronous message boundaries. Expose a Prometheus `/metrics` endpoint for application-specific metrics and add its verified internal service target to `monitoring/prometheus/targets/applications.yml` using Prometheus file-SD format. Example (replace the service name and port with verified values):

```yaml
- targets: ["api:8000"]
  labels:
    service: api
    environment: production
```

The `applications.yml` file is operator-managed and preserved by the deployment script. Do not guess service names or ports.

Optional PostgreSQL and Redis exporters are included behind the `data-services` Compose profile. Set `POSTGRES_EXPORTER_DATA_SOURCE_URI`, `POSTGRES_EXPORTER_USER`, `POSTGRES_EXPORTER_PASSWORD`, `REDIS_EXPORTER_REDIS_ADDR` and (when needed) `REDIS_EXPORTER_PASSWORD` in `monitoring/.env`, then set `COMPOSE_PROFILES=data-services` before running the stack. The startup script generates separate Prometheus file-discovery targets only when this profile is enabled, so disabled exporters do not appear as failed targets. Use the actual in-network database service names and TLS settings; do not assume the example Redis hostname matches your deployment. Use a URI such as `db-host:5432/database?sslmode=require` for `POSTGRES_EXPORTER_DATA_SOURCE_URI`; keep credentials in the separate variables. Prefer a dedicated read-only PostgreSQL monitoring role with only the permissions required by the exporter. Only connect exporters to a database over a private, explicitly permitted network path.

The Grafana dashboard includes HTTP request rate, p95/p99 latency and 5xx panels based on the standard OpenTelemetry `http.server.request.duration` histogram (Prometheus name `http_server_request_duration_seconds`). These panels remain empty until each application is instrumented and exports cumulative HTTP server metrics. The application alert rules use initial thresholds of 2% 5xx responses for five minutes and p95 latency above one second for ten minutes; tune them per service after establishing baselines. Recommended additional service-level signals include queue depth/age, worker heartbeat, callback processing outcomes, reconciliation backlog and dependency health. Example bounded business metrics include `pesaguard_mpesa_callbacks_total{result}`, `pesaguard_reconciliation_items_total{result}` and `pesaguard_queue_oldest_message_age_seconds`; these are design recommendations, not metrics already implemented by this infrastructure repository. Use bounded labels such as service, route template, method, status class and environment. Never use tenant IDs, phone numbers, account numbers, transaction IDs, request IDs, trace IDs, raw URLs or customer data as metric labels.

## Security and privacy

- Grafana authentication is mandatory; anonymous access, self-registration and organization creation are disabled. The deployment validator rejects default/template usernames, short/placeholder secrets, reused Grafana secrets and group/world-readable environment files. The admin password environment variable bootstraps the initial administrator only; changing it later does not automatically rotate an existing Grafana user's password. Rotate existing credentials through Grafana's supported admin process.
- Grafana's host port is loopback-only. Nginx provides HTTPS at the monitoring hostname. Restrict the hostname with a VPN or trusted-source IP allowlist where practical; otherwise enforce strong unique credentials and keep Grafana patched.
- All other telemetry services are reachable only on the private Docker network.
- Alloy tails Docker's JSON log files through a read-only filesystem mount and does not mount the Docker daemon socket. The built-in Docker parser extracts the message, stream and original timestamp. This collection path expects Docker's `json-file` logging driver and the default Docker data-root at `/var/lib/docker`; adjust the bind mount and Alloy glob if the VPS uses a custom data-root. Existing log history is not backfilled on first start because tailing begins at the end of each file. Applications using another logging driver should export logs through OTLP.
- Do not log access tokens, API keys, M-Pesa credentials, customer identifiers, full callback payloads, PINs or financial secrets.
- Keep trace attributes and log fields free of sensitive financial data. Redact before export.
- cAdvisor requires elevated host visibility and the Docker API socket. Its socket mount is read-only at the filesystem level, but Docker socket access is still highly privileged; treat cAdvisor as trusted host-level software, keep it on the private monitoring network, pin its image version, and never expose its endpoint publicly.
- Keep `monitoring/.env` at mode 0600. The deployment script changes the generated Alertmanager file to owner UID 65534 with mode 0400 so the non-root Alertmanager process can read the SMTP key without making it world-readable.
- Configure VPS firewall rules to allow only SSH and the intended public web ports. Do not open telemetry ports.
- The public status site must consume a deliberately curated availability/incident feed. Never expose Grafana, raw logs, traces, alert annotations or infrastructure internals on the public status page.

## Alerts and email

The supplied alert rules cover failed probe collection, failed/slow HTTPS probes, certificate expiry, exporter availability, application HTTP 5xx rate and p95 latency, host CPU/memory/disk/inodes, container memory, CPU throttling and OOM events. Application SLO alerts only evaluate after the corresponding HTTP metrics are being exported. Thresholds are starting defaults; tune them against measured production baselines.

To enable email, set `RESEND_SMTP_PASSWORD`, `ALERT_EMAIL_FROM` (a sender verified in Resend), and `ALERT_EMAIL_TO` in `monitoring/.env.external` or `monitoring/.env`. The password is a Resend API key with sending permission (the username is the literal `resend`); Resend documents this key as the SMTP password. Port 587 uses STARTTLS, enforced by `smtp_require_tls: true`. Use a dedicated sending-only API key, not a broad account key. Store the native Prometheus Alertmanager integration URL as `BETTERSTACK_ALERTMANAGER_WEBHOOK_URL` in `monitoring/.env.external` to send internal alerts to the external on-call channel. Either receiver can be configured alone, or both can be enabled. The renderer writes a private generated config and never commits credentials. With neither configured, Alertmanager starts with notifications disabled; Prometheus still evaluates alerts but no outbound notification is sent.

## Retention, capacity and operations

- Prometheus: 15 days and 5 GB maximum TSDB size.
- Loki: 7 days.
- Tempo: 7 days. Tempo's local filesystem backend is supported only in monolithic mode and is documented by Grafana for development/testing, not as a durable production object store. This VPS configuration is a deliberate single-node tradeoff; protect the volume with tested backups and accept that VPS loss can still lose recent telemetry. For production-grade trace durability, move Tempo to S3-compatible object storage and back it up independently.
- Alloy tail-samples traces: it retains error traces and traces slower than one second, plus a 10% baseline sample. The in-memory decision buffer is bounded to 500 traces and individual traces to 256 KiB. The OTLP memory limiter uses a 160 MiB hard limit with a 32 MiB spike allowance. This policy assumes a single Alloy instance receives every span for a trace; if Alloy is scaled out, route spans consistently by trace ID. Application OTLP metrics remain unsampled and are the source of accurate request/latency counts.
- The default stack has approximately 2 GiB of aggregate container memory limits, plus up to 160 MiB when both database exporters are enabled. Keep sufficient VPS memory for PesaGuard application workloads and the operating system.
- Persistent Docker named volumes hold telemetry data across container recreation.
- Compose resource limits constrain monitoring memory/CPU consumption. Reassess them after observing actual ingestion volume. All monitoring containers use Docker's `json-file` log rotation capped at 10 MB per file and three files per container. Apply log rotation to every application container too; example: `logging: {driver: json-file, options: {max-size: 10m, max-file: 5}}`. Without rotation, Docker JSON logs can exhaust the VPS disk even when Loki retention is configured.
- Back up monitoring volumes using the VPS backup procedure. A dashboard is not a backup.
- Use `bash scripts/monitoring/up.sh` to start/update and `bash scripts/monitoring/down.sh` to stop. The down script preserves named volumes. Never use `docker compose down -v` unless intentionally deleting all monitoring history.
- Monitor the monitoring stack from an external uptime provider so a complete VPS outage is detectable. Prometheus and Blackbox Exporter on the same VPS cannot alert when that VPS, its power, or its network path is completely unavailable.

## External outage and missed-work alerts

Configure an independent monitoring provider outside the VPS. In Better Stack, use separate HTTPS status-code monitors for `https://api.pesaguard.co.ke/readyz`, `https://www.pesaguard.co.ke/`, and `https://status.pesaguard.co.ke/`. Add the application and documentation homepages as separate checks. The API `/livez` probe remains useful for process health, but `/readyz` is the external dependency-readiness check. The Status `/public/status` endpoint may intentionally return HTTP 503 when evidence is incomplete, so a simple HTTP-200 monitor is unsuitable there.

Create three independent missed-heartbeat checks:

| Check | Expected period | Grace | Ping source |
| --- | --- | --- | --- |
| Monitoring alert pipeline | 60 seconds | 120 seconds | `external-heartbeat` Compose service after Prometheus, Alertmanager and Blackbox Exporter pass their checks |
| Status monitor cycle | 60 seconds | 120 seconds | Status worker after a successful check and database heartbeat |
| Status database backup | 24 hours | 2 hours after the scheduled backup | `deploy/scripts/backup.sh` after a readable dump |

Copy `monitoring/.env.external.example` to `monitoring/.env.external`, run `chmod 600 monitoring/.env.external`, and put a Better Stack API token in `BETTERSTACK_API_TOKEN`. Run `python3 scripts/monitoring/provision_betterstack.py` to create five public checks, three heartbeats and the native Prometheus integration when the account plan allows it. The script saves the generated URLs in that private file without printing them. Configure on-call contacts in Better Stack; API provisioning alone does not prove notification delivery. The provisioner enables Better Stack email alerts; phone and push channels must be configured there if supported by the account plan. On the current account, the native Prometheus integration returned HTTP 403 with an upgrade restriction, so Alertmanager uses Resend SMTP for internal alerts. Add `external-heartbeat` to `COMPOSE_PROFILES` only after provisioning and configuring Resend SMTP or a Better Stack webhook. The profile withholds its ping when the core monitoring pipeline is down or Alertmanager records notification failures. A healthy dead-man ping proves only that the specified checks worked, not that every application signal is healthy. Run `python3 scripts/monitoring/export_status_heartbeats.py /opt/pesaguard/monitoring-alerts.env` on the VPS to install only the two Status heartbeat URLs in a mode-0600 file; do not copy the Better Stack API token or Resend key into the Status deployment.

After deploying Status, add `status-metrics` to `COMPOSE_PROFILES`. The Status release script and monitoring startup script create the private `pesaguard-status-metrics` network. A narrow proxy on that network fetches `backend:8000/metrics`; Prometheus scrapes the proxy from the internal observability network. Status containers cannot reach Prometheus through the metrics network. Alerts cover a stale Status worker, missing worker progress metrics, a stalled successful check, failed notification delivery, and old pending notifications. Keep the network private and do not proxy `/metrics` to the internet.

Configure the external provider's alert recipients and escalation rule, then perform a delivery drill: stop the `external-heartbeat` container, wait past its grace period, confirm a person receives the alert, restart it and confirm recovery. Separately stop the Status worker, break its database access in an isolated environment, and simulate one failed backup. Record the observed alert and recovery times. A configured contact method is not a verified alert path until those messages are received.

## Verification

```bash
bash scripts/monitoring/validate.sh
docker compose --env-file monitoring/.env -f monitoring/compose.yaml ps
docker compose --env-file monitoring/.env -f monitoring/compose.yaml logs --tail=100
curl -fsS http://127.0.0.1:3000/api/health
```

After DNS and Nginx are configured, verify the HTTPS monitoring hostname, Grafana login, Prometheus targets, six blackbox probes, Loki log ingestion, Tempo trace ingestion and a test alert/email. A green dashboard alone does not prove that application instrumentation is emitting telemetry.
