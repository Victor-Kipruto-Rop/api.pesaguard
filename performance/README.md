# PesaGuard performance testing

This suite builds on the API repository's existing bounded HTTP runner,
PostgreSQL probe, Prometheus metrics, and Grafana operations dashboard. It adds
guarded k6 scenarios and synthetic reconciliation/Redis benchmarks. A passing
synthetic benchmark does not establish production capacity.

## Safety envelope

- k6 targets default to `http://127.0.0.1:5001`. All production
  `*.pesaguard.co.ke` targets are blocked.
- Remote k6 targets require HTTPS, `PESAGUARD_PERF_ENV=staging`, and
  `PESAGUARD_STAGING_APPROVED=true`. Use a staging URL protected by an explicit
  approval gate; never point tests at production.
- Rate and concurrency are capped by `PESAGUARD_PERF_MAX_RPS` (maximum 5,000)
  and `PESAGUARD_PERF_MAX_VUS` (maximum 100). A test's requested load cannot
  exceed the configured cap. Start at 10 RPS and increase only after reviewing
  the preceding report and service telemetry.
- k6 stops when the HTTP failure, p95, or p99 thresholds are exceeded.
- Transaction and callback scripts require synthetic fixtures. They are
  intended for a local disposable database and never initiate payments.
- The PostgreSQL benchmark requires an explicit confirmation, loopback host,
  database name containing `test` or `perf`, and always drops its temporary
  unlogged table. Redis benchmarks are loopback-only, use random expiring keys,
  and delete their keys after the run.
- Do not use production credentials, customer records, financial transactions,
  or third-party payment endpoints in performance tests.

## k6 HTTP scenarios

Run k6 locally with Docker (the workspace is mounted because `handleSummary`
writes JSON and HTML reports):

```bash
mkdir -p performance/reports
docker run --rm --network host --user "$(id -u):$(id -g)" -v "$PWD:/src" -w /src \
  -e BASE_URL=http://127.0.0.1:5001 \
  -e PESAGUARD_PERF_RPS=10 \
  -e PESAGUARD_PERF_MAX_RPS=10 \
  -e PESAGUARD_PERF_MAX_VUS=10 \
  grafana/k6:0.54.0 run performance/k6/health.js
```

Scripts:

| Scenario | Script | Default target |
| --- | --- | --- |
| Liveness | `k6/health.js` | `GET /livez` |
| Configured API reads | `k6/api-smoke.js` | `GET /livez`; set `PESAGUARD_PERF_PATHS` to actual read routes |
| Transaction ingestion | `k6/transactions.js` | `POST /api/v1/ingest/safaricom` with a synthetic JSON fixture |
| Tenant transaction reads | `k6/reconciliation.js` | `GET /api/v1/customers/load-test/transactions` |
| Multi-tenant reads | `k6/multi-tenant.js` | One actual tenant-scoped read route per dedicated synthetic tenant |
| Simulated Daraja callback retries | `k6/mpesa-callbacks.js` | local `/webhook/mpesa/...` only |
| Progressive load | `k6/stress.js` | `GET /livez` |
| Baseline / spike / recovery | `k6/spike.js` | `GET /livez` |
| Endurance (soak) | `k6/endurance.js` | `GET /livez` |

`api-smoke.js`, transaction ingestion, and tenant reads can use
`PESAGUARD_PERF_HEADERS_JSON` for non-production test authorization. The
transaction and callback fixtures must be synthetic and must identify only a
dedicated test tenant. Callback tokens are accepted only from a local
test-only configuration; do not put production tokens into command arguments
or reports.

Progressive load accepts comma-separated stages. The planned steps are 10, 25,
50, 100, 250, and 500 RPS, followed by 750, 1,000, 2,000, and 5,000 RPS only
when the previous steps show healthy telemetry. It is intentionally not
started at the 250–5,000 RPS levels automatically:

```bash
PESAGUARD_PERF_MAX_RPS=100 \
PESAGUARD_PERF_STAGES=10,25,50,100 \
PESAGUARD_PERF_STAGE_DURATION=30s \
docker run --rm --network host --user "$(id -u):$(id -g)" -v "$PWD:/src" -w /src \
  -e BASE_URL=http://127.0.0.1:5001 \
  -e PESAGUARD_PERF_ENV=local \
  -e PESAGUARD_PERF_MAX_RPS=100 \
  -e PESAGUARD_PERF_STAGES=10,25,50,100 \
  -e PESAGUARD_PERF_STAGE_DURATION=30s \
  grafana/k6:0.54.0 run performance/k6/stress.js
```

To include the requested 250/500/750/1,000/2,000/5,000 RPS targets, first
verify that the isolated test environment can handle each preceding stage,
then raise the explicit maximum and VU cap to an appropriate value. The
current harness has a hard VU ceiling of 100; it may report dropped iterations
at a high arrival rate rather than silently increasing load generators.
Never jump directly to the top stage.

Spike settings use `PESAGUARD_PERF_BASELINE_RPS`,
`PESAGUARD_PERF_SPIKE_RPS`, and `PESAGUARD_PERF_STAGE_DURATION`. Endurance uses
`PESAGUARD_PERF_RPS` and `PESAGUARD_PERF_DURATION` (whole minutes or hours).
Choose 30m, 1h, or 6h only for a dedicated environment with an operator
watching service health and a configured staging approval gate.

All k6 scenarios apply the initial API targets of under 1% failed requests,
p95 under 500 ms, and p99 under 1,000 ms. Reports are written to
`performance/reports/k6-summary.json` and `.html` by default. Threshold failure
fails the k6 command.

## Specialized benchmarks

### Reconciliation logic

This uses the actual reconciliation decision function with bounded synthetic
events and 1–100 synthetic tenants. It measures decision throughput, latency,
process CPU time, and process peak RSS; it does not persist or enqueue records.

```bash
python performance/benchmarks/reconciliation.py \
  --count 1000 --tenants 10 \
  --json-path performance/reports/reconciliation.json
```

It also writes a sibling HTML report. Historical regression comparison is
available when a prior measured JSON report is supplied:

```bash
python performance/benchmarks/reconciliation.py \
  --count 1000 --tenants 10 \
  --baseline-json performance/reports/baseline.json \
  --max-regression-percent 10
```

No baseline is checked into the repository because that would imply an
unmeasured reference capacity.

### Fraud scoring

The fraud benchmark runs the actual in-process risk scoring engine with
synthetic transactions and a bounded per-tenant history. It measures scoring
throughput, decision latency, process CPU time, and process peak RSS without
persisting assessments:

```bash
python performance/benchmarks/fraud.py \
  --count 1000 --tenants 10 \
  --json-path performance/reports/fraud.json
```

### Authenticated API

`pesaguard_backend_pipeline.operations.run_auth_load_test` exercises the
password-login and device-list flows using dedicated test users from
`PESAGUARD_AUTH_LOAD_USERS_JSON`. It requires `--confirm-test-tenant`, limits
the run to 10,000 login attempts and 100 concurrent workers, rejects
production domains, and requires explicit HTTPS staging approval for remote
targets. Its report contains only the target origin, test-user count, and
aggregates; it never includes passwords or returned bearer tokens.

### PostgreSQL

The existing database benchmark creates synthetic rows and an index in a
temporary, unlogged table, runs concurrent tenant-filtered reads, verifies the
row and tenant counts, and drops the table. Use only a disposable loopback test
database:

```bash
PESAGUARD_PERF_DATABASE_URL='postgresql://...@127.0.0.1:5432/pesaguard_test' \
python -m pesaguard_backend_pipeline.operations.run_postgres_load_test \
  --count 10000 --concurrency 8 --confirm-isolated-test-db
```

Connection details are never included in the report. The runner refuses
non-loopback hosts, non-test database names, unconfirmed execution, and loads
above 100,000 rows or 32 concurrent readers.

### Redis

Use a disposable loopback Redis instance. The probe creates unique expiring
keys, verifies every GET after SET, measures latency and throughput, and
removes the keys:

```bash
PESAGUARD_PERF_REDIS_URL='redis://127.0.0.1:6379/15' \
python performance/benchmarks/redis.py \
  --count 500 --concurrency 4 --confirm-isolated-redis
```

It is a bounded client-side probe, not a Redis capacity estimate. Redis
server memory and the hit ratio during the probe are sampled from `INFO`;
background activity on the instance can affect those aggregate measurements.

### Service resource sampling

The local Compose stack provides Prometheus scrape targets for the API, OTEL
collector, PostgreSQL exporter, and Redis exporter, and provisions the
Grafana performance dashboard. Run this sampler beside a local load test to
record available API, host, database, Redis, and queue gauges:

```bash
python performance/benchmarks/sample_prometheus.py \
  --prometheus-url http://127.0.0.1:9090 \
  --duration-seconds 60 --interval-seconds 5
```

It does not generate traffic. Unavailable exporter metrics are listed rather
than represented as zero. Use it only with the local monitoring stack; it
intentionally refuses remote Prometheus endpoints.

## Reports and monitoring

JSON and HTML reports distinguish measured values from unavailable telemetry.
k6 reports HTTP rate/latency/error metrics and VUs; the reconciliation report
includes process CPU time and high-water RSS. Host CPU/RAM, database server
connections/query latency, Redis server memory/hit ratio, worker backlog, and
queue throughput require the matching live Prometheus exporters/instrumented
metrics and are reported as unavailable when not collected.

The existing application Prometheus metrics expose request latency/rate,
CPU/RAM, database pool, outbox, and Kafka/reconciliation metrics. The local
Compose stack adds PostgreSQL and Redis exporters, and Grafana provisions a
performance dashboard. Service telemetry must be sampled during a load run
before a capacity report can claim it.

The `PesaGuard CI` workflow runs a small synthetic reconciliation smoke,
compares it with the base commit when that commit has an earlier benchmark,
fails if throughput regresses by more than 30%, and uploads the JSON/HTML
report. The base comparison is skipped when there is no compatible baseline.
This is not a production-capacity test. Intensive k6 runs are manual-only
through `.github/workflows/performance.yml`, targeting a protected staging
environment.

## Current evidence

Only the scenarios actually run are verified. No maximum sustainable RPS,
transaction persistence rate, reconciliation queue throughput, worker
throughput, maximum concurrency, or production capacity is inferred from
these tools. Document test environment, release, tenant count, test duration,
and monitoring source with each report.
