# PesaGuard Kafka connectivity

## Local development on Windows with Docker Desktop

The Redpanda service in `infra/docker/docker-compose.yml` exposes two Kafka listeners:

| Client location | Bootstrap address | Why |
| --- | --- | --- |
| PesaGuard containers in this Compose project | `redpanda:9092` | Docker Compose service DNS and internal listener |
| A process running directly on the Windows host or WSL | `localhost:19092` | Loopback-published host listener |

The Compose file binds the host listener to `127.0.0.1` only. Do not change this to `0.0.0.0` for convenience and do not forward port 19092 through your router. This is a development broker, not a production Kafka endpoint.

The Compose services that use Kafka explicitly receive `KAFKA_BOOTSTRAP_SERVERS_DOCKER`. The host-side `.env.example` value for `KAFKA_BOOTSTRAP_SERVERS` is `localhost:19092`. Keep the two values distinct.

All application Kafka producers, consumers, topic administration and readiness
checks use the same validated client configuration. `KAFKA_BOOTSTRAP_SERVERS`
must contain one or more comma-separated `host:port` entries; clients no longer
fall back to `localhost:9092`. `KAFKA_SECURITY_PROTOCOL` supports `PLAINTEXT`,
`SSL`, `SASL_PLAINTEXT` and `SASL_SSL`. Production rejects plaintext and defaults
to `SASL_SSL`; set `SSL` only when the production broker uses TLS without SASL.
For SASL, provide `KAFKA_SASL_MECHANISM` (`PLAIN`, `SCRAM-SHA-256` or
`SCRAM-SHA-512`), `KAFKA_SASL_USERNAME` and `KAFKA_SASL_PASSWORD`. Optional
certificate settings are `KAFKA_SSL_CA_LOCATION`,
`KAFKA_SSL_CERTIFICATE_LOCATION`, `KAFKA_SSL_KEY_LOCATION` and
`KAFKA_SSL_KEY_PASSWORD`. Never put production addresses or credentials in
`.env.example`, source control or support output.

### Apply locally

From the repository root in PowerShell:

```powershell
docker compose -f infra/docker/docker-compose.yml config
docker compose -f infra/docker/docker-compose.yml up -d redpanda
docker compose -f infra/docker/docker-compose.yml ps redpanda
docker compose -f infra/docker/docker-compose.yml logs --tail 100 redpanda
```

Do not run `docker compose down -v`: the named `redpanda_data` volume contains broker data. Updating the listener command and recreating only the Redpanda container without deleting volumes preserves that data.

After the broker reports healthy, start the dependent services:

```powershell
docker compose -f infra/docker/docker-compose.yml up -d
```

Check the broker from inside its container:

```powershell
docker compose -f infra/docker/docker-compose.yml exec redpanda rpk cluster health
docker compose -f infra/docker/docker-compose.yml exec redpanda rpk cluster info
```

If the project uses a non-default Compose env file, pass it consistently with `--env-file`.

## Render and production

A Render service cannot resolve the Docker-only name `redpanda` on your Windows computer. It also cannot reach your computer's `localhost:19092`. Your laptop may be offline, behind NAT, or changing networks, so it is not a production broker host.

Do not set Render's `KAFKA_BOOTSTRAP_SERVERS` to either local address. Do not expose the development listener publicly. Production must use a separately deployed, reachable Kafka/Redpanda cluster or a managed Kafka provider, with TLS and the provider's required SASL/authentication settings. Configure the production bootstrap address and credentials only in the Render environment settings; never commit them to this repository.

Until a production broker is provisioned, the current production Kafka
connectivity failure is expected. Do not mask it by marking Kafka optional if
reconciliation streaming depends on it. `/health` probes broker metadata using
an administrative, read-only client and confirms the configured transaction
topic exists; it does not publish or create topics. Keep `/livez` as the process
liveness check and use `/readyz` (or `/health/ready`) for readiness.

## Safety notes

- This change does not alter PostgreSQL, Redis, application data, or Render environment variables.
- Keep the existing named `redpanda_data` volume.
- Never use `docker compose down -v` for routine restarts or listener changes.
- Local Docker development and production streaming infrastructure are separate environments.
