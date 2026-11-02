# PesaGuard Setup

## Environment setup

1. Create a Python virtual environment:
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt pytest pyyaml sqlalchemy psycopg2-binary requests
   ```
2. Copy the sample environment file if present and fill in the required values:
   ```bash
   cp .env.example .env 2>/dev/null || true
   ```
3. Provide the minimum runtime settings:
   - `DATABASE_URL` for Postgres
   - `KAFKA_BOOTSTRAP_SERVERS`
   - `TENANT_ID`
   - `CONNECTOR_TYPE` (`postgres`, `rest`, or `google_sheets`)
   - `SLACK_WEBHOOK_URL` (optional; use an HTTPS incoming webhook under
     `hooks.slack.com/services/`)

## Running locally

```bash
docker-compose up -d postgres kafka
alembic upgrade head
python app.py
python reconciliation_job.py
```

Production and shared development databases must be migrated with Alembic before
starting the services. Runtime schema creation is disabled for PostgreSQL.

### Using Supabase Postgres for local development

The backend uses SQLAlchemy and the existing Alembic migrations. To use Supabase as
the development database, configure the local `DATABASE_URL`; do not add a second
Supabase REST data path or the sample standalone `/` todo route.

1. Use a separate Supabase project for development and synthetic data only.
2. In the Supabase Dashboard, open **Connect** and copy the PostgreSQL connection
   string. Use a direct connection when the development network supports IPv6. If it
   is IPv4-only, use the **Session pooler** connection. Avoid the publishable/anon
   key and the Supabase REST client: they are for the Data API, not SQLAlchemy's
   PostgreSQL connection.
3. Add the connection settings to the ignored repository-root `.env` file:

   ```dotenv
   PESAGUARD_ENVIRONMENT=development
   DATABASE_URL=postgresql+psycopg2://<database-user>:<percent-encoded-password>@<dashboard-host>:<port>/<database>?sslmode=verify-full&sslrootcert=<path-to-supabase-root-certificate>
   PESAGUARD_APPLICATION_DB_ROLE=pesaguard_app
   PESAGUARD_TENANT_REGISTRY_DB_ROLE=<existing-registry-role>
   PESAGUARD_API_KEY_LOOKUP_DB_ROLE=<existing-api-key-lookup-role>
   ```

   Replace the placeholders with the values from **Connect**. If you use a
   connection URI with the `postgresql://` scheme, SQLAlchemy can use it with the
   installed `psycopg2-binary` driver; the `postgresql+psycopg2://` form above makes
   that driver explicit. Percent-encode reserved characters in the password.
   Download the database root certificate from Supabase **Database settings** and
   point `sslrootcert` to that file. Supabase documents that `sslmode=require`
   encrypts traffic but does not verify the server certificate; `verify-full` with
   the root certificate enables both encryption and server verification. Percent-
   encode reserved characters in the certificate path when placing it in the URL.
   Keep this `.env` file local and never copy its database credentials into
   `.env.example`, frontend configuration, or deployment secrets.
4. Run the app and migrations using the same development environment. Migrations
   that apply tenant RLS expect the configured application, tenant-registry, and
   API-key-lookup roles to exist with the least-privilege attributes and grants
   required by those migrations. In particular, `PESAGUARD_APPLICATION_DB_ROLE`
   must name a non-superuser, non-`BYPASSRLS` runtime role. Follow the repository's
   migration setup for these roles; do not run the app as the Supabase administrative
   database user.

This setup is for a locally launched development process only. The existing Docker
Compose configuration continues to use `DATABASE_URL_DOCKER` and its local
PostgreSQL service. Staging and production keep their independently managed
`DATABASE_URL` values and must not use the development Supabase project.

The `supabase` Python package is not needed for this connection path: the repository
already uses SQLAlchemy, Alembic, and `psycopg2-binary`. Supabase's official
connection guidance recommends PostgreSQL connection strings for backend database
connections and distinguishes these from the Data API/client-library path:
[Connect to your database](https://supabase.com/docs/guides/database/connecting-to-postgres)
and [SSL connections](https://supabase.com/docs/guides/database/connecting-to-postgres#connecting-with-ssl).

## Running tests

```bash
pytest -q
```

## Onboarding a pilot tenant

- Create a tenant-specific connector mapping and set the environment variables.
- Confirm that the connector exposes records with `internal_ref`, `amount`, `phone_number`, `timestamp`, and `status`.
- Run the reconciliation flow in shadow mode for at least one business day.
- Review the generated discrepancies and tune thresholds before enabling live alerts.

## Operational notes

- The reconciliation engine treats duplicate callbacks and missing-payment cases as critical and records them in the discrepancy stream.
- The connector layer is designed to be tenant-scoped so new customers can be onboarded by changing configuration rather than rewriting business logic.
- If a Daraja callback shape changes, validate it against the sandbox and update the payload validator before production use.

## Alerting, monitoring, and dashboards

- Alerts are routed through the alerting service with severity-aware channels and deduplication support.
- Each service exposes a Prometheus-compatible /metrics endpoint, and the dashboard API returns a text/plain payload for Prometheus scraping.
- A Grafana dashboard definition is available at [monitoring/grafana-dashboard.json](../monitoring/grafana-dashboard.json).
- For local verification, run the backend services and scrape http://127.0.0.1:5000/metrics and http://127.0.0.1:5001/metrics.
- A simple operator runbook should cover Kafka lag, connector auth failures, and unexpected Daraja callback spikes.
