# Linux VPS deployment

The supported target is a Linux VPS under `/opt/pesaguard/api`. Use the three-file Compose profile
`docker-compose.yml` + `docker-compose.production.yml` + `docker-compose.vps.yml`. It runs local
PostgreSQL and authenticated Redis, the FastAPI API, migrations, reconciliation, RQ, communications,
and workflow services. The FastAPI entry point already mounts the Daraja webhook gateway, so the
separate `webhook_receiver` container is disabled in this profile. The bundled Redpanda and
observability stack are also disabled.

The repository's `release.yml` workflow builds and verifies images but does not deploy.
A GitHub push is not a VPS deployment. Record the exact image revision, run the
migrations and Compose rollout on the VPS, and verify the public API origin before
releasing the frontends.

1. Install Docker Engine, Docker Compose v2.24.4 or newer, and Python 3 with `venv`.
2. Copy the repository to `/opt/pesaguard/api`.
3. Ensure the dedicated non-login `pesaguard` account exists. Create the
   private runtime directory and service-owned environment file, then populate
   it through a secure editor. Never put secret values in shell arguments or
   copy production secrets into the repository:

   ```bash
   sudo install -d -o root -g pesaguard -m 0710 /opt/pesaguard/runtime
   sudo install -o pesaguard -g pesaguard -m 0600 /dev/null /opt/pesaguard/runtime/api.env
   sudoedit /opt/pesaguard/runtime/api.env
   sudo chown pesaguard:pesaguard /opt/pesaguard/runtime/api.env
   sudo chmod 0600 /opt/pesaguard/runtime/api.env
   ```

   The production validator requires `pesaguard:pesaguard` ownership and mode
   `0600`; a root-owned source file fails preflight. The API-specific systemd
   profile uses `/opt/pesaguard/runtime/api.env`. The Operations-managed unified
   profile uses `/opt/pesaguard/shared/.env.production` instead. They are
   separate deployment profiles: use the matching validator and launcher, and
   do not run both profiles or maintain unsynchronized copies on one host. The
   runtime directory grants only the dedicated `pesaguard` group search access
   (not directory listing); keep that group limited to the service account.

   For this 1-vCPU / 2-GB VPS profile, set conservative database pools and one
   API worker in `api.env` (the Compose overlay also forces one Uvicorn worker):

   ```dotenv
   WEB_CONCURRENCY=1
   DB_POOL_SIZE=2
   DB_MAX_OVERFLOW=0
   CONNECTOR_DB_POOL_SIZE=1
   CONNECTOR_DB_MAX_OVERFLOW=0
   PESAGUARD_WORKFLOW_DB_POOL_SIZE=1
   PESAGUARD_WORKFLOW_DB_MAX_OVERFLOW=0
   ```

   Replace `KAFKA_BOOTSTRAP_SERVERS_DOCKER=redpanda:9092` with the broker's
   actual WireGuard-private address, for example `10.x.x.x:9092`. Do not use a
   public plaintext Kafka endpoint. The current Kafka client constructors do
   not configure SASL/TLS; WireGuard must encrypt the entire broker path, and
   the broker's advertised listener must return an address reachable over that
   same tunnel. The broker host, VPN peer addresses, firewall rules and data
   residency must be approved before starting the application.

   Keep `PESAGUARD_TRUSTED_PROXY_COUNT=1`, but do not guess
   `PESAGUARD_TRUSTED_PROXY_CIDRS`. Determine the actual Nginx-to-container
   socket peer after the Docker network is created, then set the exact peer
   CIDR. Keep `PESAGUARD_TRUSTED_FORWARDED_PROXY_CIDRS` empty unless an
   additional trusted proxy hop is actually observed. The application is
   expected to fail closed while these values are missing or invalid.

   Include distinct, randomly generated API, status, metrics and Redis
   credentials. The VPS overlay forces one Uvicorn worker and conservative
   database pool sizes. The Alertmanager secret file is not required by this
   lean profile because Alertmanager and the observability stack are disabled.
4. Install the host-side environment-file helper dependency:

   ```bash
   python3 -m venv /opt/pesaguard/venv
   /opt/pesaguard/venv/bin/pip install --no-cache-dir python-dotenv
   ```

5. Generate private, per-service environment files. This command validates the
   source file mode/owner and writes the files with mode `0600` into a mode
   `0700` directory:

   ```bash
   /opt/pesaguard/venv/bin/python /opt/pesaguard/api/infra/configure.py \
     --env-file /opt/pesaguard/runtime/api.env \
     prepare-runtime-env \
     --output-directory /opt/pesaguard/runtime/service-env
   ```

   The systemd unit repeats this step before every start so environment
   rotations propagate to containers. Invitation issuance and secure reminders
   use the same dedicated email-delivery keyring in the API, workflow scheduler,
   and communications worker. Follow the [secure reminder keyring and rotation
   guidance](../integrations/communications/SECURE_REMINDER_DELIVERY.md); do not
   paste secret values into diagnostics. Roll out the matching API and workers
   only after the release's database migrations have completed successfully.
6. Install `infra/systemd/pesaguard-api.service`, then enable it. The unit
   validates and starts the base, production and VPS Compose files together;
   migrations run through the one-shot Compose migration service. It does not
   build an alternate all-in-one stack or enable the full monitoring profile.
7. Configure the per-client Nginx limit in `api.env` using
   `PESAGUARD_NGINX_RATE_LIMIT_PER_MINUTE` (default `60`). Render the Nginx
   template with `infra/configure.py render-nginx`, install the result, and
   issue the Let's Encrypt certificate. Validate the limit with the approved
   partner workload in staging; do not raise it without observing errors and
   backend saturation.
8. Configure encrypted off-site backups. Install `age` and `rclone`; create a
   root-owned mode-0600 rclone configuration at `/etc/pesaguard/rclone.conf`
   for storage in the approved `BACKUP_REGION`, with a lifecycle/retention
   policy. Create `/opt/pesaguard/runtime/backup.env` as root-owned mode 0600
   with `PESAGUARD_ROOT=/opt/pesaguard/api`,
   `PESAGUARD_RUNTIME_ENV_DIR=/opt/pesaguard/runtime`,
   `PESAGUARD_PYTHON=/opt/pesaguard/venv/bin/python`,
   `PESAGUARD_BACKUP_AGE_RECIPIENT=<age public recipient>`,
   `PESAGUARD_BACKUP_REMOTE=<rclone remote path>`,
   `PESAGUARD_BACKUP_RCLONE_CONFIG=/etc/pesaguard/rclone.conf`, and a positive
   `PESAGUARD_BACKUP_RETENTION_DAYS`. Keep the corresponding age identity
   offline in the approved recovery escrow; the backup host only needs the
   public recipient.
9. Install `infra/systemd/pesaguard-backup.service` and
   `infra/systemd/pesaguard-backup.timer`, then enable the timer. The job fails
   closed unless the dump is age-encrypted, uploaded, and verified against the
   remote copy. Run an isolated restore drill with the escrowed identity before
   relying on the backup:

   ```bash
   sudo install -o root -g root -m 0644 infra/systemd/pesaguard-backup.service /etc/systemd/system/
   sudo install -o root -g root -m 0644 infra/systemd/pesaguard-backup.timer /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now pesaguard-backup.timer
   sudo systemctl start pesaguard-backup.service
   sudo systemctl status pesaguard-backup.service
   ```

   Only start the service after the private `backup.env` and rclone config are
   provisioned. The restore drill is a release gate, not implied by a successful
   encrypted upload.
10. Verify `/livez`, `/readyz`, `/health`, DNS, HTTPS, and worker health before
    opening traffic. The container health status tracks `/readyz`; `/livez`
    remains a process-only probe. Confirm that the API reports healthy database,
    Redis, Kafka and Daraja dependencies, and that the reconciliation and
    communications queues drain correctly.

This is a resource-constrained, low-volume pilot profile, not evidence that the
2-GB VPS is suitable for sustained production payment traffic. The Compose
limits are ceilings, not reserved capacity. Watch host and container memory,
CPU, PostgreSQL connections, queue lag and disk use under a representative
staging workload. Swap does not replace RAM. If the host swaps continuously,
restarts workers, or approaches OOM, stop the rollout and move worker/database
load to appropriately sized infrastructure. Do not reduce the worker set or
bypass Kafka/Redis readiness to make health checks green.

New organization certificate uploads require a private ClamAV scanner. The
optional `infra/docker/docker-compose.clamav.yml` overlay attaches it to the
API's Compose network without publishing port 3310. Include this fourth file
in every `docker compose` invocation and in the installed service unit only
after a capacity trial. ClamAV recommends at least 3 GiB RAM for the scanner
alone, with additional memory needed for the API, database, and workers. A
2-GB host is below that recommendation. Check container memory, host swapping,
scanner health, and `/readyz`; if capacity is insufficient, leave uploads
fail closed and move the scanner to a larger private VPS. Verify a clean file
and EICAR detection using `scripts/check_clamd.py` before accepting uploads.

Do not publish PostgreSQL or Redis host ports. Permit public ingress only on TCP 80 and 443.
