# Linux VPS deployment

The supported target is a Linux VPS under `/opt/pesaguard/api`. Docker Compose starts PostgreSQL,
Redis, Redpanda, migrations, the FastAPI API, webhook gateway, reconciliation, RQ, communications,
and workflow services.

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

   Include distinct, randomly generated API, status, metrics and Redis
   credentials. `WEB_CONCURRENCY` defaults to 2; size it against VPS memory
   and total PostgreSQL connections because each worker owns its own pools.
   Provision `.local-secrets/alertmanager_webhook_secret` as a root-owned
   mode-0600 file and set the matching value in `PESAGUARD_ALERTMANAGER_WEBHOOK_SECRET`
   in `api.env`; both are required by the Alertmanager-to-API webhook path.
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
   rotations propagate to containers.
6. Install `infra/systemd/pesaguard-api.service`, then enable it. Its pre-start
   checks validate the production Compose configuration before starting the
   stack; migrations run through the one-shot Compose migration service.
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
    remains a process-only probe.

Do not publish PostgreSQL or Redis host ports. Permit public ingress only on TCP 80 and 443.
