# PostgreSQL backup and recovery

`scripts/backup_postgres_production.sh` creates a timestamped PostgreSQL custom-format dump in
`/var/backups/pesaguard/postgres`, restricts the directory/file to the operator, and applies
retention.

Before production use:

1. Configure `PESAGUARD_ROOT`, `PESAGUARD_RUNTIME_ENV_DIR`, and backup storage.
2. Schedule the script in a root cron entry or systemd timer.
3. Copy encrypted dumps to separate durable storage.
4. Verify checksums.
5. Periodically restore into an isolated database and run migrations/schema/row-count checks.

An accepted dump is not proof of recovery until restore and application smoke tests succeed.
