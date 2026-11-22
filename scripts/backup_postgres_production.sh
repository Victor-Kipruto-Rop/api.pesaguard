#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

ROOT_DIR="${PESAGUARD_ROOT:-/opt/pesaguard/api}"
RUNTIME_ENV_DIR="${PESAGUARD_RUNTIME_ENV_DIR:-/opt/pesaguard/runtime}"
BACKUP_DIR="${PESAGUARD_BACKUP_DIR:-/var/backups/pesaguard/postgres}"
RETENTION_DAYS="${PESAGUARD_BACKUP_RETENTION_DAYS:-30}"
AGE_RECIPIENT="${PESAGUARD_BACKUP_AGE_RECIPIENT:-}"
BACKUP_REMOTE="${PESAGUARD_BACKUP_REMOTE:-}"
RCLONE_CONFIG="${PESAGUARD_BACKUP_RCLONE_CONFIG:-/etc/pesaguard/rclone.conf}"
PYTHON="${PESAGUARD_PYTHON:-/opt/pesaguard/venv/bin/python}"
AGE="${PESAGUARD_AGE_BIN:-age}"
RCLONE="${PESAGUARD_RCLONE_BIN:-rclone}"
TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
BACKUP_FILE="${BACKUP_DIR}/pesaguard-${TIMESTAMP}.dump.age"

fail() {
  printf '%s\n' "$1" >&2
  exit 1
}

API_ENV="${RUNTIME_ENV_DIR}/api.env"
[[ -d "$ROOT_DIR" ]] || fail "PesaGuard API directory is missing."
[[ -f "$API_ENV" ]] || fail "PesaGuard runtime API environment file is missing."
[[ -n "$AGE_RECIPIENT" ]] || fail "PESAGUARD_BACKUP_AGE_RECIPIENT is required."
[[ "$BACKUP_REMOTE" == *:* && "$BACKUP_REMOTE" != -* ]] \
  || fail "PESAGUARD_BACKUP_REMOTE must be a configured rclone remote path."
[[ "$BACKUP_REMOTE" != *$'\n'* && "$BACKUP_REMOTE" != *$'\r'* ]] \
  || fail "PESAGUARD_BACKUP_REMOTE must be a single-line remote path."
[[ "$BACKUP_DIR" = /* ]] || fail "PESAGUARD_BACKUP_DIR must be an absolute path."
[[ ! -L "$BACKUP_DIR" ]] || fail "Backup directory must not be a symbolic link."
[[ "$RETENTION_DAYS" =~ ^[1-9][0-9]*$ ]] \
  || fail "PESAGUARD_BACKUP_RETENTION_DAYS must be a positive integer."
[[ -x "$PYTHON" ]] || fail "Configured PesaGuard Python interpreter is unavailable."
command -v "$AGE" >/dev/null 2>&1 || fail "age is required for encrypted production backups."
command -v "$RCLONE" >/dev/null 2>&1 || fail "rclone is required for off-site production backups."
command -v flock >/dev/null 2>&1 || fail "flock is required to prevent overlapping backups."
[[ -f "$RCLONE_CONFIG" && ! -L "$RCLONE_CONFIG" ]] \
  || fail "The rclone configuration file is missing or is a symbolic link."

read -r RCLONE_CONFIG_MODE RCLONE_CONFIG_OWNER < <(stat -c '%a %u' -- "$RCLONE_CONFIG")
[[ "$RCLONE_CONFIG_MODE" == "600" ]] \
  || fail "The rclone configuration file must have mode 0600."
[[ "$RCLONE_CONFIG_OWNER" == "0" || "$RCLONE_CONFIG_OWNER" == "$(id -u)" ]] \
  || fail "The rclone configuration file owner is not trusted."

mkdir -p "${BACKUP_DIR}"
chmod 700 "${BACKUP_DIR}"
exec 9>"${BACKUP_DIR}/.backup.lock"
flock -n 9 || fail "Another PesaGuard database backup is already running."

TEMP_BACKUP="$(mktemp "${BACKUP_DIR}/.pesaguard-${TIMESTAMP}.XXXXXX")"
COMPOSE_ERROR="$(mktemp "${BACKUP_DIR}/.compose-${TIMESTAMP}.XXXXXX")"
AGE_ERROR="$(mktemp "${BACKUP_DIR}/.age-${TIMESTAMP}.XXXXXX")"
RCLONE_ERROR="$(mktemp "${BACKUP_DIR}/.rclone-${TIMESTAMP}.XXXXXX")"
cleanup() {
  rm -f -- "$TEMP_BACKUP" "$COMPOSE_ERROR" "$AGE_ERROR" "$RCLONE_ERROR"
}
trap cleanup EXIT

set +e
PESAGUARD_COMPOSE_NON_PRODUCTION=1 "$PYTHON" "${ROOT_DIR}/infra/configure.py" --env-file "$API_ENV" compose -- \
  -f "${ROOT_DIR}/infra/docker/docker-compose.yml" \
  -f "${ROOT_DIR}/infra/docker/docker-compose.production.yml" \
  exec -T postgres sh -c 'exec pg_dump -Fc -U "$POSTGRES_USER" -d "$POSTGRES_DB"' \
  2>"$COMPOSE_ERROR" \
  | "$AGE" --recipient "$AGE_RECIPIENT" --output "$TEMP_BACKUP" 2>"$AGE_ERROR"
PIPELINE_STATUS=("${PIPESTATUS[@]}")
set -e

if (( PIPELINE_STATUS[0] != 0 )); then
  fail "PostgreSQL dump failed (exit ${PIPELINE_STATUS[0]}); inspect restricted service diagnostics."
fi
if (( PIPELINE_STATUS[1] != 0 )); then
  fail "Backup encryption failed (exit ${PIPELINE_STATUS[1]})."
fi
[[ -s "$TEMP_BACKUP" ]] || fail "Encrypted backup output is empty."
[[ ! -e "$BACKUP_FILE" ]] || fail "Backup artifact already exists; refusing to overwrite it."
mv -- "$TEMP_BACKUP" "$BACKUP_FILE"

run_rclone() {
  local status
  set +e
  "$RCLONE" --config "$RCLONE_CONFIG" --contimeout 10s --timeout 1m \
    --retries 3 --low-level-retries 10 --log-level ERROR --stats 0 --quiet \
    "$@" 2>"$RCLONE_ERROR"
  status=$?
  set -e
  if (( status != 0 )); then
    printf 'Encrypted backup transfer or verification failed (rclone exit %s); check the remote configuration and storage availability.\n' \
      "$status" >&2
    return "$status"
  fi
}

REMOTE_FILE="${BACKUP_REMOTE%/}/$(basename "$BACKUP_FILE")"
run_rclone --immutable copyto "$BACKUP_FILE" "$REMOTE_FILE"
run_rclone --checkers 1 check --download "$BACKUP_FILE" "$REMOTE_FILE"

find "${BACKUP_DIR}" -type f -name 'pesaguard-*.dump.age' \
  -mtime +"${RETENTION_DAYS}" -delete
printf '%s\n' "${BACKUP_FILE}"

printf '%s\n' "${BACKUP_FILE}"
