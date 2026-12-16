#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

command -v docker >/dev/null 2>&1 || { echo "Docker is required." >&2; exit 1; }
docker compose version >/dev/null 2>&1 || { echo "Docker Compose v2 is required." >&2; exit 1; }
compose_version="$(docker compose version --short | sed 's/^v//')"
if [[ "$(printf '%s\n' "2.33.1" "$compose_version" | sort -V | sed -n '1p')" != "2.33.1" ]]; then
  echo "Docker Compose 2.33.1 or newer is required for deterministic egress gateway priority (found: $compose_version)." >&2
  exit 1
fi
test -f monitoring/.env || {
  echo "Missing monitoring/.env. Copy monitoring/.env.example and set a unique Grafana username, admin password and separate secret key." >&2
  exit 1
}

chmod 600 monitoring/.env
# Run the complete static validation suite before touching the running stack.
bash scripts/monitoring/validate.sh
# Alertmanager runs as UID 65534 (nobody). Give only that container user
# read access to the generated SMTP config; do not make the API key world-readable.
docker run --rm --network none --user 0:0 -v "$ROOT/monitoring/alertmanager:/config" busybox:1.36.1 \
  sh -c 'chown 65534:65534 /config/alertmanager.yml && chmod 0400 /config/alertmanager.yml'

if ! docker network inspect pesaguard-telemetry >/dev/null 2>&1; then
  docker network create pesaguard-telemetry >/dev/null
fi
if ! docker network inspect pesaguard-status-metrics >/dev/null 2>&1; then
  docker network create pesaguard-status-metrics >/dev/null
fi

ENV_ARGS=(--env-file monitoring/.env)
if [[ -f monitoring/.env.external ]]; then
  ENV_ARGS+=(--env-file monitoring/.env.external)
fi
docker compose "${ENV_ARGS[@]}" -f monitoring/compose.yaml up -d
docker compose "${ENV_ARGS[@]}" -f monitoring/compose.yaml ps
