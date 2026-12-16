#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
test -f monitoring/.env || { echo "Missing monitoring/.env." >&2; exit 1; }
docker compose --env-file monitoring/.env -f monitoring/compose.yaml down
