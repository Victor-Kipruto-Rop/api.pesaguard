#!/usr/bin/env bash
set -euo pipefail

API_ROOT="${PESAGUARD_API_URL:-https://api.pesaguard.co.ke}"
API_ROOT="${API_ROOT%/}"
TOKEN="${PESAGUARD_STATUS_MONITOR_TOKEN:-}"

if [ -z "$TOKEN" ] || [ "${#TOKEN}" -lt 32 ]; then
  echo "PESAGUARD_STATUS_MONITOR_TOKEN must be configured with at least 32 characters." >&2
  exit 2
fi

curl --fail --silent --show-error \
  --connect-timeout 5 \
  --max-time 30 \
  --retry 2 \
  --retry-delay 3 \
  --retry-connrefused \
  --request POST \
  --header "Authorization: Bearer $TOKEN" \
  "$API_ROOT/public/status/monitor"
