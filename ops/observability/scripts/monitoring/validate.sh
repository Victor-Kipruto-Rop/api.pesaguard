#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

command -v docker >/dev/null 2>&1 || { echo "Docker is required for Compose validation." >&2; exit 1; }
ENV_FILE="monitoring/.env"
if [[ -f "$ENV_FILE" ]]; then
  python3 scripts/monitoring/validate-env.py
else
  ENV_FILE="monitoring/.env.example"
fi
ENV_ARGS=(--env-file "$ENV_FILE")
if [[ -f monitoring/.env.external ]]; then
  ENV_ARGS+=(--env-file monitoring/.env.external)
fi
python3 scripts/monitoring/render-targets.py
python3 scripts/monitoring/render-alertmanager-config.py
docker compose "${ENV_ARGS[@]}" -f monitoring/compose.yaml config --quiet
docker compose "${ENV_ARGS[@]}" -f monitoring/compose.yaml --profile data-services config --quiet
docker compose "${ENV_ARGS[@]}" -f monitoring/compose.yaml --profile status-metrics config --format json | python3 -c '
import json, sys
services = json.load(sys.stdin)["services"]
prometheus_networks = services["prometheus"]["networks"]
proxy_networks = services["status-metrics-proxy"]["networks"]
if "status-metrics" in prometheus_networks:
    raise SystemExit("Prometheus must not join the Status metrics network")
if set(proxy_networks) != {"observability", "status-metrics"}:
    raise SystemExit("Status metrics proxy must bridge only the intended networks")
print("Status metrics network isolation: valid")
'
if python3 -c "import yaml" >/dev/null 2>&1; then
  python3 scripts/monitoring/validate-yaml.py
else
  echo "PyYAML not installed; full YAML validation is performed in GitHub Actions."
fi
python3 -m py_compile scripts/monitoring/*.py
python3 - <<'PY'
import json
from pathlib import Path
json.loads(Path("monitoring/grafana/dashboards/pesaguard-overview.json").read_text())
print("Grafana dashboard JSON: valid")
PY

docker run --rm --entrypoint /bin/promtool -v "$PWD/monitoring/prometheus:/etc/prometheus:ro" prom/prometheus:v3.16.0 check config /etc/prometheus/prometheus.yml
docker run --rm --entrypoint /bin/promtool -v "$PWD/monitoring/prometheus:/etc/prometheus:ro" prom/prometheus:v3.16.0 check rules /etc/prometheus/alerts.yml
docker run --rm --entrypoint /bin/promtool -v "$PWD/monitoring/prometheus:/etc/prometheus:ro" prom/prometheus:v3.16.0 test rules /etc/prometheus/alert-tests.yml
docker run --rm --user 0:0 --entrypoint /bin/amtool -v "$PWD/monitoring/alertmanager:/etc/alertmanager:ro" prom/alertmanager:v0.35.0 check-config /etc/alertmanager/alertmanager.yml
docker run --rm --entrypoint /usr/bin/loki -v "$PWD/monitoring/loki/config.yml:/etc/loki/config.yml:ro" grafana/loki:3.7.8 -config.file=/etc/loki/config.yml -verify-config=true
docker run --rm --entrypoint /tempo -v "$PWD/monitoring/tempo/config.yml:/etc/tempo/config.yml:ro" grafana/tempo:3.1.1 --config.file=/etc/tempo/config.yml --config.verify --config.verify-errors-only
docker run --rm --entrypoint /bin/alloy -v "$PWD/monitoring/alloy/config.alloy:/etc/alloy/config.alloy:ro" grafana/alloy:v1.21.3 validate --stability.level=generally-available /etc/alloy/config.alloy

if command -v yamllint >/dev/null 2>&1; then
  yamllint -s monitoring
else
  echo "yamllint not installed; YAML style validation skipped."
fi

echo "Monitoring Compose and dashboard checks passed."
