#!/usr/bin/env python3
"""Validate YAML and JSON configuration files for the PesaGuard monitoring stack."""

import json
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
YAML_FILES = [
    "monitoring/blackbox/blackbox.yml",
    "monitoring/loki/config.yml",
    "monitoring/tempo/config.yml",
    "monitoring/prometheus/prometheus.yml",
    "monitoring/prometheus/alerts.yml",
    "monitoring/prometheus/alert-tests.yml",
    "monitoring/prometheus/targets/applications.yml",
    "monitoring/prometheus/targets/postgres.yml",
    "monitoring/prometheus/targets/redis.yml",
    "monitoring/prometheus/targets/status.yml",
    "monitoring/prometheus/targets/status-proxy.yml",
    "monitoring/grafana/provisioning/datasources/datasources.yml",
    "monitoring/grafana/provisioning/dashboards/dashboards.yml",
]
JSON_FILES = ["monitoring/grafana/dashboards/pesaguard-overview.json"]

for relative in YAML_FILES:
    path = ROOT / relative
    with path.open(encoding="utf-8") as handle:
        if yaml.safe_load(handle) is None:
            raise SystemExit(f"Empty YAML configuration: {relative}")

for relative in JSON_FILES:
    path = ROOT / relative
    with path.open(encoding="utf-8") as handle:
        json.load(handle)

print(f"Validated {len(YAML_FILES)} YAML files and {len(JSON_FILES)} JSON files.")
