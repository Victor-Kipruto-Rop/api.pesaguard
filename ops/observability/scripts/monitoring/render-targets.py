#!/usr/bin/env python3
"""Render Prometheus file-SD targets from explicitly enabled Compose profiles."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ENV_FILE = ROOT / "monitoring" / ".env"
TARGET_DIR = ROOT / "monitoring" / "prometheus" / "targets"


def read_env(path):
    values = {}
    if path.exists():
        for raw in path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip().strip("'").strip('"')
    return values


def main():
    profiles = {
        item.strip()
        for item in read_env(ENV_FILE).get("COMPOSE_PROFILES", "").split(",")
        if item.strip()
    }
    TARGET_DIR.mkdir(parents=True, exist_ok=True)

    # This file is operator-managed. Never overwrite application targets.
    applications = TARGET_DIR / "applications.yml"
    if not applications.exists():
        applications.write_text("[]\n", encoding="utf-8")

    generated = {
        "status-proxy.yml": (
            '- targets: ["status-metrics-proxy:8080"]\n'
            if "status-metrics" in profiles else "[]\n"
        ),
        "status.yml": (
            '- targets: ["status-metrics-proxy:8080"]\n  labels:\n    service: status\n    environment: production\n'
            if "status-metrics" in profiles else "[]\n"
        ),
        "postgres.yml": (
            '- targets: ["postgres-exporter:9187"]\n'
            if "data-services" in profiles else "[]\n"
        ),
        "redis.yml": (
            '- targets: ["redis-exporter:9121"]\n'
            if "data-services" in profiles else "[]\n"
        ),
    }
    for name, content in generated.items():
        (TARGET_DIR / name).write_text(content, encoding="utf-8")

    print(
        "Rendered Prometheus targets. Application targets are preserved; "
        + ("database exporters enabled." if "data-services" in profiles
           else "database exporters disabled.")
    )


if __name__ == "__main__":
    main()
