#!/usr/bin/env python3
"""Export only Status heartbeat URLs to the VPS shared alert settings file."""

from __future__ import annotations

import os
import shlex
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

from provision_betterstack import read_secrets

KEYS = ("STATUS_EXTERNAL_HEARTBEAT_URL", "STATUS_BACKUP_HEARTBEAT_URL")


def export(destination: Path, values: dict[str, str]) -> None:
    if destination.exists() and (destination.stat().st_mode & 0o077):
        raise ValueError("Existing destination is accessible by group or other users")
    lines = ["# Status-only heartbeat URLs. Do not add API or SMTP credentials.\n"]
    for key in KEYS:
        value = values.get(key, "")
        parsed = urlsplit(value)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
            raise ValueError(f"{key} must be a secret HTTPS URL")
        lines.append(f"{key}={shlex.quote(value)}\n")
    fd, name = tempfile.mkstemp(prefix=".monitoring-alerts.", dir=destination.parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w") as stream:
            stream.writelines(lines)
        os.replace(name, destination)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def main() -> int:
    if len(sys.argv) != 2:
        print("Usage: export_status_heartbeats.py DESTINATION", file=sys.stderr)
        return 2
    try:
        export(Path(sys.argv[1]), read_secrets())
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Status heartbeat export failed: {type(exc).__name__}.", file=sys.stderr)
        return 1
    print("Exported Status-only heartbeat URLs to a mode-0600 file.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
