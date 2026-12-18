"""The worker heartbeat target is restricted to the owned API origin."""

import os
from pathlib import Path
import subprocess
import sys


def test_worker_rejects_retired_external_host_before_starting_child():
    script = Path(__file__).resolve().parents[2] / "scripts" / "run_status_monitored_worker.py"
    result = subprocess.run(
        [sys.executable, str(script), "--service-id", "reconciliation", "--", "/bin/true"],
        env={**os.environ, "PESAGUARD_API_URL": "https://legacy.onrender.com"},
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert result.returncode == 2
    assert "PESAGUARD_API_URL must be an HTTPS PesaGuard API origin" in result.stderr
