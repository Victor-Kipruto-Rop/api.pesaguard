"""The RQ worker must drain every dedicated producer queue."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest


ENTRYPOINT = Path(__file__).resolve().parents[1] / "worker_entrypoint.sh"


@pytest.mark.parametrize("producer_names", [
    ("transaction_events", "notification_events", "batch_imports"),
    ("transactions_custom", "notifications_custom", "imports_custom"),
])
def test_worker_subscribes_to_dedicated_queues_even_with_default_producer_name(tmp_path, producer_names):
    for name, body in {
        "python": "#!/bin/sh\nexit 0\n",
        "rq": "#!/bin/sh\nprintf '%s\\n' \"$@\"\n",
    }.items():
        executable = tmp_path / name
        executable.write_text(body)
        executable.chmod(0o755)
    environment = {
        **os.environ,
        "PATH": f"{tmp_path}:{os.environ['PATH']}",
        "RQ_QUEUE_NAME": producer_names[0],
        "NOTIFICATION_RQ_QUEUE_NAME": producer_names[1],
        "IMPORT_QUEUE_NAME": producer_names[2],
        "REDIS_URL": "redis://localhost:6379/0",
    }
    environment.pop("RQ_QUEUES", None)
    result = subprocess.run(
        ["/bin/sh", str(ENTRYPOINT)],
        env=environment,
        text=True,
        capture_output=True,
        check=True,
    )
    arguments = result.stdout.splitlines()
    assert arguments[arguments.index("--worker-class") + 1] == "pesaguard.workers.status_reporting_rq.StatusReportingWorker"
    assert arguments[-6:] == [
        "critical_alerts", producer_names[0], "webhooks",
        producer_names[1], producer_names[2], "default",
    ]
