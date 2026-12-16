"""Bounded, authenticated observations from completed worker cycles."""
import logging
import os
import socket
import time

import requests
from environment import runtime_environment

logger = logging.getLogger(__name__)
_last = {}


def report_progress(service_id, status):
    """Never send a success merely because a process is alive."""
    token = os.getenv("PESAGUARD_STATUS_HEARTBEAT_TOKEN", "")
    base = os.getenv("PESAGUARD_STATUS_INTERNAL_API_URL", "http://dashboard_api:5001")
    if len(token) < 32 or status not in {"operational", "degraded", "outage"}:
        return
    now = time.monotonic()
    previous = _last.get(service_id)
    if previous and previous[0] == status and now - previous[1] < 30:
        return
    _last[service_id] = (status, now)
    try:
        response = requests.post(
            base.rstrip("/") + "/internal/status/heartbeat",
            json={"serviceId": service_id, "instanceId": "progress-v1:" + socket.gethostname()[:84],
                  "status": status, "environment": runtime_environment()},
            headers={"Authorization": "Bearer " + token},
            timeout=(1, 2), allow_redirects=False,
        )
        if response.status_code != 202:
            logger.warning("Status progress rejected service=%s code=%s", service_id, response.status_code)
        response.close()
    except requests.RequestException:
        logger.warning("Status progress unavailable service=%s", service_id)
