"""Dedicated Kafka consumer process for tenant notification events."""
from __future__ import annotations

import logging
import os
import time

from .worker import _session_factory, consume_notification_events

logger = logging.getLogger("pesaguard.communications.consumer")


def main() -> None:
    retry_seconds = max(1, int(os.getenv("PESAGUARD_NOTIFICATION_CONSUMER_RETRY_SECONDS", "5")))
    max_retry_seconds = max(retry_seconds, int(os.getenv("PESAGUARD_NOTIFICATION_CONSUMER_MAX_RETRY_SECONDS", "60")))
    delay = retry_seconds
    while True:
        try:
            consume_notification_events(_session_factory)
            logger.warning("Notification Kafka consumer stopped; restarting")
            delay = retry_seconds
        except KeyboardInterrupt:
            logger.info("Notification Kafka consumer shutting down")
            return
        except Exception:
            logger.exception("Notification Kafka consumer crashed; restarting after backoff")
        time.sleep(delay)
        delay = min(max_retry_seconds, delay * 2)


if __name__ == "__main__":
    logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
    main()
