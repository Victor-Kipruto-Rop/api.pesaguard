"""Standalone polling worker for the durable FCM push outbox.

Run with: python -m pesaguard_backend_pipeline.communications.fcm_worker
"""
from __future__ import annotations

import logging
import os
import time

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from environment import required_env
from .fcm_outbox import process_fcm_push_outbox_once

logger = logging.getLogger("pesaguard.fcm_worker")


def main() -> None:
    database_url = required_env("DATABASE_URL")
    engine = create_engine(database_url, pool_pre_ping=True)
    session_factory = sessionmaker(bind=engine, expire_on_commit=False)
    poll_seconds = max(1, int(os.getenv("PESAGUARD_FCM_POLL_SECONDS", "5")))
    batch_size = max(1, min(int(os.getenv("PESAGUARD_FCM_BATCH_SIZE", "50")), 500))
    while True:
        session = session_factory()
        try:
            result = process_fcm_push_outbox_once(session, limit=batch_size)
            if result["claimed"]:
                logger.info(
                    "FCM outbox batch processed claimed=%d sent=%d retried=%d dead_lettered=%d",
                    result["claimed"], result["sent"], result["retried"], result["dead_lettered"],
                )
        except Exception:
            session.rollback()
            logger.exception("FCM outbox polling cycle failed")
        finally:
            session.close()
        time.sleep(poll_seconds)


if __name__ == "__main__":
    logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
    main()
