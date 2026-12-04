"""Standalone polling worker for the durable FCM push outbox.

Run with: python -m pesaguard_backend_pipeline.communications.fcm_worker
"""
from __future__ import annotations

import logging
import os
import time

from pesaguard_backend_pipeline.environment import required_env
from pesaguard.infrastructure.database import create_database_engine, create_session_factory
from pesaguard_backend_pipeline.communications.fcm_outbox import (
    process_fcm_push_outbox_once,
)

logger = logging.getLogger("pesaguard.fcm_worker")


def main() -> None:
    database_url = required_env("DATABASE_URL")
    engine = create_database_engine(
        database_url,
        pool_size=5,
        max_overflow=10,
        connect_timeout=None,
        sqlite_pool_mode="sqlalchemy_default",
    )
    session_factory = create_session_factory(engine)
    poll_seconds = max(1, int(os.getenv("PESAGUARD_FCM_POLL_SECONDS", "5")))
    batch_size = max(1, min(int(os.getenv("PESAGUARD_FCM_BATCH_SIZE", "50")), 500))
    try:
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
    finally:
        engine.dispose()


if __name__ == "__main__":
    logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
    main()
