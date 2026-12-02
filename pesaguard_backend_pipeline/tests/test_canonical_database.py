from pathlib import Path
import runpy

import event_store
import workflow_worker
from event_store import EventStore
from pesaguard.workers.notifications import worker as notifications_worker
from sqlalchemy import text
from sqlalchemy.pool import QueuePool

from pesaguard.infrastructure.database import (
    create_database_engine,
    create_session_factory,
)


def test_canonical_database_engine_and_session_factory():
    engine = create_database_engine("sqlite://")
    session_factory = create_session_factory(engine)
    with session_factory() as session:
        assert session.execute(text("SELECT 1")).scalar_one() == 1
    engine.dispose()


def test_event_store_uses_shared_database_lifecycle_without_changing_sqlite_defaults(
    tmp_path, monkeypatch
):
    engine_factory = event_store.create_database_engine
    session_factory_builder = event_store.create_session_factory
    calls = {}

    def create_engine(database_url, **kwargs):
        calls["engine"] = kwargs
        return engine_factory(database_url, **kwargs)

    def create_sessions(engine):
        calls["session_engine"] = engine
        return session_factory_builder(engine)

    monkeypatch.setattr(event_store, "create_database_engine", create_engine)
    monkeypatch.setattr(event_store, "create_session_factory", create_sessions)

    store = EventStore(f"sqlite:///{tmp_path / 'event-store.sqlite'}")
    store._ensure_ready()
    try:
        assert calls["engine"]["sqlite_pool_mode"] == "sqlalchemy_default"
        assert isinstance(store.engine.pool, QueuePool)
        assert calls["session_engine"] is store.engine
        with store.Session() as session:
            assert session.execute(text("SELECT 1")).scalar_one() == 1
    finally:
        store.engine.dispose()


def test_workflow_worker_uses_shared_database_lifecycle_and_worker_pool_limits(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("PESAGUARD_WORKFLOW_DB_POOL_SIZE", "2")
    monkeypatch.setenv("DB_POOL_SIZE", "8")

    with workflow_worker._worker_database(
        f"sqlite:///{tmp_path / 'workflow-worker.sqlite'}"
    ) as session_factory:
        with session_factory() as session:
            assert session.execute(text("SELECT 1")).scalar_one() == 1
            engine = session.get_bind()
            assert isinstance(engine.pool, QueuePool)
            assert engine.pool.size() == 2


def test_notification_worker_database_factory_uses_shared_lifecycle(tmp_path):
    with notifications_worker._database_session_factory(
        f"sqlite:///{tmp_path / 'notification-worker.sqlite'}"
    ) as session_factory:
        with session_factory() as session:
            assert session.execute(text("SELECT 1")).scalar_one() == 1


def test_legacy_notification_worker_command_starts_canonical_worker(monkeypatch):
    started = []
    monkeypatch.setattr(notifications_worker, "main", lambda: started.append(True))
    legacy_worker = (
        Path(__file__).resolve().parents[1] / "communications" / "worker.py"
    )

    runpy.run_path(str(legacy_worker), run_name="__main__")

    assert started == [True]
