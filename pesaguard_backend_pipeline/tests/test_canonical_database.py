import os
from pathlib import Path
import runpy
import subprocess
import sys
from unittest.mock import Mock

import event_store
import workflow_worker
from event_store import EventStore
from pesaguard.modules.transactions.application import batch_ingestion
from pesaguard.workers.notifications import worker as notifications_worker
from sqlalchemy import text
from sqlalchemy.pool import QueuePool

from pesaguard.infrastructure.database import (
    DatabaseLifecycle,
    Base,
    CommunicationBase,
    WorkflowBase,
    create_database_engine,
    create_session_factory,
)
from pesaguard.infrastructure.database.metadata import build_migration_metadata


def test_canonical_database_metadata_exports_are_available():
    assert Base is not None
    assert CommunicationBase is not None
    assert WorkflowBase is not None
    assert CommunicationBase is WorkflowBase is Base


def test_migration_metadata_aggregates_all_registered_model_bases():
    from pesaguard_backend_pipeline import action_audit, auth_rbac

    combined = build_migration_metadata()
    source_metadata = (
        Base.metadata,
        CommunicationBase.metadata,
        WorkflowBase.metadata,
        action_audit.Base.metadata,
        auth_rbac._RevocationBase.metadata,
    )

    for metadata in source_metadata:
        assert set(metadata.tables).issubset(combined.tables)

    assert {
        "public_contact_enquiries",
        "public_contact_messages",
        "request_categories",
        "request_attachments",
        "public_contact_email_events",
        "fraud_risk_assessments",
    }.issubset(combined.tables)


def test_support_models_are_canonical_with_legacy_identity_preserved():
    from pesaguard.modules.support import models as canonical
    from pesaguard_backend_pipeline import models as legacy

    model_names = (
        "PublicContactEnquiry",
        "PublicContactMessage",
        "PublicRequestTrackingSession",
        "PublicRequestNotificationRead",
        "PublicContactStatusHistory",
        "RequestCategory",
        "RequestType",
        "RequestAssignment",
        "RequestDocumentRequirement",
        "RequestAttachment",
        "RequestApproval",
        "RequestEscalation",
        "RequestSlaPolicy",
        "RequestSlaEvent",
        "RequestResolutionRecord",
        "PublicContactInternalNote",
        "PublicContactActivity",
        "PublicContactEmailEvent",
    )

    assert canonical.Base is legacy.Base is Base
    for model_name in model_names:
        assert getattr(canonical, model_name) is getattr(legacy, model_name)
    from pesaguard.modules.risk.models import FraudRiskAssessment

    assert FraudRiskAssessment is legacy.FraudRiskAssessment


def test_database_lifecycle_owns_engine_and_session_factory():
    lifecycle = DatabaseLifecycle("sqlite://", expire_on_commit=True)
    try:
        assert lifecycle.session_factory.kw["expire_on_commit"] is True
        with lifecycle.session() as session:
            assert session.execute(text("SELECT 1")).scalar_one() == 1
    finally:
        lifecycle.dispose()


def test_database_lifecycle_rejects_empty_database_urls():
    try:
        DatabaseLifecycle("  ")
    except ValueError as exc:
        assert "database_url is required" in str(exc)
    else:
        raise AssertionError("empty database URLs must be rejected")


def test_canonical_database_engine_and_session_factory():
    engine = create_database_engine("sqlite://")
    session_factory = create_session_factory(engine)
    with session_factory() as session:
        assert session.execute(text("SELECT 1")).scalar_one() == 1
    engine.dispose()


def test_session_factory_can_preserve_default_expiration_semantics():
    engine = create_database_engine("sqlite://")
    try:
        assert create_session_factory(engine).kw["expire_on_commit"] is False
        assert create_session_factory(engine, expire_on_commit=True).kw[
            "expire_on_commit"
        ] is True
    finally:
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


def test_workflow_cycle_runs_assisted_request_expiration(monkeypatch):
    monkeypatch.setattr(workflow_worker, "run_due_workflows", lambda _factory, now=None: {"dispatched": 0})
    monkeypatch.setattr(workflow_worker, "process_queued_reconciliation_runs", lambda _factory, now=None: {"processed": 0})
    monkeypatch.setattr(workflow_worker, "wake_report_artifact_worker", lambda _factory, now=None: {"status": "idle"})
    monkeypatch.setattr(workflow_worker, "process_queued_onboarding_provisioning", lambda _factory, now=None: {"processed": 0})
    monkeypatch.setattr(workflow_worker, "expire_stale_assisted_requests", lambda _factory, now=None: 3)

    result = workflow_worker.run_worker_cycle(object())

    assert result["expired_assisted_requests"] == 3


def test_notification_worker_database_factory_uses_shared_lifecycle(tmp_path):
    with notifications_worker._database_session_factory(
        f"sqlite:///{tmp_path / 'notification-worker.sqlite'}"
    ) as session_factory:
        with session_factory() as session:
            assert session.execute(text("SELECT 1")).scalar_one() == 1


def test_legacy_fcm_worker_import_is_canonical_module_alias():
    from pesaguard.workers.notifications import fcm_worker as canonical
    from pesaguard_backend_pipeline.communications import fcm_worker as legacy

    assert legacy is canonical


def test_legacy_workflow_worker_import_is_canonical_module_alias():
    from pesaguard.workers.scheduled import workflow_worker as canonical

    assert workflow_worker is canonical


def test_fcm_worker_uses_shared_engine_and_disposes_on_shutdown():
    pipeline_root = Path(__file__).resolve().parents[1]
    repository_root = pipeline_root.parent
    environment = os.environ.copy()
    environment.update(
        {
            "DATABASE_URL": "sqlite://",
            "JWT_SECRET_KEY": "isolated-test-secret-with-at-least-32-bytes",
            "PESAGUARD_API_URL": "https://api.example.invalid",
            "PESAGUARD_ENVIRONMENT": "test",
            "PYTHONPATH": os.pathsep.join(
                (str(repository_root / "src"), str(repository_root), str(pipeline_root))
            ),
            "PYTHON_DOTENV_DISABLED": "1",
        }
    )
    script = """
from unittest.mock import Mock
from pesaguard_backend_pipeline.communications import fcm_worker

engine = Mock()
session = Mock()
engine_args = {}
def build_engine(database_url, **kwargs):
    engine_args.update(kwargs)
    return engine

fcm_worker.required_env = lambda _name: "sqlite://"
fcm_worker.create_database_engine = build_engine
fcm_worker.create_session_factory = lambda _engine: lambda: session
fcm_worker.process_fcm_push_outbox_once = lambda *_args, **_kwargs: {"claimed": 0}
def stop_worker(_poll_seconds):
    raise KeyboardInterrupt
fcm_worker.time.sleep = stop_worker

try:
    fcm_worker.main()
except KeyboardInterrupt:
    pass
else:
    raise AssertionError("worker loop did not stop")

assert engine_args["sqlite_pool_mode"] == "sqlalchemy_default"
engine.dispose.assert_called_once()
session.close.assert_called_once()
"""
    result = subprocess.run(
        [sys.executable, "-c", script],
        cwd=repository_root,
        env=environment,
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0, result.stderr


def test_queued_import_worker_disposes_its_database_engine(tmp_path, monkeypatch):
    database_url = f"sqlite:///{tmp_path / 'queued-imports.sqlite'}"
    engine = create_database_engine(database_url)
    engine.dispose = Mock(wraps=engine.dispose)
    from pesaguard_backend_pipeline.models import ImportJob

    ImportJob.__table__.create(engine)
    calls = {}

    def create_engine(url, **kwargs):
        calls["url"] = url
        calls["kwargs"] = kwargs
        return engine

    monkeypatch.setattr(batch_ingestion, "create_database_engine", create_engine)

    assert batch_ingestion.process_queued_imports(database_url) == {
        "processed": [],
        "count": 0,
    }

    assert calls["url"] == database_url
    assert calls["kwargs"]["pool_pre_ping"] is False
    engine.dispose.assert_called_once()


def test_legacy_notification_worker_command_starts_canonical_worker(monkeypatch):
    started = []
    monkeypatch.setattr(notifications_worker, "main", lambda: started.append(True))
    legacy_worker = (
        Path(__file__).resolve().parents[1] / "communications" / "worker.py"
    )

    runpy.run_path(str(legacy_worker), run_name="__main__")

    assert started == [True]
