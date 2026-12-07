"""Opt-in PostgreSQL race coverage for tenant/provider idempotency constraints."""

from __future__ import annotations

import io
import os
import threading
import uuid
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

psycopg2 = pytest.importorskip("psycopg2")


@pytest.mark.skipif(
    os.getenv("PESAGUARD_RUN_POSTGRES_INTEGRATION") != "1"
    or not os.getenv("PESAGUARD_POSTGRES_TEST_URL", "").startswith(("postgresql://", "postgres://")),
    reason="set PESAGUARD_RUN_POSTGRES_INTEGRATION=1 and PESAGUARD_POSTGRES_TEST_URL",
)
def test_concurrent_same_transaction_has_one_winner():
    database_url = os.environ["PESAGUARD_POSTGRES_TEST_URL"]
    trans_id = f"concurrency-{uuid.uuid4().hex}"
    organization_id = f"org-{trans_id}"
    with psycopg2.connect(database_url) as seed:
        with seed.cursor() as cursor:
            cursor.execute(
                "INSERT INTO organizations (id, tenant_id, name, slug, status, settings, created_at, updated_at)"
                " VALUES (%s, 'tenant-race', %s, %s, 'active', '{}', now(), now())",
                (organization_id, organization_id, organization_id),
            )
    seed.close()
    barrier = threading.Barrier(2)
    outcomes: list[str] = []
    errors: list[str] = []
    lock = threading.Lock()

    def attempt() -> None:
        connection = psycopg2.connect(database_url)
        try:
            with connection:
                with connection.cursor() as cursor:
                    barrier.wait(timeout=10)
                    cursor.execute(
                        "INSERT INTO transactions "
                        "(id, trans_id, tenant_id, organization_id, provider_account_id, idempotency_key, "
                        "provider_transaction_id, trans_amount, msisdn, business_short_code, "
                        "trans_time, raw_payload) "
                        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                        (
                            f"txn_{uuid.uuid4().hex}",
                            trans_id,
                            "tenant-race",
                            organization_id,
                            "provider-race",
                            f"transid:{trans_id.upper()}",
                            trans_id,
                            "10.00",
                            "tok:v1:test",
                            "600000",
                            "20260913120000",
                            "{}",
                        ),
                    )
                    with lock:
                        outcomes.append("stored")
        except psycopg2.errors.UniqueViolation:
            connection.rollback()
            with lock:
                outcomes.append("duplicate")
        except Exception as exc:
            connection.rollback()
            with lock:
                errors.append(type(exc).__name__)
        finally:
            connection.close()

    workers = [threading.Thread(target=attempt) for _ in range(2)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(timeout=20)

    assert not errors, errors
    assert sorted(outcomes) == ["duplicate", "stored"]


def _reconciliation_case():
    transaction_id = f"reconciliation-race-{uuid.uuid4().hex}"
    tenant_id = f"tenant-reconciliation-{uuid.uuid4().hex[:12]}"
    event = {
        "TransID": transaction_id,
        "TransAmount": "10.00",
        "MSISDN": "tok:v1:synthetic",
        "BusinessShortCode": "600000",
        "TransTime": "20260913120000",
        "tenant_id": tenant_id,
        "provider": "mpesa",
        "provider_account_id": "600000",
        "currency": "KES",
    }
    evaluation = {
        "trans_id": transaction_id,
        "tenant_id": tenant_id,
        "status": "needs_review",
        "phase3_status": "EXCEPTION",
        "severity": "warning",
        "anomalies": ["ledger_connector_unavailable"],
        "evidence": {"matching_rules": ["ledger_connector_unavailable"]},
        "event": event,
    }
    return event, evaluation, transaction_id, tenant_id


@pytest.mark.skipif(
    os.getenv("PESAGUARD_RUN_POSTGRES_INTEGRATION") != "1"
    or not os.getenv("PESAGUARD_POSTGRES_TEST_URL", "").startswith(("postgresql://", "postgres://")),
    reason="set PESAGUARD_RUN_POSTGRES_INTEGRATION=1 and PESAGUARD_POSTGRES_TEST_URL",
)
def test_concurrent_reconciliation_persistence_leaves_one_consistent_exception(monkeypatch):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    import reconciliation_job
    from action_audit import ActionAuditEntry
    from event_store import ProcessResult
    from models import Discrepancy, DiscrepancyEvent, Organization, ProcessedTransaction, ReconciliationOutbox, Transaction

    database_url = os.environ["PESAGUARD_POSTGRES_TEST_URL"]
    engine = create_engine(database_url, pool_pre_ping=True, pool_size=5)
    sessions = sessionmaker(bind=engine, expire_on_commit=False)
    monkeypatch.setattr(reconciliation_job, "AuditSession", sessions)
    event, evaluation, transaction_id, tenant_id = _reconciliation_case()
    with sessions.begin() as session:
        organization = Organization(
            id=f"org-{tenant_id}", tenant_id=tenant_id, name="Reconciliation race", slug="race",
        )
        session.add(organization)
        session.flush()
        session.add(Transaction(
            trans_id=transaction_id, tenant_id=tenant_id, organization_id=organization.id,
            provider_account_id="600000", trans_amount="10.00", msisdn="tok:v1:synthetic",
            business_short_code="600000", trans_time="20260913120000", raw_payload={},
        ))
    barrier = threading.Barrier(2)
    outcomes = []
    errors = []
    guard = threading.Lock()

    def persist() -> None:
        try:
            barrier.wait(timeout=10)
            result = reconciliation_job._persist_atomically(
                event, evaluation, transaction_id, tenant_id
            )
            with guard:
                outcomes.append(result.name)
        except Exception as exc:
            with guard:
                errors.append(type(exc).__name__)

    workers = [threading.Thread(target=persist) for _ in range(2)]
    try:
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(timeout=30)
        assert all(not worker.is_alive() for worker in workers), "reconciliation race timed out"
        assert not errors, errors
        assert outcomes.count(ProcessResult.STORED.name) == 1
        assert len(outcomes) == 2
        assert set(outcomes) <= {
            ProcessResult.STORED.name,
            ProcessResult.DUPLICATE.name,
            ProcessResult.ERROR.name,
        }
        assert reconciliation_job._persist_atomically(
            event, evaluation, transaction_id, tenant_id
        ) is ProcessResult.DUPLICATE

        with sessions() as session:
            assert session.query(ProcessedTransaction).filter_by(
                tenant_id=tenant_id,
                daraja_trans_id=transaction_id,
            ).count() == 1
            assert session.query(Discrepancy).filter_by(
                tenant_id=tenant_id,
                trans_id=transaction_id,
            ).count() == 1
            assert session.query(DiscrepancyEvent).filter_by(
                tenant_id=tenant_id,
            ).count() == 1
            assert session.query(ActionAuditEntry).filter_by(
                tenant_id=tenant_id,
            ).count() == 1
            assert session.query(ReconciliationOutbox).filter_by(
                tenant_id=tenant_id,
            ).count() == 1
    finally:
        engine.dispose()


@pytest.mark.skipif(
    os.getenv("PESAGUARD_RUN_POSTGRES_INTEGRATION") != "1"
    or not os.getenv("PESAGUARD_POSTGRES_TEST_URL", "").startswith(("postgresql://", "postgres://")),
    reason="set PESAGUARD_RUN_POSTGRES_INTEGRATION=1 and PESAGUARD_POSTGRES_TEST_URL",
)
def test_reconciliation_audit_failure_rolls_back_postgres_exception_bundle(monkeypatch):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    import reconciliation_job
    from action_audit import ActionAuditEntry
    from models import Discrepancy, DiscrepancyEvent, ProcessedTransaction, ReconciliationOutbox

    database_url = os.environ["PESAGUARD_POSTGRES_TEST_URL"]
    engine = create_engine(database_url, pool_pre_ping=True)
    sessions = sessionmaker(bind=engine, expire_on_commit=False)
    monkeypatch.setattr(reconciliation_job, "AuditSession", sessions)

    def fail_audit(*_args, **_kwargs):
        raise RuntimeError("synthetic audit persistence failure")

    monkeypatch.setattr(reconciliation_job, "persist_audit_event", fail_audit)
    event, evaluation, transaction_id, tenant_id = _reconciliation_case()
    try:
        assert reconciliation_job._persist_atomically(
            event, evaluation, transaction_id, tenant_id
        ).name == "ERROR"
        with sessions() as session:
            assert session.query(ProcessedTransaction).filter_by(
                tenant_id=tenant_id,
                daraja_trans_id=transaction_id,
            ).count() == 0
            assert session.query(Discrepancy).filter_by(
                tenant_id=tenant_id,
                trans_id=transaction_id,
            ).count() == 0
            assert session.query(DiscrepancyEvent).filter_by(
                tenant_id=tenant_id,
            ).count() == 0
            assert session.query(ActionAuditEntry).filter_by(
                tenant_id=tenant_id,
            ).count() == 0
            assert session.query(ReconciliationOutbox).filter_by(
                tenant_id=tenant_id,
            ).count() == 0
    finally:
        engine.dispose()


@pytest.mark.skipif(
    os.getenv("PESAGUARD_RUN_POSTGRES_INTEGRATION") != "1"
    or not os.getenv("PESAGUARD_POSTGRES_TEST_URL", "").startswith(("postgresql://", "postgres://")),
    reason="set PESAGUARD_RUN_POSTGRES_INTEGRATION=1 and PESAGUARD_POSTGRES_TEST_URL",
)
def test_reconciliation_outbox_failure_rolls_back_postgres_audit_bundle(monkeypatch):
    from sqlalchemy import create_engine, event as sqlalchemy_event
    from sqlalchemy.orm import sessionmaker

    import reconciliation_job
    from action_audit import ActionAuditEntry
    from models import Discrepancy, DiscrepancyEvent, ProcessedTransaction, ReconciliationOutbox

    database_url = os.environ["PESAGUARD_POSTGRES_TEST_URL"]
    engine = create_engine(database_url, pool_pre_ping=True)
    sessions = sessionmaker(bind=engine, expire_on_commit=False)
    monkeypatch.setattr(reconciliation_job, "AuditSession", sessions)
    event, evaluation, transaction_id, tenant_id = _reconciliation_case()

    def reject_outbox_flush(session, _flush_context, _instances):
        if any(isinstance(item, ReconciliationOutbox) for item in session.new):
            raise RuntimeError("synthetic reconciliation outbox failure")

    sqlalchemy_event.listen(sessions.class_, "before_flush", reject_outbox_flush)
    try:
        assert reconciliation_job._persist_atomically(
            event, evaluation, transaction_id, tenant_id
        ).name == "ERROR"
        with sessions() as session:
            assert session.query(ProcessedTransaction).filter_by(
                tenant_id=tenant_id,
                daraja_trans_id=transaction_id,
            ).count() == 0
            assert session.query(Discrepancy).filter_by(
                tenant_id=tenant_id,
                trans_id=transaction_id,
            ).count() == 0
            assert session.query(DiscrepancyEvent).filter_by(
                tenant_id=tenant_id,
            ).count() == 0
            assert session.query(ActionAuditEntry).filter_by(
                tenant_id=tenant_id,
            ).count() == 0
            assert session.query(ReconciliationOutbox).filter_by(
                tenant_id=tenant_id,
            ).count() == 0
    finally:
        sqlalchemy_event.remove(sessions.class_, "before_flush", reject_outbox_flush)
        engine.dispose()


@pytest.mark.skipif(
    os.getenv("PESAGUARD_RUN_POSTGRES_INTEGRATION") != "1"
    or not os.getenv("PESAGUARD_POSTGRES_TEST_URL", "").startswith(("postgresql://", "postgres://")),
    reason="set PESAGUARD_RUN_POSTGRES_INTEGRATION=1 and PESAGUARD_POSTGRES_TEST_URL",
)
def test_concurrent_expected_ledger_import_claim_processes_one_job_once(tmp_path):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from batch_ingestion import ObjectStorage
    from expected_ledger import ExpectedLedgerImportService
    from models import ExpectedLedgerEntry, ImportJob, Organization

    database_url = os.environ["PESAGUARD_POSTGRES_TEST_URL"]
    engine = create_engine(database_url, pool_pre_ping=True, pool_size=5)
    sessions = sessionmaker(bind=engine, expire_on_commit=False)
    tenant_id = f"tenant-import-{uuid.uuid4().hex[:12]}"
    service = ExpectedLedgerImportService(
        ObjectStorage(str(tmp_path / "expected-ledger-objects"))
    )
    csv_content = (
        b"expected_reference,amount,currency,payer_phone,expected_at\n"
        b"invoice-race,10.00,KES,0712345678,2026-03-01T12:00:00+03:00\n"
    )
    try:
        with sessions() as session:
            organization_id = f"organization-{tenant_id}"
            session.add(Organization(
                id=organization_id,
                tenant_id=tenant_id,
                name="Expected-ledger concurrency test",
                slug=organization_id,
                status="active",
                settings={},
            ))
            session.commit()
            job, _ = service.submit(
                session,
                tenant_id=tenant_id,
                organization_id=organization_id,
                filename="ledger.csv",
                content=io.BytesIO(csv_content),
                idempotency_key=f"request-{uuid.uuid4().hex}",
            )
            import_id = job.id
            session.commit()

        barrier = threading.Barrier(2)
        statuses = []
        errors = []
        guard = threading.Lock()

        def process_import() -> None:
            try:
                with sessions() as session:
                    barrier.wait(timeout=10)
                    job_result = service.process(
                        session,
                        import_id,
                        tenant_id=tenant_id,
                    )
                    with guard:
                        statuses.append(job_result.status)
            except Exception as exc:
                with guard:
                    errors.append(type(exc).__name__)

        workers = [threading.Thread(target=process_import) for _ in range(2)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(timeout=30)
        assert all(not worker.is_alive() for worker in workers), "import claim race timed out"
        assert not errors, errors
        assert len(statuses) == 2
        assert "completed" in statuses
        assert set(statuses) <= {"completed", "running"}

        with sessions() as session:
            job = session.query(ImportJob).filter_by(
                id=import_id,
                tenant_id=tenant_id,
            ).one()
            assert job.status == "completed"
            assert job.records_valid == 1
            assert session.query(ExpectedLedgerEntry).filter_by(
                tenant_id=tenant_id,
                import_id=import_id,
            ).count() == 1
    finally:
        engine.dispose()


@pytest.mark.skipif(
    os.getenv("PESAGUARD_RUN_POSTGRES_INTEGRATION") != "1"
    or not os.getenv("PESAGUARD_POSTGRES_TEST_URL", "").startswith(("postgresql://", "postgres://")),
    reason="set PESAGUARD_RUN_POSTGRES_INTEGRATION=1 and PESAGUARD_POSTGRES_TEST_URL",
)
def test_concurrent_first_device_sessions_upsert_once_and_count_both():
    from sqlalchemy import create_engine, inspect
    from sqlalchemy.orm import sessionmaker

    database_url = os.environ["PESAGUARD_POSTGRES_TEST_URL"]
    original_database_url = os.environ.get("DATABASE_URL")
    os.environ["DATABASE_URL"] = database_url
    try:
        from app_4_advanced_features import _upsert_device_identity
    finally:
        if original_database_url is None:
            os.environ.pop("DATABASE_URL", None)
        else:
            os.environ["DATABASE_URL"] = original_database_url
    from models import DeviceIdentity

    engine = create_engine(database_url, pool_pre_ping=True)
    assert inspect(engine).has_table("user_devices"), "run the device identity Alembic migration first"
    sessions = sessionmaker(bind=engine, expire_on_commit=False)
    tenant_id = f"device-race-{uuid.uuid4().hex[:12]}"
    user_id = f"user-race-{uuid.uuid4().hex[:12]}"
    device_id = f"browser-{uuid.uuid4().hex}"
    user = SimpleNamespace(tenant_id=tenant_id, id=user_id)
    barrier = threading.Barrier(2)
    errors = []
    guard = threading.Lock()

    def create_session() -> None:
        session = sessions()
        try:
            barrier.wait(timeout=10)
            _upsert_device_identity(
                session,
                user,
                device_id,
                "Mozilla/5.0 Chrome/130.0 Windows",
                "192.0.2.25",
                datetime.now(timezone.utc),
                {"risk_level": "low", "risk_score": 0.2, "signals": {}},
            )
            session.commit()
        except Exception as exc:
            session.rollback()
            with guard:
                errors.append(repr(exc))
        finally:
            session.close()

    workers = [threading.Thread(target=create_session) for _ in range(2)]
    try:
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(timeout=20)
        assert all(not worker.is_alive() for worker in workers), "device upsert race timed out"
        assert not errors
        with sessions() as session:
            rows = session.query(DeviceIdentity).filter_by(
                tenant_id=tenant_id,
                user_id=user_id,
                device_id=device_id,
            ).all()
            assert len(rows) == 1
            assert rows[0].session_count == 2
    finally:
        with sessions() as session:
            session.query(DeviceIdentity).filter_by(
                tenant_id=tenant_id,
                user_id=user_id,
                device_id=device_id,
            ).delete(synchronize_session=False)
            session.commit()
        engine.dispose()


@pytest.mark.skipif(
    os.getenv("PESAGUARD_RUN_POSTGRES_INTEGRATION") != "1"
    or not os.getenv("PESAGUARD_POSTGRES_TEST_URL", "").startswith(("postgresql://", "postgres://")),
    reason="set PESAGUARD_RUN_POSTGRES_INTEGRATION=1 and PESAGUARD_POSTGRES_TEST_URL",
)
def test_run_preserves_distinct_transactions_with_the_same_source_reference(monkeypatch):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    import reconciliation_job
    from event_store import ProcessResult
    from models import Organization, ReconciliationMatch, Transaction, reconciliation_match_source
    from workflow_models import ReconciliationBatchRunItem, TenantWorkflowRecord

    engine = create_engine(os.environ["PESAGUARD_POSTGRES_TEST_URL"])
    sessions = sessionmaker(engine, expire_on_commit=False)
    monkeypatch.setattr(reconciliation_job, "AuditSession", sessions)
    tenant_id = f"tenant-run-{uuid.uuid4().hex}"
    reference = "SHARED-RECEIPT"
    run_id = f"run-{uuid.uuid4().hex}"
    records = []
    try:
        with sessions.begin() as session:
            organization = Organization(
                id=f"org-{tenant_id}", tenant_id=tenant_id, name="Run identity test", slug="test",
            )
            session.add(organization)
            session.flush()
            session.add(TenantWorkflowRecord(
                id=run_id, tenant_id=tenant_id, organization_id=organization.id,
                domain="reconciliation_run", status="running", title="Run identity test",
                payload={}, created_by="test", updated_by="test",
            ))
            for shortcode, amount in (("600001", "10.00"), ("600002", "20.00")):
                transaction = Transaction(
                    tenant_id=tenant_id, organization_id=organization.id, provider_account_id=shortcode,
                    trans_id=reference, trans_amount=amount, msisdn="tok:v1:synthetic",
                    business_short_code=shortcode, trans_time="20260913120000", raw_payload={},
                )
                session.add(transaction)
                session.flush()
                records.append((transaction.id, shortcode, amount))
                session.add(ReconciliationBatchRunItem(
                    id=f"rri-{uuid.uuid4().hex}", tenant_id=tenant_id, run_id=run_id,
                    transaction_id=transaction.id,
                ))

        for (record_id, shortcode, amount), status in zip(records, ("MATCHED", "UNMATCHED")):
            event = {
                "TransID": reference, "TransAmount": amount, "MSISDN": "tok:v1:synthetic",
                "BusinessShortCode": shortcode, "provider_account_id": shortcode,
            }
            evaluation = {
                "event": event, "status": "matched" if status == "MATCHED" else "needs_review",
                "phase3_status": status, "evidence": {"match_timestamp": datetime.now(timezone.utc).isoformat()},
            }
            args = (event, evaluation, reference, tenant_id, run_id, record_id)
            assert reconciliation_job._persist_atomically(*args) is ProcessResult.STORED
            assert reconciliation_job._persist_atomically(*args) is ProcessResult.DUPLICATE

        with sessions() as session:
            matches = dict(session.query(ReconciliationMatch.transaction_record_id, ReconciliationMatch.status)
                .join(Transaction, reconciliation_match_source())
                .filter(ReconciliationMatch.reconciliation_run_id == run_id).all())
            assert matches == {records[0][0]: "MATCHED", records[1][0]: "UNMATCHED"}
    finally:
        engine.dispose()
