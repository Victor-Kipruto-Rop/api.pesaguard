from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from action_audit import Base as AuditBase
from models import Base, Organization, ProcessedTransaction, ReconciliationMatch, Transaction, UserAccount
from workflow_models import TenantWorkflowRecord
from workflow_scheduler import process_queued_reconciliation_runs, run_due_workflows, run_public_status_monitor
import workflow_scheduler


def test_due_reconciliation_schedule_queues_request_without_claiming_completion(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'scheduler.db'}")
    Base.metadata.create_all(engine)
    AuditBase.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    now = datetime(2026, 10, 18, 12, 0, tzinfo=timezone.utc)
    due = (now - timedelta(hours=1)).isoformat()

    with factory() as session:
        session.add(TenantWorkflowRecord(
            id="schedule-a",
            tenant_id="tenant-a",
            domain="scheduled_reconciliation",
            status="scheduled",
            title="Daily M-Pesa reconciliation",
            description=None,
            payload={"cadence": "daily", "timezone": "Africa/Nairobi", "enabled": True, "next_run_at": due},
            created_by="user-a",
            updated_by="user-a",
            created_at=now - timedelta(days=1),
            updated_at=now - timedelta(days=1),
        ))
        session.commit()

    stats = run_due_workflows(factory, now=now)
    assert stats["dispatched"] == 1
    with factory() as session:
        schedule = session.get(TenantWorkflowRecord, "schedule-a")
        runs = session.query(TenantWorkflowRecord).filter_by(tenant_id="tenant-a", domain="reconciliation_run").all()
        assert len(runs) == 1
        assert runs[0].status == "queued"
        assert runs[0].payload["execution_status"] == "queued_for_reconciliation_worker"
        assert schedule.payload["next_run_at"] > now.isoformat()

    # The advanced next-run timestamp prevents a second dispatcher cycle from duplicating this occurrence.
    second = run_due_workflows(factory, now=now)
    assert second["dispatched"] == 0
    with factory() as session:
        assert session.query(TenantWorkflowRecord).filter_by(tenant_id="tenant-a", domain="reconciliation_run").count() == 1
    engine.dispose()


def test_due_report_schedule_persists_tenant_scoped_summary(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'report-scheduler.db'}")
    Base.metadata.create_all(engine)
    AuditBase.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    now = datetime(2026, 10, 18, 12, 0, tzinfo=timezone.utc)

    with factory() as session:
        session.add_all([
            Transaction(
                id="txn-tenant-a",
                trans_id="MPESA-A",
                tenant_id="tenant-a",
                provider_account_id="account-a",
                provider="mpesa",
                idempotency_key="transid:MPESA-A",
                provider_transaction_id="MPESA-A",
                external_reference="LEDGER-A",
                trans_amount="25.00",
                currency="KES",
                msisdn="254700000001",
                business_short_code="123456",
                trans_time="20261018120000",
                raw_payload={"TransID": "MPESA-A"},
                status="RECEIVED",
                lifecycle_stage="STORED",
                version=1,
                created_at=now - timedelta(minutes=10),
            ),
            Transaction(
                id="txn-tenant-b",
                trans_id="MPESA-B",
                tenant_id="tenant-b",
                provider_account_id="account-b",
                provider="mpesa",
                idempotency_key="transid:MPESA-B",
                provider_transaction_id="MPESA-B",
                external_reference="LEDGER-B",
                trans_amount="999.00",
                currency="KES",
                msisdn="254700000002",
                business_short_code="654321",
                trans_time="20261018120000",
                raw_payload={"TransID": "MPESA-B"},
                status="RECEIVED",
                lifecycle_stage="STORED",
                version=1,
                created_at=now - timedelta(minutes=10),
            ),
        ])
        session.add(TenantWorkflowRecord(
            id="report-definition-a",
            tenant_id="tenant-a",
            domain="report_definition",
            status="scheduled",
            title="Daily discrepancy summary",
            description=None,
            payload={
                "report_type": "reconciliation_summary",
                "schedule": {
                    "cadence": "daily",
                    "timezone": "Africa/Nairobi",
                    "enabled": True,
                    "next_run_at": (now - timedelta(minutes=1)).isoformat(),
                },
            },
            created_by="user-a",
            updated_by="user-a",
            created_at=now - timedelta(days=1),
            updated_at=now - timedelta(days=1),
        ))
        session.commit()

    stats = run_due_workflows(factory, now=now)
    assert stats["dispatched"] == 1
    with factory() as session:
        runs = session.query(TenantWorkflowRecord).filter_by(tenant_id="tenant-a", domain="report_run").all()
        assert len(runs) == 1
        assert runs[0].status == "completed"
        assert runs[0].payload["execution_mode"] == "scheduled_persisted_summary"
        assert runs[0].payload["result"]["report_type"] == "reconciliation_summary"
        assert runs[0].payload["result"]["transaction_count"] == 1
    engine.dispose()


def test_reconciliation_digest_requires_opt_in_and_uses_verified_tenant_recipient(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 'digest-scheduler.db'}")
    Base.metadata.create_all(engine)
    AuditBase.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    now = datetime(2026, 10, 18, 12, 0, tzinfo=timezone.utc)
    sent = []
    monkeypatch.setattr(
        workflow_scheduler,
        "dispatch_email_template",
        lambda payload: sent.append(dict(payload))
        or SimpleNamespace(ok=True, error_code=None),
    )

    with factory() as session:
        session.add_all([
            UserAccount(
                id="report-owner",
                tenant_id="tenant-a",
                username="Report owner",
                email="OWNER@EXAMPLE.COM",
                attributes={"email_verified": True},
            ),
            Organization(
                id="organization-a",
                tenant_id="tenant-a",
                name="Tenant A",
                slug="tenant-a",
                owner_user_id="report-owner",
                status="active",
                settings={},
            ),
            ReconciliationMatch(
                id="match-digest-a",
                tenant_id="tenant-a",
                transaction_id="txn-a",
                matched_record={},
                matching_rules=[],
                match_score=1,
                match_timestamp=now,
                engine_version="test",
                status="MATCHED",
                processing_latency_ms=1,
            ),
            ReconciliationMatch(
                id="match-digest-b",
                tenant_id="tenant-a",
                transaction_id="txn-b",
                matched_record=None,
                matching_rules=[],
                match_score=0,
                match_timestamp=now,
                engine_version="test",
                status="UNMATCHED",
                processing_latency_ms=1,
            ),
            ReconciliationMatch(
                id="match-digest-c",
                tenant_id="tenant-a",
                transaction_id="txn-c",
                matched_record=None,
                matching_rules=[],
                match_score=0,
                match_timestamp=now,
                engine_version="test",
                status="MISMATCH",
                processing_latency_ms=1,
            ),
            TenantWorkflowRecord(
                id="report-definition-digest",
                tenant_id="tenant-a",
                domain="report_definition",
                status="scheduled",
                title="Reconciliation summary",
                description=None,
                payload={
                    "report_type": "reconciliation_summary",
                    "schedule": {
                        "cadence": "daily",
                        "timezone": "Africa/Nairobi",
                        "enabled": True,
                        "email_digest": True,
                        "next_run_at": (now - timedelta(minutes=1)).isoformat(),
                    },
                },
                created_by="report-owner",
                updated_by="report-owner",
                created_at=now - timedelta(days=1),
                updated_at=now - timedelta(days=1),
            ),
        ])
        session.commit()

    stats = run_due_workflows(factory, now=now)
    assert stats["dispatched"] == 1
    assert len(sent) == 1
    assert sent[0]["template"] == "reconciliation_digest"
    assert sent[0]["to"] == "owner@example.com"
    assert sent[0]["tenant_id"] == "tenant-a"
    assert sent[0]["matched_count"] == 1
    assert sent[0]["unmatched_count"] == 1
    assert sent[0]["exception_count"] == 1
    assert sent[0]["dashboard_url"] == "/reconciliation"
    with factory() as session:
        report = session.query(TenantWorkflowRecord).filter_by(
            tenant_id="tenant-a",
            domain="report_run",
        ).one()
        assert report.payload["email_digest"]["status"] == "accepted"
    second = run_due_workflows(factory, now=now)
    assert second["dispatched"] == 0
    assert len(sent) == 1
    engine.dispose()


def test_queued_reconciliation_run_executes_and_completes_when_no_transactions_are_pending(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'empty-run.db'}")
    Base.metadata.create_all(engine)
    AuditBase.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    now = datetime(2026, 10, 18, 12, 0, tzinfo=timezone.utc)
    with factory() as session:
        session.add(TenantWorkflowRecord(
            id="run-empty-a",
            tenant_id="tenant-a",
            domain="reconciliation_run",
            status="queued",
            title="Scheduled sweep",
            description=None,
            payload={"execution_status": "queued_for_reconciliation_worker"},
            created_by="workflow_scheduler",
            updated_by="workflow_scheduler",
            created_at=now - timedelta(minutes=1),
            updated_at=now - timedelta(minutes=1),
        ))
        session.commit()

    stats = process_queued_reconciliation_runs(factory, now=now)
    assert stats["claimed"] == 1
    assert stats["completed"] == 1
    with factory() as session:
        run = session.get(TenantWorkflowRecord, "run-empty-a")
        assert run.status == "completed"
        assert run.payload["execution_status"] == "completed"
        assert run.payload["progress"]["pending_remaining"] == 0
    engine.dispose()


def test_queued_run_processes_only_pending_transactions_for_its_tenant(tmp_path, monkeypatch):
    import reconciliation_job

    engine = create_engine(f"sqlite:///{tmp_path / 'pending-run.db'}")
    Base.metadata.create_all(engine)
    AuditBase.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    now = datetime(2026, 10, 18, 12, 0, tzinfo=timezone.utc)
    captured = {}

    with factory() as session:
        session.add(Transaction(
            id="txn-run-a",
            trans_id="MPESA-RUN-A",
            tenant_id="tenant-a",
            provider_account_id="account-a",
            provider="mpesa",
            idempotency_key="transid:MPESA-RUN-A",
            provider_transaction_id="MPESA-RUN-A",
            external_reference="LEDGER-RUN-A",
            trans_amount="10.00",
            currency="KES",
            msisdn="254700000001",
            business_short_code="123456",
            trans_time="20261018120000",
            raw_payload={"TransID": "MPESA-RUN-A"},
            status="RECEIVED",
            lifecycle_stage="STORED",
            version=1,
            created_at=now - timedelta(minutes=10),
        ))
        session.add(ProcessedTransaction(
            id="pt-run-a",
            daraja_trans_id="MPESA-RUN-A",
            tenant_id="tenant-a",
            provider_account_id="account-a",
            status="stored",
            reconciliation_status="pending",
            received_at=now - timedelta(minutes=10),
        ))
        session.add(TenantWorkflowRecord(
            id="run-pending-a",
            tenant_id="tenant-a",
            domain="reconciliation_run",
            status="queued",
            title="Pending transaction sweep",
            description=None,
            payload={"execution_status": "queued_for_reconciliation_worker", "max_transactions": 100},
            created_by="workflow_scheduler",
            updated_by="workflow_scheduler",
            created_at=now - timedelta(minutes=1),
            updated_at=now - timedelta(minutes=1),
        ))
        session.commit()

    monkeypatch.setattr(reconciliation_job, "AuditSession", factory)

    class FakeRegistry:
        @classmethod
        def from_env(cls, **_kwargs):
            return cls()

        def get_connector(self, tenant_id):
            assert tenant_id == "tenant-a"
            return object()

    def fake_process(event, consumer, producer, connector_registry, reconciliation_run_id=None):
        captured["event"] = event
        captured["run_id"] = reconciliation_run_id
        with factory() as session:
            record = session.query(ProcessedTransaction).filter_by(
                tenant_id="tenant-a", daraja_trans_id="MPESA-RUN-A"
            ).one()
            record.reconciliation_status = "completed"
            record.reconciliation_completed_at = now
            session.commit()
        return True

    monkeypatch.setattr(reconciliation_job, "ConnectorRegistry", FakeRegistry)
    monkeypatch.setattr(reconciliation_job, "_process_message_unbounded", fake_process)

    stats = process_queued_reconciliation_runs(factory, now=now)
    assert stats["claimed"] == 1
    assert stats["completed"] == 1
    assert stats["transactions_attempted"] == 1
    assert captured["run_id"] == "run-pending-a"
    assert captured["event"]["tenant_id"] == "tenant-a"
    with factory() as session:
        run = session.get(TenantWorkflowRecord, "run-pending-a")
        assert run.status == "completed"
        assert run.payload["progress"]["transactions_attempted"] == 1
    engine.dispose()


def test_workflow_scheduler_posts_status_monitor_with_dedicated_token(monkeypatch):
    monkeypatch.setenv("PESAGUARD_STATUS_MONITOR_TOKEN", "monitor-token-with-at-least-32-characters")
    monkeypatch.setenv("PESAGUARD_API_URL", "https://api.pesaguard.co.ke/")
    calls = []

    class Response:
        status_code = 200
        def raise_for_status(self):
            return None

    def fake_post(url, headers, timeout):
        calls.append((url, headers, timeout))
        return Response()

    monkeypatch.setattr(workflow_scheduler.requests, "post", fake_post)
    assert run_public_status_monitor() is True
    assert calls[0][0] == "https://api.pesaguard.co.ke/public/status/monitor"
    assert calls[0][1]["Authorization"] == "Bearer monitor-token-with-at-least-32-characters"
    assert calls[0][2] == (3, 20)


def test_workflow_scheduler_skips_status_monitor_without_token(monkeypatch):
    monkeypatch.delenv("PESAGUARD_STATUS_MONITOR_TOKEN", raising=False)
    assert run_public_status_monitor() is False
