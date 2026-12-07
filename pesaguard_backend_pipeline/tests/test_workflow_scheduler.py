from datetime import datetime, timedelta, timezone
from decimal import Decimal
import hashlib
import json

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from action_audit import ActionAuditEntry, Base as AuditBase
from models import (
    Base,
    EmailNotification,
    ExpectedLedgerEntry,
    ImportJob,
    MpesaCallbackInboxEvent,
    Organization,
    OrganizationMembership,
    OrganizationInvitation,
    ProcessedTransaction,
    ReconciliationMatch,
    Transaction,
    TransactionOutbox,
    UserAccount,
)
from pesaguard_backend_pipeline.communications.models import (
    CommunicationEmailDeliveryCapability,
    CommunicationNotification,
    CommunicationOtpChallenge,
    CommunicationOutboxEntry,
    CommunicationPreference,
)
from workflow_models import ReconciliationBatchRunItem, TenantWorkflowRecord
from reconciliation_sources import expected_ledger_snapshot_digest
from workflow_scheduler import (
    process_queued_reconciliation_runs,
    queue_pending_mpesa_callback_drain,
    queue_pending_transaction_outbox_drain,
    run_due_workflows,
    run_public_status_monitor,
)
import workflow_scheduler


def test_due_reconciliation_schedule_snapshots_sources_and_queues_run(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'scheduler.db'}")
    Base.metadata.create_all(engine)
    AuditBase.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    now = datetime(2026, 10, 18, 12, 0, tzinfo=timezone.utc)
    due = (now - timedelta(hours=1)).isoformat()

    with factory() as session:
        session.add(Organization(
            id="organization-a",
            tenant_id="tenant-a",
            name="Organization A",
            slug="organization-a",
            owner_user_id="user-a",
            status="active",
            settings={},
        ))
        session.add_all([
            Transaction(
                id="scheduled-txn-a",
                trans_id="MPESA-SCHEDULED-A",
                tenant_id="tenant-a",
                organization_id="organization-a",
                provider_account_id="account-a",
                provider="mpesa",
                idempotency_key="transid:MPESA-SCHEDULED-A",
                provider_transaction_id="MPESA-SCHEDULED-A",
                trans_amount=Decimal("25.00"),
                currency="KES",
                msisdn="254700000001",
                business_short_code="123456",
                trans_time="20261017100000",
                raw_payload={"TransID": "MPESA-SCHEDULED-A"},
                status="RECEIVED",
                lifecycle_stage="STORED",
                version=1,
                created_at=now - timedelta(hours=2),
            ),
            ProcessedTransaction(
                id="scheduled-pt-a",
                daraja_trans_id="MPESA-SCHEDULED-A",
                tenant_id="tenant-a",
                provider_account_id="account-a",
                status="stored",
                reconciliation_status="pending",
                received_at=now - timedelta(hours=2),
            ),
            ImportJob(
                id="scheduled-ledger-a",
                tenant_id="tenant-a",
                organization_id="organization-a",
                source="expected_ledger",
                filename="ledger.csv",
                file_format="csv",
                object_key="tenant-a/scheduled-ledger.csv",
                status="completed",
                records_received=1,
                records_valid=1,
                records_failed=0,
            ),
            ExpectedLedgerEntry(
                id="scheduled-ledger-row-a",
                tenant_id="tenant-a",
                organization_id="organization-a",
                import_id="scheduled-ledger-a",
                row_number=1,
                expected_reference="LEDGER-SCHEDULED-A",
                expected_reference_normalized="ledger-scheduled-a",
                expected_amount=Decimal("25.00"),
                currency="KES",
                payer_phone="254700000001",
                expected_at=now - timedelta(hours=2),
                due_at=now - timedelta(hours=2),
            ),
        ])
        session.add(TenantWorkflowRecord(
            id="schedule-a",
            tenant_id="tenant-a",
            organization_id="organization-a",
            domain="scheduled_reconciliation",
            status="scheduled",
            title="Daily M-Pesa reconciliation",
            description=None,
            payload={
                "cadence": "daily",
                "timezone": "Africa/Nairobi",
                "enabled": True,
                "next_run_at": due,
                "provider_account_id": "account-a",
                "expected_ledger_import_id": "scheduled-ledger-a",
                "lookback_days": 1,
                "matching_configuration": {"date_tolerance_days": 0},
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
        schedule = session.get(TenantWorkflowRecord, "schedule-a")
        runs = session.query(TenantWorkflowRecord).filter_by(tenant_id="tenant-a", domain="reconciliation_run").all()
        assert len(runs) == 1
        assert runs[0].organization_id == "organization-a"
        assert runs[0].status == "queued"
        assert runs[0].payload["execution_status"] == "queued_for_reconciliation_worker"
        assert runs[0].payload["input_scope"]["scope_status"] == "validated"
        assert runs[0].payload["input_scope"]["organization_id"] == "organization-a"
        assert len(runs[0].payload["matching_configuration_sha256"]) == 64
        assert runs[0].payload["input_scope"]["transaction_count"] == 1
        assert session.query(ReconciliationBatchRunItem).filter_by(run_id=runs[0].id).count() == 1
        assert schedule.payload["next_run_at"] > now.isoformat()
        audit_entries = session.query(ActionAuditEntry).filter_by(
            tenant_id="tenant-a",
            resource_id="schedule-a",
        ).all()
        assert len(audit_entries) == 1
        assert audit_entries[0].action == "reconciliation_run.queued"

    # The advanced next-run timestamp prevents a second dispatcher cycle from duplicating this occurrence.
    second = run_due_workflows(factory, now=now)
    assert second["dispatched"] == 0
    with factory() as session:
        assert session.query(TenantWorkflowRecord).filter_by(tenant_id="tenant-a", domain="reconciliation_run").count() == 1
    engine.dispose()


def test_scheduler_requeues_due_mpesa_callbacks_and_skips_completed_events(
    tmp_path,
    monkeypatch,
):
    engine = create_engine(f"sqlite:///{tmp_path / 'mpesa-callback-scheduler.db'}")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    now = datetime(2026, 12, 3, 12, 0, tzinfo=timezone.utc)
    queued = []
    monkeypatch.setattr(
        workflow_scheduler,
        "enqueue_mpesa_callback_drain",
        lambda *, limit: queued.append(limit) or {"status": "queued"},
    )

    with factory() as session:
        session.add(MpesaCallbackInboxEvent(
            id="callback-event-1",
            tenant_id="tenant-a",
            environment="sandbox",
            provider_account_scope="sandbox:integration-a",
            provider_transaction_id="TX-1",
            payload_hash="a" * 64,
            payload_ciphertext="encrypted",
            available_at=now - timedelta(seconds=1),
        ))
        session.commit()

    result = queue_pending_mpesa_callback_drain(factory, now=now, limit=17)
    assert result == {"status": "queued", "eligible": 1}
    assert queued == [17]

    with factory() as session:
        event = session.get(MpesaCallbackInboxEvent, "callback-event-1")
        event.status = "processed"
        session.commit()

    idle = queue_pending_mpesa_callback_drain(factory, now=now, limit=17)
    assert idle == {"status": "idle", "eligible": 0}
    assert queued == [17]
    engine.dispose()


def test_scheduler_requeues_due_or_expired_transaction_outbox_rows(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 'transaction-outbox-scheduler.db'}")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    now = datetime(2026, 12, 3, 12, 0, tzinfo=timezone.utc)
    queued = []
    monkeypatch.setattr(
        workflow_scheduler,
        "enqueue_transaction_outbox_drain",
        lambda: queued.append(True) or {"status": "queued"},
    )

    with factory() as session:
        session.add_all([
            TransactionOutbox(
                id="outbox-pending",
                tenant_id="tenant-a",
                event_key="event-pending",
                topic="transactions",
                payload={"TransID": "TX-1"},
                status="pending",
                available_at=now - timedelta(seconds=1),
            ),
            TransactionOutbox(
                id="outbox-expired-lease",
                tenant_id="tenant-a",
                event_key="event-expired",
                topic="transactions",
                payload={"TransID": "TX-2"},
                status="processing",
                available_at=now - timedelta(minutes=5),
                locked_until=now - timedelta(seconds=1),
            ),
            TransactionOutbox(
                id="outbox-active-lease",
                tenant_id="tenant-a",
                event_key="event-active",
                topic="transactions",
                payload={"TransID": "TX-3"},
                status="processing",
                available_at=now - timedelta(minutes=5),
                locked_until=now + timedelta(minutes=1),
            ),
        ])
        session.commit()

    result = queue_pending_transaction_outbox_drain(factory, now=now, limit=17)

    assert result == {"status": "queued", "eligible": 2}
    assert queued == [True]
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
                organization_id="organization-a",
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
                organization_id="organization-b",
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


def test_reconciliation_digest_requires_opt_in_and_uses_verified_tenant_recipient(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'digest-scheduler.db'}")
    Base.metadata.create_all(engine)
    AuditBase.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    now = datetime(2026, 10, 18, 12, 0, tzinfo=timezone.utc)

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
            CommunicationPreference(
                id="preference-digest-a",
                tenant_id="tenant-a",
                recipient="owner@example.com",
                channels=["email"],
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
    with factory() as session:
        report = session.query(TenantWorkflowRecord).filter_by(
            tenant_id="tenant-a",
            domain="report_run",
        ).one()
        assert report.payload["email_digest"]["status"] == "queued"
        notification = session.query(CommunicationNotification).one()
        outbox = session.query(CommunicationOutboxEntry).filter_by(
            notification_id=notification.id,
        ).one()
        assert notification.tenant_id == "tenant-a"
        assert notification.recipient == "owner@example.com"
        assert notification.template_id == "email.catalog.daily_reconciliation_summary"
        assert notification.status == "queued"
        assert notification.metadata_json["catalog_key"] == "daily_reconciliation_summary"
        assert "2026-10-18" in notification.metadata_json["subject"]
        assert outbox.status == "pending"
    second = run_due_workflows(factory, now=now)
    assert second["dispatched"] == 0
    with factory() as session:
        assert session.query(CommunicationNotification).count() == 1
    engine.dispose()


def test_weekly_reconciliation_digest_uses_weekly_results_and_catalog_template(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'weekly-digest-scheduler.db'}")
    Base.metadata.create_all(engine)
    AuditBase.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    now = datetime(2026, 10, 18, 12, 0, tzinfo=timezone.utc)

    with factory() as session:
        session.add_all([
            UserAccount(
                id="weekly-report-owner",
                tenant_id="tenant-weekly",
                username="Weekly report owner",
                email="WEEKLY@EXAMPLE.COM",
                attributes={"email_verified": True},
            ),
            Organization(
                id="organization-weekly",
                tenant_id="tenant-weekly",
                name="Weekly Tenant",
                slug="weekly-tenant",
                owner_user_id="weekly-report-owner",
                status="active",
                settings={},
            ),
            OrganizationMembership(
                id="membership-weekly-owner",
                tenant_id="tenant-weekly",
                user_id="weekly-report-owner",
                organization_id="organization-weekly",
                role="owner",
                active=True,
            ),
            CommunicationPreference(
                id="preference-weekly-digest",
                tenant_id="tenant-weekly",
                recipient="weekly@example.com",
                channels=["email"],
            ),
            TenantWorkflowRecord(
                id="weekly-report-definition",
                tenant_id="tenant-weekly",
                domain="report_definition",
                status="scheduled",
                title="Weekly reconciliation summary",
                description=None,
                payload={
                    "report_type": "reconciliation_summary",
                    "schedule": {
                        "cadence": "weekly",
                        "timezone": "Africa/Nairobi",
                        "enabled": True,
                        "email_digest": True,
                        "next_run_at": (now - timedelta(minutes=1)).isoformat(),
                    },
                },
                created_by="weekly-report-owner",
                updated_by="weekly-report-owner",
                created_at=now - timedelta(days=8),
                updated_at=now - timedelta(days=8),
            ),
        ])
        for identifier, status, timestamp in [
            ("weekly-match", "MATCHED", now),
            ("weekly-unmatched", "UNMATCHED", now),
            ("weekly-mismatch", "MISMATCH", now),
            ("weekly-partial", "PARTIAL", now),
            ("previous-mismatch", "MISMATCH", now - timedelta(days=8)),
        ]:
            session.add(ReconciliationMatch(
                id=identifier,
                tenant_id="tenant-weekly",
                transaction_id=identifier,
                matched_record={} if status == "MATCHED" else None,
                matching_rules=[],
                match_score=1 if status == "MATCHED" else 0,
                match_timestamp=timestamp,
                engine_version="test",
                status=status,
                processing_latency_ms=1,
            ))
        session.add(ReconciliationMatch(
            id="other-tenant-weekly-match",
            tenant_id="other-tenant",
            transaction_id="other-tenant-weekly-match",
            matched_record={},
            matching_rules=[],
            match_score=1,
            match_timestamp=now,
            engine_version="test",
            status="MATCHED",
            processing_latency_ms=1,
        ))
        session.add_all([
            TenantWorkflowRecord(
                id="weekly-investigation",
                tenant_id="tenant-weekly",
                organization_id="organization-weekly",
                owner_user_id="weekly-report-owner",
                domain="fraud_investigation",
                status="in_progress",
                title="Active investigation",
                payload={},
                created_by="weekly-report-owner",
                updated_by="weekly-report-owner",
            ),
            TenantWorkflowRecord(
                id="weekly-failed-run",
                tenant_id="tenant-weekly",
                organization_id="organization-weekly",
                domain="reconciliation_run",
                status="failed",
                title="Failed scheduled reconciliation",
                payload={},
                created_by="weekly-report-owner",
                updated_by="weekly-report-owner",
                created_at=now,
                updated_at=now,
            ),
            TenantWorkflowRecord(
                id="weekly-quality-finding",
                tenant_id="tenant-weekly",
                domain="data_quality_finding",
                status="open",
                title="High severity data quality finding",
                payload={"severity": "high"},
                created_by="weekly-report-owner",
                updated_by="weekly-report-owner",
                created_at=now,
                updated_at=now,
            ),
            TenantWorkflowRecord(
                id="weekly-low-quality-finding",
                tenant_id="tenant-weekly",
                domain="data_quality_finding",
                status="open",
                title="Low severity data quality finding",
                payload={"severity": "low"},
                created_by="weekly-report-owner",
                updated_by="weekly-report-owner",
                created_at=now,
                updated_at=now,
            ),
            TenantWorkflowRecord(
                id="other-tenant-quality-finding",
                tenant_id="other-tenant",
                domain="data_quality_finding",
                status="open",
                title="Other tenant critical data quality finding",
                payload={"severity": "critical"},
                created_by="other-tenant-user",
                updated_by="other-tenant-user",
                created_at=now,
                updated_at=now,
            ),
        ])
        session.commit()

    stats = run_due_workflows(factory, now=now)
    assert stats["dispatched"] == 1
    with factory() as session:
        report = session.query(TenantWorkflowRecord).filter_by(
            tenant_id="tenant-weekly",
            domain="report_run",
        ).one()
        assert report.payload["email_digest"]["status"] == "queued"
        notification = session.query(CommunicationNotification).one()
        assert notification.template_id == "email.catalog.weekly_reconciliation_summary"
        assert notification.metadata_json["catalog_key"] == "weekly_reconciliation_summary"
        assert "2026-10-12 to 2026-10-18" in notification.metadata_json["subject"]
        assert "Total records evaluated.: 4" in notification.metadata_json["text"]
        assert "Weekly match rate.: 25.0%" in notification.metadata_json["text"]
        assert "Exception trend.: Up by 1 from the previous week." in notification.metadata_json["text"]
        assert "Outstanding investigations.: 1" in notification.metadata_json["text"]
        assert "Failed reconciliation runs.: 1" in notification.metadata_json["text"]
        assert "Significant data quality issues.: 1" in notification.metadata_json["text"]
        assert session.query(CommunicationOutboxEntry).filter_by(
            notification_id=notification.id,
            status="pending",
        ).count() == 1
    engine.dispose()


def test_queued_reconciliation_run_executes_and_completes_when_no_transactions_are_pending(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'empty-run.db'}")
    Base.metadata.create_all(engine)
    AuditBase.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    now = datetime(2026, 10, 18, 12, 0, tzinfo=timezone.utc)
    with factory() as session:
        session.add_all([
            UserAccount(
                id="run-owner",
                tenant_id="tenant-a",
                username="Run owner",
                email="run-owner@example.com",
                attributes={"email_verified": True},
            ),
            Organization(
                id="organization-run-a",
                tenant_id="tenant-a",
                name="Run Tenant",
                slug="run-tenant",
                owner_user_id="run-owner",
                status="active",
                settings={},
            ),
            CommunicationPreference(
                id="preference-run-owner",
                tenant_id="tenant-a",
                recipient="run-owner@example.com",
                channels=["email"],
            ),
            TenantWorkflowRecord(
                id="run-empty-a",
                tenant_id="tenant-a",
                organization_id="organization-run-a",
                domain="reconciliation_run",
                status="queued",
                title="Scheduled sweep",
                description=None,
                payload={"execution_status": "queued_for_reconciliation_worker"},
                created_by="run-owner",
                updated_by="run-owner",
                created_at=now - timedelta(minutes=1),
                updated_at=now - timedelta(minutes=1),
            ),
        ])
        session.commit()

    stats = process_queued_reconciliation_runs(factory, now=now)
    assert stats["claimed"] == 1
    assert stats["failed"] == 1
    with factory() as session:
        run = session.get(TenantWorkflowRecord, "run-empty-a")
        assert run.status == "failed"
        assert run.payload["execution_status"] == "failed"
        assert run.payload["failure_reason"] == "reconciliation_input_snapshot_missing_or_incomplete"
        notifications = session.query(CommunicationNotification).order_by(
            CommunicationNotification.template_id,
        ).all()
        assert [notification.template_id for notification in notifications] == [
            "email.catalog.reconciliation_failed",
            "email.catalog.reconciliation_run_started",
        ]
        started = next(item for item in notifications if item.metadata_json["catalog_key"] == "reconciliation_run_started")
        completed = next(item for item in notifications if item.metadata_json["catalog_key"] == "reconciliation_failed")
        assert "Run Tenant" in started.metadata_json["subject"]
        assert "Current run status.: running" in started.metadata_json["text"]
        assert "failed" in completed.metadata_json["text"].lower()
        assert session.query(CommunicationOutboxEntry).filter(
            CommunicationOutboxEntry.notification_id.in_([item.id for item in notifications]),
            CommunicationOutboxEntry.status == "pending",
        ).count() == 2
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
        session.add_all([
            UserAccount(
                id="pending-run-owner",
                tenant_id="tenant-a",
                username="Pending run owner",
                email="pending-run@example.com",
                attributes={"email_verified": True},
            ),
            Organization(
                id="pending-run-organization",
                tenant_id="tenant-a",
                name="Pending run tenant",
                slug="pending-run-tenant",
                owner_user_id="pending-run-owner",
                status="active",
                settings={},
            ),
            CommunicationPreference(
                id="pending-run-preference",
                tenant_id="tenant-a",
                recipient="pending-run@example.com",
                channels=["email"],
            ),
        ])
        session.add(Transaction(
            id="txn-run-a",
            trans_id="MPESA-RUN-A",
            tenant_id="tenant-a",
            organization_id="pending-run-organization",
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
        session.add(ImportJob(
            id="pending-run-ledger",
            tenant_id="tenant-a",
            organization_id="pending-run-organization",
            source="expected_ledger",
            filename="ledger.csv",
            file_format="csv",
            object_key="tenant-a/pending-run-ledger.csv",
            status="completed",
            records_received=1,
            records_valid=1,
            records_failed=0,
        ))
        session.flush()
        session.add(ExpectedLedgerEntry(
            id="pending-run-ledger-row",
            tenant_id="tenant-a",
            organization_id="pending-run-organization",
            import_id="pending-run-ledger",
            row_number=1,
            expected_reference="LEDGER-RUN-A",
            expected_reference_normalized="ledger-run-a",
            expected_amount=Decimal("10.00"),
            currency="KES",
            payer_phone="254700000001",
            expected_at=now - timedelta(minutes=10),
            due_at=now - timedelta(minutes=10),
        ))
        session.flush()
        ledger_count, ledger_digest = expected_ledger_snapshot_digest(
            session, "tenant-a", "pending-run-organization", "pending-run-ledger"
        )
        matching_snapshot = {
            "date_tolerance_days": 0,
            "amount_tolerance": "exact",
            "reference_normalization": "trim_case_insensitive",
            "duplicate_handling": "flag",
            "partial_matching": "preserve_unresolved",
        }
        matching_digest = hashlib.sha256(json.dumps(
            matching_snapshot, sort_keys=True, separators=(",", ":"),
        ).encode()).hexdigest()
        session.add(TenantWorkflowRecord(
            id="run-pending-a",
            tenant_id="tenant-a",
            organization_id="pending-run-organization",
            domain="reconciliation_run",
            status="queued",
            title="Pending transaction sweep",
            description=None,
            payload={
                "execution_status": "queued_for_reconciliation_worker",
                "max_transactions": 100,
                "provider_account_id": "account-a",
                "expected_ledger_import_id": "pending-run-ledger",
                "matching_rule_snapshot": matching_snapshot,
                "matching_configuration_sha256": matching_digest,
                "start_at": (now - timedelta(minutes=15)).isoformat(),
                "end_at": now.isoformat(),
                "input_scope": {
                    "organization_id": "pending-run-organization",
                    "provider": "mpesa",
                    "provider_account_id": "account-a",
                    "expected_ledger_import_id": "pending-run-ledger",
                    "start_at": (now - timedelta(minutes=15)).isoformat(),
                    "end_at": now.isoformat(),
                    "transaction_count": 1,
                    "expected_ledger_entry_count": ledger_count,
                    "expected_ledger_sha256": ledger_digest,
                    "transaction_ids_sha256": hashlib.sha256(b"txn-run-a").hexdigest(),
                },
            },
            created_by="pending-run-owner",
            updated_by="pending-run-owner",
            created_at=now - timedelta(minutes=1),
            updated_at=now - timedelta(minutes=1),
        ))
        session.add(ReconciliationBatchRunItem(
            id="run-item-a",
            tenant_id="tenant-a",
            run_id="run-pending-a",
            transaction_id="txn-run-a",
            status="queued",
            created_at=now - timedelta(minutes=1),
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

    def fake_process(
        event,
        consumer,
        producer,
        connector_registry,
        reconciliation_run_id=None,
        reconciliation_run_options=None,
        transaction_record_id=None,
    ):
        captured["event"] = event
        captured["run_id"] = reconciliation_run_id
        with factory() as session:
            record = session.query(ProcessedTransaction).filter_by(
                tenant_id="tenant-a", daraja_trans_id="MPESA-RUN-A"
            ).one()
            session.add(ReconciliationMatch(
                id="match-run-a",
                tenant_id="tenant-a",
                reconciliation_run_id="run-pending-a",
                transaction_id="MPESA-RUN-A",
                transaction_record_id=transaction_record_id,
                matched_record={},
                matching_rules=[],
                match_score=1,
                match_timestamp=now,
                engine_version="test",
                status="MATCHED",
                processing_latency_ms=1,
            ))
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
        assert run.payload["progress"]["match_status_counts"] == {"MATCHED": 1}
        completed = session.query(CommunicationNotification).filter_by(
            template_id="email.catalog.reconciliation_completed",
        ).one()
        assert "Total records evaluated.: 1" in completed.metadata_json["text"]
        assert "Matched records.: 1" in completed.metadata_json["text"]
        assert "Match rate.: 100.0%" in completed.metadata_json["text"]
    engine.dispose()


def test_failed_reconciliation_run_queues_safe_catalog_email_for_verified_requester(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'failed-run-email.db'}")
    Base.metadata.create_all(engine)
    AuditBase.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    now = datetime(2026, 10, 18, 12, 0, tzinfo=timezone.utc)

    with factory() as session:
        session.add_all([
            UserAccount(
                id="reconciliation-owner",
                tenant_id="tenant-a",
                username="Reconciliation owner",
                email="OWNER@EXAMPLE.COM",
                attributes={"email_verified": True},
            ),
            Organization(
                id="reconciliation-organization",
                tenant_id="tenant-a",
                name="Reconciliation tenant",
                slug="reconciliation-tenant",
                owner_user_id="reconciliation-owner",
                status="active",
                settings={},
            ),
            TenantWorkflowRecord(
                id="reconciliation-schedule",
                tenant_id="tenant-a",
                domain="scheduled_reconciliation",
                status="scheduled",
                title="Daily reconciliation",
                description=None,
                payload={"cadence": "daily", "timezone": "Africa/Nairobi"},
                created_by="reconciliation-owner",
                updated_by="reconciliation-owner",
                created_at=now - timedelta(days=1),
                updated_at=now - timedelta(days=1),
            ),
            ProcessedTransaction(
                id="pending-without-transaction",
                daraja_trans_id="MPESA-MISSING",
                tenant_id="tenant-a",
                provider_account_id="account-a",
                status="stored",
                reconciliation_status="pending",
                received_at=now - timedelta(minutes=10),
            ),
            TenantWorkflowRecord(
                id="failed-reconciliation-run",
                tenant_id="tenant-a",
                organization_id="reconciliation-organization",
                domain="reconciliation_run",
                status="queued",
                title="Scheduled reconciliation run",
                description=None,
                payload={
                    "schedule_id": "reconciliation-schedule",
                    "execution_status": "queued_for_reconciliation_worker",
                },
                created_by="workflow_scheduler",
                updated_by="workflow_scheduler",
                created_at=now - timedelta(minutes=1),
                updated_at=now - timedelta(minutes=1),
            ),
        ])
        session.commit()

    stats = process_queued_reconciliation_runs(factory, now=now)
    assert stats["failed"] == 1
    with factory() as session:
        run = session.get(TenantWorkflowRecord, "failed-reconciliation-run")
        notification = session.query(CommunicationNotification).one()
        outbox = session.query(CommunicationOutboxEntry).filter_by(
            notification_id=notification.id,
        ).one()
        assert run.status == "failed"
        assert run.payload["failure_reason"] == "reconciliation_input_snapshot_missing_or_incomplete"
        assert notification.template_id == "email.catalog.reconciliation_failed"
        assert notification.tenant_id == "tenant-a"
        assert notification.recipient == "owner@example.com"
        assert "Validated reconciliation input scope unavailable" in notification.metadata_json["text"]
        assert "pending_transaction_payload_missing" not in notification.metadata_json["text"]
        assert outbox.status == "pending"
    second = process_queued_reconciliation_runs(factory, now=now)
    assert second["failed"] == 0
    with factory() as session:
        assert session.query(CommunicationNotification).count() == 1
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


def test_scheduled_auth_reminders_enqueue_encrypted_replay_once(tmp_path, monkeypatch):
    import base64
    import hashlib
    import secrets
    from urllib.parse import parse_qs, urlsplit

    from pesaguard_backend_pipeline.communications.worker import process_outbox_once
    from pesaguard.workers.notifications.delivery_capabilities import (
        create_invitation_issuance_capability,
    )
    from pesaguard.workers.notifications import secure_reminders

    engine = create_engine(f"sqlite:///{tmp_path / 'account-email-reminders.db'}")
    Base.metadata.create_all(engine)
    AuditBase.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    now = datetime.now(timezone.utc)
    monkeypatch.setenv(
        "PESAGUARD_EMAIL_DELIVERY_ENCRYPTION_KEY",
        base64.b64encode(b"e" * 32).decode(),
    )
    monkeypatch.setenv("PESAGUARD_EMAIL_DELIVERY_KEY_VERSION", "1")
    old_token = secrets.token_urlsafe(32)
    with factory() as session:
        session.add_all([
            UserAccount(
                id="pending-reminder-user",
                tenant_id="tenant-reminders",
                username="Pending user",
                email="pending@example.com",
                status="pending_verification",
                attributes={"email_verified": False},
                created_at=now - timedelta(hours=30),
            ),
            UserAccount(
                id="invitation-reminder-inviter",
                tenant_id="tenant-reminders",
                username="Workspace inviter",
                email="inviter@example.com",
                status="active",
                attributes={"email_verified": True},
                created_at=now - timedelta(days=10),
            ),
            Organization(
                id="reminder-organization",
                tenant_id="tenant-reminders",
                name="Reminder Organization",
                slug="reminder-organization",
                owner_user_id="invitation-reminder-inviter",
                status="active",
                settings={},
            ),
            OrganizationInvitation(
                id="expiring-reminder-invitation",
                tenant_id="tenant-reminders",
                organization_id="reminder-organization",
                email="invitee@example.com",
                role="analyst",
                invitation_type="team",
                purpose="TEAM_MEMBER",
                token_digest=hashlib.sha256(old_token.encode()).hexdigest(),
                status="pending",
                provider_status="accepted",
                invited_by_user_id="invitation-reminder-inviter",
                created_at=now - timedelta(days=5),
                expires_at=now + timedelta(days=2),
            ),
        ])
        invitation = session.get(
            OrganizationInvitation,
            "expiring-reminder-invitation",
        )
        create_invitation_issuance_capability(session, invitation, old_token)
        session.commit()

    verification_messages = []
    invitation_messages = []

    def send_verification(**kwargs):
        verification_messages.append(kwargs)
        if len(verification_messages) == 1:
            return type(
                "Result",
                (),
                {
                    "ok": False,
                    "provider": "resend",
                    "error_code": "PROVIDER_TIMEOUT",
                    "retryable": True,
                    "fallback_used": False,
                },
            )()
        return type(
            "Result",
            (),
            {
                "ok": True,
                "provider": "resend",
                "message_id": "verify-message",
                "fallback_used": False,
            },
        )()

    def send_invitation(**kwargs):
        invitation_messages.append(kwargs)
        return type(
            "Result",
            (),
            {
                "ok": True,
                "provider": "resend",
                "message_id": f"invite-{len(invitation_messages)}",
                "fallback_used": False,
            },
        )()

    monkeypatch.setattr(
        secure_reminders,
        "send_verification_reminder_email",
        send_verification,
    )
    monkeypatch.setattr(
        secure_reminders,
        "send_team_invitation_expiring_email",
        send_invitation,
    )
    result = workflow_scheduler.queue_account_email_reminders(factory, now=now)
    assert result == {
        "verification_attempted": 1,
        "invitation_attempted": 1,
        "failed": 0,
    }
    assert verification_messages == []
    assert invitation_messages == []

    with factory() as session:
        invitation = session.get(OrganizationInvitation, "expiring-reminder-invitation")
        challenge = session.query(CommunicationOtpChallenge).filter_by(
            tenant_id="tenant-reminders",
            recipient="pending@example.com",
            purpose="email_verification",
        ).one()
        assert invitation.token_digest == hashlib.sha256(old_token.encode()).hexdigest()
        assert invitation.resend_count == 0
        assert len(challenge.code_hash) == 64
        reminders = session.query(CommunicationNotification).filter(
            CommunicationNotification.tenant_id == "tenant-reminders",
            CommunicationNotification.template_id.in_(
                (
                    "email.secure.verification_reminder",
                    "email.secure.invitation_expiring",
                )
            ),
        ).all()
        assert len(reminders) == 2
        assert all(reminder.status == "queued" for reminder in reminders)
        assert session.query(CommunicationOutboxEntry).filter(
            CommunicationOutboxEntry.notification_id.in_(
                [reminder.id for reminder in reminders]
            ),
            CommunicationOutboxEntry.status == "pending",
        ).count() == 2
        capabilities = session.query(CommunicationEmailDeliveryCapability).filter(
            CommunicationEmailDeliveryCapability.notification_id.in_(
                [reminder.id for reminder in reminders]
            )
        ).all()
        assert len(capabilities) == 2
        assert all(capability.ciphertext for capability in capabilities)
        assert session.query(EmailNotification).filter_by(
            tenant_id="tenant-reminders",
            report_type="email_verification_reminder",
        ).count() == 1
        assert session.query(EmailNotification).filter_by(
            tenant_id="tenant-reminders",
            report_type="invitation_expiring",
            status="pending",
        ).count() == 1

    with factory() as session:
        assert process_outbox_once(
            session,
            worker_id="secure-reminder-test",
            publish_events=False,
        ) == 2

    with factory() as session:
        verification = session.query(CommunicationNotification).filter_by(
            tenant_id="tenant-reminders",
            template_id="email.secure.verification_reminder",
        ).one()
        assert verification.provider_outcome == "outcome_unknown"
        outbox = session.query(CommunicationOutboxEntry).filter_by(
            notification_id=verification.id,
        ).one()
        outbox.available_at = datetime.now(timezone.utc) - timedelta(seconds=1)
        session.commit()

    with factory() as session:
        assert process_outbox_once(
            session,
            worker_id="secure-reminder-retry-test",
            publish_events=False,
        ) == 1

    with factory() as session:
        worker_results = [
            (
                notification.template_id,
                notification.status,
                notification.failure_reason,
                session.query(CommunicationOutboxEntry)
                .filter_by(notification_id=notification.id)
                .one()
                .last_error,
            )
            for notification in session.query(CommunicationNotification).filter(
                CommunicationNotification.tenant_id == "tenant-reminders"
            ).all()
        ]
    assert verification_messages, worker_results

    assert len(verification_messages) == 2
    assert verification_messages[0]["to"] == "pending@example.com"
    assert len(verification_messages[0]["code"]) == 6
    assert verification_messages[0]["code"] == verification_messages[1]["code"]
    assert (
        verification_messages[0]["idempotency_key"]
        == verification_messages[1]["idempotency_key"]
    )
    assert {message["to"] for message in invitation_messages} == {"invitee@example.com"}
    assert len({message["invite_url"] for message in invitation_messages}) == 1
    rotated_token = parse_qs(urlsplit(invitation_messages[0]["invite_url"]).query)["token"][0]
    with factory() as session:
        invitation = session.get(OrganizationInvitation, "expiring-reminder-invitation")
        challenge = session.query(CommunicationOtpChallenge).filter_by(
            tenant_id="tenant-reminders",
            recipient="pending@example.com",
            purpose="email_verification",
        ).one()
        assert rotated_token == old_token
        assert invitation.token_digest == hashlib.sha256(old_token.encode()).hexdigest()
        assert invitation.expires_at.replace(tzinfo=timezone.utc) == now + timedelta(days=2)
        assert challenge.code_hash != verification_messages[0]["code"]
        assert verification_messages[0]["code"] not in str(challenge.context_json)
        assert session.query(CommunicationEmailDeliveryCapability).count() == 0, (
            worker_results,
            [
                (cap.notification_id, cap.purpose)
                for cap in session.query(CommunicationEmailDeliveryCapability).all()
            ],
        )
        assert session.query(EmailNotification).filter_by(
            tenant_id="tenant-reminders",
            report_type="email_verification_reminder",
            status="sent",
        ).count() == 1
        assert session.query(EmailNotification).filter_by(
            tenant_id="tenant-reminders",
            report_type="invitation_expiring",
            status="sent",
        ).count() == 1

    duplicate_run = workflow_scheduler.queue_account_email_reminders(factory, now=now)
    assert duplicate_run == {
        "verification_attempted": 0,
        "invitation_attempted": 0,
        "failed": 0,
    }
    assert len(verification_messages) == 2
    assert len(invitation_messages) == 1
    engine.dispose()


def test_due_invitations_expire_once_and_notify_the_intended_recipient(tmp_path):
    import hashlib

    engine = create_engine(f"sqlite:///{tmp_path / 'invitation-expiry.db'}")
    Base.metadata.create_all(engine)
    AuditBase.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    now = datetime(2026, 12, 3, 12, 0, tzinfo=timezone.utc)
    token_digest = hashlib.sha256(b"expired-invitation-token").hexdigest()
    with factory() as session:
        session.add_all([
            Organization(
                id="expired-organization",
                tenant_id="tenant-expiry",
                name="Expired Organization",
                slug="expired-organization",
                owner_user_id="expired-inviter",
                status="active",
                settings={},
            ),
            OrganizationInvitation(
                id="due-invitation",
                tenant_id="tenant-expiry",
                organization_id="expired-organization",
                email="intended-recipient@example.test",
                role="analyst",
                invitation_type="team",
                purpose="TEAM_MEMBER",
                token_digest=token_digest,
                status="pending",
                provider_status="accepted",
                invited_by_user_id="expired-inviter",
                intended_administrator_name="Invited Person",
                created_at=now - timedelta(days=8),
                expires_at=now - timedelta(minutes=1),
            ),
            OrganizationInvitation(
                id="already-accepted-invitation",
                tenant_id="tenant-expiry",
                organization_id="expired-organization",
                email="accepted@example.test",
                role="analyst",
                invitation_type="team",
                purpose="TEAM_MEMBER",
                token_digest=hashlib.sha256(b"accepted-token").hexdigest(),
                status="accepted",
                provider_status="accepted",
                invited_by_user_id="expired-inviter",
                created_at=now - timedelta(days=8),
                expires_at=now - timedelta(minutes=1),
            ),
            OrganizationInvitation(
                id="revoked-invitation",
                tenant_id="tenant-expiry",
                organization_id="expired-organization",
                email="revoked@example.test",
                role="analyst",
                invitation_type="team",
                purpose="TEAM_MEMBER",
                token_digest=hashlib.sha256(b"revoked-token").hexdigest(),
                status="revoked",
                provider_status="accepted",
                invited_by_user_id="expired-inviter",
                created_at=now - timedelta(days=8),
                expires_at=now - timedelta(minutes=1),
            ),
        ])
        session.commit()

    first = workflow_scheduler.expire_pending_invitations(factory, now=now)
    assert first == {"expired": 1, "emails_queued": 1, "failed": 0}
    with factory() as session:
        invitation = session.get(OrganizationInvitation, "due-invitation")
        notice = session.query(CommunicationNotification).filter_by(
            tenant_id="tenant-expiry",
            template_id="email.catalog.invitation_expired",
        ).one()
        outbox = session.query(CommunicationOutboxEntry).filter_by(
            notification_id=notice.id,
        ).one()
        assert invitation.status == "expired"
        assert notice.recipient == "intended-recipient@example.test"
        assert "expired-invitation-token" not in notice.message
        assert notice.status == "queued"
        assert outbox.status == "pending"
        assert session.query(CommunicationNotification).filter_by(
            tenant_id="tenant-expiry",
            template_id="email.catalog.invitation_expired",
        ).count() == 1

    second = workflow_scheduler.expire_pending_invitations(factory, now=now)
    assert second == {"expired": 0, "emails_queued": 0, "failed": 0}
    engine.dispose()


def test_scheduled_auth_email_reminders_suppress_recent_verification_and_ineligible_invitations(
    tmp_path,
    monkeypatch,
):
    import base64
    import hashlib

    from pesaguard.modules.identity.otp import issue_otp
    from pesaguard.workers.notifications import secure_reminders

    monkeypatch.setenv(
        "PESAGUARD_EMAIL_DELIVERY_ENCRYPTION_KEY",
        base64.b64encode(b"e" * 32).decode(),
    )
    monkeypatch.setenv("PESAGUARD_EMAIL_DELIVERY_KEY_VERSION", "1")

    engine = create_engine(f"sqlite:///{tmp_path / 'account-email-reminder-suppression.db'}")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    now = datetime(2026, 12, 3, 12, 0, tzinfo=timezone.utc)
    with factory() as session:
        session.add_all([
            UserAccount(
                id="recently-verified-reminder-user",
                tenant_id="tenant-reminder-suppression",
                username="Recently contacted",
                email="recent@example.com",
                status="pending_verification",
                attributes={"email_verified": False},
                created_at=now - timedelta(hours=30),
            ),
            UserAccount(
                id="unverified-reminder-inviter",
                tenant_id="tenant-reminder-suppression",
                username="Unverified inviter",
                email="unverified-inviter@example.com",
                status="active",
                attributes={"email_verified": False},
                created_at=now,
            ),
            Organization(
                id="reminder-suppression-organization",
                tenant_id="tenant-reminder-suppression",
                name="Suppression Organization",
                slug="reminder-suppression-organization",
                owner_user_id="unverified-reminder-inviter",
                status="active",
                settings={},
            ),
        ])
        issue_otp(
            session,
            tenant_id="tenant-reminder-suppression",
            recipient="recent@example.com",
            purpose="email_verification",
            ttl_seconds=300,
            context={"user_id": "recently-verified-reminder-user", "source": "manual_resend"},
            now=now - timedelta(hours=1),
        )
        invitation_defaults = {
            "tenant_id": "tenant-reminder-suppression",
            "organization_id": "reminder-suppression-organization",
            "email": "invitee@example.com",
            "role": "analyst",
            "invitation_type": "team",
            "purpose": "TEAM_MEMBER",
            "provider_status": "accepted",
            "invited_by_user_id": "unverified-reminder-inviter",
            "created_at": now - timedelta(days=5),
        }
        session.add_all([
            OrganizationInvitation(
                id="unverified-inviter-reminder",
                status="pending",
                expires_at=now + timedelta(days=2),
                token_digest=hashlib.sha256(b"pending-token").hexdigest(),
                **invitation_defaults,
            ),
            OrganizationInvitation(
                id="already-accepted-reminder",
                status="accepted",
                expires_at=now + timedelta(days=2),
                **{
                    **invitation_defaults,
                    "email": "accepted@example.com",
                    "token_digest": hashlib.sha256(b"accepted-token").hexdigest(),
                },
            ),
            OrganizationInvitation(
                id="already-expired-reminder",
                status="pending",
                expires_at=now - timedelta(minutes=1),
                **{
                    **invitation_defaults,
                    "email": "expired@example.com",
                    "token_digest": hashlib.sha256(b"expired-token").hexdigest(),
                },
            ),
        ])
        session.commit()

    verification_messages = []
    invitation_messages = []

    def accepted_delivery(messages, **kwargs):
        messages.append(kwargs)
        return type(
            "Result",
            (),
            {"ok": True, "provider": "resend", "message_id": f"reminder-message-{len(messages)}"},
        )()

    monkeypatch.setattr(
        secure_reminders,
        "send_verification_reminder_email",
        lambda **kwargs: accepted_delivery(verification_messages, **kwargs),
    )
    monkeypatch.setattr(
        secure_reminders,
        "send_team_invitation_expiring_email",
        lambda **kwargs: accepted_delivery(invitation_messages, **kwargs),
    )

    result = workflow_scheduler.queue_account_email_reminders(factory, now=now)
    assert result == {
        "verification_attempted": 0,
        "invitation_attempted": 1,
        "failed": 0,
    }
    assert verification_messages == []
    assert invitation_messages == []
    with factory() as session:
        account = session.get(UserAccount, "recently-verified-reminder-user")
        assert account.attributes.get("email_verification_reminder_attempted_at") == now.isoformat()
        assert session.query(CommunicationOtpChallenge).filter_by(
            tenant_id="tenant-reminder-suppression",
            recipient="recent@example.com",
            purpose="email_verification",
        ).count() == 1
        assert session.query(EmailNotification).filter_by(
            tenant_id="tenant-reminder-suppression",
            report_type="invitation_expiring",
        ).count() == 1
    engine.dispose()


def test_email_verification_cancels_pending_reminder_capability(tmp_path, monkeypatch):
    import base64

    from pesaguard.modules.identity.otp import verify_otp
    from pesaguard.workers.notifications.delivery_capabilities import (
        decrypt_delivery_capability,
    )

    monkeypatch.setenv(
        "PESAGUARD_EMAIL_DELIVERY_ENCRYPTION_KEY",
        base64.b64encode(b"v" * 32).decode(),
    )
    monkeypatch.setenv("PESAGUARD_EMAIL_DELIVERY_KEY_VERSION", "1")
    engine = create_engine(f"sqlite:///{tmp_path / 'verification-reminder-cancel.db'}")
    Base.metadata.create_all(engine)
    AuditBase.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    now = datetime.now(timezone.utc)
    with factory() as session:
        session.add(UserAccount(
            id="verification-cancel-user",
            tenant_id="tenant-verification-cancel",
            username="Verification pending",
            email="verify-cancel@example.com",
            status="pending_verification",
            attributes={"email_verified": False},
            created_at=now - timedelta(hours=30),
        ))
        session.commit()

    assert workflow_scheduler.queue_account_email_reminders(factory, now=now)[
        "verification_attempted"
    ] == 1
    with factory() as session:
        notification = session.query(CommunicationNotification).filter_by(
            tenant_id="tenant-verification-cancel",
            template_id="email.secure.verification_reminder",
        ).one()
        capability = session.query(CommunicationEmailDeliveryCapability).filter_by(
            notification_id=notification.id,
        ).one()
        challenge = session.query(CommunicationOtpChallenge).filter_by(
            id=capability.related_token_id,
        ).one()
        code = decrypt_delivery_capability(capability, notification)["code"]
        assert verify_otp(session, challenge, code) is True
        session.commit()

    with factory() as session:
        notification = session.query(CommunicationNotification).filter_by(
            tenant_id="tenant-verification-cancel",
            template_id="email.secure.verification_reminder",
        ).one()
        entry = session.query(CommunicationOutboxEntry).filter_by(
            notification_id=notification.id,
        ).one()
        assert notification.status == "cancelled"
        assert entry.status == "completed"
        assert session.query(CommunicationEmailDeliveryCapability).count() == 0
    engine.dispose()
