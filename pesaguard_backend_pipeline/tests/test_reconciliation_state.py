from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from action_audit import ActionAuditEntry
from event_store import EventStore, ProcessResult
from models import (
    Base,
    Discrepancy,
    DiscrepancyEvent,
    FraudRiskAssessment,
    Organization,
    OrganizationMembership,
    ProcessedTransaction,
    ReconciliationOutbox,
    Transaction,
    UserAccount,
)
from communications.models import CommunicationNotification
from models import OnboardingInAppNotification
from pesaguard.modules.risk.models import RiskRuleExecution
from reconciliation_job import _persist_atomically
from workflow_models import TenantWorkflowRecord


def _event():
    return {
        "TransID": "TX-STATE-1",
        "TransAmount": "10.00",
        "MSISDN": "254700000000",
        "BusinessShortCode": "123456",
        "TransTime": "20260912120000",
        "provider": "bank",
    }


def _add_organization(engine):
    with sessionmaker(bind=engine)() as session:
        session.add(Organization(
            id="org-a",
            tenant_id="tenant-a",
            name="Test organization",
            slug="test-organization",
            status="active",
        ))
        session.commit()


def test_reconciliation_is_separate_from_ingestion_and_replay_safe(tmp_path, monkeypatch):
    database_url = f"sqlite:///{tmp_path / 'reconciliation.db'}"
    engine = create_engine(database_url)

    import reconciliation_job
    from action_audit import Base as AuditBase

    Base.metadata.create_all(engine)
    AuditBase.metadata.create_all(engine)
    _add_organization(engine)
    monkeypatch.setattr(reconciliation_job, "AuditSession", sessionmaker(bind=engine, expire_on_commit=False))
    store = EventStore(database_url=database_url)
    event = _event()
    assert store.mark_processed(
        event,
        tenant_id="tenant-a",
        organization_id="org-a",
    ) is ProcessResult.STORED
    with sessionmaker(bind=engine)() as session:
        session.add(TenantWorkflowRecord(
            id="risk-rule-live-test", tenant_id="tenant-a", organization_id="org-a",
            domain="risk_rule", status="open", title="Threshold rule",
            description="Persist live evaluations", payload={
                "rule_code": "amount_threshold", "amount_threshold": "5",
                "severity": "HIGH", "priority": 80, "notifications_enabled": True,
            }, created_by="test", updated_by="test", version=1,
        ))
        session.add(UserAccount(
            id="risk-owner", tenant_id="tenant-a", username="risk-owner",
            email="owner@example.test", roles=["owner"], permissions=[], status="active",
            authorization_version=1, attributes={"email_verified": True, "organization_id": "org-a"},
        ))
        session.add(OrganizationMembership(
            id="risk-owner-membership", tenant_id="tenant-a", user_id="risk-owner",
            organization_id="org-a", role="owner", active=True,
        ))
        session.commit()

    evaluation = {
        "status": "missing_payment",
        "severity": "critical",
        "match": {"match_type": "none"},
        "anomalies": ["missing_payment"],
        "evidence": {
            "engine_version": "test-engine",
            "transaction_quality_findings": [
                {"code": "missing_ledger_reference", "severity": "high"},
            ],
        },
        "event": event,
        "tenant_id": "tenant-a",
    }
    assert _persist_atomically(event, evaluation, event["TransID"], "tenant-a") is ProcessResult.STORED
    assert _persist_atomically(event, evaluation, event["TransID"], "tenant-a") is ProcessResult.DUPLICATE

    with sessionmaker(bind=engine)() as session:
        assert session.query(ProcessedTransaction).one().reconciliation_status == "completed"
        assert session.query(Discrepancy).count() == 1
        discrepancy_event = session.query(DiscrepancyEvent).one()
        assert discrepancy_event.tenant_id == "tenant-a"
        assert discrepancy_event.to_state == "needs_review"
        assert discrepancy_event.reason == "missing_ledger_reference"
        assert discrepancy_event.details["source"] == "reconciliation"
        assert "evidence" not in discrepancy_event.details
        assert session.query(ActionAuditEntry).count() == 1
        assert session.query(ReconciliationOutbox).count() == 1
        findings = session.query(TenantWorkflowRecord).filter_by(tenant_id="tenant-a", domain="data_quality_finding").all()
        assert len(findings) == 1
        assert findings[0].payload["finding_code"] == "missing_ledger_reference"
        assert findings[0].payload["transaction_id"] == event["TransID"]
        assert findings[0].payload["transaction_record_id"] == session.query(Transaction.id).scalar()
        assert findings[0].organization_id == "org-a"
        assessment = session.query(FraudRiskAssessment).one()
        assert "duplicate_activity" not in assessment.rules_triggered
        executions = session.query(RiskRuleExecution).filter_by(rule_id="risk-rule-live-test").all()
        assert len(executions) == 1
        assert executions[0].execution_type == "live"
        assert executions[0].result == "matched"
        assert executions[0].priority == 80
        notification = session.query(CommunicationNotification).filter_by(
            tenant_id="tenant-a", template_id="email.catalog.high_priority_risk_alert",
        ).one()
        assert notification.status == "queued"
        in_app = session.query(OnboardingInAppNotification).filter_by(
            tenant_id="tenant-a", user_id="risk-owner", organization_id="org-a",
            notification_type="risk_alert",
        ).one()
        assert "/app/risk/alerts" in in_app.href


def test_reconciliation_uses_tenant_anomaly_settings(monkeypatch):
    import reconciliation_job

    captured = {}
    tenant_settings = {"anomaly_large_amount_kes": 250}
    monkeypatch.setattr(reconciliation_job.settings_store, "get", lambda tenant_id: tenant_settings)
    monkeypatch.setattr(
        reconciliation_job,
        "check_for_anomalies",
        lambda event, seen, settings: captured.update(settings=settings) or [],
    )
    monkeypatch.setattr(
        reconciliation_job,
        "reconciliation_engine",
        type(
            "FakeEngine",
            (),
            {
                "reconcile": staticmethod(
                    lambda event, records, seen_transaction_ids: {
                        "status": "MATCHED",
                        "evidence": {
                            "matched_record": None,
                            "matching_rules": ["reference_exact"],
                            "match_score": 1.0,
                            "match_timestamp": "2026-09-12T12:00:00+00:00",
                            "engine_version": "test",
                        },
                        "processing_latency_ms": 0,
                    }
                )
            },
        )(),
    )
    monkeypatch.setattr(reconciliation_job, "_persist_atomically", lambda *args, **kwargs: ProcessResult.STORED)
    monkeypatch.setattr(reconciliation_job, "_publish_downstream", lambda *args: None)
    registry = type(
        "Registry",
        (),
        {
            "get_connector": lambda self, tenant_id: type(
                "EmptyConnector",
                (),
                {"fetch_candidate_records": lambda self, **kwargs: []},
            )(),
        },
    )()

    assert reconciliation_job._process_message_unbounded(
        {**_event(), "tenant_id": "tenant-a"},
        None,
        None,
        registry,
    )
    assert captured["settings"] == tenant_settings


def test_missing_ledger_connector_is_an_exception_not_a_missing_payment(monkeypatch):
    import reconciliation_job

    captured = {}
    monkeypatch.setattr(reconciliation_job.settings_store, "get", lambda tenant_id: {})
    monkeypatch.setattr(reconciliation_job, "_load_active_matching_policy", lambda *args: None)
    monkeypatch.setattr(reconciliation_job, "check_for_anomalies", lambda event, seen, settings: [])
    monkeypatch.setattr(reconciliation_job, "evaluate_smart_reconciliation_shadow", lambda *args, **kwargs: None)
    monkeypatch.setattr(
        reconciliation_job,
        "_persist_atomically",
        lambda event, evaluation, trans_id, tenant_id, **kwargs: captured.update(evaluation=evaluation)
        or ProcessResult.STORED,
    )
    monkeypatch.setattr(reconciliation_job, "_publish_downstream", lambda *args: None)
    monkeypatch.setattr(
        reconciliation_job,
        "ReconciliationEngine",
        lambda **kwargs: (_ for _ in ()).throw(AssertionError("engine must not run")),
    )
    registry = type("Registry", (), {"get_connector": lambda self, tenant_id: None})()

    assert reconciliation_job._process_message_unbounded(
        {**_event(), "tenant_id": "tenant-a"},
        None,
        None,
        registry,
    )
    evaluation = captured["evaluation"]
    assert evaluation["phase3_status"] == "EXCEPTION"
    assert evaluation["status"] == "needs_review"
    assert evaluation["evidence"]["matching_rules"] == ["ledger_connector_unavailable"]
    assert evaluation["evidence"]["automatic_match_blocked"] is True


def test_high_risk_match_is_persisted_and_published_as_a_discrepancy(tmp_path, monkeypatch):
    import json
    from types import SimpleNamespace

    import reconciliation_job
    from action_audit import Base as AuditBase

    database_url = f"sqlite:///{tmp_path / 'high-risk.db'}"
    engine = create_engine(database_url)
    Base.metadata.create_all(engine)
    AuditBase.metadata.create_all(engine)
    _add_organization(engine)
    monkeypatch.setattr(reconciliation_job, "AuditSession", sessionmaker(bind=engine, expire_on_commit=False))
    monkeypatch.setattr(
        reconciliation_job,
        "assess_transaction",
        lambda event, history, *, rule_configs: SimpleNamespace(
            risk_level="CRITICAL",
            reason_codes=("amount_threshold",),
            rule_evaluations=(),
            as_dict=lambda: {"risk_level": "CRITICAL", "reason_codes": ["amount_threshold"]},
        ),
    )
    monkeypatch.setattr(reconciliation_job, "persist_assessment", lambda *args: None)

    event = _event()
    assert EventStore(database_url=database_url).mark_processed(
        event,
        tenant_id="tenant-a",
        organization_id="org-a",
    ) is ProcessResult.STORED
    evaluation = {
        "trans_id": event["TransID"],
        "tenant_id": "tenant-a",
        "status": "matched",
        "phase3_status": "MATCHED",
        "severity": "info",
        "anomalies": [],
        "evidence": {"match_timestamp": "2026-09-12T12:00:00+00:00"},
        "event": event,
    }
    assert reconciliation_job._persist_atomically(event, evaluation, event["TransID"], "tenant-a") is ProcessResult.STORED

    with sessionmaker(bind=engine)() as session:
        discrepancy = session.query(Discrepancy).one()
        outbox = session.query(ReconciliationOutbox).one()
        assert discrepancy.anomaly_type == "fraud_risk"
        assert discrepancy.severity == "critical"
        assert outbox.topic == reconciliation_job.TOPIC_DISCREPANCIES
        assert outbox.payload["fraud_risk"]["risk_level"] == "CRITICAL"

    published = []
    alerts = []

    class Future:
        def get(self, timeout=None):
            return None

    class Producer:
        def send(self, topic, key=None, value=None):
            published.append((topic, json.loads(value)))
            return Future()

        def flush(self, timeout=None):
            return None

    monkeypatch.setattr(
        reconciliation_job,
        "dispatch_discrepancy_alert",
        lambda payload, tenant_id: alerts.append((payload, tenant_id)) or {"status": "queued"},
    )
    reconciliation_job._publish_downstream(evaluation, event["TransID"], Producer(), "tenant-a")

    assert published[0][0] == reconciliation_job.TOPIC_DISCREPANCIES
    assert published[0][1]["fraud_risk"]["risk_level"] == "CRITICAL"
    assert alerts[0][0]["severity"] == "critical"
    assert alerts[0][0]["anomalies"] == ["amount_threshold"]
    engine.dispose()


def test_active_tenant_matching_rule_is_applied_and_version_snapshotted(tmp_path, monkeypatch):
    from decimal import Decimal

    import reconciliation_job
    from workflow_models import TenantWorkflowRecord
    from action_audit import Base as AuditBase

    engine = create_engine(f"sqlite:///{tmp_path / 'matching-rule.db'}")
    Base.metadata.create_all(engine)
    AuditBase.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, expire_on_commit=False)
    monkeypatch.setattr(reconciliation_job, "AuditSession", Session)

    with Session() as session:
        session.add(TenantWorkflowRecord(
            id="rule-tenant-a",
            tenant_id="tenant-a",
            domain="matching_rule",
            status="open",
            title="Strict M-Pesa reference",
            description=None,
            payload={
                "currency": "KES",
                "provider_account_id": "123456",
                "amount_tolerance": 0.25,
                "time_window_minutes": 10,
            },
            created_by="admin-a",
            updated_by="admin-a",
            version=3,
        ))
        session.add(TenantWorkflowRecord(
            id="rule-tenant-b",
            tenant_id="tenant-b",
            domain="matching_rule",
            status="open",
            title="Other tenant rule",
            description=None,
            payload={"amount_tolerance": 5, "time_window_minutes": 60},
            created_by="admin-b",
            updated_by="admin-b",
        ))
        session.commit()

    captured = {}
    monkeypatch.setattr(reconciliation_job.settings_store, "get", lambda tenant_id: {})
    monkeypatch.setattr(reconciliation_job, "check_for_anomalies", lambda event, seen, settings: [])
    monkeypatch.setattr(reconciliation_job, "evaluate_smart_reconciliation_shadow", lambda *args, **kwargs: None)

    class Connector:
        def fetch_candidate_records(self, **kwargs):
            captured["connector"] = kwargs
            return []

    class Registry:
        def get_connector(self, tenant_id):
            assert tenant_id == "tenant-a"
            return Connector()

    class FakeEngine:
        def __init__(self, *, tolerance_percent, window_seconds):
            captured["engine"] = {"tolerance_percent": tolerance_percent, "window_seconds": window_seconds}

        def reconcile(self, event, records, *, seen_transaction_ids=None):
            captured["records"] = records
            return {
                "status": "MATCHED",
                "evidence": {"matching_rules": ["reference_exact"]},
                "processing_latency_ms": 1,
            }

    monkeypatch.setattr(reconciliation_job, "ReconciliationEngine", FakeEngine)
    monkeypatch.setattr(
        reconciliation_job,
        "_persist_atomically",
        lambda event, evaluation, trans_id, tenant_id, **kwargs: captured.update(evaluation=evaluation) or ProcessResult.STORED,
    )
    monkeypatch.setattr(reconciliation_job, "_publish_downstream", lambda *args: None)

    event = {**_event(), "tenant_id": "tenant-a", "Currency": "KES"}
    assert reconciliation_job._process_message_unbounded(event, None, None, Registry()) is True
    assert captured["engine"]["tolerance_percent"] == Decimal("0.25")
    assert captured["engine"]["window_seconds"] == 600
    assert captured["connector"]["since_minutes"] == 10
    assert captured["connector"]["tolerance"] == Decimal("0.0250")
    snapshot = captured["evaluation"]["evidence"]["matching_rule_snapshot"]
    assert snapshot["rule_id"] == "rule-tenant-a"
    assert snapshot["version"] == 3
    engine.dispose()
