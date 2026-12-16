import importlib
from decimal import Decimal

from models import Base, Organization, Transaction
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from workflow_models import ReconciliationBatchRunItem, TenantWorkflowRecord


def _transaction(organization_id, tenant_id, transaction_id):
    return Transaction(
        id=transaction_id,
        trans_id=f"provider-{transaction_id}",
        tenant_id=tenant_id,
        organization_id=organization_id,
        provider_account_id="mpesa-account",
        provider="mpesa",
        idempotency_key=f"transaction:{transaction_id}",
        provider_transaction_id=f"provider:{transaction_id}",
        trans_amount=Decimal("1.00"),
        currency="KES",
        msisdn="254712345678",
        business_short_code="123456",
        trans_time="20261205120000",
        raw_payload={"TransID": transaction_id},
    )


def test_reconciliation_worker_rechecks_organization_status(tmp_path, monkeypatch):
    reconciliation_job = importlib.import_module("reconciliation_job")
    engine = create_engine(f"sqlite:///{tmp_path / 'reconciliation-eligibility.db'}")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, expire_on_commit=False)
    monkeypatch.setattr(reconciliation_job, "AuditSession", Session)

    with Session() as session:
        session.add(Organization(
            id="disabled-organization",
            tenant_id="tenant-a",
            name="Disabled organization",
            slug="disabled-organization",
            status="disabled",
            settings={},
        ))
        session.add(_transaction(
            "disabled-organization",
            "tenant-a",
            "transaction-disabled-org",
        ))
        session.commit()

    api_core_jobs = importlib.import_module("api_core_jobs")
    result = api_core_jobs.process_reconciliation_request(
        "tenant-a",
        "transaction-disabled-org",
    )
    assert result == {
        "status": "not_eligible",
        "transaction_id": "transaction-disabled-org",
    }
    engine.dispose()


def test_batch_reconciliation_cancels_when_organization_is_ineligible(
    tmp_path,
    monkeypatch,
):
    reconciliation_job = importlib.import_module("reconciliation_job")
    engine = create_engine(f"sqlite:///{tmp_path / 'batch-reconciliation-eligibility.db'}")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, expire_on_commit=False)
    monkeypatch.setattr(reconciliation_job, "AuditSession", Session)

    with Session() as session:
        session.add(Organization(
            id="suspended-organization",
            tenant_id="tenant-a",
            name="Suspended organization",
            slug="suspended-organization",
            status="suspended",
            settings={},
        ))
        session.add(_transaction(
            "suspended-organization",
            "tenant-a",
            "transaction-suspended-org",
        ))
        session.add(TenantWorkflowRecord(
            id="run-suspended-org",
            tenant_id="tenant-a",
            organization_id="suspended-organization",
            domain="reconciliation_run",
            status="queued",
            title="Scheduled reconciliation",
            payload={"execution_status": "queued"},
            created_by="system:scheduler",
            updated_by="system:scheduler",
        ))
        session.add(ReconciliationBatchRunItem(
            id="run-item-suspended-org",
            tenant_id="tenant-a",
            run_id="run-suspended-org",
            transaction_id="transaction-suspended-org",
            status="queued",
        ))
        session.commit()

    api_core_jobs = importlib.import_module("api_core_jobs")
    result = api_core_jobs.process_reconciliation_batch_run(
        "tenant-a",
        "run-suspended-org",
    )
    assert result == {
        "status": "not_eligible",
        "run_id": "run-suspended-org",
        "failure_code": "organization_not_eligible",
    }
    with Session() as session:
        run = session.get(TenantWorkflowRecord, "run-suspended-org")
        item = session.get(ReconciliationBatchRunItem, "run-item-suspended-org")
        assert run.status == "cancelled"
        assert run.payload["failure_code"] == "organization_not_eligible"
        assert item.status == "skipped"
        assert item.error_code == "organization_not_eligible"
    engine.dispose()
