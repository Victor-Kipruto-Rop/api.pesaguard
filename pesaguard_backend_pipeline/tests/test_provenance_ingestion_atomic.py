from event_store import EventStore, ProcessResult
from models import (
    ProcessedTransaction,
    QuarantineRecord,
    MpesaIntegration,
    Organization,
    PaymentProvider,
    Transaction,
    TransactionProvenance,
)


def _payload(*, include_reference=True):
    raw = {
        "TransID": "QWERTY12345",
        "TransAmount": "125.50",
        "BusinessShortCode": "600001",
        "TransTime": "20261102123000",
        "MSISDN": "254700000001",
        "Currency": "KES",
    }
    if include_reference:
        raw["BillRefNumber"] = "INV-100"
    return {
        **raw,
        "tenant_id": "tenant-a",
        "provider": "mpesa",
        "source": "mpesa",
        "schema_version": "1.0",
        "raw_payload": dict(raw),
    }


def _store(tmp_path):
    database = tmp_path / "provenance-atomicity.sqlite"
    store = EventStore(f"sqlite:///{database}")
    store._ensure_ready()
    with store.Session() as session:
        session.add(Organization(
            id="org-a",
            tenant_id="tenant-a",
            name="Test organization",
            slug="test-organization",
            status="active",
        ))
        session.add(PaymentProvider(
            id="provider-a",
            tenant_id="tenant-a",
            organization_id="org-a",
            name="M-Pesa source",
            provider_type="mpesa",
            status="active",
        ))
        session.add(MpesaIntegration(
            id="integration-a",
            tenant_id="tenant-a",
            organization_id="org-a",
            provider_id="provider-a",
            account_type="PAYBILL",
            environment="production",
            shortcode="600001",
        ))
        session.commit()
    return store


def test_m_pesa_ingestion_persists_transaction_and_provenance_together(tmp_path):
    store = _store(tmp_path)

    result = store.mark_processed(
        _payload(),
        tenant_id="tenant-a",
        organization_id="org-a",
        provenance_required=True,
    )

    assert result == ProcessResult.STORED
    with store.Session() as session:
        assert session.query(Transaction).count() == 1
        assert session.query(ProcessedTransaction).count() == 1
        provenance = session.query(TransactionProvenance).one()
        assert provenance.tenant_id == "tenant-a"
        assert provenance.transaction_id == "QWERTY12345"
        assert provenance.raw_payload_sha256
        assert provenance.normalized_payload_sha256
        assert provenance.dq_uniqueness is None
        assert provenance.dq_accuracy is None
        assert provenance.dq_timeliness is None
        assert provenance.dq_dimension_status["uniqueness"] == "not_measured"


def test_quality_failure_commits_quarantine_without_accepting_transaction(tmp_path):
    store = _store(tmp_path)

    result = store.mark_processed(
        _payload(include_reference=False),
        tenant_id="tenant-a",
        organization_id="org-a",
        provenance_required=True,
    )

    assert result == ProcessResult.QUARANTINED
    with store.Session() as session:
        assert session.query(Transaction).count() == 0
        assert session.query(ProcessedTransaction).count() == 0
        quarantine = session.query(QuarantineRecord).one()
        assert quarantine.tenant_id == "tenant-a"
        assert "reference_valid" in (quarantine.failure_rule or "")


def test_provenance_failure_rolls_back_transaction_write(tmp_path, monkeypatch):
    store = _store(tmp_path)

    def fail_provenance(*args, **kwargs):
        raise RuntimeError("simulated provenance storage failure")

    from provenance import DataProvenance
    monkeypatch.setattr(DataProvenance, "process", fail_provenance)

    result = store.mark_processed(
        _payload(),
        tenant_id="tenant-a",
        organization_id="org-a",
        provenance_required=True,
    )

    assert result == ProcessResult.ERROR
    with store.Session() as session:
        assert session.query(Transaction).count() == 0
        assert session.query(ProcessedTransaction).count() == 0
        assert session.query(TransactionProvenance).count() == 0


def test_callback_tenant_spoofing_fails_before_transaction_acceptance(tmp_path):
    store = _store(tmp_path)
    payload = _payload()
    payload["raw_payload"]["TenantID"] = "tenant-b"

    result = store.mark_processed(
        payload,
        tenant_id="tenant-a",
        organization_id="org-a",
        provenance_required=True,
    )

    assert result == ProcessResult.ERROR
    with store.Session() as session:
        assert session.query(Transaction).count() == 0
        assert session.query(ProcessedTransaction).count() == 0


def test_retried_quality_failure_reuses_existing_quarantine_record(tmp_path):
    store = _store(tmp_path)
    payload = _payload(include_reference=False)

    first = store.mark_processed(
        payload,
        tenant_id="tenant-a",
        organization_id="org-a",
        provenance_required=True,
    )
    second = store.mark_processed(
        payload,
        tenant_id="tenant-a",
        organization_id="org-a",
        provenance_required=True,
    )

    assert first == ProcessResult.QUARANTINED
    assert second == ProcessResult.QUARANTINED
    with store.Session() as session:
        assert session.query(QuarantineRecord).count() == 1
        assert session.query(Transaction).count() == 0
