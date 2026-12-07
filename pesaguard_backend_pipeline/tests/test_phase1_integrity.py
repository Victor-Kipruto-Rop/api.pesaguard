from concurrent.futures import ThreadPoolExecutor

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from event_store import EventStore, ProcessResult
from lifecycle import InvalidLifecycleTransition, transition_transaction
from models import (
    AuditEvent,
    Base,
    IdempotencyRecord,
    Organization,
    ProcessedTransaction,
    Transaction,
    TransactionEvent,
    TransactionOutbox,
)


def _payload(trans_id="phase-1-tx"):
    return {
        "TransID": trans_id,
        "TransAmount": "10.50",
        "Currency": "KES",
        "MSISDN": "254700000000",
        "BusinessShortCode": "123456",
        "TransTime": "20260913120000",
        "provider": "bank",
    }


def _store(tmp_path):
    url = f"sqlite:///{tmp_path / 'phase1.db'}"
    engine = create_engine(url)
    Base.metadata.create_all(engine)
    with sessionmaker(bind=engine)() as session:
        session.add(Organization(id="org-a", tenant_id="tenant-a", name="Test Org", slug="test-org", status="active"))
        session.commit()
    return url, engine


def test_duplicate_api_retry_has_one_financial_record_and_one_identity(tmp_path):
    url, engine = _store(tmp_path)
    store = EventStore(database_url=url)

    assert store.mark_processed(_payload(), tenant_id="tenant-a", organization_id="org-a") is ProcessResult.STORED
    assert store.mark_processed(_payload(), tenant_id="tenant-a", organization_id="org-a") is ProcessResult.DUPLICATE
    Session = sessionmaker(bind=engine)
    with Session() as session:
        assert session.query(Transaction).count() == 1
        assert session.query(ProcessedTransaction).count() == 1
        assert session.query(IdempotencyRecord).count() == 1
        assert session.query(TransactionEvent).count() == 1
        assert session.query(AuditEvent).count() == 1


def test_provider_transaction_identity_is_scoped_to_organization_and_source_account(tmp_path):
    url, engine = _store(tmp_path)
    store = EventStore(database_url=url)
    account_a = _payload("shared-provider-reference")
    account_b = {**account_a, "BusinessShortCode": "654321"}

    assert store.mark_processed(
        account_a, tenant_id="tenant-a", organization_id="org-a"
    ) is ProcessResult.STORED
    assert store.mark_processed(
        account_b, tenant_id="tenant-a", organization_id="org-a"
    ) is ProcessResult.STORED
    assert store.mark_processed(
        account_a, tenant_id="tenant-a", organization_id="org-a"
    ) is ProcessResult.DUPLICATE

    with sessionmaker(bind=engine)() as session:
        assert session.query(Transaction).count() == 2
        assert session.query(IdempotencyRecord).count() == 2
        assert session.query(TransactionEvent).count() == 2
        assert session.query(AuditEvent).count() == 2
        outboxes = session.query(TransactionOutbox).all()
        assert len(outboxes) == 2
        assert len({row.event_key for row in outboxes}) == 2


def test_missing_tenant_invalid_amount_and_currency_are_rejected(tmp_path):
    url, engine = _store(tmp_path)
    store = EventStore(database_url=url)

    assert store.mark_processed(_payload(), tenant_id=None) is ProcessResult.ERROR
    invalid_amount = _payload("invalid-amount")
    invalid_amount["TransAmount"] = "not-money"
    assert store.mark_processed(invalid_amount, tenant_id="tenant-a", organization_id="org-a") is ProcessResult.ERROR
    invalid_currency = _payload("invalid-currency")
    invalid_currency["Currency"] = "KE"
    assert store.mark_processed(invalid_currency, tenant_id="tenant-a", organization_id="org-a") is ProcessResult.ERROR
    with sessionmaker(bind=engine)() as session:
        assert session.query(Transaction).count() == 0


def test_transaction_lifecycle_and_optimistic_version(tmp_path):
    url, engine = _store(tmp_path)
    store = EventStore(database_url=url)
    assert store.mark_processed(_payload("lifecycle-tx"), tenant_id="tenant-a", organization_id="org-a") is ProcessResult.STORED

    assert store.transition_transaction("lifecycle-tx", "VALIDATED", "tenant-a", 1)
    assert not store.transition_transaction("lifecycle-tx", "PROCESSING", "tenant-a", 1)
    assert store.transition_transaction("lifecycle-tx", "PROCESSING", "tenant-a", 2)
    with sessionmaker(bind=engine)() as session:
        transaction = session.query(Transaction).one()
        assert transaction.status == "PROCESSING"
        assert transaction.version == 3
        assert session.query(TransactionEvent).count() == 3

    try:
        transition_transaction("PROCESSING", "RECEIVED")
    except InvalidLifecycleTransition:
        pass
    else:
        raise AssertionError("lifecycle regression must be rejected")


def test_one_hundred_identical_requests_create_one_transaction(tmp_path):
    url, engine = _store(tmp_path)

    def submit(_):
        return EventStore(database_url=url).mark_processed(_payload("stress-tx"), tenant_id="tenant-a", organization_id="org-a")

    with ThreadPoolExecutor(max_workers=10) as executor:
        results = list(executor.map(submit, range(100)))

    assert results.count(ProcessResult.STORED) == 1
    assert results.count(ProcessResult.DUPLICATE) == 99
    with sessionmaker(bind=engine)() as session:
        assert session.query(Transaction).count() == 1
        assert session.query(IdempotencyRecord).count() == 1

def test_conflicting_replay_is_quarantined_without_creating_second_transaction(tmp_path):
    url, engine = _store(tmp_path)
    store = EventStore(database_url=url)
    original = _payload("conflicting-replay-tx")

    assert store.mark_processed(original, tenant_id="tenant-a", organization_id="org-a") is ProcessResult.STORED

    changed = {**original, "TransAmount": "12.50"}
    # A caller-supplied idempotency key must not bypass provider transaction identity.
    result = store.mark_processed(
        changed,
        tenant_id="tenant-a",
        organization_id="org-a",
        idempotency_key_override="a-different-client-key",
    )
    assert result is ProcessResult.CONFLICT

    # Repeated delivery of the same conflicting payload stays quarantined, while
    # the event/audit evidence remains deduplicated and the financial row unchanged.
    assert store.mark_processed(
        changed,
        tenant_id="tenant-a",
        organization_id="org-a",
        idempotency_key_override="a-different-client-key",
    ) is ProcessResult.CONFLICT

    Session = sessionmaker(bind=engine)
    with Session() as session:
        assert session.query(Transaction).count() == 1
        events = session.query(TransactionEvent).filter(
            TransactionEvent.event_type == "transaction.conflicting_replay"
        ).all()
        audits = session.query(AuditEvent).filter(
            AuditEvent.event_type == "transaction.conflicting_replay"
        ).all()
        assert len(events) == 1
        assert len(audits) == 1
        assert events[0].to_state == "QUARANTINED"
        assert "same_external_id_different_payload" in events[0].details["reason_codes"]


def test_semantically_identical_replay_with_different_amount_format_is_duplicate(tmp_path):
    url, _ = _store(tmp_path)
    store = EventStore(database_url=url)
    original = _payload("semantic-replay-tx")
    assert store.mark_processed(original, tenant_id="tenant-a", organization_id="org-a") is ProcessResult.STORED

    equivalent = {**original, "TransAmount": "10.5"}
    assert store.mark_processed(equivalent, tenant_id="tenant-a", organization_id="org-a") is ProcessResult.DUPLICATE


def test_correction_is_recorded_as_a_new_transaction_without_mutating_original(tmp_path):
    url, engine = _store(tmp_path)
    store = EventStore(database_url=url)
    original = _payload("original-payment")
    assert store.mark_processed(original, tenant_id="tenant-a", organization_id="org-a") is ProcessResult.STORED

    correction = _payload("provider-correction")
    correction["OriginalTransID"] = "original-payment"
    correction["TransAmount"] = "3.50"
    assert store.mark_processed(correction, tenant_id="tenant-a", organization_id="org-a") is ProcessResult.STORED

    with sessionmaker(bind=engine)() as session:
        rows = session.query(Transaction).order_by(Transaction.trans_id).all()
        assert len(rows) == 2
        assert rows[0].trans_id == "original-payment"
        assert rows[0].trans_amount == 10.5
        correction_event = session.query(TransactionEvent).filter_by(
            event_type="transaction.correction_recorded"
        ).one()
        assert correction_event.details["original_provider_transaction_id"] == "original-payment"
        assert correction_event.details["original_record_mutated"] is False

def test_conflicting_replay_is_quarantined_in_caller_session(tmp_path):
    url, engine = _store(tmp_path)
    store = EventStore(database_url=url)
    original = _payload("session-conflict-tx")

    with sessionmaker(bind=engine)() as session:
        assert store.mark_processed_in_session(
            session, original, tenant_id="tenant-a", organization_id="org-a"
        ) is ProcessResult.STORED
        session.commit()

    changed = {**original, "TransAmount": "11.75"}
    with sessionmaker(bind=engine)() as session:
        result = store.mark_processed_in_session(
            session, changed, tenant_id="tenant-a", organization_id="org-a"
        )
        assert result is ProcessResult.CONFLICT
        session.commit()

    with sessionmaker(bind=engine)() as session:
        assert session.query(Transaction).count() == 1
        assert session.query(TransactionEvent).filter_by(
            event_type="transaction.conflicting_replay"
        ).count() == 1
        assert session.query(AuditEvent).filter_by(
            event_type="transaction.conflicting_replay"
        ).count() == 1

