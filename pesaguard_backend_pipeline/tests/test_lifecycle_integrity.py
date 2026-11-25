import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from lifecycle import InvalidLifecycleTransition, transition_data_lifecycle, transition_discrepancy, transition_reconciliation
from models import Base, DiscrepancyEvent


def test_reconciliation_lifecycle_allows_forward_progression():
    assert transition_reconciliation("pending", "processing") == "processing"
    assert transition_reconciliation("processing", "completed") == "completed"
    assert transition_reconciliation("failed", "processing") == "processing"


def test_reconciliation_lifecycle_rejects_regression():
    with pytest.raises(InvalidLifecycleTransition):
        transition_reconciliation("completed", "processing")


def test_discrepancy_lifecycle_rejects_resolution_regression():
    assert transition_discrepancy("needs_review", "reviewed") == "reviewed"
    with pytest.raises(InvalidLifecycleTransition):
        transition_discrepancy("resolved", "needs_review")


def test_data_lifecycle_requires_archive_before_delete():
    assert transition_data_lifecycle("CREATED", "INGESTED") == "INGESTED"
    assert transition_data_lifecycle("CONSUMED", "ARCHIVED") == "ARCHIVED"
    assert transition_data_lifecycle("ARCHIVED", "DELETED") == "DELETED"
    with pytest.raises(InvalidLifecycleTransition):
        transition_data_lifecycle("CONSUMED", "DELETED")


def test_invalid_data_can_be_quarantined_and_then_deleted():
    assert transition_data_lifecycle("INGESTED", "QUARANTINED") == "QUARANTINED"
    assert transition_data_lifecycle("QUARANTINED", "DELETED") == "DELETED"


def test_discrepancy_event_records_cannot_be_updated_or_deleted():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    try:
        record = DiscrepancyEvent(
            id="event-1",
            tenant_id="tenant-a",
            discrepancy_id="discrepancy-1",
            event_key="event-key-1",
            to_state="needs_review",
            actor="reconciliation_job",
        )
        session.add(record)
        session.commit()

        record.reason = "tampered"
        with pytest.raises(ValueError, match="append-only"):
            session.commit()
        session.rollback()

        record = session.get(DiscrepancyEvent, "event-1")
        session.delete(record)
        with pytest.raises(ValueError, match="append-only"):
            session.flush()
        session.rollback()
    finally:
        session.close()
        engine.dispose()
