import pytest

from lifecycle import (
    InvalidLifecycleTransition,
    reconciliation_decision_for_status,
    transition_data_lifecycle,
    transition_discrepancy,
    transition_reconciliation,
)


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


@pytest.mark.parametrize(
    ("reconciliation_status", "expected_decision"),
    [
        ("MATCHED", "MATCHED"),
        ("PENDING", "PENDING"),
        ("UNMATCHED", "UNMATCHED_SUSPENSE"),
        ("DUPLICATE", "FLAGGED_ANOMALY"),
        ("PARTIAL", "FLAGGED_ANOMALY"),
        ("MISMATCH", "FLAGGED_ANOMALY"),
        ("EXCEPTION", "FLAGGED_ANOMALY"),
    ],
)
def test_reconciliation_status_maps_to_authoritative_decision(
    reconciliation_status,
    expected_decision,
):
    assert reconciliation_decision_for_status(reconciliation_status) == expected_decision


def test_unknown_reconciliation_status_has_no_decision_mapping():
    with pytest.raises(InvalidLifecycleTransition):
        reconciliation_decision_for_status("UNKNOWN")
