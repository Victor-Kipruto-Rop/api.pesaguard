from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from public_contact_lifecycle import (
    StatusTransitionError,
    record_status_transition,
)


class SessionCapture:
    def __init__(self):
        self.added = []

    def add(self, value):
        self.added.append(value)


def request_record(status):
    now = datetime.now(UTC)
    return SimpleNamespace(
        id="request-1",
        status=status,
        updated_at=now,
        resolved_at=None,
        closed_at=None,
    )


@pytest.mark.parametrize(
    ("from_status", "to_status"),
    [
        ("new", "under_review"),
        ("under_review", "assigned"),
        ("assigned", "in_progress"),
        ("in_progress", "waiting_for_customer"),
        ("waiting_for_customer", "in_progress"),
        ("in_progress", "on_hold"),
        ("on_hold", "in_progress"),
        ("in_progress", "approved"),
        ("approved", "resolved"),
        ("resolved", "awaiting_confirmation"),
        ("awaiting_confirmation", "closed"),
        ("closed", "reopened"),
    ],
)
def test_supported_request_transitions(from_status, to_status):
    session = SessionCapture()
    record = request_record(from_status)

    event = record_status_transition(
        session,
        record,
        to_status,
        actor_type="administrator",
        actor_id="admin-1",
    )

    assert event is not None
    assert event.from_status == from_status
    assert event.to_status == to_status
    assert record.status == to_status


def test_arbitrary_request_transition_is_rejected():
    session = SessionCapture()
    record = request_record("new")

    with pytest.raises(StatusTransitionError):
        record_status_transition(
            session,
            record,
            "closed",
            actor_type="administrator",
            actor_id="admin-1",
        )

    assert record.status == "new"
    assert session.added == []
