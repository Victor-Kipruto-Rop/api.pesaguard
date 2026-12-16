from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from public_contact_lifecycle import (
    StatusTransitionError,
    record_initial_status,
    record_status_transition,
)


def test_legacy_lifecycle_import_is_canonical_module_alias():
    import public_contact_lifecycle as legacy
    from pesaguard.modules.support import lifecycle as canonical

    assert legacy is canonical


class SessionCapture:
    def __init__(self):
        self.added = []

    def add(self, value):
        self.added.append(value)


def test_initial_status_is_recorded_with_customer_actor():
    session = SessionCapture()
    enquiry = SimpleNamespace(id="request-1", status="new")

    event = record_initial_status(session, enquiry, actor_type="customer")

    assert event.from_status is None
    assert event.to_status == "new"
    assert event.actor_type == "customer"
    assert session.added == [event]


def test_transition_records_status_and_resolution_timestamps():
    session = SessionCapture()
    now = datetime.now(UTC)
    enquiry = SimpleNamespace(
        id="request-1",
        status="open",
        updated_at=None,
        resolved_at=None,
        closed_at=None,
    )

    event = record_status_transition(
        session,
        enquiry,
        "resolved",
        actor_type="administrator",
        actor_id="staff-1",
        now=now,
    )

    assert (event.from_status, event.to_status) == ("open", "resolved")
    assert event.actor_id == "staff-1"
    assert enquiry.status == "resolved"
    assert enquiry.updated_at == enquiry.resolved_at == now
    assert enquiry.closed_at is None


def test_customer_cannot_reopen_a_closed_request():
    session = SessionCapture()
    enquiry = SimpleNamespace(
        id="request-1",
        status="closed",
        updated_at=None,
        resolved_at=None,
        closed_at=None,
    )

    with pytest.raises(StatusTransitionError):
        record_status_transition(
            session,
            enquiry,
            "reopened",
            actor_type="customer",
        )

    assert enquiry.status == "closed"
    assert session.added == []
