"""Policy and durable history for public request status transitions."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from pesaguard.modules.support.models import (
    PublicContactEnquiry,
    PublicContactStatusHistory,
)

REQUEST_STATUSES = frozenset({
    "draft",
    "new",
    "open",
    "under_review",
    "assigned",
    "in_progress",
    "waiting_for_customer",
    "approved",
    "on_hold",
    "escalated",
    "resolved",
    "awaiting_confirmation",
    "closed",
    "reopened",
    "rejected",
    "cancelled",
})

ALLOWED_STATUS_TRANSITIONS = {
    "draft": {"new", "cancelled"},
    "new": {
        "open", "under_review", "assigned", "in_progress",
        "escalated", "rejected", "cancelled",
    },
    "open": {
        "under_review", "assigned", "in_progress", "waiting_for_customer",
        "escalated", "resolved", "rejected", "cancelled",
    },
    "under_review": {"assigned", "in_progress", "escalated", "resolved", "rejected", "cancelled"},
    "assigned": {
        "open", "under_review", "in_progress", "waiting_for_customer",
        "approved", "on_hold", "escalated", "resolved", "cancelled",
    },
    "in_progress": {
        "open", "assigned", "waiting_for_customer", "escalated",
        "on_hold", "approved", "resolved", "cancelled",
    },
    "waiting_for_customer": {"assigned", "in_progress", "escalated", "resolved", "cancelled"},
    "approved": {"in_progress", "on_hold", "escalated", "resolved", "rejected", "cancelled"},
    "on_hold": {"assigned", "in_progress", "escalated", "cancelled"},
    "escalated": {"under_review", "assigned", "in_progress", "waiting_for_customer", "resolved", "cancelled"},
    "resolved": {"awaiting_confirmation", "closed", "reopened"},
    "awaiting_confirmation": {"closed", "reopened"},
    "closed": {"reopened"},
    "reopened": {"under_review", "assigned", "in_progress", "escalated", "cancelled"},
    "rejected": set(),
    "cancelled": set(),
}

PUBLIC_STATUS_NAMES = {
    "draft": "draft",
    "new": "submitted",
    "open": "received",
    "under_review": "under_review",
    "assigned": "assigned",
    "in_progress": "in_progress",
    "waiting_for_customer": "awaiting_customer_response",
    "approved": "approved",
    "on_hold": "on_hold",
    "escalated": "escalated",
    "resolved": "resolved",
    "awaiting_confirmation": "awaiting_confirmation",
    "closed": "closed",
    "reopened": "reopened",
    "rejected": "rejected",
    "cancelled": "cancelled",
}


class StatusTransitionError(ValueError):
    """Raised when a request lifecycle transition is not permitted."""


def record_initial_status(
    session: Any,
    enquiry: PublicContactEnquiry,
    *,
    actor_type: str,
    actor_id: str | None = None,
    now: datetime | None = None,
) -> PublicContactStatusHistory:
    if enquiry.status not in REQUEST_STATUSES:
        raise StatusTransitionError("The initial request status is invalid.")
    if actor_type not in {"customer", "administrator", "system"}:
        raise StatusTransitionError("The status actor is invalid.")
    history = PublicContactStatusHistory(
        id=str(uuid.uuid4()),
        enquiry_id=enquiry.id,
        from_status=None,
        to_status=enquiry.status,
        actor_type=actor_type,
        actor_id=actor_id,
        created_at=now or datetime.now(UTC),
    )
    session.add(history)
    return history


def record_status_transition(
    session: Any,
    enquiry: PublicContactEnquiry,
    to_status: str,
    *,
    actor_type: str,
    actor_id: str | None = None,
    now: datetime | None = None,
) -> PublicContactStatusHistory | None:
    if to_status not in REQUEST_STATUSES:
        raise StatusTransitionError("The requested status is invalid.")
    if actor_type not in {"customer", "administrator", "system"}:
        raise StatusTransitionError("The status actor is invalid.")

    from_status = enquiry.status
    if from_status == to_status:
        return None
    if to_status not in ALLOWED_STATUS_TRANSITIONS.get(from_status, set()):
        raise StatusTransitionError(
            f"Transition from {from_status} to {to_status} is not permitted."
        )
    if from_status == "closed" and to_status == "reopened" and actor_type != "administrator":
        raise StatusTransitionError("Only authorized staff can reopen a closed request.")

    timestamp = now or datetime.now(UTC)
    history = PublicContactStatusHistory(
        id=str(uuid.uuid4()),
        enquiry_id=enquiry.id,
        from_status=from_status,
        to_status=to_status,
        actor_type=actor_type,
        actor_id=actor_id,
        created_at=timestamp,
    )
    session.add(history)
    enquiry.status = to_status
    enquiry.updated_at = timestamp
    if to_status == "resolved":
        enquiry.resolved_at = timestamp
        enquiry.closed_at = None
    elif to_status == "closed":
        enquiry.closed_at = timestamp
    elif to_status == "reopened":
        enquiry.resolved_at = None
        enquiry.closed_at = None
    return history
