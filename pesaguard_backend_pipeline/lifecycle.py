"""Explicit financial and reconciliation lifecycle transition rules."""

from __future__ import annotations

from typing import Final


class InvalidLifecycleTransition(ValueError):
    """Raised when a financial record attempts an illegal state change."""


TRANSACTION_STATES: Final[tuple[str, ...]] = (
    "RECEIVED", "VALIDATED", "PROCESSING", "RECONCILING", "RECONCILED", "FAILED", "REJECTED",
)

TRANSACTION_TRANSITIONS: Final[dict[str, frozenset[str]]] = {
    "RECEIVED": frozenset({"VALIDATED", "FAILED", "REJECTED"}),
    "VALIDATED": frozenset({"PROCESSING", "FAILED"}),
    "PROCESSING": frozenset({"RECONCILING", "FAILED"}),
    "RECONCILING": frozenset({"RECONCILED", "FAILED"}),
    "RECONCILED": frozenset(),
    "FAILED": frozenset({"PROCESSING"}),
    "REJECTED": frozenset(),
}


RECONCILIATION_TRANSITIONS: Final[dict[str, frozenset[str]]] = {
    "pending": frozenset({"processing", "failed"}),
    "processing": frozenset({"completed", "failed"}),
    "failed": frozenset({"processing"}),
    "completed": frozenset(),
}

RECONCILIATION_DECISION_TRANSITIONS: Final[dict[str, frozenset[str]]] = {
    "PENDING": frozenset({"MATCHED", "UNMATCHED_SUSPENSE", "FLAGGED_ANOMALY"}),
    "MATCHED": frozenset(),
    "UNMATCHED_SUSPENSE": frozenset(),
    "FLAGGED_ANOMALY": frozenset(),
}

RECONCILIATION_STATUS_DECISIONS: Final[dict[str, str]] = {
    "MATCHED": "MATCHED",
    "PENDING": "PENDING",
    "UNMATCHED": "UNMATCHED_SUSPENSE",
    "DUPLICATE": "FLAGGED_ANOMALY",
    "PARTIAL": "FLAGGED_ANOMALY",
    "MISMATCH": "FLAGGED_ANOMALY",
    "EXCEPTION": "FLAGGED_ANOMALY",
}

DATA_LIFECYCLE_STAGES: Final[tuple[str, ...]] = (
    "CREATED", "INGESTED", "VALIDATED", "PROCESSED", "STORED", "CONSUMED", "ARCHIVED", "DELETED", "QUARANTINED",
)

DATA_LIFECYCLE_TRANSITIONS: Final[dict[str, frozenset[str]]] = {
    "CREATED": frozenset({"INGESTED", "QUARANTINED"}),
    "INGESTED": frozenset({"VALIDATED", "QUARANTINED"}),
    "VALIDATED": frozenset({"PROCESSED", "QUARANTINED"}),
    "PROCESSED": frozenset({"STORED", "QUARANTINED"}),
    "STORED": frozenset({"CONSUMED", "ARCHIVED"}),
    "CONSUMED": frozenset({"ARCHIVED"}),
    "ARCHIVED": frozenset({"DELETED"}),
    "DELETED": frozenset(),
    "QUARANTINED": frozenset({"DELETED"}),
}

DISCREPANCY_TRANSITIONS: Final[dict[str, frozenset[str]]] = {
    "needs_review": frozenset({"reviewed", "escalated"}),
    "reviewed": frozenset({"resolved", "escalated"}),
    "escalated": frozenset({"reviewed", "resolved"}),
    "resolved": frozenset(),
}


def transition(current: str, target: str, transitions: dict[str, frozenset[str]]) -> str:
    if current == target:
        return target
    if target not in transitions.get(current, frozenset()):
        raise InvalidLifecycleTransition(f"invalid lifecycle transition: {current} -> {target}")
    return target


def transition_reconciliation(current: str, target: str) -> str:
    return transition(current, target, RECONCILIATION_TRANSITIONS)


def transition_reconciliation_decision(current: str, target: str) -> str:
    """Validate an immutable reconciliation decision-state transition."""
    return transition(current, target, RECONCILIATION_DECISION_TRANSITIONS)


def reconciliation_decision_for_status(status: str) -> str:
    """Map an engine outcome to its canonical immutable decision state."""
    normalized_status = str(status).strip().upper()
    try:
        return RECONCILIATION_STATUS_DECISIONS[normalized_status]
    except KeyError as exc:
        raise InvalidLifecycleTransition(
            f"unsupported reconciliation status: {normalized_status or '<empty>'}"
        ) from exc


def transition_data_lifecycle(current: str, target: str) -> str:
    """Validate a durable data-lifecycle transition, including quarantine paths."""
    return transition(current, target, DATA_LIFECYCLE_TRANSITIONS)


def transition_transaction(current: str, target: str) -> str:
    return transition(current, target, TRANSACTION_TRANSITIONS)


def transition_discrepancy(current: str, target: str) -> str:
    return transition(current, target, DISCREPANCY_TRANSITIONS)
