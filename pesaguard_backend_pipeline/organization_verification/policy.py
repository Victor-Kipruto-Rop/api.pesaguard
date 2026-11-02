"""Conservative organization verification policy and state transitions."""

from __future__ import annotations

from dataclasses import dataclass
from typing import FrozenSet, Optional, Sequence


CASE_STATUSES: FrozenSet[str] = frozenset({
    "not_started",
    "pending",
    "in_progress",
    "verified",
    "rejected",
    "review_required",
    "verification_unavailable",
    "expired",
})

CHECK_STATUSES: FrozenSet[str] = frozenset({
    "not_started",
    "pending",
    "in_progress",
    "passed",
    "failed",
    "review_required",
    "unavailable",
    "expired",
    "not_applicable",
})

_TRANSITIONS = {
    "not_started": {"pending"},
    "pending": {"in_progress", "verification_unavailable", "review_required"},
    "in_progress": {
        "verified",
        "rejected",
        "review_required",
        "verification_unavailable",
        "expired",
        "pending",
    },
    "verified": {"expired", "pending"},
    "rejected": {"pending"},
    "review_required": {"verified", "rejected", "pending", "expired"},
    "verification_unavailable": {
        "pending",
        "in_progress",
        "review_required",
        "expired",
    },
    "expired": {"pending", "in_progress"},
}


@dataclass(frozen=True)
class VerificationCheck:
    check_type: str
    status: str
    required: bool
    reason_code: Optional[str] = None
    evidence_reference: Optional[str] = None
    authoritative: bool = False
    failure_confirmed: bool = False


def validate_case_transition(current: str, target: str) -> None:
    if current not in CASE_STATUSES or target not in CASE_STATUSES:
        raise ValueError("Unknown organization verification status.")
    if target not in _TRANSITIONS[current]:
        raise ValueError(f"Invalid organization verification transition: {current} -> {target}.")


def decide_case_status(checks: Sequence[VerificationCheck]) -> str:
    if not checks:
        return "pending"

    required_checks = [
        check for check in checks
        if check.required and check.status != "not_applicable"
    ]
    if not required_checks:
        return "pending"

    if any(
        check.status == "failed"
        and check.authoritative
        and check.failure_confirmed
        and bool(check.evidence_reference)
        for check in required_checks
    ):
        return "rejected"

    if any(check.status == "review_required" for check in required_checks):
        return "review_required"
    if any(check.status == "expired" for check in required_checks):
        return "expired"
    if any(check.status == "unavailable" for check in required_checks):
        return "verification_unavailable"
    if any(check.status == "failed" for check in required_checks):
        return "review_required"
    if all(
        check.status == "passed" and bool(check.evidence_reference)
        for check in required_checks
    ):
        return "verified"
    if any(
        check.status in {"in_progress", "passed"}
        for check in required_checks
    ):
        return "in_progress"
    return "pending"


# ---------------------------------------------------------------------------
# Risk scoring and routing engine
# ---------------------------------------------------------------------------

# Weights for the composite risk score. Each weight is a fraction of the total
# score and they must sum to 1.0.
_DOCUMENT_CONFIDENCE_WEIGHT = 0.40
_REGISTRY_MATCH_WEIGHT = 0.40
_SANCTIONS_FLAG_WEIGHT = 0.20

# Routing thresholds.
_AUTO_APPROVE_THRESHOLD = 90
_MANUAL_REVIEW_THRESHOLD = 70


def compute_risk_score(
    *,
    document_confidence: float,
    registry_match: bool,
    sanctions_hit: bool,
) -> int:
    """Compute a composite risk score (0-100) for an organization verification.

    The score combines three signals:

    * ``document_confidence`` - OCR / document quality confidence (0.0 to 1.0).
    * ``registry_match`` - whether the official registry cross-check matched
      (True / False).
    * ``sanctions_hit`` - whether any AML/PEP/sanctions watchlist match was
      found (True / False).

    Weights are 40% document confidence, 40% registry match, and 20% sanctions.
    A sanctions hit reduces the score but never alone determines routing;
    routing decisions are made by :func:`route_verification`.
    """
    if not 0.0 <= document_confidence <= 1.0:
        raise ValueError("document_confidence must be between 0.0 and 1.0.")
    document_component = _DOCUMENT_CONFIDENCE_WEIGHT * document_confidence * 100
    registry_component = _REGISTRY_MATCH_WEIGHT * 100 if registry_match else 0.0
    sanctions_component = _SANCTIONS_FLAG_WEIGHT * 100 if sanctions_hit else 0.0
    score = document_component + registry_component + sanctions_component
    return max(0, min(100, int(round(score))))


def route_verification(
    *,
    risk_score: int,
    sanctions_hit: bool,
    required_checks_passed: bool,
) -> str:
    """Route a verification case based on risk score and check outcomes.

    Returns one of:

    * ``"auto_approve"`` - high confidence, no sanctions, all checks passed.
    * ``"manual_review"`` - moderate confidence, sanctions hit, or checks not
      all passed; requires human compliance review.
    * ``"rejected"`` - sanctions hit combined with insufficient evidence.

    A sanctions hit always forces at least manual review, and combined with
    failed required checks results in rejection.
    """
    if not 0 <= risk_score <= 100:
        raise ValueError("risk_score must be between 0 and 100.")

    if sanctions_hit and not required_checks_passed:
        return "rejected"

    if sanctions_hit:
        return "manual_review"

    if risk_score >= _AUTO_APPROVE_THRESHOLD and required_checks_passed:
        return "auto_approve"

    return "manual_review"
