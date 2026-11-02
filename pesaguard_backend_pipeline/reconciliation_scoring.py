from __future__ import annotations

from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from typing import Any, Dict, Optional, Tuple

try:
    from rapidfuzz.distance import Levenshtein
except Exception:  # pragma: no cover - optional dependency
    Levenshtein = None


def _to_decimal(value: Any) -> Optional[Decimal]:
    """Parse a finite monetary amount without binary floating-point conversion."""
    if value is None or isinstance(value, bool):
        return None
    try:
        amount = Decimal(str(value).strip())
    except (InvalidOperation, TypeError, ValueError):
        return None
    return amount if amount.is_finite() and amount > 0 else None


def _norm_text(value: Any) -> str:
    return str(value or "").strip().lower()


def _parse_time(value: Any):
    if not value:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)

    text = str(value).strip()
    if len(text) == 14 and text.isdigit():
        try:
            return datetime.strptime(text, "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)
        except ValueError:
            return None

    if text.endswith("Z"):
        text = text[:-1] + "+00:00"

    try:
        dt = datetime.fromisoformat(text)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _similarity(left: str, right: str) -> float:
    if not left or not right:
        return 0.0
    if left == right:
        return 1.0

    if Levenshtein is None:
        return 1.0 if left == right else 0.0

    max_len = max(len(left), len(right), 1)
    distance = Levenshtein.distance(left, right)
    return max(0.0, min(1.0, 1.0 - (distance / max_len)))


def score_match(event: Dict[str, Any], record: Dict[str, Any]) -> Tuple[float, Dict[str, Any]]:
    """Return an explainable ranking score; this is not a match probability.

    Amount evidence is calculated with Decimal. Invalid, boolean, missing, or
    non-finite amounts contribute no positive amount evidence and are exposed
    in the reason payload so callers can route the candidate for review.
    """
    event_ref = _norm_text(event.get("BillRefNumber") or event.get("reference") or event.get("TransID") or event.get("trans_id"))
    record_ref = _norm_text(record.get("internal_ref") or record.get("reference") or record.get("trans_id"))

    ref_exact = 1.0 if event_ref and record_ref and event_ref == record_ref else 0.0
    ref_similarity = _similarity(event_ref, record_ref)

    event_amount = _to_decimal(event.get("TransAmount") if "TransAmount" in event else event.get("amount"))
    record_amount = _to_decimal(record.get("amount"))
    amount_valid = event_amount is not None and record_amount is not None
    if amount_valid:
        max_amount = max(abs(event_amount), abs(record_amount), Decimal("1"))
        amount_diff_normalized = float(
            max(Decimal("0"), Decimal("1") - (abs(event_amount - record_amount) / max_amount))
        )
    else:
        amount_diff_normalized = 0.0

    event_time = _parse_time(event.get("TransTime") or event.get("trans_time") or event.get("timestamp"))
    record_time = _parse_time(record.get("timestamp") or record.get("synced_at") or record.get("created_at"))
    if event_time and record_time:
        time_delta_seconds = abs((event_time - record_time).total_seconds())
        time_delta_normalized = max(0.0, 1.0 - min(time_delta_seconds / 3600.0, 1.0))
    else:
        time_delta_seconds = None
        time_delta_normalized = 0.0

    event_phone = _norm_text(event.get("MSISDN") or event.get("msisdn") or event.get("phone_number"))
    record_phone = _norm_text(record.get("phone_number") or record.get("msisdn"))
    phone_match = bool(event_phone and record_phone and event_phone == record_phone)

    weights = {
        "ref_exact": 0.35,
        "ref_similarity": 0.20,
        "amount_diff_normalized": 0.20,
        "time_delta_normalized": 0.15,
        "phone_match": 0.10,
    }

    components = {
        "ref_exact": ref_exact,
        "ref_similarity": ref_similarity,
        "amount_diff_normalized": amount_diff_normalized,
        "time_delta_normalized": time_delta_normalized,
        "phone_match": 1.0 if phone_match else 0.0,
    }

    score = 0.0
    for name, weight in weights.items():
        score += components[name] * weight
    score = max(0.0, min(1.0, score))

    matched_features = [name for name, value in components.items() if value > 0]
    anomaly_features = [name for name, value in components.items() if value == 0]
    if not amount_valid and "amount_invalid_or_missing" not in anomaly_features:
        anomaly_features.append("amount_invalid_or_missing")

    reasons = {
        "components": components,
        "weights": weights,
        "time_delta_seconds": time_delta_seconds,
        "matched_features": matched_features,
        "anomaly_features": anomaly_features,
        "amount_evidence": {
            "valid": amount_valid,
            "event_amount": str(event_amount) if event_amount is not None else None,
            "record_amount": str(record_amount) if record_amount is not None else None,
            "exact": bool(amount_valid and event_amount == record_amount),
        },
        "score_is_probability": False,
    }
    return score, reasons
