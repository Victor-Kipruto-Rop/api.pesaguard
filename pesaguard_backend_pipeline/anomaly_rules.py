"""Robust M-Pesa transaction anomaly detection engine for PesaGuard."""

from __future__ import annotations

import logging
import os
from decimal import Decimal, InvalidOperation
from datetime import datetime
from typing import Any, Dict, List, Optional, Set
from zoneinfo import ZoneInfo

logger = logging.getLogger("pesaguard.anomaly_rules")

# ============================================================================
# PILOT THRESHOLDS (per-tenant overrides supported via dynamic context)
# ============================================================================

DEFAULT_LARGE_AMOUNT_KES = int(os.getenv("ANOMALY_LARGE_AMOUNT_KES", "150000"))
DEFAULT_CALLBACK_DELAY_MINUTES = int(os.getenv("ANOMALY_CALLBACK_DELAY_MIN", "10"))
DEFAULT_ANOMALY_SCORE_THRESHOLD = float(os.getenv("ANOMALY_SCORE_THRESHOLD", "0.8"))
DEFAULT_OFF_HOURS_START = int(os.getenv("ANOMALY_OFF_HOURS_START", "0"))
DEFAULT_OFF_HOURS_END = int(os.getenv("ANOMALY_OFF_HOURS_END", "4"))
DEFAULT_OFF_HOURS_PENALTY = float(os.getenv("ANOMALY_OFF_HOURS_PENALTY", "0.2"))
EAT = ZoneInfo("Africa/Nairobi")


def check_for_anomalies(
    event: Dict[str, Any],
    seen_trans_ids: Set[str],
    tenant_settings: Optional[Dict[str, Any]] = None,
) -> List[str]:
    """
    Runs comprehensive anomaly detection checks against a single transaction event.
    Returns a list of human-readable anomaly descriptions (empty if clean).
    
    Severity Mapping Context:
      - duplicate_transaction_id: HIGH (Idempotency failure)
      - amount_exceeds_threshold_*: MEDIUM (Potential fraud/misuse)
      - invalid_or_zero_amount: HIGH (Data quality issue)
      - high_anomaly_score_*: MEDIUM (Statistical heuristic anomaly)
    """
    if not isinstance(event, dict):
        logger.error("Invalid event structure passed to anomaly detection: %s", type(event))
        return ["invalid_event_structure"]

    tenant_settings = tenant_settings or {}
    
    # Resolve per-tenant configuration overrides cleanly with fallbacks
    large_amount_threshold = int(
        tenant_settings.get("anomaly_large_amount_kes") 
        or tenant_settings.get("LARGE_AMOUNT_THRESHOLD_KES") 
        or DEFAULT_LARGE_AMOUNT_KES
    )
    score_threshold = float(
        tenant_settings.get("anomaly_score_threshold") 
        or tenant_settings.get("ANOMALY_SCORE_THRESHOLD") 
        or DEFAULT_ANOMALY_SCORE_THRESHOLD
    )

    anomalies: List[str] = []

    # Historical baselines are optional and must be pre-filtered to this tenant
    # and comparable transaction population by the caller.
    historical_amounts = tenant_settings.get("historical_amounts") or tenant_settings.get("amount_baseline")
    robust_z = robust_amount_modified_zscore(
        event.get("TransAmount", event.get("amount")),
        historical_amounts,
    )
    try:
        robust_threshold = float(tenant_settings.get("anomaly_robust_zscore_threshold", 3.5))
    except (TypeError, ValueError):
        robust_threshold = 3.5
    if robust_z is not None and robust_z >= max(0.0, robust_threshold):
        anomalies.append("historical_amount_outlier_robust_zscore")


    try:
        if _is_duplicate(event, seen_trans_ids):
            anomalies.append("duplicate_transaction_id")

        if _is_unusually_large(event, large_amount_threshold):
            anomalies.append(f"amount_exceeds_threshold_{large_amount_threshold}_KES")

        if _has_invalid_amount(event):
            anomalies.append("invalid_or_zero_amount")

        # Run statistical heuristic anomaly scoring
        score = score_transaction_anomaly(event, tenant_settings, large_amount_threshold)
        if score > score_threshold:
            anomalies.append(f"high_anomaly_score_{round(score, 2)}")

    except Exception as exc:
        logger.exception("Unexpected error during anomaly evaluation for event: %s", exc)
        anomalies.append("anomaly_evaluation_error")

    return anomalies


def robust_amount_modified_zscore(amount: Any, historical_amounts: Any, *, minimum_samples: int = 20) -> Any:
    """Return a robust modified z-score using median/MAD, or None without enough data.

    Only positive, finite numeric observations are accepted. A minimum sample
    size avoids claiming statistical confidence from tiny baselines. If the
    baseline MAD is zero, any amount above the median is treated as a strong
    outlier signal; callers should still route it to review, not auto-block it.
    """
    from statistics import median

    observed = _decimal_amount(amount)
    if observed is None:
        return None
    values = [
        parsed for value in (historical_amounts or [])
        if (parsed := _decimal_amount(value)) is not None and parsed > 0
    ]
    if observed <= 0 or len(values) < max(1, int(minimum_samples)):
        return None
    center = median(values)
    mad = median([abs(value - center) for value in values])
    if mad == 0:
        return 0.0 if observed <= center else 10.0
    return max(0.0, float(Decimal("0.6745") * (observed - center) / mad))


def _decimal_amount(value: Any) -> Optional[Decimal]:
    if isinstance(value, bool) or value is None:
        return None
    try:
        amount = value if isinstance(value, Decimal) else Decimal(str(value).strip())
    except (InvalidOperation, TypeError, ValueError):
        return None
    return amount if amount.is_finite() else None


def _transaction_hour_eat(value: Any) -> Optional[int]:
    if isinstance(value, datetime):
        event_dt = value
    else:
        trans_time = str(value or "").strip()
        try:
            if len(trans_time) == 14 and trans_time.isdigit():
                event_dt = datetime.strptime(trans_time, "%Y%m%d%H%M%S").replace(tzinfo=EAT)
            elif trans_time:
                event_dt = datetime.fromisoformat(trans_time.replace("Z", "+00:00"))
                if event_dt.tzinfo is None:
                    event_dt = event_dt.replace(tzinfo=EAT)
            else:
                return None
        except (ValueError, AttributeError):
            return None
    if event_dt.tzinfo is None:
        event_dt = event_dt.replace(tzinfo=EAT)
    return event_dt.astimezone(EAT).hour


def score_transaction_anomaly(
    event: Dict[str, Any],
    tenant_settings: Optional[Dict[str, Any]] = None,
    large_amount_threshold: int = DEFAULT_LARGE_AMOUNT_KES,
) -> float:
    """
    Statistical heuristic anomaly scoring (0.0 to 1.0).
    Combines signals across amount extremeness, off-hours timing, and unusual formatting.
    
    Returns:
        Float score from 0.0 (normal) to 1.0 (highly suspicious).
    """
    tenant_settings = tenant_settings or {}
    score = 0.0

    amount = _decimal_amount(event.get("TransAmount", event.get("amount", 0)))
    if amount is None:
        logger.warning("Critical: Non-numeric transaction amount detected.")
        return 1.0
    threshold = _decimal_amount(large_amount_threshold)
    if threshold is None:
        threshold = Decimal(DEFAULT_LARGE_AMOUNT_KES)

    # Optional tenant-specific robust baseline signal. The caller must supply
    # a comparable, tenant-scoped historical population; small baselines are ignored.
    robust_z = robust_amount_modified_zscore(
        event.get("TransAmount", event.get("amount")),
        tenant_settings.get("historical_amounts") or tenant_settings.get("amount_baseline"),
    )
    try:
        robust_threshold = float(tenant_settings.get("anomaly_robust_zscore_threshold", 3.5))
    except (TypeError, ValueError):
        robust_threshold = 3.5
    if robust_z is not None and robust_z >= max(0.0, robust_threshold):
        score += 0.25

    # Signal 1: Extreme amount tiering
    if amount > threshold * Decimal("1.5"):
        score += 0.5
    elif amount > threshold:
        score += 0.3

    # Signal 2: apply business-hour policy to Daraja event time in EAT.
    try:
        off_hours_start = int(tenant_settings.get("anomaly_off_hours_start", DEFAULT_OFF_HOURS_START))
        off_hours_end = int(tenant_settings.get("anomaly_off_hours_end", DEFAULT_OFF_HOURS_END))
        off_hours_penalty = float(tenant_settings.get("anomaly_off_hours_penalty", DEFAULT_OFF_HOURS_PENALTY))
        hour = _transaction_hour_eat(event.get("TransTime", event.get("transaction_time")))
        if hour is not None and off_hours_penalty > 0 and 0 <= off_hours_start <= 23 and 0 <= off_hours_end <= 23:
            if off_hours_start < off_hours_end:
                if off_hours_start <= hour < off_hours_end:
                    score += off_hours_penalty
            else:
                if hour >= off_hours_start or hour < off_hours_end:
                    score += off_hours_penalty
    except (TypeError, ValueError):
        pass

    # Signal 3: Unusual amount patterning (non-round figures on large transactions)
    if amount > threshold and amount % Decimal("10000") != 0:
        score += 0.15

    # Clamp final score securely between 0.0 and 1.0
    return max(0.0, min(1.0, score))


def _is_duplicate(event: Dict[str, Any], seen_trans_ids: Set[str]) -> bool:
    """Check if transaction ID has been tracked previously in the current batch."""
    trans_id = str(event.get("TransID", "")).strip()
    if not trans_id:
        return False
    return trans_id in seen_trans_ids


def _is_unusually_large(event: Dict[str, Any], threshold: int) -> bool:
    """Check if transaction amount exceeds the active threshold."""
    amount = _decimal_amount(event.get("TransAmount", event.get("amount", 0)))
    return amount is not None and amount > Decimal(threshold)


def _has_invalid_amount(event: Dict[str, Any]) -> bool:
    """Check if transaction amount is missing, zero, or negative."""
    amount = _decimal_amount(event.get("TransAmount", event.get("amount", 0)))
    return amount is None or amount <= 0
