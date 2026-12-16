
"""Legacy compatibility import for the canonical Support SLA module."""

from __future__ import annotations

import sys
from pathlib import Path

_SRC_ROOT = Path(__file__).resolve().parents[1] / "src"
if str(_SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(_SRC_ROOT))

from pesaguard.modules.support.sla import *  # noqa: F401,F403

import os
from datetime import UTC, date, datetime, time, timedelta
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

_DEFAULT_TARGET_MINUTES = {
    "low": 480,
    "normal": 480,
    "high": 120,
    "critical": 30,
    "urgent": 30,
}
_DEFAULT_FIRST_RESPONSE_MINUTES = 480
_WEEKDAYS = {"mon": 0, "tue": 1, "wed": 2, "thu": 3, "fri": 4}


def enquiry_sla_deadline(
    enquiry_type: str,
    priority: str = "normal",
    *,
    now: datetime | None = None,
) -> datetime:
    """Return a UTC first-response deadline after configured business minutes."""
    if enquiry_type in {"contact", "sales", "security"}:
        target_name = f"PESAGUARD_{enquiry_type.upper()}_SLA_MINUTES"
        default_minutes = 120 if enquiry_type == "security" else _DEFAULT_FIRST_RESPONSE_MINUTES
        target_minutes = _positive_minutes(target_name, default_minutes)
    elif enquiry_type == "support" and priority in _DEFAULT_TARGET_MINUTES:
        target_name = (
            "PESAGUARD_SUPPORT_SLA_CRITICAL_MINUTES"
            if priority == "urgent"
            else f"PESAGUARD_SUPPORT_SLA_{priority.upper()}_MINUTES"
        )
        target_minutes = _positive_minutes(target_name, _DEFAULT_TARGET_MINUTES[priority])
    else:
        raise ValueError("Enquiry SLA configuration is invalid")
    return _business_deadline(target_minutes, now=now)


def support_sla_deadline(
    priority: str,
    *,
    now: datetime | None = None,
) -> datetime:
    """Return the configured Support first-response deadline."""
    return enquiry_sla_deadline("support", priority, now=now)


def _business_deadline(target_minutes: int, *, now: datetime | None) -> datetime:
    try:
        timezone = ZoneInfo(os.getenv("PESAGUARD_SLA_TIMEZONE", "Africa/Nairobi"))
    except ZoneInfoNotFoundError as error:
        raise ValueError("Support SLA timezone is invalid") from error

    start = _clock_setting("PESAGUARD_BUSINESS_START_TIME", "09:00")
    end = _clock_setting("PESAGUARD_BUSINESS_END_TIME", "17:00")
    if start >= end:
        raise ValueError("Support business hours are invalid")

    business_days = _business_days()
    holidays = _holidays()
    remaining = float(target_minutes)
    current_time = now or datetime.now(UTC)
    if current_time.tzinfo is None or current_time.utcoffset() is None:
        raise ValueError("Support SLA calculation requires a timezone-aware timestamp")
    cursor = current_time.astimezone(timezone)

    for _ in range(3660):
        if cursor.weekday() not in business_days or cursor.date() in holidays:
            cursor = _next_day(cursor, timezone)
            continue

        day_start = datetime.combine(cursor.date(), start, tzinfo=timezone)
        day_end = datetime.combine(cursor.date(), end, tzinfo=timezone)
        if cursor < day_start:
            cursor = day_start
        if cursor >= day_end:
            cursor = _next_day(cursor, timezone)
            continue

        available = (day_end - cursor).total_seconds() / 60
        if remaining <= available:
            return (cursor + timedelta(minutes=remaining)).astimezone(UTC)
        remaining -= available
        cursor = _next_day(cursor, timezone)

    raise ValueError("Support SLA target exceeds the supported scheduling window")


def _clock_setting(name: str, default: str) -> time:
    value = os.getenv(name, default)
    try:
        parsed = time.fromisoformat(value)
    except ValueError as error:
        raise ValueError("Support business hours are invalid") from error
    if parsed.tzinfo is not None or parsed.second or parsed.microsecond:
        raise ValueError("Support business hours must use HH:MM local time")
    return parsed


def _business_days() -> set[int]:
    configured = os.getenv("PESAGUARD_BUSINESS_DAYS", "mon,tue,wed,thu,fri")
    values = {value.strip().lower() for value in configured.split(",") if value.strip()}
    if not values or values - _WEEKDAYS.keys():
        raise ValueError("Support business days are invalid")
    return {_WEEKDAYS[value] for value in values}


def _holidays() -> set[date]:
    configured = os.getenv("PESAGUARD_BUSINESS_HOLIDAYS", "")
    try:
        return {
            date.fromisoformat(value.strip())
            for value in configured.split(",")
            if value.strip()
        }
    except ValueError as error:
        raise ValueError("Support holiday dates are invalid") from error


def _positive_minutes(name: str, default: int) -> int:
    raw_value = os.getenv(name)
    if raw_value is None:
        return default
    try:
        minutes = int(raw_value)
    except ValueError as error:
        raise ValueError("Support SLA target is invalid") from error
    if minutes <= 0:
        raise ValueError("Support SLA target must be positive")
    return minutes


def _next_day(cursor: datetime, timezone: ZoneInfo) -> datetime:
    return datetime.combine(
        cursor.date() + timedelta(days=1),
        time.min,
        tzinfo=timezone,
    )
