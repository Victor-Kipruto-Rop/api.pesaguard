"""Calendar-aware recurrence helpers for scheduled reconciliation."""

from __future__ import annotations

import re
from calendar import monthrange
from datetime import date, datetime, time, timedelta, timezone
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


_TIME_PATTERN = re.compile(r"^(?:[01]\d|2[0-3]):[0-5]\d$")
_CADENCES = {"once", "hourly", "daily", "weekly", "monthly"}
_WEEKDAYS = set(range(1, 8))


def validate_recurrence_options(config: dict[str, Any]) -> None:
    cadence = config.get("cadence")
    if cadence not in _CADENCES:
        raise ValueError("cadence must be once, hourly, daily, weekly or monthly")

    start_date = config.get("start_date")
    if start_date is not None:
        if not isinstance(start_date, str):
            raise ValueError("start_date must be a calendar date in YYYY-MM-DD format")
        try:
            date.fromisoformat(start_date)
        except ValueError as exc:
            raise ValueError("start_date must be a calendar date in YYYY-MM-DD format") from exc

    if cadence == "hourly":
        minute = config.get("schedule_minute", 0)
        if not isinstance(minute, int) or isinstance(minute, bool) or not 0 <= minute <= 59:
            raise ValueError("schedule_minute must be an integer from 0 to 59")
    else:
        schedule_time = config.get("schedule_time")
        if not isinstance(schedule_time, str) or not _TIME_PATTERN.fullmatch(schedule_time):
            raise ValueError("schedule_time must be in 24-hour HH:MM format")

    if cadence == "once" and start_date is None:
        raise ValueError("start_date is required for a one-time schedule")

    if cadence == "weekly":
        weekdays = config.get("weekdays")
        if (
            not isinstance(weekdays, list)
            or not weekdays
            or any(
                not isinstance(day, int) or isinstance(day, bool) or day not in _WEEKDAYS
                for day in weekdays
            )
            or len(set(weekdays)) != len(weekdays)
        ):
            raise ValueError("weekdays must contain unique ISO weekday numbers from 1 to 7")

    if cadence == "monthly":
        month_day = config.get("month_day")
        if (
            not isinstance(month_day, int)
            or isinstance(month_day, bool)
            or not 1 <= month_day <= 31
        ):
            raise ValueError("month_day must be an integer from 1 to 31")


def _local_occurrence(
    occurrence_date: date,
    occurrence_time: time,
    zone: ZoneInfo,
) -> datetime | None:
    local_naive = datetime.combine(occurrence_date, occurrence_time)
    local_aware = local_naive.replace(tzinfo=zone, fold=0)
    if local_aware.astimezone(timezone.utc).astimezone(zone).replace(tzinfo=None) != local_naive:
        return None
    return local_aware.astimezone(timezone.utc)


def next_schedule_run(
    after: datetime,
    config: dict[str, Any],
    timezone_name: str,
) -> datetime | None:
    """Return the next future occurrence in UTC; a completed one-time schedule returns None."""
    validate_recurrence_options(config)
    try:
        zone = ZoneInfo(timezone_name)
    except (TypeError, ValueError, ZoneInfoNotFoundError) as exc:
        raise ValueError("timezone must be a valid IANA timezone") from exc

    instant = after.replace(tzinfo=timezone.utc) if after.tzinfo is None else after.astimezone(timezone.utc)
    cadence = config["cadence"]
    start = date.fromisoformat(config["start_date"]) if config.get("start_date") else instant.astimezone(zone).date()

    if cadence == "hourly":
        minute = config.get("schedule_minute", 0)
        local_anchor = instant.astimezone(zone)
        candidate_hour = local_anchor.replace(minute=0, second=0, microsecond=0)
        for _ in range(24 * 370):
            candidate_date = candidate_hour.date()
            candidate_time = time(candidate_hour.hour, minute)
            occurrence = _local_occurrence(candidate_date, candidate_time, zone)
            if candidate_date >= start and occurrence is not None and occurrence > instant:
                return occurrence
            candidate_hour += timedelta(hours=1)
        return None

    schedule_time = time.fromisoformat(config["schedule_time"])
    if cadence == "once":
        occurrence = _local_occurrence(start, schedule_time, zone)
        return occurrence if occurrence is not None and occurrence > instant else None

    local_today = instant.astimezone(zone).date()
    candidate = max(start, local_today)
    if cadence == "daily":
        for offset in range(37000):
            occurrence = _local_occurrence(candidate + timedelta(days=offset), schedule_time, zone)
            if occurrence is not None and occurrence > instant:
                return occurrence
        return None

    if cadence == "weekly":
        weekdays = set(config["weekdays"])
        for offset in range(37000):
            occurrence_date = candidate + timedelta(days=offset)
            if occurrence_date.isoweekday() not in weekdays:
                continue
            occurrence = _local_occurrence(occurrence_date, schedule_time, zone)
            if occurrence is not None and occurrence > instant:
                return occurrence
        return None

    month_day = config["month_day"]
    year, month = candidate.year, candidate.month
    for _ in range(1200):
        day = min(month_day, monthrange(year, month)[1])
        occurrence_date = date(year, month, day)
        if occurrence_date >= start:
            occurrence = _local_occurrence(occurrence_date, schedule_time, zone)
            if occurrence is not None and occurrence > instant:
                return occurrence
        month += 1
        if month == 13:
            year += 1
            month = 1
    return None
