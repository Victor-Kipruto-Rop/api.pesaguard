from datetime import datetime, timezone

import pytest

from pesaguard.workers.scheduled.recurrence import next_schedule_run


def test_weekly_schedule_uses_iso_weekdays_and_local_time():
    after = datetime(2026, 3, 30, 20, 0, tzinfo=timezone.utc)

    next_run = next_schedule_run(
        after,
        {
            "cadence": "weekly",
            "schedule_time": "09:00",
            "weekdays": [2],
            "start_date": "2026-03-30",
        },
        "Africa/Nairobi",
    )

    assert next_run == datetime(2026, 3, 31, 6, 0, tzinfo=timezone.utc)


def test_monthly_schedule_clamps_to_the_last_day_of_short_month():
    after = datetime(2026, 2, 1, 10, 0, tzinfo=timezone.utc)

    next_run = next_schedule_run(
        after,
        {"cadence": "monthly", "schedule_time": "09:00", "month_day": 31},
        "UTC",
    )

    assert next_run == datetime(2026, 2, 28, 9, 0, tzinfo=timezone.utc)


def test_one_time_schedule_returns_no_occurrence_after_completion():
    schedule = {
        "cadence": "once",
        "start_date": "2026-01-01",
        "schedule_time": "11:00",
    }

    assert next_schedule_run(
        datetime(2026, 1, 1, 9, 0, tzinfo=timezone.utc),
        schedule,
        "UTC",
    ) == datetime(2026, 1, 1, 11, 0, tzinfo=timezone.utc)
    assert next_schedule_run(
        datetime(2026, 1, 1, 11, 0, tzinfo=timezone.utc),
        schedule,
        "UTC",
    ) is None


def test_nonexistent_dst_local_time_is_skipped():
    next_run = next_schedule_run(
        datetime(2026, 3, 8, 6, 0, tzinfo=timezone.utc),
        {"cadence": "daily", "schedule_time": "02:30"},
        "America/New_York",
    )

    assert next_run == datetime(2026, 3, 9, 6, 30, tzinfo=timezone.utc)


def test_invalid_timezone_is_reported_as_validation_error():
    with pytest.raises(ValueError, match="valid IANA timezone"):
        next_schedule_run(
            datetime(2026, 1, 1, tzinfo=timezone.utc),
            {"cadence": "daily", "schedule_time": "09:00"},
            "not/a-timezone",
        )
