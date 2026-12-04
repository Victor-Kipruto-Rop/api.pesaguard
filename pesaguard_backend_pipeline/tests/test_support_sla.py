from datetime import UTC, datetime

from support_sla import support_sla_deadline
from pesaguard.modules.support.sla import (
    support_sla_deadline as canonical_support_sla_deadline,
)


def test_canonical_support_sla_alias_matches_legacy():
    now = datetime(2026, 12, 7, 6, 30, tzinfo=UTC)
    assert (
        canonical_support_sla_deadline("normal", now=now)
        == support_sla_deadline("normal", now=now)
    )


def test_sla_deadline_respects_business_hours_weekends_and_holidays(monkeypatch):
    monkeypatch.setenv("PESAGUARD_SLA_TIMEZONE", "UTC")
    monkeypatch.setenv("PESAGUARD_BUSINESS_DAYS", "mon,tue,wed,thu,fri")
    monkeypatch.setenv("PESAGUARD_BUSINESS_START_TIME", "09:00")
    monkeypatch.setenv("PESAGUARD_BUSINESS_END_TIME", "17:00")
    monkeypatch.setenv("PESAGUARD_BUSINESS_HOLIDAYS", "2026-11-23")

    deadline = support_sla_deadline(
        "high",
        now=datetime(2026, 11, 20, 16, 30, tzinfo=UTC),
    )

    assert deadline == datetime(2026, 11, 24, 10, 30, tzinfo=UTC)
