from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from pesaguard.modules.identity import otp as otp_domain
from pesaguard.modules.identity.otp import (
    OtpRateLimited,
    _hash_otp,
    issue_otp,
    verify_otp,
)
from communications.models import (
    CommunicationEmailDeliveryCapability,
    CommunicationOtpChallenge,
)
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.schema import CreateTable


def _as_utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


@pytest.fixture
def db():
    engine = create_engine("sqlite://")
    with engine.begin() as connection:
        connection.execute(CreateTable(CommunicationOtpChallenge.__table__))
        connection.execute(
            CreateTable(CommunicationEmailDeliveryCapability.__table__)
        )
    session = sessionmaker(bind=engine)()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


def test_issued_otp_is_six_digits_hmac_hashed_and_expires_after_five_minutes(
    db, monkeypatch
):
    now = datetime(2026, 11, 20, 9, 0, tzinfo=UTC)
    monkeypatch.setenv("OTP_HMAC_SECRET", "test-only-otp-pepper")
    monkeypatch.setattr(otp_domain.secrets, "randbelow", lambda upper: 0)

    challenge, code = issue_otp(
        db,
        tenant_id="tenant-a",
        recipient="user@example.test",
        purpose="email_verification",
        ttl_seconds=60,
        context={"user_id": "user-1"},
        now=now,
    )

    assert code == "100000"
    assert len(code) == 6 and code.isdigit()
    assert challenge.code_hash == _hash_otp(
        code,
        purpose="email_verification",
        user_id="user-1",
        salt=challenge.id,
    )
    assert challenge.code_hash != code
    assert challenge.expires_at == now + timedelta(minutes=5)
    assert challenge.max_attempts == 5
    assert verify_otp(db, challenge, code, now=now) is True
    assert _as_utc(challenge.consumed_at) == now
    assert verify_otp(db, challenge, code, now=now) is False


def test_otp_allows_five_checks_then_wipes_the_hash(db, monkeypatch):
    now = datetime(2026, 11, 20, 9, 0, tzinfo=UTC)
    monkeypatch.setenv("OTP_HMAC_SECRET", "test-only-otp-pepper")
    monkeypatch.setattr(otp_domain.secrets, "randbelow", lambda upper: 1)
    challenge, _code = issue_otp(
        db,
        tenant_id="tenant-a",
        recipient="user@example.test",
        purpose="email_verification",
        now=now,
    )

    for _ in range(4):
        assert verify_otp(db, challenge, "000000", now=now) is False
        assert challenge.code_hash

    assert verify_otp(db, challenge, "000000", now=now) is False
    assert challenge.attempts == 5
    assert challenge.code_hash == ""
    assert _as_utc(challenge.consumed_at) == now
    assert verify_otp(db, challenge, "000001", now=now) is False
    assert challenge.attempts == 5


def test_otp_cooldown_and_resend_invalidate_the_previous_code(db, monkeypatch):
    now = datetime(2026, 11, 20, 9, 0, tzinfo=UTC)
    monkeypatch.setenv("OTP_HMAC_SECRET", "test-only-otp-pepper")
    codes = iter((0, 1))
    monkeypatch.setattr(otp_domain.secrets, "randbelow", lambda upper: next(codes))
    first, first_code = issue_otp(
        db,
        tenant_id="tenant-a",
        recipient="user@example.test",
        purpose="email_verification",
        now=now,
    )

    with pytest.raises(OtpRateLimited) as error:
        issue_otp(
            db,
            tenant_id="tenant-a",
            recipient="user@example.test",
            purpose="email_verification",
            now=now + timedelta(seconds=59),
        )
    assert error.value.reason == "resend_cooldown"
    assert error.value.retry_after_seconds == 2

    second, second_code = issue_otp(
        db,
        tenant_id="tenant-a",
        recipient="user@example.test",
        purpose="email_verification",
        now=now + timedelta(seconds=60),
    )
    db.expire(first)
    assert _as_utc(first.consumed_at) == now + timedelta(seconds=60)
    assert verify_otp(db, first, first_code, now=now + timedelta(seconds=60)) is False
    assert verify_otp(db, second, second_code, now=now + timedelta(seconds=60)) is True
