import base64
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from pesaguard.modules.notifications.models import (
    Base,
    CommunicationNotification,
)
from pesaguard.workers.notifications.delivery_capabilities import (
    DeliveryCapabilityError,
    create_delivery_capability,
    decrypt_delivery_capability,
    reencrypt_delivery_capabilities,
)


def _key(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _notification():
    return CommunicationNotification(
        id="notification-a",
        tenant_id="tenant-a",
        channel="email",
        recipient="person@example.com",
        message="Verification reminder",
        idempotency_key="verification-reminder-a",
        template_id="email.secure.verification_reminder",
    )


def _capability(monkeypatch, *, secret="482019"):
    monkeypatch.setenv("PESAGUARD_EMAIL_DELIVERY_ENCRYPTION_KEY", _key(b"a" * 32))
    monkeypatch.setenv("PESAGUARD_EMAIL_DELIVERY_KEY_VERSION", "1")
    return create_delivery_capability(
        capability_id="capability-a",
        notification_id="notification-a",
        tenant_id="tenant-a",
        recipient="person@example.com",
        purpose="email_verification_reminder",
        related_token_id="otp-a",
        related_invitation_id=None,
        expires_at=datetime.now(timezone.utc) + timedelta(minutes=5),
        secret_values={"code": secret},
    )


def test_capability_is_authenticated_and_bound_to_recipient_and_purpose(monkeypatch):
    capability = _capability(monkeypatch)
    notification = _notification()

    assert capability.ciphertext != b"482019"
    assert decrypt_delivery_capability(capability, notification)["code"] == "482019"

    notification.recipient = "other@example.com"
    with pytest.raises(DeliveryCapabilityError, match="binding"):
        decrypt_delivery_capability(capability, notification)

    notification.recipient = "person@example.com"
    capability.purpose = "invitation_expiring"
    with pytest.raises(DeliveryCapabilityError, match="authentication"):
        decrypt_delivery_capability(capability, notification)


def test_capability_rejects_tampering_missing_key_and_expiry(monkeypatch):
    capability = _capability(monkeypatch)
    notification = _notification()
    capability.ciphertext = capability.ciphertext[:-1] + bytes(
        [capability.ciphertext[-1] ^ 1]
    )
    with pytest.raises(DeliveryCapabilityError, match="authentication"):
        decrypt_delivery_capability(capability, notification)

    monkeypatch.delenv("PESAGUARD_EMAIL_DELIVERY_ENCRYPTION_KEY")
    with pytest.raises(DeliveryCapabilityError, match="not configured"):
        decrypt_delivery_capability(capability, notification)

    capability = _capability(monkeypatch)
    with pytest.raises(DeliveryCapabilityError, match="expired"):
        decrypt_delivery_capability(
            capability,
            notification,
            now=capability.expires_at + timedelta(seconds=1),
        )


def test_capability_supports_previous_key_until_pending_records_drain(monkeypatch):
    capability = _capability(monkeypatch)
    monkeypatch.setenv("PESAGUARD_EMAIL_DELIVERY_ENCRYPTION_KEY", _key(b"b" * 32))
    monkeypatch.setenv("PESAGUARD_EMAIL_DELIVERY_KEY_VERSION", "2")
    monkeypatch.setenv("PESAGUARD_EMAIL_DELIVERY_ENCRYPTION_KEY_PREVIOUS", _key(b"a" * 32))
    monkeypatch.setenv("PESAGUARD_EMAIL_DELIVERY_KEY_PREVIOUS_VERSION", "1")

    assert decrypt_delivery_capability(capability, _notification())["code"] == "482019"

    monkeypatch.delenv("PESAGUARD_EMAIL_DELIVERY_ENCRYPTION_KEY_PREVIOUS")
    monkeypatch.delenv("PESAGUARD_EMAIL_DELIVERY_KEY_PREVIOUS_VERSION")
    with pytest.raises(DeliveryCapabilityError, match="key version"):
        decrypt_delivery_capability(capability, _notification())


def test_pending_capabilities_can_be_reencrypted_after_key_rotation(monkeypatch):
    capability = _capability(monkeypatch)
    capability_id = capability.id
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    notification = _notification()
    with factory() as session:
        session.add(notification)
        session.add(capability)
        session.commit()

    monkeypatch.setenv("PESAGUARD_EMAIL_DELIVERY_ENCRYPTION_KEY", _key(b"b" * 32))
    monkeypatch.setenv("PESAGUARD_EMAIL_DELIVERY_KEY_VERSION", "2")
    monkeypatch.setenv("PESAGUARD_EMAIL_DELIVERY_ENCRYPTION_KEY_PREVIOUS", _key(b"a" * 32))
    monkeypatch.setenv("PESAGUARD_EMAIL_DELIVERY_KEY_PREVIOUS_VERSION", "1")
    with factory() as session:
        assert reencrypt_delivery_capabilities(session) == 1
        session.commit()

    monkeypatch.delenv("PESAGUARD_EMAIL_DELIVERY_ENCRYPTION_KEY_PREVIOUS")
    monkeypatch.delenv("PESAGUARD_EMAIL_DELIVERY_KEY_PREVIOUS_VERSION")
    with factory() as session:
        stored = session.query(type(capability)).filter_by(id=capability_id).one()
        assert stored.key_version == 2
        assert decrypt_delivery_capability(
            stored,
            session.get(CommunicationNotification, "notification-a"),
        )["code"] == "482019"
