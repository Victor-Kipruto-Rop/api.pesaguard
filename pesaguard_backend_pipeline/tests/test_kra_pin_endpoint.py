import pytest

from test_config import configure_test_database

configure_test_database()

import pesaguard_backend_pipeline.kra_pin_service as kra_service
from app_4_advanced_features import SessionLocal, app
from models import UserAccount, UserIdentity, UserSession


@pytest.fixture
def client():
    app.config["TESTING"] = True
    with app.test_client() as test_client:
        yield test_client


def test_authenticated_onboarding_kra_verification_requires_consent_and_persists_only_hash(client, monkeypatch):
    email = "kra-onboarding-test@example.com"
    tenant_id = "kra-onboarding-test"
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).first()
        if account is not None:
            session.query(UserSession).filter_by(user_id=account.id, tenant_id=tenant_id).delete(synchronize_session=False)
            session.query(UserIdentity).filter_by(user_id=account.id, tenant_id=tenant_id).delete(synchronize_session=False)
            session.delete(account)
            session.commit()

    registration = client.post(
        "/auth/register",
        json={"username": "kra-onboarding-test", "email": email, "password": "StrongPass123!", "tenant_id": tenant_id},
    )
    assert registration.status_code == 201
    verification_token = registration.get_json()["verification_token"]
    assert client.post(
        "/auth/verify-email",
        json={"email": email, "token": verification_token, "tenant_id": tenant_id},
    ).status_code == 200

    login = client.post(
        "/auth/login",
        json={"username": email, "password": "StrongPass123!", "tenant_id": tenant_id, "device_id": "kra-test-device"},
    )
    assert login.status_code == 200
    access_token = login.get_json()["access_token"]
    headers = {"Authorization": f"Bearer {access_token}"}

    called = []
    monkeypatch.setattr(
        kra_service,
        "verify_kra_pin",
        lambda pin: called.append(pin) or kra_service.KraPinResult("verified", "KRA confirmed this PIN is active."),
    )

    no_consent = client.post(
        "/auth/onboarding/kra-pin/verify",
        headers=headers,
        json={"tax_identifier": "P123456789A", "consent": False},
    )
    assert no_consent.status_code == 400
    assert called == []

    verified = client.post(
        "/auth/onboarding/kra-pin/verify",
        headers=headers,
        json={"tax_identifier": "P123456789A", "consent": True},
    )
    assert verified.status_code == 200
    assert verified.get_json()["status"] == "verified"
    assert called == ["P123456789A"]

    user_id = login.get_json()["user_id"]
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).one()
        stored = account.attributes["kra_pin_verification"]
        assert stored["status"] == "verified"
        assert stored["pin_sha256"]
        assert "P123456789A" not in str(stored)
        assert stored["consent_by"] == user_id

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(id=user_id, tenant_id=tenant_id).first()
        if account is not None:
            session.query(UserSession).filter_by(user_id=account.id, tenant_id=tenant_id).delete(synchronize_session=False)
            session.query(UserIdentity).filter_by(user_id=account.id, tenant_id=tenant_id).delete(synchronize_session=False)
            session.delete(account)
            session.commit()
