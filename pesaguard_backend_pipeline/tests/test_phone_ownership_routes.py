from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

from action_audit import ActionAuditEntry
from app_4_advanced_features import SessionLocal
from flask import Flask
from pesaguard.modules.identity import phone_ownership_routes as routes
from pesaguard.modules.notifications.models import CommunicationOtpChallenge
from sqlalchemy import select

from pesaguard_backend_pipeline.models import UserAccount, UserIdentity


def test_can_only_prove_own_current_phone_and_consume_once(monkeypatch):
    monkeypatch.setattr(routes, "runtime_environment", lambda: "test")
    monkeypatch.setattr(routes, "_PURPOSE", f"notification_phone_ownership_{uuid4().hex}")
    tenant_id = f"phone-test-{uuid4().hex}"
    phone = "+254712345678"
    original = datetime.now(UTC)
    actor_a, actor_b = uuid4().hex, uuid4().hex
    current = SimpleNamespace(user_id=actor_a, tenant_id=tenant_id)
    sent = []

    with SessionLocal() as db:
        for user_id in (actor_a, actor_b):
            actor_tenant_id = tenant_id if user_id == actor_a else f"{tenant_id}-other"
            email = f"{user_id}-{uuid4().hex}@example.test"
            db.add(UserAccount(
                id=user_id, tenant_id=actor_tenant_id, username=email, email=email,
                status="active", attributes={"email_verified": True},
            ))
            db.add(UserIdentity(
                user_id=user_id, tenant_id=actor_tenant_id, external_id=user_id, email=email,
                email_verified=True, phone=phone, status="ACTIVE", updated_at=original,
            ))
        db.commit()

    monkeypatch.setattr(routes, "require_auth", lambda: lambda f: f)
    monkeypatch.setattr(routes, "rate_limit", lambda **opts: lambda f: f)
    monkeypatch.setattr(routes, "get_current_user", lambda: current)
    monkeypatch.setattr(routes, "get_client_ip", lambda req: "192.0.2.1")
    monkeypatch.setattr(routes, "configured_phone_ownership_provider", lambda: object())
    monkeypatch.setattr(routes, "submit_phone_ownership_code", lambda _settings, **data: sent.append(data) or "accepted")
    app = Flask(__name__)
    app.register_blueprint(routes.create_phone_ownership_blueprint(SessionLocal))
    client = app.test_client()
    prefix = "/auth/account/phone-verification/"

    assert client.get(prefix.rstrip("/")).json == {"enabled": True, "phone_verified": False, "can_verify": True}
    assert client.post(prefix + "start", json={"consent": True, "phone": "+254712345679"}).status_code == 400
    assert client.post(prefix + "start", json={}).status_code == 400
    assert sent == []
    start = client.post(prefix + "start", json={"consent": True})
    assert start.status_code == 202
    challenge_id = start.json["challenge_id"]
    assert start.json["delivery_state"] == "accepted"
    assert len(sent) == 1 and sent[0]["phone"] == phone
    code = sent[0]["code"]
    assert "code" not in start.json
    with SessionLocal() as db:
        challenge = db.get(CommunicationOtpChallenge, challenge_id)
        assert challenge.code_hash != code
        assert phone not in challenge.recipient
        assert challenge.context_json["user_id"] == actor_a

    proof = {"challenge_id": challenge_id, "code": code}
    current.user_id = actor_b
    current.tenant_id = f"{tenant_id}-other"
    assert client.post(prefix + "confirm", json=proof).status_code == 400
    limited = client.post(prefix + "start", json={"consent": True})
    assert limited.status_code == 429 and limited.headers["Retry-After"] == "60"
    assert len(sent) == 1
    current.user_id = actor_a
    current.tenant_id = tenant_id
    wrong = "000000"
    assert client.post(prefix + "confirm", json={**proof, "code": wrong}).status_code == 400
    with SessionLocal() as db:
        challenge = db.get(CommunicationOtpChallenge, challenge_id)
        assert challenge.attempts == 1

    with SessionLocal() as db:
        identity = db.get(UserIdentity, actor_a)
        identity.updated_at = original + timedelta(seconds=1)
        db.commit()
    assert client.post(prefix + "confirm", json=proof).status_code == 400

    # Restore the original profile version solely in this fixture to exercise a valid proof.
    with SessionLocal() as db:
        identity = db.get(UserIdentity, actor_a)
        identity.updated_at = original
        db.commit()
    confirmed = client.post(prefix + "confirm", json=proof)
    assert confirmed.status_code == 200 and confirmed.json == {"phone_verified": True}
    assert client.post(prefix + "confirm", json=proof).status_code == 400
    with SessionLocal() as db:
        assert db.get(UserIdentity, actor_a).phone_verified
        assert not db.get(UserIdentity, actor_b).phone_verified
        assert db.get(CommunicationOtpChallenge, challenge_id).consumed_at is not None
        audit = db.scalar(select(ActionAuditEntry).filter_by(tenant_id=tenant_id, resource_id=actor_a))
        assert audit.details["purpose"] == "notification_contact"
        assert phone not in str(audit.details)
        assert code not in str(audit.details)



def test_environment_hourly_send_budget_fails_closed(monkeypatch):
    monkeypatch.setattr(routes, "runtime_environment", lambda: "test")
    purpose = f"notification_phone_ownership_{uuid4().hex}"
    monkeypatch.setattr(routes, "_PURPOSE", purpose)
    with SessionLocal() as db:
        now = datetime.now(UTC)
        for ix in range(30):
            db.add(CommunicationOtpChallenge(
                id=f"otp_{uuid4().hex}",
                tenant_id=f"fixture-traffic-{ix}",
                recipient=f"fixture-recipient-{ix}",
                purpose=purpose,
                code_hash="fixture-code-hash",
                ip_address="192.0.2.19",
                expires_at=now + timedelta(minutes=5),
                created_at=now,
            ))
        db.flush()
        assert routes._reserve_abuse_window(
            db, recipient="fixture-new-recipient", ip="192.0.2.99", now=now
        ) == 3600
        db.rollback()
