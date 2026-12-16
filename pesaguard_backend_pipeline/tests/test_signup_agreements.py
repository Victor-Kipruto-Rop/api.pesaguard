"""Account terms evidence is opt-in, bound to verified signup, and separate from consent."""
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

import pytest

import app_4_advanced_features as advanced
from action_audit import ActionAuditEntry
from communications.models import CommunicationOtpChallenge
from models import UserAccount
from pesaguard_backend_pipeline.signup_agreements import (
    PENDING_SIGNUP_AGREEMENT,
    SIGNUP_AGREEMENT_AUDIT_ACTION,
)


TERMS = {"version": "test-terms-v1", "url": "https://docs.pesaguard.co.ke/legal/account-terms/v1"}
NOTICE = {"version": "test-notice-v3", "url": "https://docs.pesaguard.co.ke/legal/account-privacy/v3"}
ACCEPTANCE = {
    "terms_accepted": True,
    "terms_version": TERMS["version"],
    "privacy_notice_acknowledged": True,
    "privacy_notice_version": NOTICE["version"],
}


@pytest.fixture(autouse=True)
def mock_emails(monkeypatch):
    def accepted(**_kwargs):
        return SimpleNamespace(ok=True, message_id="mock-only", error_code=None, error_reason=None)

    for name in (
        "send_verification_otp_email",
        "send_resend_otp_email",
        "send_welcome_onboarding_email",
        "send_new_login_detected_email",
        "send_login_security_otp_email",
    ):
        monkeypatch.setattr(advanced, name, accepted)


@pytest.fixture
def client():
    with advanced.app.test_client() as flask:
        yield flask


def configure(monkeypatch, *, required=True):
    monkeypatch.setenv("PESAGUARD_REQUIRE_SIGNUP_AGREEMENTS", "true" if required else "false")
    monkeypatch.setenv("PESAGUARD_ACCOUNT_TERMS_VERSION", TERMS["version"])
    monkeypatch.setenv("PESAGUARD_ACCOUNT_TERMS_URL", TERMS["url"])
    monkeypatch.setenv("PESAGUARD_ACCOUNT_PRIVACY_NOTICE_VERSION", NOTICE["version"])
    monkeypatch.setenv("PESAGUARD_ACCOUNT_PRIVACY_NOTICE_URL", NOTICE["url"])


def inputs(**extra):
    key = uuid4().hex[:12]
    return {
        "username": f"agreement-{key}",
        "email": f"agreement-{key}@example.test",
        "tenant_id": f"test-agreement-{key}",
        "password": "Tamarind-Cobalt-451!Quartz",
        **extra,
    }


def receipt_for(user_id):
    with advanced.SessionLocal() as session:
        return session.query(ActionAuditEntry).filter_by(
            action=SIGNUP_AGREEMENT_AUDIT_ACTION, resource_id=user_id,
        ).all()


def verify(client, request_body, registered, *, step_up=False):
    if step_up:
        return client.post("/auth/session-step-up/verify", json={
            "identifier": request_body["username"],
            "tenant_id": request_body["tenant_id"],
            "code": registered["verification_token"],
            "verificationSessionId": registered.get("verificationSessionId") or registered["verification_session_id"],
        })
    return client.post("/auth/verify-email", json={
        "email": request_body["email"],
        "tenant_id": request_body["tenant_id"],
        "token": registered["verification_token"],
        "verificationSessionId": registered.get("verificationSessionId") or registered["verification_session_id"],
    })


def test_versioned_disclosure_publishes_exact_documents_without_caching(monkeypatch):
    from fastapi.testclient import TestClient
    from pesaguard_backend_pipeline.fastapi_app import app

    configure(monkeypatch)
    result = TestClient(app).get("/api/v1/auth/signup-agreements")
    assert result.status_code == 200, result.text
    assert result.json() == {"required": True, "terms": TERMS, "privacy_notice": NOTICE}
    assert "no-store" in result.headers["Cache-Control"]


@pytest.mark.parametrize(("changes", "code", "status"), [
    ({"terms_accepted": "true"}, "signup_agreements_required", 400),
    ({"privacy_notice_acknowledged": False}, "signup_agreements_required", 400),
    ({"privacy_notice_version": None}, "signup_agreements_required", 400),
    ({"terms_version": "older"}, "signup_agreements_stale", 409),
    ({"privacy_notice_version": "older"}, "signup_agreements_stale", 409),
])
def test_enforcement_rejects_missing_stale_or_non_boolean_evidence(client, monkeypatch, changes, code, status):
    configure(monkeypatch)
    body = inputs(**{**ACCEPTANCE, **changes})
    response = client.post("/auth/register", json=body)
    assert response.status_code == status, response.json
    assert response.json["error"] == code
    with advanced.SessionLocal() as session:
        assert session.query(UserAccount).filter_by(email=body["email"]).count() == 0


@pytest.mark.parametrize(("flag", "notice_url"), [
    ("true", ""),
    ("true", "http://policies.example.test/privacy/v3"),
    ("true", "https://user:secret@policies.example.test/privacy/v3"),
    ("treu", NOTICE["url"]),
    ("true", "https://www.pesaguard.co.ke/privacy/"),
    ("true", "https://unrelated.example.test/legal/account-privacy/v3"),
])
def test_required_policy_with_invalid_configuration_fails_closed(client, monkeypatch, flag, notice_url):
    configure(monkeypatch)
    monkeypatch.setenv("PESAGUARD_REQUIRE_SIGNUP_AGREEMENTS", flag)
    monkeypatch.setenv("PESAGUARD_ACCOUNT_PRIVACY_NOTICE_URL", notice_url)
    disclose = client.get("/auth/signup-agreements")
    registration = client.post("/auth/register", json=inputs(**ACCEPTANCE))
    assert disclose.status_code == registration.status_code == 503
    assert disclose.json["error"] == registration.json["error"] == "signup_agreements_unavailable"


@pytest.mark.parametrize("step_up", [False, True])
def test_records_receipt_once_after_verified_identity_not_anonymous_signup(client, monkeypatch, step_up):
    configure(monkeypatch)
    body = inputs(**ACCEPTANCE, user_id="untrusted-user", submitted_at="untrusted-time")
    attempt = client.post("/auth/register", json=body)
    assert attempt.status_code == 201, attempt.json
    registered = attempt.json
    user_id = registered["user"]["id"]
    assert receipt_for(user_id) == []
    assert PENDING_SIGNUP_AGREEMENT not in registered["user"]

    # Persist the sanctioned versions that were explicitly agreed at submission,
    # rather than silently relabelling the evidence if configuration changes.
    monkeypatch.setenv("PESAGUARD_ACCOUNT_TERMS_VERSION", "test-terms-v2")
    valid = verify(client, body, registered, step_up=step_up)
    assert valid.status_code == 200, valid.json

    receipt, = receipt_for(user_id)
    assert receipt.actor == receipt.actor_id == user_id
    assert receipt.actor_authentication_method == "email_otp"
    assert receipt.details["user_id"] == user_id
    assert receipt.details["terms"] == {**TERMS, "accepted": True}
    assert receipt.details["privacy_notice"] == {**NOTICE, "acknowledged": True}
    submitted = datetime.fromisoformat(receipt.details["submitted_at"])
    verified = datetime.fromisoformat(receipt.details["email_verified_at"])
    assert submitted.tzinfo is not None and verified.tzinfo is not None
    assert datetime.now(UTC) >= verified >= submitted
    with advanced.SessionLocal() as session:
        stored = session.query(UserAccount).filter_by(id=user_id).one()
        assert stored.attributes["email_verified"] is True
        assert PENDING_SIGNUP_AGREEMENT not in stored.attributes
    verify(client, body, registered, step_up=step_up)
    assert len(receipt_for(user_id)) == 1


def test_legacy_client_is_supported_with_no_receipt_when_policy_is_off(client, monkeypatch):
    configure(monkeypatch, required=False)
    assert client.get("/auth/signup-agreements").json == {
        "required": False, "terms": None, "privacy_notice": None,
    }
    body = inputs(terms_accepted=True)
    attempt = client.post("/auth/register", json=body)
    assert attempt.status_code == 201, attempt.json
    assert verify(client, body, attempt.json).status_code == 200
    assert receipt_for(attempt.json["user"]["id"]) == []


def test_resend_preserves_provisional_evidence(client, monkeypatch):
    configure(monkeypatch)
    body = inputs(**ACCEPTANCE)
    attempt = client.post("/auth/register", json=body)
    assert attempt.status_code == 201, attempt.json
    user_id = attempt.json["user"]["id"]
    with advanced.SessionLocal() as session:
        challenge = session.query(CommunicationOtpChallenge).filter_by(
            id=attempt.json["verificationSessionId"],
        ).one()
        challenge.last_sent_at -= timedelta(seconds=90)
        session.commit()
    resend = client.post("/auth/verify-email/resend", json={
        "email": body["email"], "tenant_id": body["tenant_id"],
    })
    assert resend.status_code == 202, resend.json
    assert receipt_for(user_id) == []
    assert verify(client, body, resend.json).status_code == 200
    assert len(receipt_for(user_id)) == 1


def test_legacy_pending_account_must_explicitly_submit_new_agreements_when_enforced(client, monkeypatch):
    configure(monkeypatch, required=False)
    body = inputs()
    attempt = client.post("/auth/register", json=body)
    assert attempt.status_code == 201, attempt.json
    user_id = attempt.json["user"]["id"]
    configure(monkeypatch)
    denied = verify(client, body, attempt.json)
    assert denied.status_code == 400
    assert denied.json["error"]["code"] == "signup_agreements_required"
    assert receipt_for(user_id) == []
    with advanced.SessionLocal() as session:
        assert session.query(UserAccount).filter_by(id=user_id).one().attributes["email_verified"] is False


def test_enforced_account_creation_not_available_through_google(client, monkeypatch):
    configure(monkeypatch)
    suffix = uuid4().hex
    claims = {"email": f"google-{suffix}@example.test", "sub": suffix}
    with advanced.app.test_request_context("/auth/google/callback"), pytest.raises(advanced.GoogleOIDCError) as error:
        advanced._link_google_account(claims, "/dashboard")
    assert error.value.code == "signup_agreements_required"
    with advanced.SessionLocal() as session:
        assert session.query(UserAccount).filter_by(email=claims["email"]).count() == 0


def test_resuming_unverified_signup_accepts_explicit_agreements_without_waiting_for_resend(client, monkeypatch):
    configure(monkeypatch, required=False)
    body = inputs()
    first = client.post("/auth/register", json=body)
    assert first.status_code == 201, first.json
    user_id = first.json["user"]["id"]

    configure(monkeypatch)
    resumed = client.post("/auth/register", json={**body, **ACCEPTANCE})
    assert resumed.status_code == 200, resumed.json
    assert resumed.json["status"] == "UNVERIFIED_ACCOUNT_RESUMED"
    assert resumed.json["verificationSessionId"] == first.json["verificationSessionId"]
    assert receipt_for(user_id) == []
    verified = verify(client, body, first.json)
    assert verified.status_code == 200, verified.json
    assert len(receipt_for(user_id)) == 1
