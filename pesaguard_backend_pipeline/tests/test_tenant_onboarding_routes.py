import io
import uuid

import pytest

from test_config import configure_test_database

configure_test_database()

from app_4_advanced_features import SessionLocal, app
from models import MFAFactor, Organization, OrganizationApproval, OrganizationMembership, UserAccount, UserIdentity, UserSession


@pytest.fixture
def client():
    app.config["TESTING"] = True
    with app.test_client() as test_client:
        yield test_client


def _authenticated_user(client):
    suffix = uuid.uuid4().hex[:12]
    email = f"onboarding-{suffix}@example.com"
    tenant_id = f"onboarding-{suffix}"
    password = "StrongPass123!"
    registration = client.post(
        "/auth/register",
        json={
            "username": email,
            "email": email,
            "password": password,
            "tenant_id": tenant_id,
        },
    )
    assert registration.status_code == 201, registration.get_data(as_text=True)
    verification_token = registration.get_json()["verification_token"]
    verified = client.post(
        "/auth/verify-email",
        json={"email": email, "token": verification_token, "tenant_id": tenant_id},
    )
    assert verified.status_code == 200, verified.get_data(as_text=True)
    verified_payload = verified.get_json()
    assert verified_payload["expires_in"] > 0
    assert verified_payload["username"] == email
    login = client.post(
        "/auth/login",
        json={"username": email, "password": password, "tenant_id": tenant_id},
    )
    assert login.status_code == 200, login.get_data(as_text=True)
    payload = login.get_json()
    return {
        "email": email,
        "tenant_id": tenant_id,
        "user_id": payload["user_id"],
        "token": payload["access_token"],
        "refresh_token": payload["refresh_token"],
        "session_id": payload["session_id"],
        "password": password,
    }


def _headers(identity):
    return {"Authorization": f"Bearer {identity['token']}"}


def _save_profile(client, identity, **overrides):
    data = {
        "organization_name": "Acme Cooperative",
        "organization_type": "Cooperative Society",
        "contact_phone": "+254700000000",
        "payment_source": "mpesa",
        "record_source": "internal_ledger",
        "terms_accepted": True,
        "registration_country": "KE",
        "license_sector": "not_applicable",
    }
    data.update(overrides)
    return client.post(
        "/auth/onboarding/progress",
        headers=_headers(identity),
        json={"current_step": "organization", "data": data},
    )


def _upload_pdf(client, identity, document_type):
    return client.post(
        "/auth/onboarding/verification-documents",
        headers=_headers(identity),
        data={
            "document_type": document_type,
            "file": (io.BytesIO(b"%PDF-1.7\nPesaGuard test evidence\n"), f"{document_type}.pdf", "application/pdf"),
        },
        content_type="multipart/form-data",
    )


def test_onboarding_status_requires_authentication_and_returns_persisted_default(client):
    response = client.get("/auth/onboarding")
    assert response.status_code == 401

    identity = _authenticated_user(client)
    status = client.get("/auth/onboarding", headers=_headers(identity))
    assert status.status_code == 200
    payload = status.get_json()
    assert payload["onboarding_required"] is True
    assert payload["current_step"] == "organization"
    assert payload["data"]["organization_name"] == ""
    assert payload["user"]["email"] == identity["email"]
    assert payload["user"]["email_verified"] is True


def test_onboarding_progress_is_tenant_scoped_and_encrypts_tax_identifier(client):
    identity = _authenticated_user(client)
    pin = "A123456789B"
    saved = _save_profile(client, identity, tax_identifier=pin)
    assert saved.status_code == 200, saved.get_data(as_text=True)
    assert saved.get_json()["data"]["tax_identifier"] == pin

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(
            id=identity["user_id"], tenant_id=identity["tenant_id"]
        ).one()
        persisted = account.attributes["onboarding"]["data"]["tax_identifier"]
        assert persisted.startswith("enc:v1:")
        assert pin not in str(account.attributes)

    restored = client.get("/auth/onboarding", headers=_headers(identity))
    assert restored.status_code == 200
    assert restored.get_json()["data"]["tax_identifier"] == pin

    invalid_step = client.post(
        "/auth/onboarding/progress",
        headers=_headers(identity),
        json={"current_step": "admin", "data": {"organization_name": "Changed"}},
    )
    assert invalid_step.status_code == 422


def test_evidence_upload_list_and_delete_use_persistent_storage(client, monkeypatch, tmp_path):
    monkeypatch.setenv("PESAGUARD_ONBOARDING_EVIDENCE_DIR", str(tmp_path))
    identity = _authenticated_user(client)

    uploaded = _upload_pdf(client, identity, "certificate_of_incorporation")
    assert uploaded.status_code == 201, uploaded.get_data(as_text=True)
    document = uploaded.get_json()["document"]
    assert document["storage_status"] == "stored"
    assert document["content_sha256"]
    assert "storage_key" not in document
    stored_file = next(tmp_path.iterdir())
    assert not stored_file.read_bytes().startswith(b"%PDF-")
    assert stored_file.read_text().startswith("enc:v1:")

    listed = client.get("/auth/onboarding/verification-documents", headers=_headers(identity))
    assert listed.status_code == 200
    assert listed.get_json()["documents"][0]["id"] == document["id"]
    assert "storage_key" not in listed.get_json()["documents"][0]

    deleted = client.delete(
        f"/auth/onboarding/verification-documents/{document['id']}",
        headers=_headers(identity),
    )
    assert deleted.status_code == 200
    assert client.get(
        "/auth/onboarding/verification-documents", headers=_headers(identity)
    ).get_json()["documents"] == []
    assert list(tmp_path.iterdir()) == []


def test_verification_requires_evidence_and_creates_pending_approval(client, monkeypatch, tmp_path):
    monkeypatch.setenv("PESAGUARD_ONBOARDING_EVIDENCE_DIR", str(tmp_path))
    identity = _authenticated_user(client)
    assert _save_profile(client, identity).status_code == 200

    incomplete = client.post(
        "/auth/onboarding/verification/submit",
        headers=_headers(identity),
        json={},
    )
    assert incomplete.status_code == 422
    assert "legal_evidence" in incomplete.get_json()["outstanding_checks"]

    for document_type in (
        "certificate_of_incorporation",
        "memorandum_articles",
        "beneficial_ownership_disclosure",
    ):
        uploaded = _upload_pdf(client, identity, document_type)
        assert uploaded.status_code == 201, uploaded.get_data(as_text=True)

    submitted = client.post(
        "/auth/onboarding/verification/submit",
        headers=_headers(identity),
        json={},
    )
    assert submitted.status_code == 200
    assert submitted.get_json()["status"] == "pending"

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(
            id=identity["user_id"], tenant_id=identity["tenant_id"]
        ).one()
        organization_id = account.attributes["onboarding"]["organization_id"]
        organization = session.query(Organization).filter_by(
            id=organization_id, tenant_id=identity["tenant_id"]
        ).one()
        membership = session.query(OrganizationMembership).filter_by(
            tenant_id=identity["tenant_id"],
            user_id=identity["user_id"],
            organization_id=organization_id,
        ).one()
        approval = session.query(OrganizationApproval).filter_by(
            tenant_id=identity["tenant_id"],
            organization_id=organization_id,
            request_type="organization_verification",
            status="pending",
        ).one()
        assert organization.status == "pending"
        assert membership.role == "owner"
        assert approval.requested_by == identity["user_id"]


def test_onboarding_completion_requires_verification_submission(client, monkeypatch, tmp_path):
    monkeypatch.setenv("PESAGUARD_ONBOARDING_EVIDENCE_DIR", str(tmp_path))
    identity = _authenticated_user(client)
    assert _save_profile(client, identity).status_code == 200

    blocked = client.post(
        "/auth/onboarding/complete",
        headers=_headers(identity),
        json={},
    )
    assert blocked.status_code == 422
    assert blocked.get_json()["error"] == "organization_verification_not_submitted"

    for document_type in (
        "certificate_of_incorporation",
        "memorandum_articles",
        "beneficial_ownership_disclosure",
    ):
        assert _upload_pdf(client, identity, document_type).status_code == 201

    submitted = client.post(
        "/auth/onboarding/verification/submit",
        headers=_headers(identity),
        json={},
    )
    assert submitted.status_code == 200

    completed = client.post(
        "/auth/onboarding/complete",
        headers=_headers(identity),
        json={},
    )
    assert completed.status_code == 200
    payload = completed.get_json()
    assert payload["onboarding_required"] is False
    assert payload["organization_id"]

    restored = client.get("/auth/onboarding", headers=_headers(identity))
    assert restored.status_code == 200
    assert restored.get_json()["current_step"] == "complete"


def test_sign_in_options_only_advertise_implemented_authentication(client):
    response = client.get("/auth/sign-in/options")
    assert response.status_code == 200
    data = response.get_json()["data"]
    assert data["password_enabled"] is True
    assert data["sso_providers"] == []
    assert data["sso_exchange_available"] is False


def test_refresh_response_contains_identity_fields_required_for_session_restore(client):
    identity = _authenticated_user(client)
    response = client.post(
        "/auth/refresh",
        json={},
    )
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["access_token"]
    assert payload["refresh_token"]
    assert payload["user_id"] == identity["user_id"]
    assert payload["tenant_id"] == identity["tenant_id"]
    assert payload["username"] == identity["email"]
    assert payload["session_id"] == identity["session_id"]
    assert payload["expires_in"] > 0
    verified = client.get("/auth/verify", headers={"Authorization": f"Bearer {payload['access_token']}"})
    assert verified.status_code == 200


def test_auth_cors_allows_credentials_only_for_configured_dashboard_origin(client, monkeypatch):
    monkeypatch.setenv(
        "PESAGUARD_CORS_ALLOWED_ORIGINS",
        "https://app.pesaguard.co.ke,https://staging-app.pesaguard.co.ke",
    )
    allowed = client.get(
        "/auth/sign-in/options",
        headers={"Origin": "https://app.pesaguard.co.ke"},
    )
    assert allowed.status_code == 200
    assert allowed.headers["Access-Control-Allow-Origin"] == "https://app.pesaguard.co.ke"
    assert allowed.headers["Access-Control-Allow-Credentials"] == "true"
    assert allowed.headers["Vary"] == "Origin"

    rejected = client.get(
        "/auth/sign-in/options",
        headers={"Origin": "https://attacker.example"},
    )
    assert rejected.status_code == 200
    assert "Access-Control-Allow-Origin" not in rejected.headers
    assert "Access-Control-Allow-Credentials" not in rejected.headers


def test_password_login_email_otp_challenge_is_one_time_and_issues_session(client, monkeypatch):
    import app_4_advanced_features as advanced_features

    identity = _authenticated_user(client)
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(
            id=identity["user_id"], tenant_id=identity["tenant_id"]
        ).one()
        account.mfa_enabled = True
        session.commit()

    monkeypatch.setattr(
        advanced_features,
        "_mfa_policy_for_tenant",
        lambda _tenant_id: {"email_otp_for_login": True, "allowed_factors": [], "required_for_roles": [], "challenge_ttl_seconds": 300},
    )
    challenge = client.post(
        "/auth/login",
        json={"username": identity["email"], "password": identity["password"]},
    )
    assert challenge.status_code == 401
    challenge_payload = challenge.get_json()
    assert challenge_payload["error"] == "LOGIN_EMAIL_MFA_REQUIRED"
    assert challenge_payload["loginChallengeTenantId"] == identity["tenant_id"]
    assert challenge_payload["verification_code"]

    verified = client.post(
        "/auth/login/email-otp/verify",
        json={
            "challenge_id": challenge_payload["loginChallengeId"],
            "tenant_id": identity["tenant_id"],
            "code": challenge_payload["verification_code"],
        },
    )
    assert verified.status_code == 200, verified.get_data(as_text=True)
    session_payload = verified.get_json()
    assert session_payload["access_token"]
    assert session_payload["session_id"]

    replay = client.post(
        "/auth/login/email-otp/verify",
        json={
            "challenge_id": challenge_payload["loginChallengeId"],
            "tenant_id": identity["tenant_id"],
            "code": challenge_payload["verification_code"],
        },
    )
    assert replay.status_code == 401
    assert replay.get_json()["error"] == "invalid_login_challenge"


def test_changing_saved_kra_pin_invalidates_previous_verification(client):
    import hashlib

    identity = _authenticated_user(client)
    first_pin = "A123456789B"
    second_pin = "A987654321C"
    assert _save_profile(client, identity, tax_identifier=first_pin).status_code == 200
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(
            id=identity["user_id"], tenant_id=identity["tenant_id"]
        ).one()
        attributes = dict(account.attributes or {})
        attributes["kra_pin_verification"] = {
            "pin_sha256": hashlib.sha256(first_pin.encode("utf-8")).hexdigest(),
            "status": "verified",
            "verified_at": "2026-11-13T00:00:00+00:00",
        }
        account.attributes = attributes
        session.commit()

    assert _save_profile(client, identity, tax_identifier=second_pin).status_code == 200
    verification = client.get("/auth/onboarding/verification", headers=_headers(identity))
    assert verification.status_code == 200
    kra_check = next(item for item in verification.get_json()["checks"] if item["type"] == "kra_pin")
    assert kra_check["status"] == "pending"
    assert kra_check["required"] is True
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(
            id=identity["user_id"], tenant_id=identity["tenant_id"]
        ).one()
        assert account.attributes["kra_pin_verification"]["status"] == "superseded"


def test_password_login_supports_totp_challenge_when_email_otp_is_disabled(client, monkeypatch):
    import app_4_advanced_features as advanced_features

    identity = _authenticated_user(client)
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(
            id=identity["user_id"], tenant_id=identity["tenant_id"]
        ).one()
        account.mfa_enabled = True
        session.add(MFAFactor(
            id=f"factor_{uuid.uuid4().hex}",
            tenant_id=identity["tenant_id"],
            user_id=identity["user_id"],
            factor_type="totp",
            status="active",
            secret_encrypted="test-encrypted-secret",
        ))
        session.commit()

    monkeypatch.setattr(
        advanced_features,
        "_mfa_policy_for_tenant",
        lambda _tenant_id: {"email_otp_for_login": False, "allowed_factors": ["totp"], "required_for_roles": []},
    )
    monkeypatch.setattr(advanced_features, "_verify_mfa_code", lambda _account, code: code == "123456")
    challenge = client.post(
        "/auth/login",
        json={"username": identity["email"], "password": identity["password"]},
    )
    assert challenge.status_code == 401
    challenge_payload = challenge.get_json()
    assert challenge_payload["error"] == "LOGIN_EMAIL_MFA_REQUIRED"
    assert challenge_payload["maskedLoginEmail"] == ""

    verified = client.post(
        "/auth/login/email-otp/verify",
        json={
            "challenge_id": challenge_payload["loginChallengeId"],
            "tenant_id": identity["tenant_id"],
            "code": "123456",
        },
    )
    assert verified.status_code == 200, verified.get_data(as_text=True)
    assert verified.get_json()["access_token"]


def test_onboarding_blueprint_is_mounted_under_the_identity_api_prefix(client):
    rules = {rule.rule for rule in app.url_map.iter_rules()}
    assert "/auth/sign-in/options" in rules
    assert "/auth/onboarding" in rules
    assert "/auth/onboarding/progress" in rules
    assert "/auth/onboarding/verification/submit" in rules
    assert "/auth/review/onboarding-verification" in rules
    assert "/auth/onboarding/kra-pin/verify" in rules
    assert "/onboarding" not in rules
    assert "/onboarding/kra-pin/verify" not in rules


def test_kra_pin_verification_requires_explicit_consent_and_fails_closed(client, monkeypatch):
    from pesaguard_backend_pipeline import kra_pin_service

    identity = _authenticated_user(client)
    pin = "P123456789A"

    without_consent = client.post(
        "/auth/onboarding/kra-pin/verify",
        headers=_headers(identity),
        json={"tax_identifier": pin, "consent": False},
    )
    assert without_consent.status_code == 400
    assert without_consent.get_json()["error"] == "kra_verification_consent_required"

    def unavailable(_pin):
        raise kra_pin_service.KraServiceUnavailable(
            "official GavaConnect API contract is not configured"
        )

    monkeypatch.setattr(kra_pin_service, "verify_kra_pin", unavailable)
    response = client.post(
        "/auth/onboarding/kra-pin/verify",
        headers=_headers(identity),
        json={"tax_identifier": pin, "consent": True},
    )
    assert response.status_code == 503
    assert response.get_json()["error"] == "kra_service_unavailable"
    assert pin not in response.get_data(as_text=True)

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(
            id=identity["user_id"], tenant_id=identity["tenant_id"]
        ).one()
        assert "kra_pin_verification" not in (account.attributes or {})


def test_kra_pin_verification_persists_only_fingerprint_after_provider_success(client, monkeypatch):
    import hashlib

    from pesaguard_backend_pipeline import kra_pin_service

    identity = _authenticated_user(client)
    pin = "P123456789A"
    monkeypatch.setattr(
        kra_pin_service,
        "verify_kra_pin",
        lambda _pin: kra_pin_service.KraPinResult("verified", "KRA PIN verified."),
    )

    response = client.post(
        "/auth/onboarding/kra-pin/verify",
        headers=_headers(identity),
        json={"tax_identifier": pin, "consent": True},
    )
    assert response.status_code == 200
    assert response.get_json()["status"] == "verified"

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(
            id=identity["user_id"], tenant_id=identity["tenant_id"]
        ).one()
        verification = account.attributes["kra_pin_verification"]
        assert verification["pin_sha256"] == hashlib.sha256(pin.encode("utf-8")).hexdigest()
        assert verification["status"] == "verified"
        assert verification["consent_by"] == identity["user_id"]
        assert pin not in str(account.attributes)
