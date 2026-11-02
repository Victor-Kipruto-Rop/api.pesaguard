import json
import time as real_time
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

import pytest

import app_4_advanced_features as advanced_features
from tenant_context import current_tenant_id
from test_config import (
    configure_test_database,
    patch_distributed_auth_rate_limiter,
    post_public_registration,
)

configure_test_database()

from app_4_advanced_features import (
    SessionLocal,
    _DEFAULT_AUTH_RISK_POLICY,
    _auth_risk_policy_for_tenant,
    _assess_login_risk,
    _evaluate_session_risk,
    _totp_code,
    app,
)
from models import DeviceIdentity, MFAChallenge, UserAccount, UserIdentity, UserSession


@pytest.fixture
def client():
    app.config["TESTING"] = True
    with app.test_client() as test_client:
        yield test_client


@pytest.fixture(autouse=True)
def distributed_auth_rate_limiter(monkeypatch):
    patch_distributed_auth_rate_limiter(monkeypatch)


def _clean(email: str, tenant_id: str):
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).first()
        if account is not None:
            session.query(DeviceIdentity).filter_by(user_id=account.id, tenant_id=tenant_id).delete(synchronize_session=False)
            session.query(UserSession).filter_by(user_id=account.id, tenant_id=tenant_id).delete(synchronize_session=False)
            session.query(UserIdentity).filter_by(user_id=account.id, tenant_id=tenant_id).delete(synchronize_session=False)
            session.query(UserAccount).filter_by(id=account.id).delete(synchronize_session=False)
        session.commit()


def _create_user(client, username: str, email: str, tenant_id: str):
    with patch.object(advanced_features, "_registration_tenant_id", return_value=tenant_id):
        registration = post_public_registration(
            client,
            app,
            {"username": username, "email": email, "password": "StrongPass123!", "tenant_id": tenant_id},
        )
    assert registration.status_code == 201
    payload = registration.get_json()
    verification = client.post(
        "/auth/verify-email",
        json={"email": email, "token": payload["verification_token"], "tenant_id": tenant_id},
    )
    assert verification.status_code == 200


def _login(
    client,
    username: str,
    tenant_id: str,
    device_id: str,
    remote_addr: str = "192.0.2.101",
    user_agent: str = "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0 Safari/537.36",
    complete_email_otp: bool = False,
    **json_overrides,
):
    request_options = {"environ_base": {"REMOTE_ADDR": remote_addr}}
    response = client.post(
        "/auth/login",
        json={
            "username": username,
            "password": "StrongPass123!",
            "tenant_id": tenant_id,
            "device_id": device_id,
            **json_overrides,
        },
        headers={"User-Agent": user_agent},
        **request_options,
    )
    if complete_email_otp and response.status_code == 401:
        challenge = response.get_json()["error"]
        assert challenge["code"] == "LOGIN_EMAIL_MFA_REQUIRED"
        assert challenge.get("verification_code")
        response = client.post(
            "/auth/login/email-otp/verify",
            json={
                "challenge_id": challenge["loginChallengeId"],
                "code": challenge["verification_code"],
                "tenant_id": challenge["loginChallengeTenantId"],
            },
            headers={"User-Agent": user_agent},
            **request_options,
        )
    return response


def test_device_registry_lifecycle_and_owner_scoping(client):
    tenant_id = "device-registry-tenant"
    email = "device-owner@example.com"
    other_email = "device-other@example.com"
    _clean(email, tenant_id)
    _clean(other_email, tenant_id)
    _create_user(client, "device-owner", email, tenant_id)
    _create_user(client, "device-other", other_email, tenant_id)

    first = _login(client, email, tenant_id, "shared-browser-id", complete_email_otp=True)
    other = _login(client, other_email, tenant_id, "shared-browser-id", complete_email_otp=True)
    assert first.status_code == other.status_code == 200
    first_payload = first.get_json()
    first_headers = {"Authorization": f"Bearer {first_payload['access_token']}"}

    listed = client.get("/auth/devices", headers=first_headers)
    assert listed.status_code == 200
    devices = listed.get_json()["devices"]
    assert len(devices) == 1
    assert devices[0]["device_id"] == "shared-browser-id"
    assert devices[0]["session_count"] == 1
    assert devices[0]["trusted"] is False
    assert devices[0]["user_id"] is not None
    assert devices[0]["browser"] == "Chrome"
    assert devices[0]["operating_system"] == "Windows"
    assert devices[0]["user_agent"].startswith("Mozilla/")
    assert devices[0]["first_seen"] and devices[0]["last_seen"]
    assert devices[0]["last_ip"] == "192.0.2.101"
    assert devices[0]["state"] == "active"

    renamed = client.post(
        "/auth/devices/shared-browser-id/rename",
        json={"device_name": "Finance laptop"},
        headers=first_headers,
    )
    assert renamed.status_code == 200
    assert renamed.get_json()["device_name"] == "Finance laptop"
    assert client.post(
        "/auth/devices/shared-browser-id/rename",
        json={"device_name": "Stolen rename"},
        headers={"Authorization": f"Bearer {other.get_json()['access_token']}"},
    ).status_code == 200
    assert client.get("/auth/devices", headers=first_headers).get_json()["devices"][0]["device_name"] == "Finance laptop"

    logged_out = client.post("/auth/devices/shared-browser-id/logout", json={}, headers=first_headers)
    assert logged_out.status_code == 200
    assert client.get("/auth/verify", headers=first_headers).status_code == 401

    second = _login(client, email, tenant_id, "shared-browser-id", complete_email_otp=True)
    assert second.status_code == 200
    assert client.post(
        "/auth/devices/shared-browser-id/revoke",
        json={},
        headers={"Authorization": f"Bearer {second.get_json()['access_token']}"},
    ).status_code == 200
    assert client.get("/auth/verify", headers={"Authorization": f"Bearer {second.get_json()['access_token']}"}).status_code == 401
    assert _login(client, email, tenant_id, "shared-browser-id").status_code == 403

    _clean(email, tenant_id)
    _clean(other_email, tenant_id)


def test_login_risk_policy_requires_email_step_up_or_blocks(client, monkeypatch):
    tenant_id = "device-risk-tenant"
    stepup_email = "risk-stepup@example.com"
    compromised_email = "risk-compromised@example.com"
    _clean(stepup_email, tenant_id)
    _clean(compromised_email, tenant_id)
    _create_user(client, "risk-stepup", stepup_email, tenant_id)
    _create_user(client, "risk-compromised", compromised_email, tenant_id)

    with SessionLocal() as session:
        stepup = session.query(UserAccount).filter_by(email=stepup_email, tenant_id=tenant_id).one()
        stepup.attributes = {**(stepup.attributes or {}), "failed_login_count": 3}
        stepup.roles = ["operator"]
        compromised = session.query(UserAccount).filter_by(email=compromised_email, tenant_id=tenant_id).one()
        compromised.attributes = {**(compromised.attributes or {}), "credential_compromised": True}
        session.commit()

    stepup = _login(client, stepup_email, tenant_id, "new-stepup-device", "192.0.2.101")
    assert stepup.status_code == 401
    stepup_payload = stepup.get_json()
    challenge_details = stepup_payload["error"]
    assert challenge_details["code"] == "LOGIN_EMAIL_MFA_REQUIRED"
    assert challenge_details["loginChallengeId"]
    assert challenge_details["loginChallengeTenantId"] == tenant_id
    policy_tenant_contexts = []
    original_mfa_policy_for_tenant = advanced_features._mfa_policy_for_tenant

    def capture_mfa_policy_tenant_context(requested_tenant_id):
        policy_tenant_contexts.append(current_tenant_id())
        return original_mfa_policy_for_tenant(requested_tenant_id)

    monkeypatch.setattr(
        advanced_features,
        "_mfa_policy_for_tenant",
        capture_mfa_policy_tenant_context,
    )
    wrong_tenant_verified = client.post(
        "/auth/login/email-otp/verify",
        json={
            "challenge_id": challenge_details["loginChallengeId"],
            "code": challenge_details["verification_code"],
            "tenant_id": "another-device-risk-tenant",
        },
    )
    assert wrong_tenant_verified.status_code == 401
    stepup_verified = client.post(
        "/auth/login/email-otp/verify",
        json={
            "challenge_id": challenge_details["loginChallengeId"],
            "code": challenge_details["verification_code"],
            "tenant_id": tenant_id,
        },
    )
    assert stepup_verified.status_code == 200, stepup_verified.get_json()
    assert policy_tenant_contexts == [tenant_id]
    enrollment_headers = {"Authorization": f"Bearer {stepup_verified.get_json()['access_token']}"}

    enrollment = client.post("/auth/mfa/enroll", headers=enrollment_headers)
    assert enrollment.status_code == 201
    assert client.get("/auth/devices", headers=enrollment_headers).status_code == 200

    secret = enrollment.get_json()["secret"]
    confirmed = client.post(
        "/auth/mfa/enroll/verify",
        json={"code": _totp_code(secret)},
        headers=enrollment_headers,
    )
    assert confirmed.status_code == 200
    assert confirmed.get_json()["data"]["mfa_enabled"] is True
    assert client.post("/auth/mfa/enroll", headers=enrollment_headers).status_code == 401

    mfa_challenge = _login(
        client,
        stepup_email,
        tenant_id,
        "new-stepup-device",
        "192.0.2.101",
    )
    assert mfa_challenge.status_code == 401
    challenge_details = mfa_challenge.get_json()["error"]
    assert challenge_details["code"] == "LOGIN_EMAIL_MFA_REQUIRED"
    authenticated = client.post(
        "/auth/login/email-otp/verify",
        json={
            "challenge_id": challenge_details["loginChallengeId"],
            "code": challenge_details["verification_code"],
            "tenant_id": tenant_id,
        },
    )
    assert authenticated.status_code == 200, authenticated.get_json()
    transactions = client.get(
        "/api/v1/transactions/search",
        headers={"Authorization": f"Bearer {authenticated.get_json()['access_token']}"},
    )
    assert transactions.status_code == 200, transactions.get_json()

    blocked = _login(client, compromised_email, tenant_id, "new-compromised-device", "192.0.2.101")
    assert blocked.status_code == 403
    assert blocked.get_json()["error"] == "login_blocked_for_review"

    _clean(stepup_email, tenant_id)
    _clean(compromised_email, tenant_id)


def test_risk_weights_and_actions_are_configurable(monkeypatch):
    configured = {
        "medium_threshold": 0.2,
        "high_threshold": 0.8,
        "weights": {"new_device": 0.3, "credential_compromise": 0.9},
    }
    monkeypatch.setenv("PESAGUARD_AUTH_RISK_POLICY", json.dumps(configured))
    policy = {
        **_DEFAULT_AUTH_RISK_POLICY,
        **configured,
        "weights": {**_DEFAULT_AUTH_RISK_POLICY["weights"], **configured["weights"]},
    }

    medium = _evaluate_session_risk(device_id="new-device", tenant_policy=policy)
    high = _evaluate_session_risk(
        signals_override={"credential_compromise": True},
        tenant_policy=policy,
    )
    assert medium["risk_level"] == "medium"
    assert medium["action"] == "require_mfa"
    assert high["risk_level"] == "high"
    assert high["action"] == "block"


def test_risk_policy_covers_all_configurable_signals():
    required_signals = {
        "new_device",
        "new_location",
        "impossible_travel",
        "unusual_login_time",
        "multiple_failed_attempts",
        "credential_compromise",
        "suspicious_ip",
        "high_risk_session",
        "privileged_operation",
    }
    policy = {
        **_DEFAULT_AUTH_RISK_POLICY,
        "weights": {signal: 0.1 for signal in required_signals},
        "medium_threshold": 0.2,
        "high_threshold": 0.8,
        "medium_action": "require_mfa",
        "high_action": "review",
    }

    result = _evaluate_session_risk(
        signals_override={signal: True for signal in required_signals},
        tenant_policy=policy,
    )

    assert set(result["signals"]) >= required_signals
    assert all(result["signals"][signal] for signal in required_signals)
    assert result["risk_score"] == 0.9
    assert result["risk_level"] == "high"
    assert result["action"] == "review"


def test_risk_assessment_derives_location_travel_time_compromise_and_ip_signals(client, monkeypatch):
    tenant_id = "derived-risk-signals-tenant"
    email = "derived-risk-signals@example.com"
    _clean(email, tenant_id)
    _create_user(client, "derived-risk-signals", email, tenant_id)
    now = datetime(2026, 10, 2, 16, 0, tzinfo=timezone.utc)
    monkeypatch.setattr("app_4_advanced_features._now_utc", lambda: now)
    monkeypatch.setenv(
        "PESAGUARD_AUTH_RISK_POLICY",
        json.dumps({
            "suspicious_ip_cidrs": ["203.0.113.0/24"],
            "impossible_travel_minimum_speed_kmh": 900,
            "unusual_login_minimum_samples": 5,
            "unusual_login_hour_deviation": 6,
        }),
    )

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        account.attributes = {
            **(account.attributes or {}),
            "failed_login_count": 3,
            "credential_compromised": True,
        }
        for index in range(6):
            history_time = (now - timedelta(days=index + 1)).replace(hour=1, minute=0)
            session.add(UserSession(
                id=f"risk-history-{index}",
                tenant_id=tenant_id,
                user_id=account.id,
                device_id=f"old-device-{index}",
                state="ACTIVE",
                active=True,
                issued_at=history_time,
                last_activity_at=history_time,
                location_info={"country": "US", "latitude": 40.7128, "longitude": -74.0060},
            ))
        recent_time = now - timedelta(hours=3)
        session.add(UserSession(
            id="risk-recent-travel",
            tenant_id=tenant_id,
            user_id=account.id,
            device_id="known-us-device",
            state="ACTIVE",
            active=True,
            issued_at=recent_time,
            last_activity_at=recent_time,
            location_info={"country": "US", "latitude": 40.7128, "longitude": -74.0060},
        ))
        session.commit()

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
    result, revoked = _assess_login_risk(
        account,
        "brand-new-device",
        "203.0.113.42",
        "Mozilla/5.0 Chrome/131.0",
        {"country": "KE", "latitude": -1.2864, "longitude": 36.8172},
    )
    assert revoked is False
    assert result["risk_level"] == "high"
    assert result["action"] == "block"
    assert all(result["signals"][signal] for signal in (
        "new_device",
        "new_location",
        "impossible_travel",
        "unusual_login_time",
        "multiple_failed_attempts",
        "credential_compromise",
        "suspicious_ip",
    ))

    _clean(email, tenant_id)


def test_invalid_risk_configuration_uses_bounded_logged_defaults(monkeypatch):
    monkeypatch.setenv(
        "PESAGUARD_AUTH_RISK_POLICY",
        json.dumps({
            "unusual_login_minimum_samples": "many",
            "unusual_login_hour_deviation": "invalid",
            "impossible_travel_minimum_speed_kmh": -1,
            "suspicious_ip_cidrs": "203.0.113.0/24",
            "compromised_ip_addresses": ["not-an-ip", "203.0.113.8"],
        }),
    )

    policy = _auth_risk_policy_for_tenant(None)

    assert policy["unusual_login_minimum_samples"] == 5
    assert policy["unusual_login_hour_deviation"] == 6
    assert policy["impossible_travel_minimum_speed_kmh"] == 1
    assert policy["suspicious_ip_cidrs"] == []
    assert policy["compromised_ip_addresses"] == ["203.0.113.8"]


def test_device_trust_requires_mfa_and_logout_all_ends_all_sessions(client, monkeypatch):
    clock = [real_time.time()]
    monkeypatch.setattr(advanced_features, "time", SimpleNamespace(time=lambda: clock[0]))
    tenant_id = "device-lifecycle-tenant"
    email = "device-lifecycle@example.com"
    _clean(email, tenant_id)
    _create_user(client, "device-lifecycle", email, tenant_id)

    first = _login(client, email, tenant_id, "device-one", complete_email_otp=True)
    second = _login(client, email, tenant_id, "device-two", complete_email_otp=True)
    assert first.status_code == second.status_code == 200
    first_token = first.get_json()["access_token"]
    first_headers = {"Authorization": f"Bearer {first_token}"}
    trust_url = "/auth/devices/device-one/trust"
    without_mfa = client.post(trust_url, headers=first_headers, json={})
    assert without_mfa.status_code == 401
    assert without_mfa.get_json()["error"]["code"] == "mfa_required"

    enrollment = client.post("/auth/mfa/enroll", headers=first_headers, json={})
    assert enrollment.status_code == 201
    secret = enrollment.get_json()["secret"]
    enabled = client.post(
        "/auth/mfa/enroll/verify",
        headers=first_headers,
        json={"code": _totp_code(secret)},
    )
    assert enabled.status_code == 200
    clock[0] += 30
    mfa_challenge = _login(client, email, tenant_id, "device-one")
    assert mfa_challenge.status_code == 401
    challenge_error = mfa_challenge.get_json()["error"]
    assert challenge_error["code"] == "LOGIN_EMAIL_MFA_REQUIRED"
    verified_login = client.post(
        "/auth/login/email-otp/verify",
        json={
            "challenge_id": challenge_error["loginChallengeId"],
            "code": challenge_error["verification_code"],
            "tenant_id": tenant_id,
        },
    )
    assert verified_login.status_code == 200, verified_login.get_data(as_text=True)
    first_token = verified_login.get_json()["access_token"]
    first_headers = {"Authorization": f"Bearer {first_token}"}
    clock[0] += 30
    trusted = client.post(
        trust_url,
        headers=first_headers,
        json={"mfa_code": _totp_code(secret)},
    )
    assert trusted.status_code == 200
    assert trusted.get_json()["trusted"] is True
    with SessionLocal() as session:
        account_id = session.query(UserAccount.id).filter_by(email=email, tenant_id=tenant_id).scalar()
        active_session_count = session.query(UserSession).filter_by(
            user_id=account_id,
            tenant_id=tenant_id,
            active=True,
        ).count()

    logout = client.post("/auth/logout-all", headers=first_headers, json={})
    assert logout.status_code == 200
    assert active_session_count >= 3
    assert logout.get_json()["revoked_sessions"] == active_session_count
    for token in (first.get_json()["access_token"], second.get_json()["access_token"], first_token):
        assert client.get("/auth/verify", headers={"Authorization": f"Bearer {token}"}).status_code == 401

    with SessionLocal() as session:
        assert session.query(UserSession).filter_by(
            user_id=account_id,
            tenant_id=tenant_id,
            active=True,
        ).count() == 0
        devices = session.query(DeviceIdentity).filter_by(user_id=account_id, tenant_id=tenant_id).all()
        assert {device.device_id for device in devices} == {"device-one", "device-two"}
        assert all(device.revoked_at is None for device in devices)
        assert next(device for device in devices if device.device_id == "device-one").trusted is True
    _clean(email, tenant_id)


def test_mfa_login_requires_email_code_and_consumes_challenge_once(client):
    tenant_id = "email-otp-login-tenant"
    email = "email-otp-login@example.com"
    _clean(email, tenant_id)
    _create_user(client, "email-otp-login", email, tenant_id)

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        account.mfa_enabled = True
        account.attributes = {
            **(account.attributes or {}),
            "mfa_totp_secret": "JBSWY3DPEHPK3PXP",
            "email_verified": True,
        }
        session.commit()

    challenge_response = _login(
        client,
        email,
        tenant_id,
        "email-otp-login-device",
        mfa_code=_totp_code("JBSWY3DPEHPK3PXP"),
    )
    assert challenge_response.status_code == 401
    challenge_error = challenge_response.get_json()["error"]
    assert challenge_error["code"] == "LOGIN_EMAIL_MFA_REQUIRED"
    assert challenge_error["loginChallengeId"]
    assert challenge_error["maskedLoginEmail"].startswith("e")
    assert challenge_error["maskedLoginEmail"].endswith("@example.com")
    assert "access_token" not in challenge_response.get_json()

    challenge_id = challenge_error["loginChallengeId"]
    same_challenge = _login(client, email, tenant_id, "email-otp-login-device")
    assert same_challenge.status_code == 401
    assert same_challenge.get_json()["error"]["loginChallengeId"] == challenge_id
    assert "verification_code" not in same_challenge.get_json()["error"]

    with SessionLocal() as session:
        challenge = session.query(MFAChallenge).filter_by(
            id=challenge_id,
            challenge_type="email_otp_login",
        ).one()
        assert challenge.status == "pending"
        assert challenge.attempts == 0
        assert challenge.expires_at - challenge.created_at == timedelta(minutes=5)
        challenge_data = dict(challenge.challenge_data or {})
        assert challenge_data["device_id"] == "email-otp-login-device"
        challenge.created_at = advanced_features._now_utc() - timedelta(seconds=30)
        session.commit()

    resent = _login(client, email, tenant_id, "email-otp-login-device")
    assert resent.status_code == 401
    challenge_error = resent.get_json()["error"]
    assert challenge_error["loginChallengeId"] == challenge_id

    code = challenge_error.get("verification_code")
    assert code and len(code) == 6
    invalid_candidate = "000000" if code != "000000" else "000001"
    invalid_code = client.post(
        "/auth/login/email-otp/verify",
        json={"challenge_id": challenge_id, "code": invalid_candidate, "tenant_id": tenant_id},
    )
    assert invalid_code.status_code == 401

    verified = client.post(
        "/auth/login/email-otp/verify",
        json={"challenge_id": challenge_id, "code": code, "tenant_id": tenant_id},
    )
    assert verified.status_code == 200, verified.get_data(as_text=True)
    assert verified.get_json()["access_token"]

    replayed = client.post(
        "/auth/login/email-otp/verify",
        json={"challenge_id": challenge_id, "code": code, "tenant_id": tenant_id},
    )
    assert replayed.status_code == 401


def test_required_mfa_without_authenticator_uses_five_minute_email_otp(client):
    tenant_id = "required-email-otp-tenant"
    email = "required-email-otp@example.com"
    _clean(email, tenant_id)
    _create_user(client, "required-email-otp", email, tenant_id)

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        account.roles = ["admin"]
        account.mfa_enabled = False
        session.commit()

    challenge_response = _login(client, email, tenant_id, "required-email-otp-device")
    assert challenge_response.status_code == 401
    challenge_error = challenge_response.get_json()["error"]
    assert challenge_error["code"] == "LOGIN_EMAIL_MFA_REQUIRED"
    assert challenge_error["loginChallengeId"]
    assert challenge_error["maskedLoginEmail"].endswith("@example.com")
    assert "access_token" not in challenge_response.get_json()

    verified = client.post(
        "/auth/login/email-otp/verify",
        json={
            "challenge_id": challenge_error["loginChallengeId"],
            "code": challenge_error["verification_code"],
            "tenant_id": tenant_id,
        },
    )
    assert verified.status_code == 200, verified.get_data(as_text=True)


def test_email_otp_attempt_limit_blocks_new_challenges_until_expiry(client):
    tenant_id = "email-otp-lock-tenant"
    email = "email-otp-lock@example.com"
    _clean(email, tenant_id)
    _create_user(client, "email-otp-lock", email, tenant_id)

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        account.mfa_enabled = True
        account.attributes = {
            **(account.attributes or {}),
            "mfa_totp_secret": "JBSWY3DPEHPK3PXP",
            "email_verified": True,
        }
        session.commit()

    challenge_response = _login(client, email, tenant_id, "email-otp-lock-device")
    challenge_error = challenge_response.get_json()["error"]
    challenge_id = challenge_error["loginChallengeId"]
    valid_code = challenge_error["verification_code"]
    wrong_codes = [f"{candidate:06d}" for candidate in range(10) if f"{candidate:06d}" != valid_code][:5]

    for wrong_code in wrong_codes:
        invalid = client.post(
            "/auth/login/email-otp/verify",
            json={"challenge_id": challenge_id, "code": wrong_code, "tenant_id": tenant_id},
        )
        assert invalid.status_code == 401

    blocked = _login(client, email, tenant_id, "email-otp-lock-device")
    assert blocked.status_code == 429
    assert blocked.get_json()["error"]["code"] == "login_email_otp_locked"
    with SessionLocal() as session:
        challenges = session.query(MFAChallenge).filter_by(
            user_id=session.query(UserAccount.id).filter_by(email=email, tenant_id=tenant_id).scalar(),
            tenant_id=tenant_id,
            challenge_type="email_otp_login",
        ).all()
        assert len(challenges) == 1
        assert challenges[0].status == "exhausted"

    _clean(email, tenant_id)
