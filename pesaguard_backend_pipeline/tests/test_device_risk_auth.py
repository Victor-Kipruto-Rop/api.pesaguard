import json
import time as real_time
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

import app_4_advanced_features as advanced_features
from test_config import configure_test_database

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
from communications.models import (
    CommunicationNotification,
    CommunicationOtpChallenge,
    CommunicationOutboxEntry,
)
from models import (
    DeviceIdentity,
    MFAFactor,
    MFARecovery,
    Organization,
    OrganizationMembership,
    OnboardingInAppNotification,
    UserAccount,
    UserIdentity,
    UserSession,
)


@pytest.fixture
def client():
    app.config["TESTING"] = True
    with app.test_client() as test_client:
        yield test_client


def _clean(email: str, tenant_id: str):
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).first()
        if account is not None:
            session.query(DeviceIdentity).filter_by(user_id=account.id, tenant_id=tenant_id).delete(synchronize_session=False)
            session.query(MFAFactor).filter_by(user_id=account.id, tenant_id=tenant_id).delete(
                synchronize_session=False,
            )
            session.query(MFARecovery).filter_by(user_id=account.id, tenant_id=tenant_id).delete(
                synchronize_session=False,
            )
            session.query(UserSession).filter_by(user_id=account.id, tenant_id=tenant_id).delete(synchronize_session=False)
            session.query(UserIdentity).filter_by(user_id=account.id, tenant_id=tenant_id).delete(synchronize_session=False)
            session.query(UserAccount).filter_by(id=account.id).delete(synchronize_session=False)
        session.query(CommunicationOtpChallenge).filter_by(
            tenant_id=tenant_id,
            recipient=email,
        ).delete(synchronize_session=False)
        session.query(CommunicationOutboxEntry).filter_by(tenant_id=tenant_id).delete(
            synchronize_session=False,
        )
        session.query(CommunicationNotification).filter_by(tenant_id=tenant_id).delete(
            synchronize_session=False,
        )
        session.commit()


def _create_user(client, username: str, email: str) -> str:
    registration = client.post(
        "/auth/register",
        json={"username": username, "email": email, "password": "StrongPass123!", "terms_accepted": True},
    )
    assert registration.status_code == 201
    payload = registration.get_json()
    tenant_id = payload["user"]["tenant_id"]
    verification = client.post(
        "/auth/verify-email",
        json={"email": email, "token": payload["verification_token"], "tenant_id": tenant_id},
    )
    assert verification.status_code == 200
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        account.attributes = {**(account.attributes or {}), "onboarding_completed": True}
        session.commit()
    return tenant_id


def _login(
    client,
    username: str,
    tenant_id: str,
    device_id: str,
    remote_addr: str = "192.0.2.101",
    user_agent: str = "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0 Safari/537.36",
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
    return response


def test_new_device_login_queues_catalog_alert_and_familiar_device_keeps_existing_alert(client, monkeypatch):
    tenant_id = "new-device-email-tenant"
    email = "new-device-email@example.com"
    _clean(email, tenant_id)
    tenant_id = _create_user(client, "new-device-email", email)
    legacy_alerts = []
    monkeypatch.setattr(
        advanced_features,
        "send_new_login_detected_email",
        lambda **kwargs: legacy_alerts.append(kwargs) or SimpleNamespace(ok=True),
    )

    first_login = _login(client, email, tenant_id, "first-device")
    assert first_login.status_code == 200
    with SessionLocal() as session:
        notification = session.query(CommunicationNotification).filter_by(
            tenant_id=tenant_id,
            recipient=email,
            template_id="email.catalog.new_device_sign_in",
        ).one()
        outbox = session.query(CommunicationOutboxEntry).filter_by(
            tenant_id=tenant_id,
            notification_id=notification.id,
        ).one()
        assert notification.metadata_json["catalog_key"] == "new_device_sign_in"
        assert "Chrome" in notification.metadata_json["text"]
        assert "Windows" in notification.metadata_json["text"]
        assert "If this was not you" in notification.metadata_json["text"]
        assert outbox.status == "pending"
        assert session.query(CommunicationNotification).filter_by(
            tenant_id=tenant_id,
            recipient=email,
            template_id="email.catalog.suspicious_sign_in",
        ).count() == 0
    assert legacy_alerts == []

    familiar_login = _login(client, email, tenant_id, "first-device")
    assert familiar_login.status_code == 200
    assert len(legacy_alerts) == 1
    with SessionLocal() as session:
        assert session.query(CommunicationNotification).filter_by(
            tenant_id=tenant_id,
            recipient=email,
            template_id="email.catalog.new_device_sign_in",
        ).count() == 1
    _clean(email, tenant_id)


def test_device_registry_lifecycle_and_owner_scoping(client):
    tenant_id = "device-registry-tenant"
    email = "device-owner@example.com"
    other_email = "device-other@example.com"
    _clean(email, tenant_id)
    _clean(other_email, tenant_id)
    tenant_id = _create_user(client, "device-owner", email)
    other_tenant_id = _create_user(client, "device-other", other_email)

    first = _login(client, email, tenant_id, "shared-browser-id")
    other = _login(client, other_email, other_tenant_id, "shared-browser-id")
    assert first.status_code == other.status_code == 200
    first_payload = first.get_json()
    first_headers = {"Authorization": f"Bearer {first_payload['access_token']}"}

    # FCM tokens are bound to the authenticated user/device and encrypted at rest.
    fcm_token = "test-fcm-registration-token-value"
    registered = client.post(
        "/auth/devices/shared-browser-id/push-token",
        json={"fcm_token": fcm_token},
        headers=first_headers,
    )
    assert registered.status_code == 200
    with SessionLocal() as session:
        owner = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        registered_device = session.query(DeviceIdentity).filter_by(
            tenant_id=tenant_id,
            user_id=owner.id,
            device_id="shared-browser-id",
        ).one()
        assert registered_device.fcm_token_encrypted != fcm_token
        assert registered_device.fcm_token_encrypted.startswith("enc:v1:")

    other_token = "other-user-fcm-token"
    other_registered = client.post(
        "/auth/devices/shared-browser-id/push-token",
        json={"fcm_token": other_token},
        headers={"Authorization": f"Bearer {other.get_json()['access_token']}"},
    )
    assert other_registered.status_code == 200
    with SessionLocal() as session:
        owner = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        registered_device = session.query(DeviceIdentity).filter_by(
            tenant_id=tenant_id,
            user_id=owner.id,
            device_id="shared-browser-id",
        ).one()
        assert registered_device.fcm_token_encrypted is not None
        assert registered_device.fcm_token_encrypted != other_token

    revoked_push = client.delete(
        "/auth/devices/shared-browser-id/push-token",
        headers=first_headers,
    )
    assert revoked_push.status_code == 200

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

    second = _login(client, email, tenant_id, "shared-browser-id")
    assert second.status_code == 200
    assert client.post(
        "/auth/devices/shared-browser-id/revoke",
        json={},
        headers={"Authorization": f"Bearer {second.get_json()['access_token']}"},
    ).status_code == 200
    assert client.get("/auth/verify", headers={"Authorization": f"Bearer {second.get_json()['access_token']}"}).status_code == 401
    assert _login(client, email, tenant_id, "shared-browser-id").status_code == 403

    _clean(email, tenant_id)
    _clean(other_email, other_tenant_id)


def test_login_risk_policy_uses_email_step_up_or_blocks(client, monkeypatch):
    tenant_id = "device-risk-tenant"
    stepup_email = "risk-stepup@example.com"
    compromised_email = "risk-compromised@example.com"
    _clean(stepup_email, tenant_id)
    _clean(compromised_email, tenant_id)
    tenant_id = _create_user(client, "risk-stepup", stepup_email)
    compromised_tenant_id = _create_user(client, "risk-compromised", compromised_email)
    delivered_codes = {}

    def capture_login_otp(**kwargs):
        delivered_codes[kwargs["user_id"]] = kwargs["code"]
        return SimpleNamespace(ok=True)

    monkeypatch.setattr(advanced_features, "send_login_security_otp_email", capture_login_otp)

    with SessionLocal() as session:
        stepup = session.query(UserAccount).filter_by(email=stepup_email, tenant_id=tenant_id).one()
        stepup.attributes = {**(stepup.attributes or {}), "failed_login_count": 3}
        compromised = session.query(UserAccount).filter_by(email=compromised_email, tenant_id=compromised_tenant_id).one()
        compromised.attributes = {**(compromised.attributes or {}), "credential_compromised": True}
        session.commit()

    stepup = _login(client, stepup_email, tenant_id, "new-stepup-device", "192.0.2.101")
    assert stepup.status_code == 403
    stepup_payload = stepup.get_json()
    assert stepup_payload["error"] == "login_email_mfa_required"
    assert stepup_payload["login_challenge_id"]
    assert stepup_payload["login_challenge_tenant_id"] == tenant_id
    with SessionLocal() as session:
        stepup_user = session.query(UserAccount).filter_by(email=stepup_email, tenant_id=tenant_id).one()
        login_code = delivered_codes[stepup_user.id]

    verified = client.post(
        "/auth/login/email-otp/verify",
        json={
            "challenge_id": stepup_payload["login_challenge_id"],
            "tenant_id": tenant_id,
            "code": login_code,
        },
    )
    assert verified.status_code == 200
    assert verified.get_json()["access_token"]

    blocked = _login(client, compromised_email, compromised_tenant_id, "new-compromised-device", "192.0.2.101")
    assert blocked.status_code == 403
    assert blocked.get_json()["error"] == "login_blocked_for_review"
    repeated = _login(
        client,
        compromised_email,
        compromised_tenant_id,
        "new-compromised-device",
        "192.0.2.101",
    )
    assert repeated.status_code == 403
    with SessionLocal() as session:
        alert = session.query(CommunicationNotification).filter_by(
            tenant_id=compromised_tenant_id,
            recipient=compromised_email,
            template_id="email.catalog.suspicious_sign_in",
        ).one()
        assert alert.metadata_json["catalog_key"] == "suspicious_sign_in"
        assert "possible credential compromise" in alert.metadata_json["text"]
        assert "not proof" in alert.metadata_json["text"]
        assert session.query(CommunicationOutboxEntry).filter_by(
            tenant_id=compromised_tenant_id,
            notification_id=alert.id,
        ).count() == 1

    _clean(stepup_email, tenant_id)
    _clean(compromised_email, compromised_tenant_id)


def test_login_email_otp_delivery_failure_is_reported_and_can_be_retried(client, monkeypatch):
    tenant_id = "device-risk-delivery-tenant"
    email = "risk-delivery@example.com"
    _clean(email, tenant_id)
    tenant_id = _create_user(client, "risk-delivery", email)
    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        account.attributes = {**(account.attributes or {}), "failed_login_count": 3}
        session.commit()

    delivery_results = iter((
        SimpleNamespace(ok=False, error_code="EMAIL_DELIVERY_FAILED"),
        SimpleNamespace(ok=True),
    ))
    delivered_challenges = []

    def deliver_login_otp(**kwargs):
        delivered_challenges.append(kwargs["otp_window_id"])
        return next(delivery_results)

    monkeypatch.setattr(advanced_features, "send_login_security_otp_email", deliver_login_otp)

    failed_delivery = _login(client, email, tenant_id, "new-delivery-device")
    assert failed_delivery.status_code == 503
    failed_payload = failed_delivery.get_json()["error"]
    assert failed_payload["code"] == "login_email_delivery_failed"
    assert failed_payload["message"] == "We couldn't send a sign-in verification code. Please try again."
    assert "login_challenge_id" not in failed_delivery.get_json()

    with SessionLocal() as session:
        failed_challenge = session.query(CommunicationOtpChallenge).filter_by(
            id=delivered_challenges[0],
            tenant_id=tenant_id,
        ).one()
        assert failed_challenge.consumed_at is not None
        assert failed_challenge.context_json["delivery_failed"] is True
        assert failed_challenge.context_json["delivery_status"] == "FAILED"

    retried = _login(client, email, tenant_id, "new-delivery-device")
    assert retried.status_code == 403
    assert retried.get_json()["error"] == "login_email_mfa_required"
    assert retried.get_json()["login_challenge_id"] == delivered_challenges[1]
    assert delivered_challenges[0] != delivered_challenges[1]

    _clean(email, tenant_id)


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
    tenant_id = _create_user(client, "derived-risk-signals", email)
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
    suffix = uuid.uuid4().hex[:8]
    tenant_id = f"device-lifecycle-{suffix}"
    email = f"device-lifecycle-{suffix}@example.com"
    organization_id = f"device-lifecycle-organization-{suffix}"
    _clean(email, tenant_id)
    tenant_id = _create_user(client, "device-lifecycle", email)

    with SessionLocal() as session:
        account = session.query(UserAccount).filter_by(email=email, tenant_id=tenant_id).one()
        account.attributes = {
            **(account.attributes or {}),
            "organization_id": organization_id,
            "onboarding_completed": True,
        }
        organization = Organization(
            id=organization_id,
            tenant_id=tenant_id,
            name="Device Lifecycle Organization",
            slug=organization_id,
            owner_user_id=account.id,
            status="active",
            settings={},
        )
        membership = OrganizationMembership(
            id=f"device-lifecycle-membership-{suffix}",
            tenant_id=tenant_id,
            user_id=account.id,
            organization_id=organization.id,
            role="owner",
            active=True,
        )
        session.add_all([organization, membership])
        session.commit()

    first = _login(client, email, tenant_id, "device-one")
    second = _login(client, email, tenant_id, "device-two")
    assert first.status_code == second.status_code == 200
    first_token = first.get_json()["access_token"]
    first_headers = {"Authorization": f"Bearer {first_token}"}
    trust_url = "/auth/devices/device-one/trust"
    without_mfa = client.post(trust_url, headers=first_headers, json={})
    assert without_mfa.status_code == 401, without_mfa.get_data(as_text=True)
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
    with SessionLocal() as session:
        enabled_email = session.query(CommunicationNotification).filter_by(
            tenant_id=tenant_id,
            recipient=email,
            template_id="email.catalog.mfa_enabled",
        ).one()
        enabled_outbox = session.query(CommunicationOutboxEntry).filter_by(
            tenant_id=tenant_id,
            notification_id=enabled_email.id,
        ).one()
        assert enabled_email.status == "queued"
        assert enabled_email.metadata_json["catalog_key"] == "mfa_enabled"
        assert enabled_outbox.status == "pending"

    clock[0] += 30
    mfa_login = _login(
        client,
        email,
        tenant_id,
        "device-one",
        mfa_code=_totp_code(secret),
    )
    assert mfa_login.status_code == 200, mfa_login.get_data(as_text=True)
    first_token = mfa_login.get_json()["access_token"]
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
        assert next(device for device in devices if device.device_id == "device-one").trusted is True
        session.query(OrganizationMembership).filter_by(
            organization_id=organization_id,
            tenant_id=tenant_id,
        ).delete(synchronize_session=False)
        session.query(Organization).filter_by(
            id=organization_id,
            tenant_id=tenant_id,
        ).delete(synchronize_session=False)
        session.commit()
    _clean(email, tenant_id)


def test_revoking_last_mfa_factor_queues_disabled_email(client, monkeypatch):
    clock = [real_time.time()]
    monkeypatch.setattr(advanced_features, "time", SimpleNamespace(time=lambda: clock[0]))
    suffix = uuid.uuid4().hex[:8]
    tenant_id = f"mfa-disable-{suffix}"
    email = f"mfa-disable-{suffix}@example.com"
    _clean(email, tenant_id)
    tenant_id = _create_user(client, "mfa-disable-user", email)

    initial_login = _login(client, email, tenant_id, "mfa-disable-device")
    assert initial_login.status_code == 200
    enrollment = client.post(
        "/auth/mfa/enroll",
        headers={"Authorization": f"Bearer {initial_login.get_json()['access_token']}"},
        json={},
    )
    assert enrollment.status_code == 201
    secret = enrollment.get_json()["secret"]
    enabled = client.post(
        "/auth/mfa/enroll/verify",
        headers={"Authorization": f"Bearer {initial_login.get_json()['access_token']}"},
        json={"code": _totp_code(secret)},
    )
    assert enabled.status_code == 200

    clock[0] += 30
    mfa_login = _login(
        client,
        email,
        tenant_id,
        "mfa-disable-device",
        mfa_code=_totp_code(secret),
    )
    assert mfa_login.status_code == 200
    clock[0] += 30
    disabled = client.post(
        f"/auth/mfa/factors/{enabled.get_json()['factor_id']}/revoke",
        headers={"Authorization": f"Bearer {mfa_login.get_json()['access_token']}"},
        json={"code": _totp_code(secret)},
    )
    assert disabled.status_code == 200, disabled.get_data(as_text=True)
    with SessionLocal() as session:
        disabled_email = session.query(CommunicationNotification).filter_by(
            tenant_id=tenant_id,
            recipient=email,
            template_id="email.catalog.mfa_disabled",
        ).one()
        assert disabled_email.status == "queued"
        assert disabled_email.metadata_json["catalog_key"] == "mfa_disabled"
        assert "fewer sign-in protections" in disabled_email.metadata_json["text"]
        in_app_notice = session.query(OnboardingInAppNotification).filter_by(
            tenant_id=tenant_id,
            notification_type="account_security",
            title="Multi-factor authentication disabled",
        ).one()
        assert in_app_notice.user_id == session.query(UserAccount.id).filter_by(
            tenant_id=tenant_id,
            email=email,
        ).scalar()
    _clean(email, tenant_id)
