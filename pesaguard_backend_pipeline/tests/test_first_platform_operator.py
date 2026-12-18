"""First-platform-admin contract. PostgreSQL tests never target a deployed DB."""

from concurrent.futures import ThreadPoolExecutor
import os
import re
import time
from urllib.parse import urlsplit
from uuid import uuid4

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from pesaguard.modules.platform_admin import first_operator as setup
from pesaguard.modules.platform_admin import first_operator_web as web
from pesaguard_backend_pipeline.models import (
    AuditEvent, FirstPlatformOperatorSetup, MFAFactor, MFARecovery,
    PasswordCredential, UserAccount, UserSession, UserIdentity,
)


@pytest.fixture
def config(monkeypatch):
    values = {
        "PESAGUARD_ENVIRONMENT": "staging",
        "PESAGUARD_PUBLIC_API_BASE_URL": "https://api.staging.pesaguard.co.ke",
        "PESAGUARD_ADMIN_APP_URL": "https://staging-admin.pesaguard.co.ke",
        "PESAGUARD_FIRST_OPERATOR_ENABLED": "1",
        "PESAGUARD_FIRST_OPERATOR_EMAIL": "operator@example.test",
        "PESAGUARD_PAYLOAD_ENCRYPTION_KEY": "synthetic-key-for-the-test-suite-only",
        "PESAGUARD_AUDIT_SIGNING_KEY": "synthetic-audit-signing-key-for-local-tests-only",
    }
    for key, value in values.items():
        monkeypatch.setenv(key, value)
    return setup.config()


def test_disabled_wrong_environment_and_wrong_origin(monkeypatch, config):
    monkeypatch.setenv("PESAGUARD_FIRST_OPERATOR_ENABLED", "0")
    with pytest.raises(setup.SetupUnavailable, match="disabled"):
        setup.config()
    monkeypatch.setenv("PESAGUARD_FIRST_OPERATOR_ENABLED", "1")
    monkeypatch.setenv("PESAGUARD_PUBLIC_API_BASE_URL", "https://api.pesaguard.co.ke")
    with pytest.raises(setup.SetupUnavailable, match="origins"):
        setup.config()


def test_browser_scanner_cross_origin_and_request_size(monkeypatch, config):
    app = FastAPI()
    app.include_router(web.router)
    with TestClient(app, base_url=config.origin) as client:
        page = client.get(setup.PATH)
        assert page.status_code == 200
        assert page.headers["cache-control"].startswith("no-store")
        assert page.headers["referrer-policy"] == "no-referrer"
        assert "frame-ancestors 'none'" in page.headers["content-security-policy"]
        assert "history.replaceState" in page.text
        assert client.post(setup.PATH + "/claim", json={"token": "secret", "code": "secret"},
                           headers={"Origin": "https://unrelated.example.test"}).status_code == 400
        assert client.post(setup.PATH + "/claim", json={"token": "X" * 4097, "code": "bad"},
                           headers={"Origin": config.origin}).status_code == 400
        monkeypatch.setenv("PESAGUARD_FIRST_OPERATOR_ENABLED", "0")
        assert client.get(setup.PATH).status_code == 404


def test_resend_payload_does_not_use_click_tracking_markup(monkeypatch, config):
    import requests
    from types import SimpleNamespace
    calls = []
    monkeypatch.setattr(requests, "post", lambda *a, **kw: (
        calls.append((a, kw)) or SimpleNamespace(status_code=200, json=lambda: {"id": "synthetic"})
    ))
    invite = setup.Invitation("test", config.origin + setup.PATH + "#token", "synthetic-code")
    setup._resend(invite, config)
    assert len(calls) == 1
    args, kwargs = calls[0]
    assert args == ("https://api.resend.com/emails",)
    assert kwargs["json"]["to"] == [config.email]
    assert "html" not in kwargs["json"]
    assert kwargs["allow_redirects"] is False
    assert "synthetic-code" not in repr(invite)


@pytest.fixture
def database(monkeypatch):
    if os.getenv("PESAGUARD_RUN_POSTGRES_INTEGRATION") != "1":
        pytest.skip("Requires the opt-in disposable PostgreSQL test service")
    url = os.environ["PESAGUARD_POSTGRES_TEST_URL"]
    parsed = urlsplit(url)
    assert parsed.scheme == "postgresql" and parsed.hostname in {"localhost", "127.0.0.1"}         and parsed.path.endswith("_test"), "Refusing to use any non-local, non-test PostgreSQL database"
    schema = "first_operator_test_" + uuid4().hex
    control = create_engine(url)
    with control.begin() as connection:
        connection.execute(text(f"CREATE SCHEMA {schema}"))
    engine = create_engine(url, connect_args={"options": f"-c search_path={schema}"})
    try:
        from pesaguard_backend_pipeline.models import Base
        from pesaguard.modules.identity import auth_rbac
        Base.metadata.create_all(engine, tables=[
            table for name, table in Base.metadata.tables.items()
            if name != "first_platform_operator_setup"
        ])
        auth_rbac._RevocationBase.metadata.create_all(engine)
        from importlib import import_module
        from alembic.migration import MigrationContext
        from alembic.operations import Operations
        migration = import_module("pesaguard_backend_pipeline.alembic.versions.20261286_first_platform_operator")
        with engine.begin() as connection, Operations.context(MigrationContext.configure(connection)):
            migration.upgrade()
        sessions = sessionmaker(engine, expire_on_commit=False)
        from pesaguard_backend_pipeline import app_4_advanced_features as auth
        import app_4_advanced_features as flask_auth
        monkeypatch.setattr(auth, "SessionLocal", sessions)
        monkeypatch.setattr(flask_auth, "SessionLocal", sessions)
        monkeypatch.setattr(auth_rbac, "_RevocationSession", sessions)
        monkeypatch.setattr(auth_rbac, "_revocation_engine", engine)
        monkeypatch.setattr(auth_rbac, "_revocation_store_checked", True)
        yield sessions
    finally:
        engine.dispose()
        with control.begin() as connection:
            connection.execute(text(f"DROP SCHEMA {schema} CASCADE"))
        control.dispose()


def test_existing_operator_alias_and_existing_email_stop_issuance(database, config):
    with database.begin() as session:
        session.add(UserAccount(id="old", tenant_id="existing", email="other@example.test",
                                username="Existing", status="disabled", roles=["platform_admin"]))
    with pytest.raises(setup.SetupUnavailable, match="already exists"):
        setup.issue(database, config, "Victor-Rop", "change-01")
    with database.begin() as session:
        old = session.get(UserAccount, "old")
        old.roles, old.email = ["owner"], config.email
    with pytest.raises(setup.SetupUnavailable, match="already used"):
        setup.issue(database, config, "Victor-Rop", "change-02")


def test_retry_limit_and_expiration_do_not_create_account(database, config):
    invite = setup.issue(database, config, "Victor-Rop", "change-03")
    link_token = urlsplit(invite.link).fragment
    for _ in range(setup.ATTEMPTS):
        assert setup.claim(database, config, link_token, "0" * 16, lambda value: "encrypted") is None
    assert setup.claim(database, config, link_token, invite.code, lambda value: "encrypted") is None
    replacement = setup.issue(database, config, "Victor-Rop", "change-04")
    with database.begin() as session:
        session.get(FirstPlatformOperatorSetup, 1).expires_at = setup._now() - setup.LIFETIME
    assert setup.claim(database, config, urlsplit(replacement.link).fragment,
                       replacement.code, lambda value: "encrypted") is None
    with database() as session:
        assert session.query(UserAccount).count() == 0


def test_one_invite_one_privilege_grant_then_password_and_totp_admin_session(database, config, monkeypatch):
    from pesaguard_backend_pipeline import app_4_advanced_features as auth
    import app_4_advanced_features as flask_auth
    from pesaguard.modules.platform_admin.api import router as admin_router
    from pesaguard.bootstrap import _RestoreMountPrefix, WSGIMiddleware

    def issue():
        try:
            return setup.issue(database, config, "Victor-Rop", "change-05")
        except setup.SetupUnavailable:
            return None

    with ThreadPoolExecutor(2) as pool:
        attempts = list(pool.map(lambda _: issue(), range(2)))
    invite, = [result for result in attempts if result]
    app = FastAPI()
    app.include_router(web.router)
    app.include_router(admin_router)
    app.mount("/api/v1/auth", _RestoreMountPrefix(WSGIMiddleware(auth.app), "/auth"))
    now = int(time.time())
    clock = [now]
    for module in (auth, flask_auth):
        matching = module._matching_totp_counter
        monkeypatch.setattr(module, "_matching_totp_counter",
                            lambda secret, code, _match=matching, **kw: _match(
                                secret, code, **{**kw, "timestamp": clock[0]}))
        # No external email or security alerts in the disposable test.
        monkeypatch.setattr(module, "_send_login_detected_alert", lambda *_a, **_kw: None)
        monkeypatch.setattr(module, "_send_login_detected_alert_for_email", lambda *_a, **_kw: None)
        monkeypatch.setattr(module, "_authentication_audit", lambda *_a, **_kw: None)
    browser_headers = {"Origin": config.origin}
    with TestClient(app, base_url=config.origin) as client:
        assert client.get(setup.PATH).status_code == 200
        with database() as session:
            assert session.query(UserAccount).count() == 0
        data = {"token": urlsplit(invite.link).fragment, "code": invite.code}
        claimed = client.post(setup.PATH + "/claim", json=data, headers=browser_headers)
        assert claimed.status_code == 200
        assert "HttpOnly" in claimed.headers["set-cookie"] and "Secure" in claimed.headers["set-cookie"]
        assert client.post(setup.PATH + "/claim", json=data, headers=browser_headers).status_code == 400
        secret = claimed.json()["secret"]
        with database() as session:
            assert session.query(UserAccount).count() == 0
            row = session.get(FirstPlatformOperatorSetup, 1)
            assert row.link_hash is None and row.totp_encrypted.startswith("enc:v1:")
            assert secret not in row.totp_encrypted
        password = "Local test correct radio habitat 48!"
        request = {"password": password, "confirmation": password, "code": auth._totp_code(secret, now)}
        completed = client.post(setup.PATH + "/finish", json=request, headers=browser_headers)
        assert completed.status_code == 200, completed.json()
        assert len(completed.json()["recovery_codes"]) >= 1
        assert not ({"token", "access_token", "refresh_token"} & completed.json().keys())
        assert client.post(setup.PATH + "/finish", json=request, headers=browser_headers).status_code == 400

        login = {"email": config.email, "password": password}
        no_factor = client.post("/api/v1/auth/login", json=login)
        assert no_factor.status_code == 401 and no_factor.json()["error"]["code"] == "mfa_required", no_factor.json()
        mailbox_only = client.post("/api/v1/auth/session-step-up", json={
            "identifier": config.email, "tenant_id": setup.TENANT,
        })
        assert mailbox_only.status_code == 202
        assert "verification_session_id" not in mailbox_only.json()
        clock[0] += 30
        signed_in = client.post("/api/v1/auth/login", json={
            **login, "totp_code": auth._totp_code(secret, clock[0]),
        })
        assert signed_in.status_code == 200, signed_in.json()
        headers = {"Authorization": "Bearer " + signed_in.json()["access_token"]}
        assert client.get("/api/v1/admin/session", headers=headers).status_code == 200
        with database.begin() as session:
            row = session.query(UserSession).one()
            row.authentication_method = "session_step_up"
        assert client.get("/api/v1/admin/session", headers=headers).status_code == 401

    assert not setup.revoke(database, config)
    with pytest.raises(setup.SetupUnavailable):
        setup.issue(database, config, "Victor-Rop", "change-06")
    with database() as session:
        user = session.query(UserAccount).one()
        identity = session.query(UserIdentity).one()
        assert user.roles == ["super-admin"] and identity.email_verified
        assert user.mfa_enabled and session.query(MFAFactor).one().status == "active"
        assert session.query(PasswordCredential).one().password_hash.startswith("$argon2id$")
        assert session.query(MFARecovery).count() >= 1
        assert session.query(AuditEvent).filter_by(
            event_type="platform.first_operator.completed", actor="Victor-Rop"
        ).one().details["change_ref"] == "change-05"
        row = session.get(FirstPlatformOperatorSetup, 1)
        assert row.completed_at and not any((row.browser_hash, row.link_hash, row.totp_encrypted))
