from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import app_4_advanced_features as auth_app
import auth_rbac
from action_audit import Base as AuditBase
from auth_seed import seed_account
from models import Base, DeviceIdentity, UserSession


def test_revocation_levels_and_emergency_global_revoke(monkeypatch, tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'revocation.sqlite3'}")
    Base.metadata.create_all(engine)
    AuditBase.metadata.create_all(engine)
    auth_rbac._RevocationBase.metadata.create_all(engine)
    sessions = sessionmaker(bind=engine)
    monkeypatch.setattr(auth_app, "SessionLocal", sessions)
    monkeypatch.setattr(auth_rbac, "_revocation_engine", engine)
    monkeypatch.setattr(auth_rbac, "_RevocationSession", sessions)
    monkeypatch.setattr(auth_rbac, "_revocation_store_checked", False)
    monkeypatch.setitem(auth_app.app.config, "TESTING", True)
    monkeypatch.setenv("PESAGUARD_AUTH_RISK_POLICY", '{"privileged_operation_requires_mfa": false}')

    tenants = {"owner": "revoke-tenant", "admin": "revoke-platform", "outside": "revoke-other"}
    roles = {"owner": "owner", "admin": "super-admin", "outside": "owner"}
    for user_id, tenant_id in tenants.items():
        seed_account(sessions, user_id=user_id, tenant_id=tenant_id, roles=[roles[user_id]])
    with sessions.begin() as session:
        for user_id, tenant_id in tenants.items():
            session.add(UserSession(
                id=f"session-{user_id}", tenant_id=tenant_id, user_id=user_id,
                organization_id=f"org-{tenant_id}", mfa_verified=user_id == "admin",
            ))
        session.add(UserSession(
            id="session-beta", tenant_id=tenants["owner"], user_id="owner",
            organization_id=f"org-{tenants['owner']}", device_id="device-beta",
        ))
        session.add(DeviceIdentity(tenant_id=tenants["owner"], user_id="owner", device_id="device-beta"))

    def headers_for(user_id, session_id=None):
        token = auth_rbac.AuthRBAC.generate_token(
            user_id, user_id, tenants[user_id], [roles[user_id]],
            session_id=session_id or f"session-{user_id}",
        )
        return {"Authorization": f"Bearer {token}"}

    owner = headers_for("owner")
    beta = headers_for("owner", "session-beta")
    admin = headers_for("admin")
    outside = headers_for("outside")
    refresh = auth_rbac.AuthRBAC.generate_refresh_token(
        "owner", "owner", tenants["owner"], ["owner"], session_id="session-owner",
    )

    with auth_app.app.test_client() as client:
        cross_tenant = client.post(
            "/auth/revoke/user", json={"user_id": "outside", "tenant_id": tenants["outside"]}, headers=owner,
        )
        assert cross_tenant.status_code == 403
        unauthorized_global = client.post("/auth/security/global-revoke", json={}, headers=owner)
        assert unauthorized_global.status_code == 403
        assert client.get("/auth/verify", headers=outside).status_code == 200

        revoked = client.post("/auth/revoke/device", json={"device_id": "device-beta"}, headers=beta)
        assert revoked.status_code == 200, revoked.get_json()
        assert client.get("/auth/verify", headers=beta).status_code == 401
        revoked = client.post("/auth/revoke/refresh", json={"refresh_token": refresh}, headers=owner)
        assert revoked.status_code == 200, revoked.get_json()
        assert auth_rbac.AuthRBAC.verify_refresh_token(refresh) is None

        revoked = client.post(
            "/auth/revoke/user", json={"user_id": "owner", "tenant_id": tenants["owner"]}, headers=admin,
        )
        assert revoked.status_code == 200, revoked.get_json()
        assert client.get("/auth/verify", headers=owner).status_code == 401

        emergency = client.post("/auth/security/global-revoke", json={}, headers=admin)
        assert emergency.status_code == 200, emergency.get_json()
        assert client.get("/auth/verify", headers=outside).status_code == 401
        assert client.get("/auth/verify", headers=admin).status_code == 401
    engine.dispose()
