"""Provision a new synthetic local admin; never modify an existing account.

Run inside the development API container. Setup credentials are written only to
an exclusive mode-0600 file. Enrolled TOTP and normal backend login are required.
"""
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import secrets
from urllib.parse import urlparse
import uuid


def validate_local_environment(environment: dict[str, str]) -> None:
    if environment.get("PESAGUARD_ENVIRONMENT") != "development":
        raise ValueError("Local administrator setup requires development mode")
    for name in ("PESAGUARD_ENV", "APP_ENV", "ENVIRONMENT", "FLASK_ENV"):
        if environment.get(name, "development") not in {"development", "local", "dev"}:
            raise ValueError("Conflicting environment configuration")
    database = urlparse(environment.get("DATABASE_URL", ""))
    if database.scheme not in {"postgresql", "postgresql+psycopg2"} or database.hostname not in {"postgres", "127.0.0.1", "localhost"}:
        raise ValueError("A local PostgreSQL database is required")
    if urlparse(environment.get("PESAGUARD_APP_URL", "")).hostname not in {"127.0.0.1", "localhost"}:
        raise ValueError("A loopback tenant app is required")
    if environment.get("PESAGUARD_DEV_AUTH_BYPASS", "false").lower() in {"true", "1", "yes"}:
        raise ValueError("Authentication bypass must be disabled")
    if environment.get("RESEND_API_KEY") or environment.get("SMTP_HOST"):
        raise ValueError("Disable outbound mail before synthetic administrator setup")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--credentials-file", required=True, type=Path)
    args = parser.parse_args()
    validate_local_environment(dict(os.environ))
    # Reserve the private output before touching the database; never overwrite.
    fd = os.open(args.credentials_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    from pesaguard_backend_pipeline import app_4_advanced_features as auth
    from pesaguard_backend_pipeline.models import UserAccount, UserIdentity, MFAFactor, AuditEvent

    marker = uuid.uuid4().hex[:16]
    user_id = f"local-admin-{marker}"
    tenant_id = f"local-platform-{marker}"
    email = f"admin-{marker}@example.test"
    password = secrets.token_urlsafe(32)
    secret = base64.b32encode(secrets.token_bytes(20)).decode("ascii")
    now = datetime.now(timezone.utc)
    with auth.SessionLocal() as session:
        account = UserAccount(id=user_id, tenant_id=tenant_id, username="Local Platform Admin", email=email,
            roles=["super-admin"], status="active", mfa_enabled=True,
            attributes={"email_verified": True, "onboarding_completed": True, "local_admin_fixture": True})
        session.add(account)
        session.flush()
        session.add(UserIdentity(user_id=user_id, tenant_id=tenant_id, external_id=user_id, email=email,
            email_verified=True, email_verified_at=now, display_name="Local Platform Admin", status="ACTIVE"))
        auth._store_password_credential_hash(session, account, auth._argon2_hash_password(password), "local_admin_setup")
        session.add(MFAFactor(id=f"local-factor-{marker}", tenant_id=tenant_id, user_id=user_id,
            factor_type="totp", factor_kind="totp", display_name="Local authenticator",
            secret_encrypted=auth.encrypt_value(secret), status="active", confirmed_at=now,
            metadata_json={"local_admin_fixture": True}))
        session.add(AuditEvent(id=str(uuid.uuid4()), tenant_id=tenant_id, event_key=f"local-admin-bootstrap:{marker}",
            event_type="local.admin.provisioned", aggregate_type="user", aggregate_id=user_id,
            actor="local-bootstrap", payload_hash=hashlib.sha256(user_id.encode()).hexdigest(),
            details={"synthetic": True, "role": "super-admin", "mfa_enrolled": True}))
        session.commit()
    with os.fdopen(fd, "w") as output:
        json.dump({"email": email, "password": password, "totp_secret": secret, "user_id": user_id,
            "tenant_id": tenant_id, "environment": "local-development"}, output)
        output.write("\n")
    print("Synthetic local administrator created. Credentials saved privately; MFA is required.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:
        print(f"Local administrator setup failed ({type(error).__name__}); no credentials displayed.")
        raise SystemExit(1) from None
