"""Create an isolated tenant owner for local app/API integration checks."""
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


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--credentials-file", required=True, type=Path)
    args = parser.parse_args()
    environment = os.environ
    database = urlparse(environment.get("DATABASE_URL", ""))
    app_url = urlparse(environment.get("PESAGUARD_APP_URL", ""))
    if (environment.get("PESAGUARD_ENVIRONMENT") != "development"
        or database.hostname not in {"postgres", "127.0.0.1", "localhost"}
        or app_url.hostname not in {"127.0.0.1", "localhost"}
        or environment.get("PESAGUARD_DEV_AUTH_BYPASS", "false").lower() in {"true", "1", "yes"}
        or environment.get("RESEND_API_KEY") or environment.get("SMTP_HOST")):
        raise ValueError("A local development API with real auth and disabled mail is required")
    fd = os.open(args.credentials_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    from pesaguard_backend_pipeline import app_4_advanced_features as auth
    from pesaguard_backend_pipeline.models import (
        AuditEvent, MFAFactor, Organization, OrganizationMembership,
        UserAccount, UserIdentity,
    )

    marker = uuid.uuid4().hex[:16]
    tenant_id = f"local-tenant-{marker}"
    user_id = f"local-owner-{marker}"
    organization_id = f"local-organization-{marker}"
    email = f"owner-{marker}@example.test"
    password = secrets.token_urlsafe(32)
    secret = base64.b32encode(secrets.token_bytes(20)).decode("ascii")
    now = datetime.now(timezone.utc)
    with auth.SessionLocal() as session:
        session.add(Organization(id=organization_id, tenant_id=tenant_id,
            name="Local Test Organization", slug=f"local-test-{marker}", owner_user_id=user_id,
            onboarding_method="SELF_SERVICE", status="active", settings={"local_fixture": True}))
        account = UserAccount(id=user_id, tenant_id=tenant_id, username="Local Tenant Owner",
            email=email, roles=["owner"], status="active", mfa_enabled=True,
            attributes={"email_verified": True, "onboarding_completed": True,
                "organization_id": organization_id, "local_tenant_fixture": True})
        session.add(account)
        session.flush()
        session.add(UserIdentity(user_id=user_id, tenant_id=tenant_id, external_id=user_id,
            email=email, email_verified=True, email_verified_at=now,
            display_name="Local Tenant Owner", status="ACTIVE"))
        session.add(OrganizationMembership(id=f"local-membership-{marker}", tenant_id=tenant_id,
            user_id=user_id, organization_id=organization_id, role="owner", active=True))
        auth._store_password_credential_hash(session, account, auth._argon2_hash_password(password), "local_tenant_setup")
        session.add(MFAFactor(id=f"local-factor-{marker}", tenant_id=tenant_id, user_id=user_id,
            factor_type="totp", factor_kind="totp", display_name="Local authenticator",
            secret_encrypted=auth.encrypt_value(secret), status="active", confirmed_at=now,
            metadata_json={"local_tenant_fixture": True}))
        session.add(AuditEvent(id=str(uuid.uuid4()), tenant_id=tenant_id,
            event_key=f"local-tenant-bootstrap:{marker}", event_type="local.tenant.provisioned",
            aggregate_type="user", aggregate_id=user_id, actor="local-bootstrap",
            payload_hash=hashlib.sha256(user_id.encode()).hexdigest(),
            details={"synthetic": True, "role": "owner", "mfa_enrolled": True}))
        session.commit()
    with os.fdopen(fd, "w") as output:
        json.dump({"email": email, "password": password, "totp_secret": secret,
            "tenant_id": tenant_id, "user_id": user_id, "organization_id": organization_id,
            "environment": "local-development"}, output)
        output.write("\n")
    print("Synthetic local tenant owner created; credentials saved privately.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:
        print(f"Local tenant setup failed ({type(error).__name__}); no credentials displayed.")
        raise SystemExit(1) from None
