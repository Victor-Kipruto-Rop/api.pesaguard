"""Seed and verify a synthetic customer using an isolated local SQLite database.

Example:
    python3 operations/seed_test_customer.py --environment test \
        --database-url sqlite:////tmp/pesaguard-test.sqlite3 \
        --credentials-file "$HOME/.pesaguard/test-customer.json"

Add --role owner to create a tenant-owner fixture instead of the default auditor.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import sys
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy.exc import ArgumentError
from sqlalchemy.engine import make_url

PIPELINE_ROOT = Path(__file__).resolve().parents[1]
API_ROOT = PIPELINE_ROOT.parent
for import_root in (API_ROOT, PIPELINE_ROOT):
    if str(import_root) not in sys.path:
        sys.path.insert(0, str(import_root))

_ENVIRONMENT_KEYS = (
    "PESAGUARD_ENVIRONMENT",
    "PESAGUARD_ENV",
    "APP_ENV",
    "ENVIRONMENT",
    "FLASK_ENV",
    "NODE_ENV",
)


@dataclass(frozen=True)
class SeededTestCustomer:
    email: str
    password: str = field(repr=False)
    user_id: str
    tenant_id: str
    organization_id: str
    role: str


def validate_local_target(database_url: str, environment: str) -> str:
    """Reject production settings and anything other than a persistent SQLite file."""
    normalized_environment = {
        "prod": "production",
        "dev": "development",
        "testing": "test",
    }
    for key in _ENVIRONMENT_KEYS:
        raw_value = os.getenv(key, "").strip().lower()
        value = normalized_environment.get(raw_value, raw_value)
        if value == "production":
            raise ValueError(f"{key} is production; refusing to seed a test customer.")
        if value and value != environment:
            raise ValueError(f"{key} differs from --environment; refusing an ambiguous target.")

    configured_database_url = os.getenv("DATABASE_URL", "").strip()
    if configured_database_url:
        try:
            configured_url = make_url(configured_database_url)
        except ArgumentError as exc:
            raise ValueError("DATABASE_URL is invalid; refusing an ambiguous target.") from exc
        if configured_url.drivername not in {"sqlite", "sqlite+pysqlite"}:
            raise ValueError("DATABASE_URL is not an isolated SQLite database; refusing to seed.")
        if configured_database_url != database_url:
            raise ValueError("DATABASE_URL differs from --database-url; refusing an ambiguous target.")

    if environment not in {"test", "development", "local"}:
        raise ValueError("--environment must be test, development, or local.")

    try:
        target = make_url(database_url)
    except ArgumentError as exc:
        raise ValueError("--database-url is invalid.") from exc
    if target.drivername not in {"sqlite", "sqlite+pysqlite"}:
        raise ValueError("Only isolated SQLite databases are supported by this seeder.")
    if not target.database or target.database == ":memory:" or not Path(target.database).is_absolute():
        raise ValueError("--database-url must name a persistent SQLite file at an absolute path.")
    target_path = Path(target.database)
    if target_path.is_symlink() or (target_path.exists() and not target_path.is_file()):
        raise ValueError("The SQLite target must be a regular, non-symlink file.")
    if not target_path.parent.is_dir() or target_path.parent.resolve() != target_path.parent.absolute():
        raise ValueError("The SQLite target must be in an existing, non-symlink directory.")
    if target_path.exists() and target_path.stat().st_nlink > 1:
        raise ValueError("The SQLite target must not be a hard link to another database file.")
    if target_path.resolve().is_relative_to(API_ROOT.resolve()):
        raise ValueError("The isolated SQLite database must be outside the API repository.")
    return database_url


def _normalized_email(email: str | None) -> str:
    if email is None:
        return f"test-customer-{secrets.token_hex(12)}@example.test"
    normalized = email.strip().lower()
    if not normalized.endswith("@example.test") or len(normalized) > 320:
        raise ValueError("A supplied test customer email must use the reserved @example.test domain.")
    return normalized


def seed_test_customer(
    session_factory,
    *,
    email: str | None = None,
    role: str = "auditor",
) -> SeededTestCustomer:
    """Create or refresh a marked test account and its existing onboarding records."""
    if role not in {"auditor", "owner"}:
        raise ValueError("A test customer role must be auditor or owner.")

    from environment import runtime_environment

    validation_session = session_factory()
    try:
        database_url = str(validation_session.get_bind().url)
        validate_local_target(database_url, runtime_environment())
    finally:
        validation_session.close()

    from app_4_advanced_features import (
        _argon2_hash_password,
        _store_password_credential_hash,
    )
    from models import (
        OnboardingApplicationDecision,
        OnboardingSubmission,
        Organization,
        OrganizationApproval,
        OrganizationMembership,
        UserAccount,
        UserIdentity,
    )

    normalized_email = _normalized_email(email)
    digest = hashlib.sha256(normalized_email.encode("utf-8")).hexdigest()[:20]
    user_id = f"test-customer-{digest}"
    tenant_id = f"test-tenant-{digest}"
    organization_id = f"test-org-{digest}"
    approval_id = f"test-approval-{digest}"
    submission_id = f"test-submission-{digest}"
    decision_id = f"test-decision-{digest}"
    now = datetime.now(UTC)
    password = secrets.token_urlsafe(32)
    onboarding_data: dict[str, Any] = {
        "organization_name": f"Synthetic Test Customer {digest[:8]}",
        "organization_description": "Synthetic local sandbox fixture; not a registered business.",
        "legal_registered_name": f"Synthetic Test Customer {digest[:8]}",
        "organization_type": "private_company",
        "organization_type_other": "",
        "industry": "technology",
        "industry_other": "",
        "registration_status": "Registered (test fixture)",
        "registration_number": f"TEST-{digest[:12]}",
        "incorporation_date": "",
        "registration_country": "Kenya",
        "registration_authority": "Sandbox fixture",
        "tax_identifier": f"TEST-TAX-{digest[:12]}",
        "verification_people": [],
        "ownership_records": [],
        "authorized_representatives": [],
        "submitter_is_director": True,
        "license_sector": "not_applicable",
        "employee_count": "1-10",
        "branch_count": "1",
        "business_size": "small",
        "finance_user_count": "1",
        "country": "Kenya",
        "region": "Nairobi",
        "city": "Nairobi",
        "physical_address": "Synthetic sandbox fixture",
        "postal_address": "",
        "postal_code": "",
        "business_email": normalized_email,
        "contact_phone": "+254700000001",
        "business_website": "",
        "organization_logo": "",
        "primary_contact_name": "Sample Test Customer",
        "primary_contact_title": "Test account holder",
        "primary_contact_email": normalized_email,
        "primary_contact_phone": "+254700000001",
        "preferred_display_name": f"Test Customer {digest[:8]}",
        "workspace_name": f"Test Customer {digest[:8]}",
        "workspace_slug": f"test-customer-{digest[:12]}",
        "default_currency": "KES",
        "time_zone": "Africa/Nairobi",
        "use_cases": ["sandbox_reconciliation"],
        "monthly_volume": "0",
        "reconciliation_method": "sandbox",
        "terms_accepted": True,
        "payment_source": "sandbox",
        "record_source": "sandbox",
        "selected_source_ids": ["sandbox"],
        "selected_service_ids": [],
        "financial_source_configurations": {},
        "mpesa_configuration_draft": {
            "shortcode": "",
            "shortcode_type": "",
            "business_identifier_name": "",
            "register_callbacks": False,
        },
        "reconciliation_draft": None,
    }

    session = session_factory()
    try:
        existing_accounts = session.query(
            UserAccount.id,
            UserAccount.email,
            UserAccount.attributes,
        ).all()
        if any(
            not (account_attributes or {}).get("test_customer_fixture")
            for _, _, account_attributes in existing_accounts
        ):
            raise ValueError("The target database contains non-seeder accounts; refusing to seed.")
        matching_accounts = [
            session.get(UserAccount, account_id)
            for account_id, account_email, _ in existing_accounts
            if account_email == normalized_email
        ][:2]
        if len(matching_accounts) > 1:
            raise ValueError("The supplied test email is ambiguous across tenants.")
        account = matching_accounts[0] if matching_accounts else None
        if account is not None and not (account.attributes or {}).get("test_customer_fixture"):
            raise ValueError("Refusing to overwrite an account not created by this test seeder.")
        if account is not None and account.id != user_id:
            raise ValueError("The supplied test email is already attached to a different account.")

        attrs = {
            "email_verified": True,
            "onboarding_completed": True,
            "onboarding_current_step": "complete",
            "onboarding_data": onboarding_data,
            "organization_id": organization_id,
            "organization_verification": {
                "status": "verified",
                "verified_at": now.isoformat(),
                "verification_source": "sandbox_test_fixture",
                "real_identity_documents_used": False,
            },
            "test_customer_fixture": {
                "version": 1,
                "environment": "local_sandbox",
                "synthetic_identity": True,
            },
        }
        if account is None:
            account = UserAccount(
                id=user_id,
                tenant_id=tenant_id,
                username=f"Test Customer {digest[:8]}",
                email=normalized_email,
                roles=[role],
                status="active",
                mfa_enabled=False,
                attributes=attrs,
            )
            session.add(account)
        else:
            account.username = f"Test Customer {digest[:8]}"
            account.roles = [role]
            account.status = "active"
            account.mfa_enabled = False
            account.attributes = attrs
        session.flush()

        identity = session.get(UserIdentity, user_id)
        if identity is None:
            identity = UserIdentity(
                user_id=user_id,
                tenant_id=tenant_id,
                external_id=f"synthetic-{digest}",
                email=normalized_email,
            )
            session.add(identity)
        identity.email = normalized_email
        identity.email_verified = True
        identity.email_verified_at = now
        identity.phone = "+254700000001"
        identity.phone_verified = True
        identity.phone_verified_at = now
        identity.first_name = "Sample"
        identity.last_name = "Customer"
        identity.display_name = f"Test Customer {digest[:8]}"
        identity.status = "ACTIVE"

        organization = session.get(Organization, organization_id)
        if organization is None:
            organization = Organization(
                id=organization_id,
                tenant_id=tenant_id,
                name=f"Synthetic Test Customer {digest[:8]}",
                slug=f"test-customer-{digest[:12]}",
            )
            session.add(organization)
        organization.tenant_id = tenant_id
        organization.owner_user_id = user_id
        organization.onboarding_method = "SELF_SERVICE"
        organization.status = "active"
        organization.settings = {
            "time_zone": "Africa/Nairobi",
            "currency": "KES",
            "activation": {"status": "ACTIVE", "activated_by_user_id": "test-seeder"},
            "onboarding_state": {
                "current_step": "complete",
                "verification_status": "verified",
                "activation_status": "ACTIVE",
            },
            "test_customer_fixture": True,
        }

        membership = session.query(OrganizationMembership).filter_by(
            tenant_id=tenant_id,
            organization_id=organization_id,
            user_id=user_id,
        ).one_or_none()
        if membership is None:
            membership = OrganizationMembership(
                id=f"test-membership-{digest}",
                tenant_id=tenant_id,
                organization_id=organization_id,
                user_id=user_id,
            )
            session.add(membership)
        membership.role = role
        membership.active = True

        approval = session.get(OrganizationApproval, approval_id)
        if approval is None:
            approval = OrganizationApproval(
                id=approval_id,
                tenant_id=tenant_id,
                organization_id=organization_id,
                requested_by=user_id,
            )
            session.add(approval)
        approval.request_type = "create"
        approval.approver_id = "sandbox-test-reviewer"
        approval.status = "approved"
        approval.reason = "Synthetic sandbox onboarding approval; no real identity documents were used."
        approval.approval_metadata = {
            "fixture": "sandbox_test_customer",
            "verification_status": "VERIFIED",
            "real_identity_documents_used": False,
        }
        approval.reviewed_at = now

        submission = session.get(OnboardingSubmission, submission_id)
        if submission is None:
            submission = OnboardingSubmission(
                id=submission_id,
                tenant_id=tenant_id,
                organization_id=organization_id,
                requested_by_user_id=user_id,
                application_reference=f"TEST-{digest[:16]}",
                activation_workflow_id=approval_id,
                idempotency_key=f"test-customer:{digest}",
            )
            session.add(submission)
        submission.onboarding_method = "SELF_SERVICE"
        submission.application_status = "ACTIVE"
        submission.current_step = "complete"
        submission.organization_verification_status = "VERIFIED"
        submission.provisioning_status = "ACTIVE"
        submission.integration_status = "SKIPPED"
        submission.review_status = "approved"
        submission.customer_status_explanation = "Sandbox verification fixture; no real KYC documents were supplied."
        submission.status = "approved"
        submission.submitted_at = now
        submission.metadata_json = {
            "fixture": "sandbox_test_customer",
            "verification_status": "VERIFIED",
            "real_identity_documents_used": False,
            "wallets_created": False,
        }

        decision = session.get(OnboardingApplicationDecision, decision_id)
        if decision is None:
            decision = OnboardingApplicationDecision(
                id=decision_id,
                tenant_id=tenant_id,
                organization_id=organization_id,
                submission_id=submission_id,
            )
            session.add(decision)
        decision.decision = "approve"
        decision.category = "not_specified"
        decision.customer_reason = "Synthetic sandbox verification fixture approved for dashboard testing."
        decision.internal_reason = "Test-only approval; not a real KYC or regulatory determination."
        decision.reviewer_id = "sandbox-test-reviewer"
        decision.reapplication_allowed = False
        decision.appeal_allowed = False
        decision.decided_at = now

        _store_password_credential_hash(
            session,
            account,
            _argon2_hash_password(password),
            "test_customer_seed",
        )
        session.flush()
        if account.roles != [role]:
            raise RuntimeError(f"The account role did not resolve to the expected {role} role.")
        session.commit()
        return SeededTestCustomer(
            email=normalized_email,
            password=password,
            user_id=user_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
            role=role,
        )
    finally:
        session.close()


def verify_customer_access(
    customer: SeededTestCustomer,
    *,
    session_factory,
    database_engine=None,
) -> dict[str, Any]:
    """Exercise the real Flask login, verification, onboarding, and dashboard routes."""
    from unittest.mock import patch

    from action_audit import Base as AuditBase
    from app_4_advanced_features import (
        Base,
        app as auth_app,
        configure_onboarding_session_factory,
    )
    from auth_rbac import AuthRBAC, _RevocationBase, configure_revocation_store
    from models import UserSession

    auth_engine = database_engine or session_factory.kw["bind"]
    Base.metadata.create_all(auth_engine)
    AuditBase.metadata.create_all(auth_engine)
    _RevocationBase.metadata.create_all(auth_engine)
    configure_revocation_store(auth_engine, session_factory)
    configure_onboarding_session_factory(auth_app, session_factory)

    with (
        patch("app_4_advanced_features._send_login_detected_alert", lambda *_args: None),
        patch("app_4_advanced_features._queue_suspicious_sign_in_alert", lambda *_args: None),
        auth_app.test_client() as auth_client,
    ):
        login = auth_client.post(
            "/auth/login",
            json={
                "email": customer.email,
                "password": customer.password,
                "tenant_id": customer.tenant_id,
                "device_id": f"test-seeder-{secrets.token_hex(8)}",
            },
        )
        if login.status_code != 200:
            error_code = (login.get_json() or {}).get("error", "unknown")
            raise RuntimeError(
                f"Authentication endpoint rejected the seeded account "
                f"(HTTP {login.status_code}, code {error_code})."
            )
        payload = login.get_json() or {}
        token = payload.get("access_token")
        if not isinstance(token, str) or not token:
            raise RuntimeError("Authentication endpoint did not issue an access token.")
        principal = AuthRBAC.verify_token(token)
        if principal is None or principal.user_id != customer.user_id:
            raise RuntimeError("Issued access token did not validate for the seeded account.")
        if customer.role not in principal.roles:
            raise RuntimeError("Issued access token did not contain the seeded account role.")
        if payload.get("email_verified") is not True or payload.get("onboarding_completed") is not True:
            raise RuntimeError("Login response did not contain verified and completed account states.")
        headers = {"Authorization": f"Bearer {token}"}

        verification = auth_client.get("/auth/verify", headers=headers)
        onboarding = auth_client.get("/auth/onboarding", headers=headers)
        access_resolution = auth_client.get("/auth/onboarding/access-resolution", headers=headers)
        if verification.status_code != 200:
            raise RuntimeError(f"Session verification failed (HTTP {verification.status_code}).")
        if onboarding.status_code != 200:
            raise RuntimeError(f"Onboarding status failed (HTTP {onboarding.status_code}).")
        onboarding_payload = onboarding.get_json() or {}
        if (
            onboarding_payload.get("onboarding_required") is not False
            or onboarding_payload.get("current_step") != "complete"
            or onboarding_payload.get("activation_status") != "ACTIVE"
            or onboarding_payload.get("completion_percentage") != 100
        ):
            raise RuntimeError("Onboarding state did not resolve to a completed active workspace.")
        if access_resolution.status_code != 200:
            raise RuntimeError(
                f"Post-login destination resolution failed (HTTP {access_resolution.status_code})."
            )
        if (access_resolution.get_json() or {}).get("destination") != "dashboard":
            raise RuntimeError("Post-login access resolution did not select the dashboard.")

        with session_factory() as session:
            active_session = session.query(UserSession).filter_by(
                id=payload.get("session_id"),
                tenant_id=customer.tenant_id,
                user_id=customer.user_id,
                active=True,
                state="ACTIVE",
            ).one_or_none()
            if active_session is None:
                raise RuntimeError("Login did not persist an active authenticated session.")

        from pesaguard_backend_pipeline.api import dashboard_app

        dashboard_app.Base.metadata.create_all(dashboard_app.primary_engine)
        AuditBase.metadata.create_all(dashboard_app.primary_engine)
        with dashboard_app.app.test_client() as dashboard_client:
            overview = dashboard_client.get("/api/v1/dashboard/overview", headers=headers)
            setup_status = dashboard_client.get("/api/v1/dashboard/setup-status", headers=headers)
        if overview.status_code != 200:
            raise RuntimeError(f"Authenticated dashboard overview failed (HTTP {overview.status_code}).")
        if setup_status.status_code != 200:
            raise RuntimeError(f"Authenticated dashboard setup status failed (HTTP {setup_status.status_code}).")

        with session_factory() as session:
            validation_sessions = session.query(UserSession).filter(
                UserSession.tenant_id == customer.tenant_id,
                UserSession.user_id == customer.user_id,
                UserSession.device_id.like("test-seeder-%"),
                UserSession.active.is_(True),
            ).all()
            for validation_session in validation_sessions:
                validation_session.active = False
                validation_session.state = "REVOKED"
                validation_session.revoked_at = datetime.now(UTC)
            session.commit()

    return {
        "login": "passed",
        "role": customer.role,
        "access_token_validation": "passed",
        "active_session": "validated_then_revoked",
        "email_verified": True,
        "phone_verified": True,
        "onboarding_completed": True,
        "organization_verification": "approved sandbox fixture",
        "onboarding_destination": "dashboard",
        "dashboard_overview": "passed",
        "dashboard_setup_status": "passed",
    }


def _write_credentials(path: Path, customer: SeededTestCustomer, database_url: str) -> None:
    path = path.expanduser().resolve()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    payload = {
        "email": customer.email,
        "password": customer.password,
        "user_id": customer.user_id,
        "tenant_id": customer.tenant_id,
        "organization_id": customer.organization_id,
        "database_url": database_url,
    }
    descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as credentials_file:
        json.dump(payload, credentials_file, indent=2)
        credentials_file.write("\n")


def _configure_local_rate_limiter() -> None:
    """Use the test suite's in-memory token bucket without bypassing rate checks."""
    import rate_limiter
    from rate_limiter import TokenBucketRateLimiter

    class LocalTestRateLimiter:
        def __init__(self):
            self.limiter = TokenBucketRateLimiter()

        def is_allowed(self, client_id, endpoint, max_per_minute, tokens_required=1):
            self.limiter.set_limits(max_per_minute)
            return self.limiter.is_allowed(client_id, endpoint, tokens_required)

        def record_distinct(self, client_id, endpoint, value, window_seconds):
            return self.limiter.record_distinct(client_id, endpoint, value, window_seconds)

        def release_distinct(self, client_id, endpoint, value):
            self.limiter.release_distinct(client_id, endpoint, value)

        def reserve_distinct(self, client_id, endpoint, value, window_seconds, max_values):
            return self.limiter.reserve_distinct(
                client_id,
                endpoint,
                value,
                window_seconds,
                max_values,
            )

        def reset(self, client_id, endpoint):
            self.limiter.reset(client_id, endpoint)

    rate_limiter.RedisRateLimiter = LocalTestRateLimiter
    rate_limiter.ENABLE_REDIS_RATE_LIMITING = True
    rate_limiter._redis_limiter = LocalTestRateLimiter()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database-url", required=True, help="Absolute path to an isolated local SQLite file.")
    parser.add_argument(
        "--environment",
        choices=("test", "development", "local"),
        default="test",
        help="Must be a non-production local environment.",
    )
    parser.add_argument("--email", help="Reuse a prior seeder-owned @example.test address.")
    parser.add_argument(
        "--role",
        choices=("auditor", "owner"),
        default="auditor",
        help="Assign the least-privilege auditor role or tenant-owner role.",
    )
    parser.add_argument(
        "--credentials-file",
        required=True,
        type=Path,
        help="New file path for generated login details; created with mode 0600.",
    )
    args = parser.parse_args(argv)

    validate_local_target(args.database_url, args.environment)
    os.environ["PYTHON_DOTENV_DISABLED"] = "1"
    os.environ["DATABASE_URL"] = args.database_url
    os.environ["PESAGUARD_ENVIRONMENT"] = args.environment
    os.environ["PESAGUARD_ENV"] = args.environment
    os.environ["APP_ENV"] = args.environment
    os.environ["ENVIRONMENT"] = args.environment
    os.environ["FLASK_ENV"] = args.environment
    os.environ["NODE_ENV"] = args.environment
    os.environ["PESAGUARD_API_AUTH_REQUIRED"] = "1"
    os.environ["PESAGUARD_API_URL"] = "http://localhost:8000"
    os.environ["JWT_SECRET_KEY"] = secrets.token_urlsafe(48)
    os.umask(0o077)
    _configure_local_rate_limiter()

    from action_audit import Base as AuditBase
    from app_4_advanced_features import Base, SessionLocal, engine
    from auth_rbac import _RevocationBase, configure_revocation_store

    Base.metadata.create_all(engine)
    AuditBase.metadata.create_all(engine)
    _RevocationBase.metadata.create_all(engine)
    Path(make_url(args.database_url).database).chmod(0o600)
    configure_revocation_store(engine, SessionLocal)

    customer = seed_test_customer(SessionLocal, email=args.email, role=args.role)
    verification = verify_customer_access(
        customer,
        session_factory=SessionLocal,
        database_engine=engine,
    )
    _write_credentials(args.credentials_file, customer, args.database_url)
    print(json.dumps({
        "user_id": customer.user_id,
        "tenant_id": customer.tenant_id,
        "organization_id": customer.organization_id,
        "login_email": customer.email,
        "credentials_file": str(args.credentials_file.expanduser().resolve()),
        "credentials_file_mode": "0600",
        "role": customer.role,
        "verification": verification,
        "wallet": "not modeled by this API",
        "kyc": "sandbox onboarding verification fixture only; no real KYC documents",
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
