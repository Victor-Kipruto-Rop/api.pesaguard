import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from models import (
    Base,
    Organization,
    OrganizationMembership,
    OrganizationVerificationReview,
    UserAccount,
)
from organization_verification import (
    VerificationCheck,
    decide_case_status,
    validate_case_transition,
)
from organization_verification_service import (
    create_case,
    customer_status,
    get_case_checks,
    list_review_cases,
    record_review,
    tenant_dashboard_access_status,
    tenant_verification_status,
)


@pytest.fixture
def verification_session():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, expire_on_commit=False)
    with session_factory() as session:
        yield session
    engine.dispose()


def test_provider_unavailability_never_becomes_a_negative_identity_decision():
    checks = [
        VerificationCheck(
            check_type="business_registry",
            status="unavailable",
            required=True,
            reason_code="provider_unavailable",
        ),
    ]

    assert decide_case_status(checks) == "verification_unavailable"


def test_unavailable_required_check_cannot_be_overridden_by_optional_pass():
    checks = [
        VerificationCheck(
            check_type="business_registry",
            status="unavailable",
            required=True,
            reason_code="provider_unavailable",
        ),
        VerificationCheck(
            check_type="website_domain",
            status="passed",
            required=False,
            evidence_reference="dns:example.com",
        ),
    ]

    assert decide_case_status(checks) == "verification_unavailable"


def test_required_confirmed_invalid_check_rejects_case():
    checks = [
        VerificationCheck(
            check_type="business_registry",
            status="failed",
            required=True,
            reason_code="authoritative_record_invalid",
            authoritative=True,
            failure_confirmed=True,
            evidence_reference="registry-record:123",
        ),
    ]

    assert decide_case_status(checks) == "rejected"


def test_required_inconclusive_check_escalates_to_manual_review():
    checks = [
        VerificationCheck(
            check_type="business_registry",
            status="review_required",
            required=True,
            reason_code="material_name_mismatch",
        ),
    ]

    assert decide_case_status(checks) == "review_required"


def test_case_is_verified_only_when_all_required_checks_pass_with_evidence():
    checks = [
        VerificationCheck(
            check_type="business_registry",
            status="passed",
            required=True,
            authoritative=True,
            evidence_reference="registry-record:123",
        ),
        VerificationCheck(
            check_type="business_email",
            status="passed",
            required=True,
            evidence_reference="challenge:email-1",
        ),
        VerificationCheck(
            check_type="website_domain",
            status="failed",
            required=False,
            reason_code="domain_control_not_confirmed",
        ),
    ]

    assert decide_case_status(checks) == "verified"


def test_passed_required_check_without_evidence_remains_in_progress():
    checks = [
        VerificationCheck(
            check_type="business_registry",
            status="passed",
            required=True,
            authoritative=True,
        ),
    ]

    assert decide_case_status(checks) == "in_progress"


def test_missing_checks_remain_pending():
    assert decide_case_status([]) == "pending"


def test_invalid_case_transition_is_rejected():
    with pytest.raises(ValueError, match="Invalid organization verification transition"):
        validate_case_transition("pending", "verified")


def test_unavailable_case_can_be_resubmitted_for_checks():
    validate_case_transition("verification_unavailable", "in_progress")


def test_case_creation_fails_closed_when_no_real_providers_are_configured(verification_session):
    organization = Organization(
        id="org-1",
        tenant_id="tenant-1",
        name="Example workspace",
        slug="example-workspace",
        owner_user_id="owner-1",
        settings={
            "registration_status": "Yes",
            "business_website": "https://example.test",
        },
    )
    verification_session.add(organization)
    verification_session.flush()

    case = create_case(verification_session, organization, "owner-1")

    assert case.status == "verification_unavailable"
    checks = {
        check.check_type: check
        for check in get_case_checks(verification_session, case)
    }
    assert checks["business_registry"].status == "unavailable"
    assert checks["business_registry"].authoritative is False
    assert checks["business_email_control"].reason_code == "email_delivery_provider_not_configured"


def test_customer_status_omits_evidence_and_reviewer_queue_is_tenant_scoped(verification_session):
    organization = Organization(
        id="org-private",
        tenant_id="tenant-private",
        name="Private organization",
        slug="private-organization",
        owner_user_id="owner-private",
        settings={"registration_status": "Yes"},
    )
    other_organization = Organization(
        id="org-other",
        tenant_id="tenant-other",
        name="Other organization",
        slug="other-organization",
        owner_user_id="owner-other",
        settings={"registration_status": "Yes"},
    )
    verification_session.add_all([organization, other_organization])
    verification_session.flush()
    private_case = create_case(verification_session, organization, "owner-private")
    other_case = create_case(verification_session, other_organization, "owner-other")
    private_checks = get_case_checks(verification_session, private_case)
    private_checks[0].evidence_reference = "internal-evidence-reference"
    private_checks[0].evidence_hash = "internal-evidence-hash"

    public = customer_status(private_case, private_checks)
    queue = list_review_cases(verification_session, "tenant-private")

    assert "evidence_reference" not in public["checks"][0]
    assert "evidence_hash" not in public["checks"][0]
    assert [case.id for case in queue] == [private_case.id]
    assert other_case.id not in {case.id for case in queue}


def test_verification_endpoints_have_explicit_authorization_inventory():
    from authorization_policy import ENDPOINT_EXEMPTIONS, ENDPOINT_PERMISSIONS

    assert ENDPOINT_EXEMPTIONS["GET /auth/onboarding/registry-lookup"] == "authenticated_session"
    assert ENDPOINT_EXEMPTIONS["GET /auth/onboarding/verification"] == "authenticated_session"
    assert ENDPOINT_EXEMPTIONS["POST /auth/onboarding/verification/submit"] == "authenticated_session"
    assert ENDPOINT_PERMISSIONS["GET /auth/review/organization-verification"] == "manage:security"
    assert ENDPOINT_PERMISSIONS[
        "POST /auth/review/organization-verification/<case_id>"
    ] == "manage:security"
    assert ENDPOINT_PERMISSIONS[
        "POST /api/v1/auth/review/organization-verification/<case_id>"
    ] == "manage:security"
    assert ENDPOINT_PERMISSIONS["GET /auth/review/onboarding-verification"] == "manage:security"
    assert ENDPOINT_PERMISSIONS[
        "GET /auth/review/onboarding-verification/<job_id>"
    ] == "manage:security"
    assert ENDPOINT_PERMISSIONS[
        "GET /auth/review/onboarding-verification/<job_id>/documents/<document_id>"
    ] == "manage:security"
    assert ENDPOINT_PERMISSIONS[
        "POST /auth/review/onboarding-verification/<job_id>"
    ] == "manage:security"


def test_legacy_organization_owner_can_resume_verification_with_active_membership(verification_session):
    from app_4_advanced_features import _onboarding_organization

    account = UserAccount(
        id="legacy-owner",
        tenant_id="legacy-tenant",
        username="legacy-owner",
        attributes={},
    )
    organization = Organization(
        id="legacy-organization",
        tenant_id="legacy-tenant",
        name="Legacy organization",
        slug="legacy-organization",
        owner_user_id=account.id,
        settings={"registration_status": "Yes"},
    )
    verification_session.add_all([
        account,
        organization,
        OrganizationMembership(
            id="legacy-membership",
            tenant_id=organization.tenant_id,
            user_id=account.id,
            organization_id=organization.id,
            role="owner",
            active=True,
        ),
    ])
    verification_session.flush()

    assert _onboarding_organization(verification_session, account) == organization


def test_legacy_organization_owner_without_active_membership_cannot_resume_verification(verification_session):
    from app_4_advanced_features import _onboarding_organization

    account = UserAccount(
        id="revoked-owner",
        tenant_id="legacy-tenant",
        username="revoked-owner",
        attributes={},
    )
    organization = Organization(
        id="revoked-organization",
        tenant_id="legacy-tenant",
        name="Revoked organization",
        slug="revoked-organization",
        owner_user_id=account.id,
        settings={"registration_status": "Yes"},
    )
    verification_session.add_all([
        account,
        organization,
        OrganizationMembership(
            id="revoked-membership",
            tenant_id=organization.tenant_id,
            user_id=account.id,
            organization_id=organization.id,
            role="owner",
            active=False,
        ),
    ])
    verification_session.flush()

    assert _onboarding_organization(verification_session, account) is None


def test_registration_exemption_is_review_required_not_auto_verified(verification_session):
    organization = Organization(
        id="org-2",
        tenant_id="tenant-1",
        name="Unregistered workspace",
        slug="unregistered-workspace",
        owner_user_id="owner-1",
        settings={"registration_status": "No"},
    )
    verification_session.add(organization)
    verification_session.flush()

    case = create_case(verification_session, organization, "owner-1")

    assert case.status == "review_required"


def test_live_processing_gate_blocks_unverified_organizations_and_allows_verified_ones(verification_session):
    organization = Organization(
        id="org-gated",
        tenant_id="tenant-gated",
        name="Gated workspace",
        slug="gated-workspace",
        owner_user_id="owner-1",
        settings={"registration_status": "Yes"},
    )
    verification_session.add(organization)
    verification_session.flush()
    case = create_case(verification_session, organization, "owner-1")

    assert tenant_verification_status(verification_session, "tenant-gated") == case.status
    assert tenant_verification_status(verification_session, "legacy-tenant") is None
    case.status = "verified"
    assert tenant_verification_status(verification_session, "tenant-gated") is None


def test_dashboard_access_requires_active_membership_and_approved_organization(verification_session):
    organization = Organization(
        id="org-dashboard-gate",
        tenant_id="tenant-dashboard-gate",
        name="Pending workspace",
        slug="pending-workspace",
        owner_user_id="dashboard-owner",
        settings={"registration_status": "Yes"},
    )
    account = UserAccount(
        id="dashboard-owner",
        tenant_id="tenant-dashboard-gate",
        username="owner",
        attributes={"onboarding": {"required": False}},
    )
    membership = OrganizationMembership(
        id="dashboard-membership",
        tenant_id="tenant-dashboard-gate",
        user_id="dashboard-owner",
        organization_id=organization.id,
        role="owner",
        active=True,
    )
    verification_session.add_all([organization, account, membership])
    verification_session.flush()
    case = create_case(verification_session, organization, account.id)

    assert tenant_dashboard_access_status(
        verification_session,
        organization.tenant_id,
        account.id,
    ) == case.status

    case.status = "verified"
    assert tenant_dashboard_access_status(
        verification_session,
        organization.tenant_id,
        account.id,
    ) is None

    membership.active = False
    assert tenant_dashboard_access_status(
        verification_session,
        organization.tenant_id,
        account.id,
    ) == "membership_required"


def test_dashboard_access_blocks_new_accounts_without_an_organization(verification_session):
    verification_session.add(UserAccount(
        id="incomplete-user",
        tenant_id="tenant-incomplete",
        username="incomplete",
        attributes={"onboarding": {"required": True}},
    ))
    verification_session.flush()

    assert tenant_dashboard_access_status(
        verification_session,
        "tenant-incomplete",
        "incomplete-user",
    ) == "not_started"


def test_dashboard_access_preserves_legacy_tenants_without_onboarding_state(verification_session):
    assert tenant_dashboard_access_status(
        verification_session,
        "legacy-tenant",
        "legacy-user",
    ) is None


def test_review_approval_is_audited_and_cannot_be_self_reviewed(verification_session):
    organization = Organization(
        id="org-3",
        tenant_id="tenant-1",
        name="Review workspace",
        slug="review-workspace",
        owner_user_id="owner-1",
        settings={"registration_status": "Yes"},
    )
    verification_session.add(organization)
    verification_session.flush()
    case = create_case(verification_session, organization, "owner-1")

    with pytest.raises(PermissionError, match="cannot review their own"):
        record_review(
            verification_session,
            case,
            "owner-1",
            "approve",
            "Looks good.",
            "official_registry",
            "case-ref-1",
        )

    reviewed = record_review(
        verification_session,
        case,
        "reviewer-1",
        "approve",
        "Confirmed from the official record.",
        "official_registry",
        "case-ref-1",
        "review-1",
    )

    assert reviewed.status == "verified"
    review = verification_session.query(OrganizationVerificationReview).one()
    assert review.reviewer_user_id == "reviewer-1"
    assert review.resulting_status == "verified"
    assert review.evidence_reference == "case-ref-1"
    record_review(
        verification_session,
        case,
        "reviewer-1",
        "approve",
        "Confirmed from the official record.",
        "official_registry",
        "case-ref-1",
        "review-1",
    )
    assert verification_session.query(OrganizationVerificationReview).count() == 1
    with pytest.raises(ValueError, match="different review data"):
        record_review(
            verification_session,
            case,
            "reviewer-1",
            "approve",
            "Different review reason.",
            "official_registry",
            "case-ref-1",
            "review-1",
        )


def test_verification_migration_upgrades_and_downgrades_sqlite_schema(monkeypatch):
    import importlib.util
    from pathlib import Path

    from alembic.migration import MigrationContext
    from alembic.operations import Operations
    from sqlalchemy import inspect, text

    migration_path = (
        Path(__file__).resolve().parents[1]
        / "alembic"
        / "versions"
        / "20261020_organization_verification.py"
    )
    spec = importlib.util.spec_from_file_location("organization_verification_migration", migration_path)
    assert spec is not None and spec.loader is not None
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)

    engine = create_engine("sqlite:///:memory:")
    with engine.begin() as connection:
        connection.execute(text(
            "CREATE TABLE organizations (id VARCHAR NOT NULL PRIMARY KEY, tenant_id VARCHAR NOT NULL)"
        ))
        monkeypatch.setattr(
            migration,
            "op",
            Operations(MigrationContext.configure(connection)),
        )
        migration.upgrade()
        upgraded_tables = set(inspect(connection).get_table_names())
        assert {
            "organization_verification_cases",
            "organization_verification_checks",
            "organization_verification_reviews",
        }.issubset(upgraded_tables)
        assert "uq_organizations_id_tenant" in {
            constraint["name"]
            for constraint in inspect(connection).get_unique_constraints("organizations")
        }

        migration.downgrade()
        downgraded_tables = set(inspect(connection).get_table_names())
        assert not {
            "organization_verification_cases",
            "organization_verification_checks",
            "organization_verification_reviews",
        }.intersection(downgraded_tables)
    engine.dispose()


def test_verification_migration_bootstraps_missing_organization_tables(monkeypatch):
    import importlib.util
    from pathlib import Path

    from alembic.migration import MigrationContext
    from alembic.operations import Operations
    from sqlalchemy import inspect

    migration_path = (
        Path(__file__).resolve().parents[1]
        / "alembic"
        / "versions"
        / "20261020_organization_verification.py"
    )
    spec = importlib.util.spec_from_file_location("organization_verification_bootstrap_migration", migration_path)
    assert spec is not None and spec.loader is not None
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)

    engine = create_engine("sqlite:///:memory:")
    with engine.begin() as connection:
        monkeypatch.setattr(
            migration,
            "op",
            Operations(MigrationContext.configure(connection)),
        )

        migration.upgrade()

        inspector = inspect(connection)
        assert {"organizations", "organization_memberships"}.issubset(
            set(inspector.get_table_names())
        )
        assert {"organization_id", "tenant_id", "active"}.issubset(
            {column["name"] for column in inspector.get_columns("organization_memberships")}
        )
    engine.dispose()
