import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from models import Organization, PaymentProvider
from daraja_tenant_routing import (
    AmbiguousDarajaShortcode,
    UnknownDarajaShortcode,
    resolve_daraja_tenant,
)


@pytest.fixture
def session_factory():
    engine = create_engine("sqlite://")
    Organization.__table__.create(engine)
    PaymentProvider.__table__.create(engine)
    yield sessionmaker(bind=engine)
    engine.dispose()


def _provider(session_factory, tenant, shortcode, *, name="M-Pesa", provider_type="payment", status="active"):
    with session_factory() as session:
        organization_id = f"org-{tenant}"
        session.merge(Organization(
            id=organization_id,
            tenant_id=tenant,
            name=f"Organization {tenant}",
            slug=organization_id,
        ))
        session.add(PaymentProvider(
            id=f"provider-{tenant}-{shortcode}",
            tenant_id=tenant,
            organization_id=organization_id,
            name=name,
            provider_type=provider_type,
            status=status,
            account_configuration={"shortcode": shortcode},
            credentials={},
            api_configuration={},
            provider_metadata={},
            supported_currencies=["KES"],
            capabilities=["c2b"],
            webhook_configuration={},
            health_details={},
        ))
        session.commit()


def test_shortcode_routes_only_to_active_registered_mpesa_tenant(session_factory):
    _provider(session_factory, "tenant-a", "600001")
    assert resolve_daraja_tenant(session_factory, "600001") == "tenant-a"


def test_unknown_or_disabled_shortcode_fails_closed(session_factory):
    _provider(session_factory, "tenant-a", "600001", status="disabled")
    with pytest.raises(UnknownDarajaShortcode):
        resolve_daraja_tenant(session_factory, "600001")


def test_generic_payment_provider_does_not_claim_mpesa_shortcode(session_factory):
    _provider(session_factory, "tenant-a", "600001", name="Generic Gateway", provider_type="payment")
    with pytest.raises(UnknownDarajaShortcode):
        resolve_daraja_tenant(session_factory, "600001")


def test_duplicate_shortcode_ownership_is_rejected_as_ambiguous(session_factory):
    _provider(session_factory, "tenant-a", "600001")
    _provider(session_factory, "tenant-b", "600001")
    with pytest.raises(AmbiguousDarajaShortcode):
        resolve_daraja_tenant(session_factory, "600001")


@pytest.mark.parametrize("shortcode", [None, "", "abc", "60000 1", "６００００１"])
def test_invalid_shortcode_is_rejected(session_factory, shortcode):
    with pytest.raises(UnknownDarajaShortcode):
        resolve_daraja_tenant(session_factory, shortcode)


def test_malformed_account_configuration_does_not_crash_or_claim_shortcode(session_factory):
    _provider(session_factory, "tenant-a", ["600001"])
    with pytest.raises(UnknownDarajaShortcode):
        resolve_daraja_tenant(session_factory, "600001")
