"""Trusted tenant routing for inbound Safaricom Daraja C2B callbacks.

The shortcode in a callback is a routing key only. Tenant ownership is resolved
from an active, server-managed PaymentProvider registration; payload tenant
fields and request headers are never used as authority.
"""
from __future__ import annotations

import re

from sqlalchemy.orm import sessionmaker

from models import MpesaIntegration, MpesaServiceConfiguration, PaymentProvider


class DarajaTenantResolutionError(Exception):
    """Base error for fail-closed Daraja integration routing."""


class UnknownDarajaShortcode(DarajaTenantResolutionError):
    """No active M-Pesa integration owns the supplied shortcode."""


class AmbiguousDarajaShortcode(DarajaTenantResolutionError):
    """More than one active tenant registration claims the shortcode."""


def _configured_shortcodes(account_configuration: object) -> set[str]:
    if not isinstance(account_configuration, dict):
        return set()
    values = (
        account_configuration.get("shortcode"),
        account_configuration.get("paybill"),
        account_configuration.get("till_number"),
        account_configuration.get("business_short_code"),
        account_configuration.get("BusinessShortCode"),
    )
    return {
        str(value).strip()
        for value in values
        if isinstance(value, (str, int)) and not isinstance(value, bool) and str(value).strip()
    }


def _is_mpesa_provider(provider: PaymentProvider) -> bool:
    provider_type = str(provider.provider_type or "").strip().casefold()
    provider_name = re.sub(r"[^a-z0-9]+", "", str(provider.name or "").casefold())
    return provider_type == "mpesa" or provider_name in {
        "mpesa", "safaricommpesa", "safaricom",
    }


def resolve_daraja_tenant(
    session_factory: sessionmaker,
    shortcode: object,
) -> str:
    """Resolve one active tenant from a configured M-Pesa shortcode.

    Missing, malformed, unknown, and multiply-claimed shortcodes all fail
    closed. No environment-variable or payload tenant fallback is permitted.
    """
    normalized = str(shortcode or "").strip()
    if not normalized or not normalized.isascii() or not normalized.isdigit():
        raise UnknownDarajaShortcode("A valid numeric M-Pesa shortcode is required")

    session = session_factory()
    try:
        providers = session.query(PaymentProvider).filter(
            PaymentProvider.status == "active",
            PaymentProvider.organization_id.isnot(None),
        ).all()
        owners = {
            str(provider.tenant_id).strip()
            for provider in providers
            if _is_mpesa_provider(provider)
            and normalized in _configured_shortcodes(provider.account_configuration)
            and str(provider.tenant_id or "").strip()
        }
    finally:
        session.close()

    if not owners:
        raise UnknownDarajaShortcode("No active M-Pesa integration is registered for this shortcode")
    if len(owners) != 1:
        raise AmbiguousDarajaShortcode("The M-Pesa shortcode is registered to multiple tenants")
    return next(iter(owners))


def resolve_daraja_integration(
    session_factory: sessionmaker,
    shortcode: object,
    environment: str | None,
) -> tuple[str, str, str, str]:
    """Resolve a callback to one active integration and its stored environment."""
    normalized = str(shortcode or "").strip()
    if (
        not normalized
        or not normalized.isascii()
        or not normalized.isdigit()
        or (environment is not None and environment not in {"sandbox", "production"})
    ):
        raise UnknownDarajaShortcode("A valid M-Pesa shortcode is required")

    session = session_factory()
    try:
        query = (
            session.query(MpesaIntegration)
            .join(PaymentProvider, PaymentProvider.id == MpesaIntegration.provider_id)
            .join(
                MpesaServiceConfiguration,
                (MpesaServiceConfiguration.integration_id == MpesaIntegration.id)
                & (MpesaServiceConfiguration.tenant_id == MpesaIntegration.tenant_id)
                & (MpesaServiceConfiguration.organization_id == MpesaIntegration.organization_id),
            )
            .filter(
                MpesaIntegration.shortcode == normalized,
                MpesaIntegration.organization_id.isnot(None),
                MpesaIntegration.organization_id == PaymentProvider.organization_id,
                PaymentProvider.provider_type == "mpesa",
                PaymentProvider.status == "active",
                PaymentProvider.connection_status == "connected",
                MpesaServiceConfiguration.service_code == "C2B",
                MpesaServiceConfiguration.enabled.is_(True),
                MpesaServiceConfiguration.operational_status == "ENABLED",
                MpesaServiceConfiguration.authorization_status == "VERIFIED",
                MpesaServiceConfiguration.verification_status == "VERIFIED",
            )
        )
        scopes = {
            (item.tenant_id, item.organization_id, item.id, item.environment)
            for item in query.all()
            if item.organization_id
            and (environment is None or item.environment == environment)
        }
    finally:
        session.close()

    if not scopes:
        raise UnknownDarajaShortcode("No active M-Pesa integration matches this callback")
    if len(scopes) != 1:
        raise AmbiguousDarajaShortcode(
            "More than one active M-Pesa integration matches this callback"
        )
    return next(iter(scopes))
