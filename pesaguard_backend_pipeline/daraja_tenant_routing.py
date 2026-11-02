"""Trusted tenant routing for inbound Safaricom Daraja C2B callbacks.

The shortcode in a callback is a routing key only. Tenant ownership is resolved
from an active, server-managed PaymentProvider registration; payload tenant
fields and request headers are never used as authority.
"""
from __future__ import annotations

import re
from typing import Optional

from sqlalchemy.orm import sessionmaker

from models import PaymentProvider, PlatformIdentity, TenantRecord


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
        ).all()
        owners = {
            str(provider.tenant_id).strip()
            for provider in providers
            if _is_mpesa_provider(provider)
            and normalized in _configured_shortcodes(provider.account_configuration)
            and str(provider.tenant_id or "").strip()
        }
        # A payment-provider row is not itself proof that the tenant is
        # provisioned or active. Resolve every candidate through the durable
        # tenant registry and fail closed for unknown/provisioning/suspended
        # tenants before assigning callback ownership.
        if owners:
            active_tenants = {
                tenant.tenant_id
                for tenant in session.query(TenantRecord)
                .join(PlatformIdentity, TenantRecord.platform_id == PlatformIdentity.id)
                .filter(
                    TenantRecord.tenant_id.in_(owners),
                    TenantRecord.status == "active",
                    PlatformIdentity.status == "active",
                )
                .all()
            }
            owners.intersection_update(active_tenants)
    finally:
        session.close()

    if not owners:
        raise UnknownDarajaShortcode(
            "No active M-Pesa integration is registered to an active tenant for this shortcode"
        )
    if len(owners) != 1:
        raise AmbiguousDarajaShortcode("The M-Pesa shortcode is registered to multiple tenants")
    return next(iter(owners))
