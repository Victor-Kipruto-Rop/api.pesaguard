"""
Security helper functions for IP resolution, payload limit checks, and HMAC source validation.

Provides constant-time HMAC header evaluation, reverse-proxy aware IP parsing,
and strict fail-closed webhook validation for Daraja callback endpoints.
"""

from __future__ import annotations

import hmac
import ipaddress
import logging
import os

from flask import Request
from werkzeug.exceptions import RequestEntityTooLarge

from pesaguard.core.config.proxy_config import (
    ProxyConfigurationError,
    load_trusted_proxy_config,
)

logger = logging.getLogger("pesaguard.security_helpers")


def _parse_networks(
    raw: str,
    setting_name: str,
) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for entry in raw.split(","):
        value = entry.strip()
        if not value:
            continue
        try:
            networks.append(ipaddress.ip_network(value, strict=False))
        except ValueError:
            logger.error("Ignoring invalid network entry in %s", setting_name)
    return networks


def _resolve_client_ip(request: Request) -> tuple[str, bool]:
    """Resolve the client IP from the socket peer and a verified proxy chain.

    Only X-Forwarded-For is considered, and only when the immediate peer is
    trusted. The configured count includes that peer; trusted proxy hops in
    X-Forwarded-For must occupy the rightmost positions. X-Real-IP and
    CF-Connecting-IP are deliberately not used as fallback sources.
    """
    try:
        proxy_config = load_trusted_proxy_config()
    except ProxyConfigurationError as exc:
        logger.error("Invalid trusted-proxy configuration: %s", exc)
        return "", False

    remote_addr = (request.remote_addr or "").strip()
    try:
        remote_ip = ipaddress.ip_address(remote_addr)
        if isinstance(remote_ip, ipaddress.IPv6Address) and remote_ip.scope_id is not None:
            return "", False
    except ValueError:
        return "", False

    if proxy_config.hop_count == 0 or not proxy_config.contains_peer(remote_ip):
        return str(remote_ip), False

    headers = request.headers.getlist("X-Forwarded-For")
    if len(headers) != 1:
        logger.warning("Trusted proxy request is missing a unique X-Forwarded-For header")
        return "", False

    forwarded_for = headers[0]
    if not forwarded_for or len(forwarded_for) > 4096:
        logger.warning("Trusted proxy request has an invalid X-Forwarded-For header")
        return "", False
    raw_hops = forwarded_for.split(",")
    if len(raw_hops) > 64 or any(not hop.strip() for hop in raw_hops):
        logger.warning("Trusted proxy request has an invalid X-Forwarded-For chain")
        return "", False

    try:
        hops = [ipaddress.ip_address(hop.strip()) for hop in raw_hops]
        if any(
            isinstance(hop, ipaddress.IPv6Address) and hop.scope_id is not None
            for hop in hops
        ):
            raise ValueError
    except ValueError:
        logger.warning("Trusted proxy request has a malformed X-Forwarded-For chain")
        return "", False

    client_index = len(hops) - proxy_config.hop_count
    if client_index < 0:
        logger.warning("Trusted proxy request has an incomplete X-Forwarded-For chain")
        return "", False

    proxy_hops = hops[client_index + 1 :]
    if not all(proxy_config.contains_forwarded_proxy(hop) for hop in proxy_hops):
        logger.warning("Trusted proxy request has an untrusted forwarding hop")
        return "", False

    client_ip = hops[client_index]
    if proxy_config.contains_any_proxy(client_ip):
        logger.warning("Trusted proxy request has an incomplete X-Forwarded-For chain")
        return "", False
    return str(client_ip), True


def get_client_ip(request: Request) -> str:
    """Return the client IP resolved from the socket peer and trusted chain."""
    return _resolve_client_ip(request)[0]


def is_trusted_proxy_request(request: Request) -> bool:
    """Whether this request has a valid forwarding chain from a trusted peer."""
    return _resolve_client_ip(request)[1]


def _parse_allowed_ips() -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """Parse comma-separated Daraja source IPs and CIDR ranges."""
    return _parse_networks(os.getenv("DARAJA_ALLOWED_IPS", ""), "DARAJA_ALLOWED_IPS")


def is_payload_within_limit(request: Request, max_body_bytes: int | None = None) -> bool:
    """Guard against oversized HTTP request payloads prior to parsing.

    Args:
        request: Incoming Flask request object

    Returns:
        True if request body is within limit, False otherwise
    """
    if max_body_bytes is None:
        max_body_bytes = int(os.getenv("PESAGUARD_API_MAX_BODY_BYTES", "1048576"))
    configured_limit = request.max_content_length
    effective_limit = (
        max_body_bytes
        if configured_limit is None
        else min(configured_limit, max_body_bytes)
    )
    request.max_content_length = effective_limit
    content_length = request.content_length
    if content_length is not None:
        return content_length <= effective_limit

    request.max_content_length = effective_limit + 1
    try:
        body = request.get_data(cache=True, as_text=False)
    except RequestEntityTooLarge:
        return False
    finally:
        request.max_content_length = effective_limit
    return len(body or b"") <= effective_limit


def public_application_body_limit(method: str, path: str, default_limit: int) -> int:
    """Allow one bounded certificate upload without raising limits for other routes."""
    if method == "POST" and path == "/auth/onboarding/public/organization-applications":
        return 10 * 1024 * 1024 + 64 * 1024
    return default_limit


def is_allowed_source(
    client_ip: str,
    request: Request,
    *,
    require_shared_secret: bool = True,
) -> bool:
    """Validate a webhook source using a constant-time secret and/or an IP allowlist.

    Fails closed if neither `DARAJA_SHARED_SECRET` nor `DARAJA_ALLOWED_IPS` is
    configured. Native Daraja C2B callbacks cannot provide a custom
    shared-secret header, so their routes require a configured source allowlist.

    Args:
        client_ip: Resolved client IP address string
        request: Incoming Flask request object

    Returns:
        True if origin source is authenticated and authorized, False otherwise
    """
    shared_secret = os.getenv("DARAJA_SHARED_SECRET", "").strip()
    configured_ips = _parse_allowed_ips()

    # Fail closed if security parameters are completely unconfigured.
    if not shared_secret and not configured_ips:
        logger.error(
            "Webhook source validation is fully unconfigured (missing DARAJA_SHARED_SECRET "
            "and DARAJA_ALLOWED_IPS). Rejecting all incoming webhook requests."
        )
        return False
    if not require_shared_secret and not configured_ips:
        logger.error(
            "Provider callback IP allowlist is not configured. Rejecting incoming callback."
        )
        return False

    # Check shared secret HMAC header using constant-time digest comparison
    if shared_secret and require_shared_secret:
        header_secret = request.headers.get("X-Daraja-Shared-Secret", "")
        if not hmac.compare_digest(header_secret, shared_secret):
            logger.warning(
                "Webhook request failed HMAC secret comparison. client_ip=%s",
                client_ip,
            )
            return False

    # Validate client IP / CIDR range if configured
    if configured_ips:
        try:
            parsed_ip = ipaddress.ip_address(client_ip)
        except ValueError:
            logger.warning("Invalid client IP address provided for validation: '%s'", client_ip)
            return False

        ip_allowed = False
        for allowed in configured_ips:
            if parsed_ip.version == allowed.version and parsed_ip in allowed:
                ip_allowed = True
                break

        if not ip_allowed:
            logger.warning("Webhook request from unauthorized IP: %s", client_ip)
            return False

    return True


def sanitize_error_message(error: object) -> str:
    """Return a generic, safe client error message for external API responses."""
    return "Invalid request"
