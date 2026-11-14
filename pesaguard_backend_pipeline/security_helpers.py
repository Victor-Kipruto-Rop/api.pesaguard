"""Security helpers for Daraja callback source validation and request limits.

Safaricom Daraja callbacks are unsigned. Callback origin checks therefore use
an explicitly configured Safaricom IP allowlist. Forwarded client addresses are
trusted only when the direct peer is in an explicit reverse-proxy allowlist.
"""

from __future__ import annotations

import ipaddress
import logging
import os
from typing import List

from flask import Request

logger = logging.getLogger("pesaguard.security_helpers")


def _parse_networks(variable_name: str):
    raw = os.getenv(variable_name, "").strip()
    if not raw:
        return [], False
    networks = []
    for value in raw.split(","):
        candidate = value.strip()
        if not candidate:
            continue
        try:
            networks.append(ipaddress.ip_network(candidate, strict=False))
        except ValueError:
            logger.error("Invalid IP/CIDR entry in %s; refusing to trust the configured list", variable_name)
            return [], True
    return networks, not bool(networks)


def _address_in_networks(address: str, networks) -> bool:
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return False
    return any(parsed in network for network in networks)


def get_client_ip(request: Request) -> str:
    """Resolve source address without trusting caller-supplied forwarding headers.

    X-Forwarded-For is considered only when REMOTE_ADDR belongs to the
    explicitly configured PESAGUARD_TRUSTED_PROXY_IPS network list. The hop
    count must describe the trusted proxy chain in front of this service.
    """
    peer = request.remote_addr or ""
    trusted_networks, invalid = _parse_networks("PESAGUARD_TRUSTED_PROXY_IPS")
    if invalid or not trusted_networks or not _address_in_networks(peer, trusted_networks):
        return peer
    try:
        trusted_proxy_count = int(os.getenv("PESAGUARD_TRUSTED_PROXY_COUNT", "0"))
    except ValueError:
        return peer
    if trusted_proxy_count <= 0:
        return peer
    forwarded_for = request.headers.get("X-Forwarded-For", "")
    hops = [part.strip() for part in forwarded_for.split(",") if part.strip()]
    if len(hops) < trusted_proxy_count:
        logger.warning("Forwarded address chain shorter than configured trusted proxy count")
        return peer
    candidate = hops[-trusted_proxy_count]
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        logger.warning("Ignoring invalid forwarded client address")
        return peer


def _parse_allowed_ips() -> List[str]:
    raw = os.getenv("DARAJA_ALLOWED_IPS", "")
    return [ip.strip() for ip in raw.split(",") if ip.strip()]


def is_payload_within_limit(request: Request, max_body_bytes: int | None = None) -> bool:
    """Guard against oversized HTTP request payloads prior to parsing."""
    if max_body_bytes is None:
        max_body_bytes = int(os.getenv("PESAGUARD_API_MAX_BODY_BYTES", "1048576"))
    content_length = request.content_length
    if content_length is not None:
        return content_length <= max_body_bytes
    body = request.get_data(cache=False, as_text=False)
    return len(body or b"") <= max_body_bytes


def is_allowed_source(client_ip: str, request: Request) -> bool:
    """Authorize Daraja callback using only the configured provider IP allowlist.

    Safaricom callbacks do not carry a Daraja HMAC signature or a custom
    X-Daraja-Shared-Secret header. DARAJA_CONSUMER_SECRET authenticates outbound
    API requests and must never be treated as a callback signing key.
    """
    del request  # Kept in the public signature for backwards compatibility.
    environment = os.getenv("PESAGUARD_ENVIRONMENT", os.getenv("FLASK_ENV", "")).strip().lower()
    if environment in {"development", "test"} and os.getenv(
        "PESAGUARD_ALLOW_UNRESTRICTED_WEBHOOK_SOURCE", "0"
    ).strip() == "1":
        return True

    allowed_networks, invalid = _parse_networks("DARAJA_ALLOWED_IPS")
    if invalid or not allowed_networks:
        logger.error("DARAJA_ALLOWED_IPS is missing or invalid; rejecting Daraja callback")
        return False
    if not _address_in_networks(client_ip, allowed_networks):
        logger.warning("Daraja callback rejected because source IP is not allowlisted")
        return False
    return True


def sanitize_error_message(error: object) -> str:
    """Return a generic, safe client error message for external API responses."""
    return "Invalid request"
