"""Strict parsing for trusted reverse-proxy configuration."""

from __future__ import annotations

import ipaddress
import os
from collections.abc import Mapping
from dataclasses import dataclass

ProxyNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


class ProxyConfigurationError(ValueError):
    """Raised when trusted-proxy settings are incomplete or malformed."""


@dataclass(frozen=True)
class TrustedProxyConfig:
    """Proxy hops and networks authorized to contribute forwarding metadata."""

    hop_count: int
    peer_networks: tuple[ProxyNetwork, ...]
    forwarded_networks: tuple[ProxyNetwork, ...]

    @staticmethod
    def _contains(address: IPAddress, networks: tuple[ProxyNetwork, ...]) -> bool:
        return any(
            address.version == network.version and address in network
            for network in networks
        )

    def contains_peer(self, address: IPAddress) -> bool:
        return self._contains(address, self.peer_networks)

    def contains_forwarded_proxy(self, address: IPAddress) -> bool:
        return self._contains(address, self.forwarded_networks)

    def contains_any_proxy(self, address: IPAddress) -> bool:
        return self.contains_peer(address) or self.contains_forwarded_proxy(address)


def _parse_networks(name: str, raw_value: str) -> tuple[ProxyNetwork, ...]:
    raw_networks = raw_value.strip()
    entries = raw_networks.split(",") if raw_networks else []
    if any(not entry.strip() for entry in entries):
        raise ProxyConfigurationError(f"{name} must not contain empty entries")

    networks: list[ProxyNetwork] = []
    for entry in entries:
        try:
            network = ipaddress.ip_network(entry.strip(), strict=True)
        except ValueError:
            raise ProxyConfigurationError(
                f"{name} must contain valid IP addresses or CIDRs"
            ) from None
        if network.prefixlen == 0 or network.network_address.is_unspecified:
            raise ProxyConfigurationError(f"{name} must not contain wildcard networks")
        networks.append(network)
    return tuple(networks)


def load_trusted_proxy_config(
    environ: Mapping[str, str] | None = None,
) -> TrustedProxyConfig:
    """Parse proxy settings without including configured values in diagnostics.

    The hop count includes the socket peer. The remaining trusted proxy hops
    must appear at the right side of X-Forwarded-For.
    """
    values = os.environ if environ is None else environ
    raw_count = values.get("PESAGUARD_TRUSTED_PROXY_COUNT", "0").strip()
    if not raw_count.isascii() or not raw_count.isdecimal():
        raise ProxyConfigurationError(
            "PESAGUARD_TRUSTED_PROXY_COUNT must be a non-negative integer"
        )
    hop_count = int(raw_count)
    if not 0 <= hop_count <= 32:
        raise ProxyConfigurationError(
            "PESAGUARD_TRUSTED_PROXY_COUNT must be between 0 and 32"
        )

    peer_networks = _parse_networks(
        "PESAGUARD_TRUSTED_PROXY_CIDRS",
        values.get("PESAGUARD_TRUSTED_PROXY_CIDRS", ""),
    )
    forwarded_networks = _parse_networks(
        "PESAGUARD_TRUSTED_FORWARDED_PROXY_CIDRS",
        values.get("PESAGUARD_TRUSTED_FORWARDED_PROXY_CIDRS", ""),
    )

    if hop_count == 0 and (peer_networks or forwarded_networks):
        raise ProxyConfigurationError(
            "Trusted proxy CIDRs require a positive proxy count"
        )
    if hop_count > 0 and not peer_networks:
        raise ProxyConfigurationError(
            "PESAGUARD_TRUSTED_PROXY_CIDRS must contain at least one network"
        )
    if hop_count == 1 and forwarded_networks:
        raise ProxyConfigurationError(
            "PESAGUARD_TRUSTED_FORWARDED_PROXY_CIDRS requires more than one proxy hop"
        )
    if hop_count > 1 and not forwarded_networks:
        raise ProxyConfigurationError(
            "PESAGUARD_TRUSTED_FORWARDED_PROXY_CIDRS must contain at least one network"
        )

    return TrustedProxyConfig(
        hop_count=hop_count,
        peer_networks=peer_networks,
        forwarded_networks=forwarded_networks,
    )
