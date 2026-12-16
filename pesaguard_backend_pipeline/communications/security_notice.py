"""Reduce observed request metadata before it reaches email."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass


_BROWSER_TOKENS = (
    ("Edge", r"Edg(?:A|iOS)?"),
    ("Opera", r"(?:OPR|OPiOS)"),
    ("Samsung Internet", r"SamsungBrowser"),
    ("Firefox", r"(?:Firefox|FxiOS)"),
    ("Chrome", r"(?:Chrome|CriOS)"),
    ("Safari", r"Version"),
)
_PLATFORM_TOKENS = (
    ("Windows", r"\bWindows NT \d"),
    ("Android", r"\bAndroid \d"),
    ("iOS", r"\biPhone\b.*\biPhone OS \d"),
    ("iPad", r"\biPad\b.*\bCPU OS \d"),
    ("ChromeOS", r"\bCrOS\b"),
    ("macOS", r"\bMac OS X \d"),
    ("Linux", r"\bX11; Linux\b"),
)


def _public_network_address(resolved_ip: str | None) -> str | None:
    """Use only the resolved client address, never raw forwarding headers."""
    if not isinstance(resolved_ip, str) or "%" in resolved_ip:
        return None
    try:
        address = ipaddress.ip_address(resolved_ip)
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            address = address.ipv4_mapped
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.is_site_local:
        return None
    if address.is_global and not (address.is_multicast or address.is_reserved):
        return str(address)
    return None


def _reported_browser_platform(user_agent: str | None) -> str | None:
    # Browser identification is based on the claim in the request; an email
    # cannot verify the physical device, browser variant, or operating system.
    if (
        not isinstance(user_agent, str)
        or not 0 < len(user_agent) <= 512
        or not re.fullmatch(r"[ -~]+", user_agent)
        or not user_agent.startswith("Mozilla/5.0 ")
    ):
        return None
    for label, token in _BROWSER_TOKENS:
        if re.search(rf"(?<!\S){token}/\d+(?:\.\d+)*(?= |$)", user_agent):
            if label == "Safari" and " Safari/" not in user_agent:
                continue
            platform = next(
                (os_name for os_name, pattern in _PLATFORM_TOKENS if re.search(pattern, user_agent)),
                None,
            )
            return f"{label} on {platform}" if platform else label
    return None


@dataclass(frozen=True)
class SecurityNoticeObservation:
    """Only allowlisted labels and the validated network address reach email."""

    public_network_address: str | None = None
    reported_client: str | None = None

    @classmethod
    def from_request_values(
        cls, *, resolved_ip: str | None, user_agent: str | None,
    ) -> SecurityNoticeObservation:
        return cls(_public_network_address(resolved_ip), _reported_browser_platform(user_agent))

    def email_rows(self) -> list[tuple[str, str]]:
        result: list[tuple[str, str]] = []
        supported_clients = {
            name
            for browser, _ in _BROWSER_TOKENS
            for name in (browser, *(f"{browser} on {platform}" for platform, _ in _PLATFORM_TOKENS))
        }
        if self.reported_client in supported_clients:
            result.append(("Client-reported browser/platform", self.reported_client))
        if address := _public_network_address(self.public_network_address):
            result.append(("Observed network IP", address))
        return result
