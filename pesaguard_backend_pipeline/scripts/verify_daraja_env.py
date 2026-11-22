"""Safely validate Daraja environment configuration without making network calls."""

from __future__ import annotations

import argparse
import base64
import ipaddress
import os
import re
import stat
from pathlib import Path
from urllib.parse import urlsplit

from dotenv import dotenv_values

_ALLOWED_DARAJA_HOSTS = {
    "sandbox.safaricom.co.ke": "sandbox",
    "api.safaricom.co.ke": "live",
}


def _encryption_key_length(value: str) -> int:
    if re.fullmatch(r"[0-9a-fA-F]{64}", value):
        return len(bytes.fromhex(value))
    try:
        return len(base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)))
    except (ValueError, TypeError):
        return 0


def validate_env_file(path: Path) -> tuple[bool, list[str]]:
    if not path.is_file():
        return False, ["Environment file: missing", "Provider requests: disabled"]

    checks: list[str] = []
    secure_permissions = (
        os.name != "posix" or stat.S_IMODE(path.stat().st_mode) == 0o600
    )
    checks.append(
        "Environment file permissions: secure"
        if secure_permissions
        else "Environment file permissions: must be 0600"
    )

    values = dotenv_values(path)
    sandbox_credentials_complete = all(
        str(values.get(name) or "").strip()
        for name in ("DARAJA_SANDBOX_CONSUMER_KEY", "DARAJA_SANDBOX_CONSUMER_SECRET")
    )
    endpoint_value = (
        str(values.get("DARAJA_SANDBOX_BASE_URL") or "").strip()
        or "https://sandbox.safaricom.co.ke"
        if sandbox_credentials_complete
        else str(values.get("DARAJA_BASE_URL") or "").strip()
    )
    endpoint = urlsplit(endpoint_value)
    environment = (
        _ALLOWED_DARAJA_HOSTS.get(endpoint.hostname or "")
        if endpoint.scheme == "https"
        and not endpoint.username
        and not endpoint.password
        and not endpoint.query
        and not endpoint.fragment
        else None
    )
    checks.append(
        f"Daraja endpoint: {environment}"
        if environment
        else "Daraja endpoint: invalid"
    )

    credential_names = (
        ("DARAJA_SANDBOX_CONSUMER_KEY", "DARAJA_SANDBOX_CONSUMER_SECRET")
        if environment == "sandbox" and sandbox_credentials_complete
        else ("DARAJA_CONSUMER_KEY", "DARAJA_CONSUMER_SECRET")
    )
    credentials_configured = all(
        str(values.get(name) or "").strip()
        and not str(values.get(name) or "").strip().lower().startswith("replace-with")
        for name in credential_names
    )
    checks.append(
        "Daraja credentials: configured"
        if credentials_configured
        else "Daraja credentials: incomplete"
    )
    passkey_configured = bool(str(values.get("DARAJA_PASSKEY") or "").strip())
    checks.append(
        "STK passkey: configured" if passkey_configured else "STK passkey: missing"
    )

    callback_networks = []
    for entry in str(values.get("DARAJA_ALLOWED_IPS") or "").split(","):
        try:
            callback_networks.append(ipaddress.ip_network(entry.strip(), strict=False))
        except ValueError:
            continue
    checks.append(
        "C2B callback source allowlist: configured"
        if callback_networks
        else "C2B callback source allowlist: missing or invalid; incoming callbacks will be rejected"
    )

    encryption_key = str(values.get("MPESA_CREDENTIALS_ENCRYPTION_KEY") or "").strip()
    try:
        key_length = _encryption_key_length(encryption_key)
        key_version = int(str(values.get("MPESA_CREDENTIALS_ENCRYPTION_KEY_VERSION") or "1"))
    except ValueError:
        key_length = 0
        key_version = 0
    encryption_configured = key_length == 32 and key_version > 0
    checks.append(
        "Credential encryption key: valid"
        if encryption_configured
        else "Credential encryption key: invalid"
    )
    checks.append("Provider requests: disabled")

    valid = all(
        (
            secure_permissions,
            environment is not None,
            credentials_configured,
            encryption_configured,
        )
    )
    return valid, checks


def main() -> int:
    default_path = Path(__file__).resolve().parents[2] / ".env"
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env-file", type=Path, default=default_path)
    args = parser.parse_args()

    valid, checks = validate_env_file(args.env_file)
    print("\n".join(checks))
    return 0 if valid else 1


if __name__ == "__main__":
    raise SystemExit(main())
