"""Canonical Kafka client configuration for PesaGuard services."""

from __future__ import annotations

import ipaddress
import os

from environment import runtime_environment


class KafkaConfigurationError(ValueError):
    """Raised when broker configuration is missing or unsafe to use."""

    def __init__(self, diagnostic: str):
        super().__init__(diagnostic)
        self.diagnostic = diagnostic


def _validate_bootstrap_servers(raw: str) -> list[str]:
    servers = [item.strip() for item in raw.split(",")]
    if not servers or any(not item for item in servers):
        raise KafkaConfigurationError("invalid_bootstrap_servers")

    for server in servers:
        if "://" in server or "/" in server or "@" in server:
            raise KafkaConfigurationError("invalid_bootstrap_servers")
        if server.startswith("["):
            closing = server.find("]")
            if closing < 0 or server[closing + 1:closing + 2] != ":":
                raise KafkaConfigurationError("invalid_bootstrap_servers")
            host = server[1:closing]
            port_text = server[closing + 2:]
            try:
                ipaddress.IPv6Address(host)
            except ValueError as exc:
                raise KafkaConfigurationError("invalid_bootstrap_servers") from exc
        else:
            host, separator, port_text = server.rpartition(":")
            if not separator or ":" in host:
                raise KafkaConfigurationError("invalid_bootstrap_servers")
            try:
                ipaddress.ip_address(host)
            except ValueError:
                labels = host.rstrip(".").split(".")
                if not labels or any(
                    not 1 <= len(label) <= 63
                    or not label[0].isalnum()
                    or not label[-1].isalnum()
                    or not all(char.isalnum() or char == "-" for char in label)
                    for label in labels
                ):
                    raise KafkaConfigurationError("invalid_bootstrap_servers")

        try:
            port = int(port_text)
        except ValueError as exc:
            raise KafkaConfigurationError("invalid_bootstrap_servers") from exc
        if not 1 <= port <= 65535:
            raise KafkaConfigurationError("invalid_bootstrap_servers")

    return servers


def kafka_client_config(bootstrap_servers: str | None = None) -> dict[str, object]:
    """Build validated kafka-python-ng options without development broker fallbacks."""
    bootstrap = (
        bootstrap_servers
        if bootstrap_servers is not None
        else os.getenv("KAFKA_BOOTSTRAP_SERVERS", "")
    ).strip()
    if not bootstrap:
        raise KafkaConfigurationError("bootstrap_servers_missing")

    environment = runtime_environment()
    default_protocol = "SASL_SSL" if environment == "production" else "PLAINTEXT"
    protocol = os.getenv("KAFKA_SECURITY_PROTOCOL", default_protocol).strip().upper()
    if protocol not in {"PLAINTEXT", "SSL", "SASL_PLAINTEXT", "SASL_SSL"}:
        raise KafkaConfigurationError("security_protocol_invalid")
    if environment == "production" and protocol in {"PLAINTEXT", "SASL_PLAINTEXT"}:
        raise KafkaConfigurationError("production_transport_must_use_tls")

    config: dict[str, object] = {
        "bootstrap_servers": _validate_bootstrap_servers(bootstrap),
        "security_protocol": protocol,
    }

    if protocol.startswith("SASL_"):
        mechanism = os.getenv("KAFKA_SASL_MECHANISM", "").strip().upper()
        username = os.getenv("KAFKA_SASL_USERNAME", "")
        password = os.getenv("KAFKA_SASL_PASSWORD", "")
        if mechanism not in {"PLAIN", "SCRAM-SHA-256", "SCRAM-SHA-512"}:
            raise KafkaConfigurationError("sasl_mechanism_missing_or_invalid")
        if not username or not password:
            raise KafkaConfigurationError("sasl_credentials_missing")
        config.update({
            "sasl_mechanism": mechanism,
            "sasl_plain_username": username,
            "sasl_plain_password": password,
        })

    if protocol.endswith("_SSL") or protocol == "SSL":
        ca_file = os.getenv("KAFKA_SSL_CA_LOCATION", "").strip()
        certificate = os.getenv("KAFKA_SSL_CERTIFICATE_LOCATION", "").strip()
        key_file = os.getenv("KAFKA_SSL_KEY_LOCATION", "").strip()
        key_password = os.getenv("KAFKA_SSL_KEY_PASSWORD", "")
        if bool(certificate) != bool(key_file):
            raise KafkaConfigurationError("client_certificate_and_key_must_be_paired")
        if ca_file:
            config["ssl_cafile"] = ca_file
        if certificate:
            config["ssl_certfile"] = certificate
            config["ssl_keyfile"] = key_file
        if key_password:
            if not key_file:
                raise KafkaConfigurationError("ssl_key_password_without_key")
            config["ssl_password"] = key_password
        config["ssl_check_hostname"] = True

    return config
