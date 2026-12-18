"""Load backend environment settings without importing application services."""
from __future__ import annotations

import base64
import ipaddress
import os
import re
from email.utils import parseaddr
from pathlib import Path
from urllib.parse import SplitResult, parse_qs, urlsplit

from dotenv import load_dotenv

try:
    from .proxy_config import ProxyConfigurationError, load_trusted_proxy_config
except ImportError:  # pragma: no cover - top-level script compatibility
    from pesaguard.core.config.proxy_config import (
        ProxyConfigurationError,
        load_trusted_proxy_config,
    )

DEFAULT_ENV_FILE = Path(__file__).resolve().parents[4] / ".env"
_ENVIRONMENT_VARIABLES = (
    "PESAGUARD_ENVIRONMENT",
    "PESAGUARD_ENV",
    "APP_ENV",
    "ENVIRONMENT",
    "FLASK_ENV",
)


def runtime_environment() -> str:
    """Resolve one consistent application environment across legacy aliases."""
    configured = [
        (name, os.getenv(name, "").strip().lower())
        for name in _ENVIRONMENT_VARIABLES
        if os.getenv(name, "").strip()
    ]
    normalized = {
        "prod": "production",
        "dev": "development",
        "testing": "test",
    }
    values = [(name, normalized.get(value, value)) for name, value in configured]
    if len({value for _, value in values}) > 1:
        names = ", ".join(name for name, _ in values)
        raise RuntimeError(f"Conflicting application environment variables are set: {names}")
    if not values:
        return "development"
    value = values[0][1]
    if value not in {"development", "test", "production", "staging"}:
        raise RuntimeError("Application environment must be development, test, staging, or production")
    return value


def load_backend_env(env_path: str | os.PathLike[str] | None = None) -> bool:
    """Fill missing process variables; never search the current working directory.

    PESAGUARD_ENV_FILE selects an explicit deployment file. Set
    PYTHON_DOTENV_DISABLED=1 for environment-only deployments and isolated tests.
    Production and staging never load the implicit repository .env file.
    Values are literal (no ${...} expansion), including secrets containing '$'.
    """
    if os.getenv("PYTHON_DOTENV_DISABLED", "").lower() in {"1", "true", "yes", "on"}:
        return False
    configured_path = env_path
    if configured_path is None:
        configured_path = os.getenv("PESAGUARD_ENV_FILE")
        if configured_path is not None and not configured_path.strip():
            configured_path = None
    if configured_path is None and runtime_environment() in {"production", "staging"}:
        return False
    path = Path(configured_path) if configured_path is not None else DEFAULT_ENV_FILE
    if not path.is_file():
        if configured_path is not None:
            raise RuntimeError("Configured backend environment file is not available")
        return False
    return load_dotenv(path, override=False, interpolate=False, encoding="utf-8-sig")


def required_env(name: str) -> str:
    """Require an explicit value without including it in errors or logs."""
    value = os.getenv(name)
    if value is None or not value.strip():
        raise RuntimeError(f"{name} must be configured")
    return value


def validate_google_oidc_environment(*, required: bool = False) -> None:
    """Fail fast for incomplete Google OIDC configuration without exposing values."""
    names = ("GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET", "GOOGLE_REDIRECT_URI")
    configured = [bool(os.getenv(name, "").strip()) for name in names]
    if not required and not any(configured):
        return
    values = {name: required_env(name).strip() for name in names}
    redirect = urlsplit(values["GOOGLE_REDIRECT_URI"])
    if (
        redirect.scheme != "https"
        or not redirect.hostname
        or redirect.username
        or redirect.password
        or redirect.query
        or redirect.fragment
        or redirect.path.rstrip("/") not in {
            "/auth/google/callback",
            "/api/auth/google/callback",
            "/api/v1/auth/google/callback",
        }
    ):
        raise RuntimeError("GOOGLE_REDIRECT_URI must be an HTTPS Google callback URL")


def validate_cloudflare_r2_environment(*, required: bool = False) -> None:
    """Validate server-only Cloudflare R2 configuration without exposing credentials."""
    backend = os.getenv("PESAGUARD_DOCUMENT_STORAGE", "database").strip().lower()
    if backend not in {"database", "r2"}:
        raise RuntimeError("PESAGUARD_DOCUMENT_STORAGE must be database or r2")
    if backend != "r2" and not required:
        return

    account_id = required_env("CLOUDFLARE_R2_ACCOUNT_ID").strip()
    access_key = required_env("CLOUDFLARE_R2_ACCESS_KEY_ID").strip()
    secret_key = required_env("CLOUDFLARE_R2_SECRET_ACCESS_KEY").strip()
    bucket = required_env("CLOUDFLARE_R2_BUCKET").strip()
    if not re.fullmatch(r"[0-9a-fA-F]{32}", account_id):
        raise RuntimeError("CLOUDFLARE_R2_ACCOUNT_ID must be a 32-character Cloudflare account ID")
    if not access_key or not secret_key or not bucket:
        raise RuntimeError("Cloudflare R2 credentials and bucket must be configured")
    if not re.fullmatch(r"[a-zA-Z0-9._-]{1,255}", bucket):
        raise RuntimeError("CLOUDFLARE_R2_BUCKET must be an R2 bucket name without a path")
    custom_endpoint = os.getenv("CLOUDFLARE_R2_ENDPOINT", "").strip()
    if custom_endpoint:
        parsed = urlsplit(custom_endpoint)
        host = (parsed.hostname or "").lower()
        try:
            port = parsed.port
        except ValueError:
            port = -1
        if (
            parsed.scheme != "https"
            or not (host.startswith(f"{account_id.lower()}.") and host.endswith(".r2.cloudflarestorage.com"))
            or port not in (None, 443)
            or parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment
        ):
            raise RuntimeError("CLOUDFLARE_R2_ENDPOINT must be a Cloudflare HTTPS R2 account endpoint")


def validate_mpesa_credentials_environment(*, required: bool = False) -> None:
    """Fail fast when production M-Pesa credential encryption is not configured."""
    configured = os.getenv("MPESA_CREDENTIALS_ENCRYPTION_KEY", "").strip()
    if not configured:
        if required:
            raise RuntimeError("MPESA_CREDENTIALS_ENCRYPTION_KEY must be configured")
        return
    key = _decode_mpesa_key(configured, "MPESA_CREDENTIALS_ENCRYPTION_KEY")
    version = os.getenv("MPESA_CREDENTIALS_ENCRYPTION_KEY_VERSION", "1").strip()
    if len(key) != 32 or not version.isdigit() or int(version) < 1:
        raise RuntimeError("MPESA_CREDENTIALS_ENCRYPTION_KEY must be a 32-byte key with a positive version")
    previous = os.getenv("MPESA_CREDENTIALS_ENCRYPTION_KEY_PREVIOUS", "").strip()
    previous_version = os.getenv(
        "MPESA_CREDENTIALS_ENCRYPTION_KEY_PREVIOUS_VERSION", ""
    ).strip()
    if bool(previous) != bool(previous_version):
        raise RuntimeError(
            "MPESA_CREDENTIALS_ENCRYPTION_KEY_PREVIOUS and its version must be configured together"
        )
    if previous:
        previous_key = _decode_mpesa_key(
            previous,
            "MPESA_CREDENTIALS_ENCRYPTION_KEY_PREVIOUS",
        )
        if (
            previous_key == key
            or not previous_version.isdigit()
            or int(previous_version) < 1
            or previous_version == version
        ):
            raise RuntimeError("Previous M-Pesa encryption key and version are invalid")


def _decode_mpesa_key(configured: str, name: str) -> bytes:
    if re.fullmatch(r"[0-9a-fA-F]{64}", configured):
        return bytes.fromhex(configured)
    try:
        key = base64.b64decode(
            configured + "=" * (-len(configured) % 4),
            altchars=b"-_",
            validate=True,
        )
    except (ValueError, TypeError):
        raise RuntimeError(f"{name} must be a 32-byte key") from None
    if len(key) != 32:
        raise RuntimeError(f"{name} must be a 32-byte key")
    return key


def _parse_environment_url(name: str, value: str) -> SplitResult:
    try:
        return urlsplit(value)
    except ValueError:
        raise RuntimeError(f"{name} must be a valid URL") from None


def validate_provider_encryption_environment(*, required: bool = False) -> None:
    """Validate tenant provider secret-encryption keys and rotation metadata."""
    configured = os.getenv("PROVIDER_ENCRYPTION_KEY", "").strip()
    if not configured:
        if required:
            raise RuntimeError("PROVIDER_ENCRYPTION_KEY must be configured")
        return
    if len(configured) < 32:
        raise RuntimeError("PROVIDER_ENCRYPTION_KEY must contain at least 32 characters")
    version = os.getenv("PROVIDER_ENCRYPTION_KEY_VERSION", "1").strip()
    if not version.isdigit() or int(version) < 1:
        raise RuntimeError("PROVIDER_ENCRYPTION_KEY_VERSION must be a positive integer")
    previous = os.getenv("PROVIDER_ENCRYPTION_KEY_PREVIOUS", "").strip()
    previous_version = os.getenv("PROVIDER_ENCRYPTION_KEY_PREVIOUS_VERSION", "").strip()
    if bool(previous) != bool(previous_version):
        raise RuntimeError(
            "PROVIDER_ENCRYPTION_KEY_PREVIOUS and its version must be configured together"
        )
    if previous and (
        len(previous) < 32
        or previous == configured
        or not previous_version.isdigit()
        or int(previous_version) < 1
        or int(previous_version) == int(version)
    ):
        raise RuntimeError("Previous provider encryption key and version are invalid")


def validate_payload_encryption_environment(*, required: bool = False) -> None:
    """Validate the key used to encrypt persisted webhook and event payloads."""
    configured = os.getenv("PESAGUARD_PAYLOAD_ENCRYPTION_KEY", "").strip()
    if not configured:
        if required:
            raise RuntimeError("PESAGUARD_PAYLOAD_ENCRYPTION_KEY must be configured")
        return
    if len(configured) < 32:
        raise RuntimeError(
            "PESAGUARD_PAYLOAD_ENCRYPTION_KEY must contain at least 32 characters"
        )
    previous = os.getenv("PESAGUARD_PAYLOAD_ENCRYPTION_KEY_PREVIOUS", "").strip()
    if previous:
        if len(previous) < 32:
            raise RuntimeError(
                "PESAGUARD_PAYLOAD_ENCRYPTION_KEY_PREVIOUS must contain at least 32 characters"
            )
        if previous == configured:
            raise RuntimeError(
                "PESAGUARD_PAYLOAD_ENCRYPTION_KEY_PREVIOUS must differ from the current key"
            )


def validate_email_delivery_encryption_environment(*, required: bool = False) -> None:
    """Validate the dedicated key ring for short-lived secure email capabilities."""
    current = os.getenv("PESAGUARD_EMAIL_DELIVERY_ENCRYPTION_KEY", "").strip()
    current_version = os.getenv("PESAGUARD_EMAIL_DELIVERY_KEY_VERSION", "1").strip()
    if not current:
        if required:
            raise RuntimeError(
                "PESAGUARD_EMAIL_DELIVERY_ENCRYPTION_KEY must be configured"
            )
        return
    _decode_mpesa_key(current, "PESAGUARD_EMAIL_DELIVERY_ENCRYPTION_KEY")
    if not current_version.isdigit() or int(current_version) < 1:
        raise RuntimeError("PESAGUARD_EMAIL_DELIVERY_KEY_VERSION must be positive")

    previous = os.getenv(
        "PESAGUARD_EMAIL_DELIVERY_ENCRYPTION_KEY_PREVIOUS", ""
    ).strip()
    previous_version = os.getenv(
        "PESAGUARD_EMAIL_DELIVERY_KEY_PREVIOUS_VERSION", ""
    ).strip()
    if bool(previous) != bool(previous_version):
        raise RuntimeError(
            "Previous email delivery key and version must be configured together"
        )
    if previous:
        _decode_mpesa_key(previous, "PESAGUARD_EMAIL_DELIVERY_ENCRYPTION_KEY_PREVIOUS")
        if (
            previous == current
            or not previous_version.isdigit()
            or int(previous_version) < 1
            or int(previous_version) == int(current_version)
        ):
            raise RuntimeError("Previous email delivery key and version are invalid")


def validate_ip_network_environment(
    name: str,
    *,
    required: bool = False,
    public_only: bool = False,
) -> None:
    """Validate a comma-separated IP/CIDR setting without echoing its values."""
    entries = [entry.strip() for entry in os.getenv(name, "").split(",") if entry.strip()]
    if not entries:
        if required:
            raise RuntimeError(f"{name} must contain at least one IP address or CIDR")
        return
    try:
        networks = [ipaddress.ip_network(entry, strict=False) for entry in entries]
    except ValueError:
        raise RuntimeError(f"{name} must contain only valid IP addresses or CIDR networks") from None
    if any(network.prefixlen == 0 for network in networks):
        raise RuntimeError(f"{name} must not contain a default route")
    if public_only and any(not network.is_global for network in networks):
        raise RuntimeError(f"{name} must contain only public IP addresses or CIDR networks")


def validate_trusted_proxy_environment(*, required: bool = False) -> None:
    """Validate proxy settings independently from Daraja's callback allowlist."""
    try:
        proxy_config = load_trusted_proxy_config()
    except ProxyConfigurationError as exc:
        raise RuntimeError(str(exc)) from None
    if required and proxy_config.hop_count == 0:
        raise RuntimeError(
            "PESAGUARD_TRUSTED_PROXY_COUNT must be positive in deployed environments"
        )


def validate_daraja_callback_environment(
    *,
    required: bool = False,
    production: bool = False,
) -> None:
    """Validate Daraja callback source IPs independently from proxy settings."""
    validate_ip_network_environment(
        "DARAJA_ALLOWED_IPS",
        required=required,
        public_only=production,
    )


def validate_production_email_environment() -> None:
    """Fail fast unless production uses Resend first and authenticated Gmail SMTP failover."""
    if os.getenv("PESAGUARD_EMAIL_PROVIDER", "").strip().lower() != "resend":
        raise RuntimeError("PESAGUARD_EMAIL_PROVIDER must select Resend in production")
    if os.getenv("PESAGUARD_EMAIL_DIAGNOSTIC_PROVIDER", "").strip():
        raise RuntimeError("PESAGUARD_EMAIL_DIAGNOSTIC_PROVIDER must be unset in production")

    resend_api_key = required_env("RESEND_API_KEY")
    if not resend_api_key.strip():
        raise RuntimeError("RESEND_API_KEY must be configured")
    sender_names = (
        "RESEND_FROM_EMAIL",
        "RESEND_FROM_OTP",
        "RESEND_FROM_WELCOME",
        "RESEND_FROM_SECURITY",
        "RESEND_FROM_ONBOARDING",
        "RESEND_FROM_ALERTS",
        "RESEND_FROM_BILLING",
        "RESEND_FROM_SUPPORT",
    )
    for name in sender_names:
        _display_name, address = parseaddr(required_env(name).strip())
        if not address or address.rsplit("@", 1)[-1].lower() != "pesaguard.co.ke":
            raise RuntimeError(f"{name} must use a PesaGuard sender address")
    if required_env("RESEND_REPLY_TO").strip().lower() != "support@pesaguard.co.ke":
        raise RuntimeError("RESEND_REPLY_TO must be support@pesaguard.co.ke")
    if required_env("SMTP_REPLY_TO").strip().lower() != "support@pesaguard.co.ke":
        raise RuntimeError("SMTP_REPLY_TO must be support@pesaguard.co.ke")

    smtp_host = required_env("SMTP_HOST").strip().lower()
    smtp_port = required_env("SMTP_PORT").strip()
    required_env("SMTP_USERNAME")
    required_env("SMTP_PASSWORD")
    _display_name, smtp_sender = parseaddr(required_env("SMTP_FROM_EMAIL").strip())
    if (
        smtp_host != "smtp.gmail.com"
        or smtp_port != "587"
        or not smtp_sender
        or smtp_sender.lower() != "support@pesaguard.co.ke"
    ):
        raise RuntimeError("Production SMTP backup must use smtp.gmail.com:587 and the support sender")
    if (
        os.getenv("SMTP_USE_SSL", "false").strip().lower() not in {"0", "false", "no", "off"}
        or os.getenv("SMTP_USE_TLS", os.getenv("SMTP_STARTTLS", "true")).strip().lower()
        not in {"1", "true", "yes", "on"}
    ):
        raise RuntimeError("Production SMTP backup must use STARTTLS without implicit SSL")


def validate_production_url_environment() -> None:
    """Require the public production origins and live Daraja endpoint."""
    if required_env("PESAGUARD_API_AUTH_REQUIRED").strip() != "1":
        raise RuntimeError("PESAGUARD_API_AUTH_REQUIRED must be enabled in production")

    required_origins = {
        "PESAGUARD_API_URL": "api.pesaguard.co.ke",
        "PESAGUARD_PUBLIC_API_BASE_URL": "api.pesaguard.co.ke",
        "PESAGUARD_APP_URL": "app.pesaguard.co.ke",
        "PESAGUARD_WEBAUTHN_ORIGIN": "app.pesaguard.co.ke",
    }
    for name, expected_host in required_origins.items():
        value = required_env(name).strip().rstrip("/")
        parsed = _parse_environment_url(name, value)
        if (
            parsed.scheme != "https"
            or parsed.hostname != expected_host
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
            or parsed.path
        ):
            raise RuntimeError(f"{name} must be the HTTPS origin for {expected_host}")

    cors_origins = [
        origin.strip()
        for origin in os.getenv("PESAGUARD_CORS_ALLOWED_ORIGINS", "").split(",")
        if origin.strip()
    ]
    for origin in cors_origins:
        parsed = _parse_environment_url("PESAGUARD_CORS_ALLOWED_ORIGINS", origin)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.path
            or parsed.query
            or parsed.fragment
        ):
            raise RuntimeError(
                "PESAGUARD_CORS_ALLOWED_ORIGINS must contain only HTTPS origins"
            )
    if "https://app.pesaguard.co.ke" not in cors_origins:
        raise RuntimeError(
            "PESAGUARD_CORS_ALLOWED_ORIGINS must include https://app.pesaguard.co.ke"
        )

    if required_env("PESAGUARD_COOKIE_DOMAIN").strip() != ".pesaguard.co.ke":
        raise RuntimeError("PESAGUARD_COOKIE_DOMAIN must be .pesaguard.co.ke in production")

    database_url = _parse_environment_url("DATABASE_URL", required_env("DATABASE_URL").strip())
    if not database_url.scheme.startswith("postgresql") or not database_url.hostname:
        raise RuntimeError("DATABASE_URL must be a PostgreSQL connection URL in production")
    sslmode = parse_qs(database_url.query).get("sslmode", [""])[0].strip().lower()
    if sslmode not in {"require", "verify-ca", "verify-full"}:
        raise RuntimeError("DATABASE_URL must include sslmode=require, verify-ca, or verify-full")

    redis_url = _parse_environment_url("REDIS_URL", required_env("REDIS_URL").strip())
    if redis_url.scheme not in {"redis", "rediss"} or not redis_url.hostname:
        raise RuntimeError("REDIS_URL must be a Redis connection URL in production")

    required_env("KAFKA_BOOTSTRAP_SERVERS")
    if len(required_env("OTP_HMAC_SECRET").encode("utf-8")) < 32:
        raise RuntimeError("OTP_HMAC_SECRET must contain at least 32 bytes")
    validate_email_delivery_encryption_environment(required=True)

    daraja_base_url = required_env("DARAJA_BASE_URL").strip().rstrip("/")
    daraja = _parse_environment_url("DARAJA_BASE_URL", daraja_base_url)
    if (
        daraja.scheme != "https"
        or daraja.hostname != "api.safaricom.co.ke"
        or daraja.username
        or daraja.password
        or daraja.path
        or daraja.query
        or daraja.fragment
    ):
        raise RuntimeError(
            "DARAJA_BASE_URL must use the live HTTPS Daraja endpoint in production"
        )

    daraja_oauth_url = os.getenv("DARAJA_OAUTH_URL", "").strip()
    if daraja_oauth_url:
        oauth = _parse_environment_url("DARAJA_OAUTH_URL", daraja_oauth_url)
        if (
            oauth.scheme != "https"
            or oauth.hostname != daraja.hostname
            or oauth.username
            or oauth.password
            or oauth.path != "/oauth/v1/generate"
            or oauth.query != "grant_type=client_credentials"
            or oauth.fragment
        ):
            raise RuntimeError(
                "DARAJA_OAUTH_URL must use the live Daraja OAuth endpoint"
            )


load_backend_env()
