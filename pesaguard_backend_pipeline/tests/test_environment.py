"""Isolated checks for deployment configuration; no external services required."""
import base64
import os
import re
from pathlib import Path

import environment
import pytest


@pytest.fixture
def env_file(monkeypatch, tmp_path):
    monkeypatch.delenv("PYTHON_DOTENV_DISABLED", raising=False)
    monkeypatch.delenv("PESAGUARD_ENV_FILE", raising=False)
    monkeypatch.delenv("ENV_LOADER_TEST", raising=False)
    path = tmp_path / ".env"
    path.write_text('ENV_LOADER_TEST="literal ${UNCHANGED} # value"\n', encoding="utf-8")
    return path


def test_loads_literal_values(env_file):
    assert environment.load_backend_env(env_file)
    assert os.environ["ENV_LOADER_TEST"] == "literal ${UNCHANGED} # value"


def test_default_environment_file_is_repository_root():
    assert environment.DEFAULT_ENV_FILE == Path(environment.__file__).resolve().parents[1] / ".env"


@pytest.mark.parametrize("value", ["runtime-value", ""])
def test_process_values_win(monkeypatch, env_file, value):
    monkeypatch.setenv("ENV_LOADER_TEST", value)
    environment.load_backend_env(env_file)
    assert os.environ["ENV_LOADER_TEST"] == value


def test_default_path_is_independent_of_cwd(monkeypatch, env_file, tmp_path):
    monkeypatch.setattr(environment, "DEFAULT_ENV_FILE", env_file)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / ".env").write_text("ENV_LOADER_TEST=wrong\n", encoding="utf-8")
    monkeypatch.chdir(elsewhere)
    environment.load_backend_env()
    assert os.environ["ENV_LOADER_TEST"].startswith("literal")


def test_explicit_file_override(monkeypatch, env_file):
    monkeypatch.setenv("PESAGUARD_ENV_FILE", str(env_file))
    assert environment.load_backend_env()


def test_empty_explicit_file_uses_default_path(monkeypatch, env_file):
    monkeypatch.setattr(environment, "DEFAULT_ENV_FILE", env_file)
    for name in environment._ENVIRONMENT_VARIABLES:
        monkeypatch.setenv(name, "development" if name == "PESAGUARD_ENVIRONMENT" else "")
    monkeypatch.setenv("PESAGUARD_ENV_FILE", "")

    assert environment.load_backend_env()


def test_disabled_loading(monkeypatch, env_file):
    monkeypatch.setenv("PYTHON_DOTENV_DISABLED", "1")
    assert environment.load_backend_env(env_file) is False
    assert "ENV_LOADER_TEST" not in os.environ


def test_missing_default_is_optional(monkeypatch, env_file):
    monkeypatch.setattr(environment, "DEFAULT_ENV_FILE", env_file.parent / "missing")
    assert environment.load_backend_env() is False


@pytest.mark.parametrize("app_environment", ["production", "staging"])
def test_deployed_environments_do_not_load_implicit_dotenv(monkeypatch, env_file, app_environment):
    monkeypatch.setattr(environment, "DEFAULT_ENV_FILE", env_file)
    for name in environment._ENVIRONMENT_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", app_environment)
    monkeypatch.setenv("PESAGUARD_ENV_FILE", "")

    assert environment.load_backend_env() is False
    assert "ENV_LOADER_TEST" not in os.environ


def test_missing_explicit_file_fails(env_file):
    with pytest.raises(RuntimeError, match="environment file is not available"):
        environment.load_backend_env(env_file.parent / "missing")


@pytest.mark.parametrize("value", [None, "", "   "])
def test_required_value_fails_safely(monkeypatch, value):
    monkeypatch.delenv("ENV_LOADER_TEST", raising=False)
    if value is not None:
        monkeypatch.setenv("ENV_LOADER_TEST", value)
    with pytest.raises(RuntimeError, match="^ENV_LOADER_TEST must be configured$"):
        environment.required_env("ENV_LOADER_TEST")


def test_required_value_unchanged(monkeypatch):
    monkeypatch.setenv("ENV_LOADER_TEST", "literal-value")
    assert environment.required_env("ENV_LOADER_TEST") == "literal-value"


def test_google_oidc_configuration_is_required_in_production(monkeypatch):
    for name in ("GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET", "GOOGLE_REDIRECT_URI"):
        monkeypatch.delenv(name, raising=False)

    with pytest.raises(RuntimeError, match="GOOGLE_CLIENT_ID must be configured"):
        environment.validate_google_oidc_environment(required=True)


def test_google_oidc_redirect_uri_must_be_https_callback(monkeypatch):
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "client-id")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "client-secret")
    monkeypatch.setenv("GOOGLE_REDIRECT_URI", "https://attacker.example/callback")

    with pytest.raises(RuntimeError, match="GOOGLE_REDIRECT_URI must be an HTTPS Google callback URL"):
        environment.validate_google_oidc_environment()


def test_mpesa_encryption_key_is_required_for_production(monkeypatch):
    monkeypatch.delenv("MPESA_CREDENTIALS_ENCRYPTION_KEY", raising=False)

    with pytest.raises(RuntimeError, match="MPESA_CREDENTIALS_ENCRYPTION_KEY must be configured"):
        environment.validate_mpesa_credentials_environment(required=True)


def test_mpesa_encryption_key_must_be_32_bytes(monkeypatch):
    monkeypatch.setenv("MPESA_CREDENTIALS_ENCRYPTION_KEY", "too-short")
    monkeypatch.setenv("MPESA_CREDENTIALS_ENCRYPTION_KEY_VERSION", "1")

    with pytest.raises(RuntimeError, match="32-byte key"):
        environment.validate_mpesa_credentials_environment(required=True)


def test_mpesa_encryption_key_accepts_64_hex_characters(monkeypatch):
    monkeypatch.setenv("MPESA_CREDENTIALS_ENCRYPTION_KEY", "22" * 32)
    monkeypatch.setenv("MPESA_CREDENTIALS_ENCRYPTION_KEY_VERSION", "1")

    environment.validate_mpesa_credentials_environment(required=True)


def test_mpesa_previous_key_rotation_requires_distinct_key_and_version(monkeypatch):
    monkeypatch.setenv("MPESA_CREDENTIALS_ENCRYPTION_KEY", "22" * 32)
    monkeypatch.setenv("MPESA_CREDENTIALS_ENCRYPTION_KEY_VERSION", "2")
    monkeypatch.setenv("MPESA_CREDENTIALS_ENCRYPTION_KEY_PREVIOUS", "11" * 32)
    monkeypatch.setenv("MPESA_CREDENTIALS_ENCRYPTION_KEY_PREVIOUS_VERSION", "1")

    environment.validate_mpesa_credentials_environment(required=True)

    monkeypatch.setenv("MPESA_CREDENTIALS_ENCRYPTION_KEY_PREVIOUS_VERSION", "2")
    with pytest.raises(RuntimeError, match="Previous M-Pesa encryption key"):
        environment.validate_mpesa_credentials_environment(required=True)


def test_mpesa_previous_key_must_not_be_configured_without_its_version(monkeypatch):
    monkeypatch.setenv("MPESA_CREDENTIALS_ENCRYPTION_KEY", "22" * 32)
    monkeypatch.setenv("MPESA_CREDENTIALS_ENCRYPTION_KEY_VERSION", "2")
    monkeypatch.setenv(
        "MPESA_CREDENTIALS_ENCRYPTION_KEY_PREVIOUS",
        "previous-key-secret-sentinel",
    )
    monkeypatch.delenv("MPESA_CREDENTIALS_ENCRYPTION_KEY_PREVIOUS_VERSION", raising=False)

    with pytest.raises(RuntimeError) as error:
        environment.validate_mpesa_credentials_environment(required=True)

    assert "previous-key-secret-sentinel" not in str(error.value)


def test_provider_encryption_requires_a_strong_key_and_version(monkeypatch):
    monkeypatch.delenv("PROVIDER_ENCRYPTION_KEY", raising=False)
    with pytest.raises(RuntimeError, match="PROVIDER_ENCRYPTION_KEY must be configured"):
        environment.validate_provider_encryption_environment(required=True)

    monkeypatch.setenv("PROVIDER_ENCRYPTION_KEY", "short")
    with pytest.raises(RuntimeError, match="at least 32 characters"):
        environment.validate_provider_encryption_environment(required=True)

    monkeypatch.setenv("PROVIDER_ENCRYPTION_KEY", "p" * 40)
    monkeypatch.setenv("PROVIDER_ENCRYPTION_KEY_VERSION", "1")
    environment.validate_provider_encryption_environment(required=True)


def test_provider_encryption_rotation_metadata_is_versioned_and_redacted(monkeypatch):
    secret = "previous-provider-secret-sentinel"
    monkeypatch.setenv("PROVIDER_ENCRYPTION_KEY", "p" * 40)
    monkeypatch.setenv("PROVIDER_ENCRYPTION_KEY_VERSION", "2")
    monkeypatch.setenv("PROVIDER_ENCRYPTION_KEY_PREVIOUS", "q" * 40)
    monkeypatch.setenv("PROVIDER_ENCRYPTION_KEY_PREVIOUS_VERSION", "1")

    environment.validate_provider_encryption_environment(required=True)

    monkeypatch.setenv("PROVIDER_ENCRYPTION_KEY_PREVIOUS", secret)
    monkeypatch.delenv("PROVIDER_ENCRYPTION_KEY_PREVIOUS_VERSION", raising=False)
    with pytest.raises(RuntimeError) as error:
        environment.validate_provider_encryption_environment(required=True)
    assert secret not in str(error.value)


def test_payload_encryption_requires_a_strong_key_without_echoing_secrets(monkeypatch):
    monkeypatch.delenv("PESAGUARD_PAYLOAD_ENCRYPTION_KEY", raising=False)
    with pytest.raises(
        RuntimeError,
        match="PESAGUARD_PAYLOAD_ENCRYPTION_KEY must be configured",
    ):
        environment.validate_payload_encryption_environment(required=True)

    monkeypatch.setenv("PESAGUARD_PAYLOAD_ENCRYPTION_KEY", "short")
    with pytest.raises(RuntimeError, match="at least 32 characters"):
        environment.validate_payload_encryption_environment(required=True)

    monkeypatch.setenv("PESAGUARD_PAYLOAD_ENCRYPTION_KEY", "p" * 40)
    environment.validate_payload_encryption_environment(required=True)

    secret = "payload-secret-sentinel"
    monkeypatch.setenv("PESAGUARD_PAYLOAD_ENCRYPTION_KEY_PREVIOUS", secret)
    with pytest.raises(RuntimeError) as error:
        environment.validate_payload_encryption_environment(required=True)
    assert secret not in str(error.value)

    monkeypatch.setenv("PESAGUARD_PAYLOAD_ENCRYPTION_KEY_PREVIOUS", "p" * 40)
    with pytest.raises(RuntimeError, match="must differ from the current key"):
        environment.validate_payload_encryption_environment(required=True)


def test_daraja_allowlist_fails_closed_when_empty_or_malformed(monkeypatch):
    for configured in ("", "196.201.212.0/24,not-an-ip"):
        monkeypatch.setenv("DARAJA_ALLOWED_IPS", configured)
        with pytest.raises(RuntimeError, match="DARAJA_ALLOWED_IPS"):
            environment.validate_daraja_callback_environment(required=True)


def test_daraja_validation_is_independent_of_proxy_configuration(monkeypatch):
    monkeypatch.setenv("DARAJA_ALLOWED_IPS", "196.201.212.0/24,2001:db8::1")
    monkeypatch.setenv("PESAGUARD_TRUSTED_PROXY_COUNT", "invalid-proxy-count")

    environment.validate_daraja_callback_environment(required=True)
    with pytest.raises(RuntimeError, match="PESAGUARD_TRUSTED_PROXY_COUNT"):
        environment.validate_trusted_proxy_environment()


def test_proxy_validation_requires_observed_peer_and_forwarded_hops(monkeypatch):
    monkeypatch.setenv("PESAGUARD_TRUSTED_PROXY_COUNT", "2")
    monkeypatch.setenv("PESAGUARD_TRUSTED_PROXY_CIDRS", "10.0.0.0/8")
    monkeypatch.setenv("PESAGUARD_TRUSTED_FORWARDED_PROXY_CIDRS", "198.51.100.0/24")

    environment.validate_trusted_proxy_environment(required=True)

    monkeypatch.setenv("PESAGUARD_TRUSTED_FORWARDED_PROXY_CIDRS", "")
    with pytest.raises(RuntimeError, match="PESAGUARD_TRUSTED_FORWARDED_PROXY_CIDRS"):
        environment.validate_trusted_proxy_environment(required=True)


def test_local_proxy_validation_allows_direct_requests(monkeypatch):
    monkeypatch.setenv("PESAGUARD_TRUSTED_PROXY_COUNT", "0")
    monkeypatch.setenv("PESAGUARD_TRUSTED_PROXY_CIDRS", "")
    monkeypatch.setenv("PESAGUARD_TRUSTED_FORWARDED_PROXY_CIDRS", "")

    environment.validate_trusted_proxy_environment(required=False)
    with pytest.raises(RuntimeError, match="must be positive"):
        environment.validate_trusted_proxy_environment(required=True)


def test_webhook_staging_startup_requires_trusted_proxy(monkeypatch):
    import app as webhook_app

    for name in ("PESAGUARD_ENVIRONMENT", "PESAGUARD_ENV", "ENVIRONMENT", "FLASK_ENV"):
        monkeypatch.setenv(name, "staging")
    monkeypatch.setattr(
        webhook_app,
        "validate_daraja_callback_environment",
        lambda **_kwargs: None,
    )
    monkeypatch.setattr(
        webhook_app,
        "validate_mpesa_credentials_environment",
        lambda **_kwargs: None,
    )
    monkeypatch.setattr(
        webhook_app,
        "validate_payload_encryption_environment",
        lambda **_kwargs: None,
    )
    monkeypatch.setenv("PESAGUARD_TRUSTED_PROXY_COUNT", "0")
    monkeypatch.setenv("PESAGUARD_TRUSTED_PROXY_CIDRS", "")
    monkeypatch.setenv("PESAGUARD_TRUSTED_FORWARDED_PROXY_CIDRS", "")

    with pytest.raises(RuntimeError, match="must be positive"):
        webhook_app.validate_webhook_startup_environment()

    monkeypatch.setenv("PESAGUARD_TRUSTED_PROXY_COUNT", "1")
    monkeypatch.setenv("PESAGUARD_TRUSTED_PROXY_CIDRS", "10.0.0.8/32")
    webhook_app.validate_webhook_startup_environment()


@pytest.mark.parametrize(
    ("count", "peer_cidrs", "forwarded_cidrs", "message"),
    [
        ("0", "", "", "must be positive in deployed environments"),
        ("1", "", "", "PESAGUARD_TRUSTED_PROXY_CIDRS"),
        ("1", "10.0.0.0/8", "198.51.100.0/24", "requires more than one proxy hop"),
        ("33", "10.0.0.0/8", "", "between 0 and 32"),
        ("one", "10.0.0.0/8", "", "non-negative integer"),
        ("1", "10.0.0.1/24", "", "valid IP addresses or CIDRs"),
        ("1", "0.0.0.0/0", "", "wildcard networks"),
        ("2", "10.0.0.0/8", "::/0", "wildcard networks"),
    ],
)
def test_proxy_configuration_rejects_invalid_counts_and_networks(
    monkeypatch,
    count,
    peer_cidrs,
    forwarded_cidrs,
    message,
):
    monkeypatch.setenv("PESAGUARD_TRUSTED_PROXY_COUNT", count)
    monkeypatch.setenv("PESAGUARD_TRUSTED_PROXY_CIDRS", peer_cidrs)
    monkeypatch.setenv("PESAGUARD_TRUSTED_FORWARDED_PROXY_CIDRS", forwarded_cidrs)

    with pytest.raises(RuntimeError, match=message):
        environment.validate_trusted_proxy_environment(required=True)


def test_production_daraja_allowlist_rejects_private_or_local_ranges(monkeypatch):
    monkeypatch.setenv("DARAJA_ALLOWED_IPS", "127.0.0.1")

    with pytest.raises(RuntimeError, match="public IP"):
        environment.validate_daraja_callback_environment(
            required=True,
            production=True,
        )


def test_daraja_allowlist_rejects_default_routes_in_every_environment(monkeypatch):
    monkeypatch.setenv("DARAJA_ALLOWED_IPS", "0.0.0.0/0")

    with pytest.raises(RuntimeError, match="default route"):
        environment.validate_daraja_callback_environment(required=False)


def test_proxy_configuration_rejects_malformed_values_without_echoing_them(monkeypatch):
    sentinel = "proxy-secret-sentinel"
    monkeypatch.setenv("PESAGUARD_TRUSTED_PROXY_COUNT", "2")
    monkeypatch.setenv("PESAGUARD_TRUSTED_PROXY_CIDRS", sentinel)
    monkeypatch.setenv("PESAGUARD_TRUSTED_FORWARDED_PROXY_CIDRS", "198.51.100.0/24")

    with pytest.raises(RuntimeError) as error:
        environment.validate_trusted_proxy_environment(required=True)

    assert sentinel not in str(error.value)




def _set_valid_production_email_environment(monkeypatch):
    monkeypatch.setenv("PESAGUARD_EMAIL_PROVIDER", "resend")
    monkeypatch.delenv("PESAGUARD_EMAIL_DIAGNOSTIC_PROVIDER", raising=False)
    monkeypatch.setenv("RESEND_API_KEY", "resend-secret-sentinel")
    monkeypatch.setenv("RESEND_REPLY_TO", "support@pesaguard.co.ke")
    monkeypatch.setenv("SMTP_HOST", "smtp.gmail.com")
    monkeypatch.setenv("SMTP_PORT", "587")
    monkeypatch.setenv("SMTP_USERNAME", "sender@example.test")
    monkeypatch.setenv("SMTP_PASSWORD", "smtp-secret-sentinel")
    monkeypatch.setenv("SMTP_FROM_EMAIL", "support@pesaguard.co.ke")
    monkeypatch.setenv("SMTP_REPLY_TO", "support@pesaguard.co.ke")
    monkeypatch.setenv("SMTP_USE_SSL", "false")
    monkeypatch.setenv("SMTP_USE_TLS", "true")
    for name in (
        "RESEND_FROM_EMAIL",
        "RESEND_FROM_OTP",
        "RESEND_FROM_WELCOME",
        "RESEND_FROM_SECURITY",
        "RESEND_FROM_ONBOARDING",
        "RESEND_FROM_ALERTS",
        "RESEND_FROM_BILLING",
        "RESEND_FROM_SUPPORT",
    ):
        monkeypatch.setenv(name, f"PesaGuard <{name.lower()}@pesaguard.co.ke>")


def test_production_email_requires_resend_primary_and_authenticated_smtp_backup(monkeypatch):
    _set_valid_production_email_environment(monkeypatch)

    environment.validate_production_email_environment()

    monkeypatch.setenv("PESAGUARD_EMAIL_PROVIDER", "smtp")
    with pytest.raises(RuntimeError, match="must select Resend"):
        environment.validate_production_email_environment()


def test_production_email_rejects_insecure_smtp_without_echoing_secrets(monkeypatch):
    _set_valid_production_email_environment(monkeypatch)
    secret = "smtp-secret-sentinel"
    monkeypatch.setenv("SMTP_PASSWORD", secret)
    monkeypatch.setenv("SMTP_USE_TLS", "false")

    with pytest.raises(RuntimeError, match="STARTTLS") as error:
        environment.validate_production_email_environment()

    assert secret not in str(error.value)


def test_cloudflare_r2_configuration_is_required_when_selected(monkeypatch):
    monkeypatch.setenv("PESAGUARD_DOCUMENT_STORAGE", "r2")
    for name in (
        "CLOUDFLARE_R2_ACCOUNT_ID",
        "CLOUDFLARE_R2_ACCESS_KEY_ID",
        "CLOUDFLARE_R2_SECRET_ACCESS_KEY",
        "CLOUDFLARE_R2_BUCKET",
    ):
        monkeypatch.delenv(name, raising=False)

    with pytest.raises(RuntimeError, match="CLOUDFLARE_R2_ACCOUNT_ID must be configured"):
        environment.validate_cloudflare_r2_environment(required=True)


def test_cloudflare_r2_configuration_accepts_valid_values(monkeypatch):
    monkeypatch.setenv("PESAGUARD_DOCUMENT_STORAGE", "r2")
    monkeypatch.setenv("CLOUDFLARE_R2_ACCOUNT_ID", "a" * 32)
    monkeypatch.setenv("CLOUDFLARE_R2_ACCESS_KEY_ID", "test-access-key")
    monkeypatch.setenv("CLOUDFLARE_R2_SECRET_ACCESS_KEY", "test-secret-key")
    monkeypatch.setenv("CLOUDFLARE_R2_BUCKET", "pesaguard-documents")

    environment.validate_cloudflare_r2_environment(required=True)

    monkeypatch.setenv("CLOUDFLARE_R2_BUCKET", "pesaguard-documents/")
    with pytest.raises(RuntimeError, match="bucket name without a path"):
        environment.validate_cloudflare_r2_environment(required=True)

    monkeypatch.setenv("CLOUDFLARE_R2_BUCKET", "pesaguard-documents")
    monkeypatch.setenv("CLOUDFLARE_R2_ENDPOINT", "https://attacker.example")
    with pytest.raises(RuntimeError, match="Cloudflare HTTPS R2 account endpoint"):
        environment.validate_cloudflare_r2_environment(required=True)


def _set_valid_production_url_environment(monkeypatch):
    values = {
        "PESAGUARD_API_AUTH_REQUIRED": "1",
        "PESAGUARD_API_URL": "https://api.pesaguard.co.ke",
        "PESAGUARD_PUBLIC_API_BASE_URL": "https://api.pesaguard.co.ke",
        "PESAGUARD_APP_URL": "https://app.pesaguard.co.ke",
        "PESAGUARD_WEBAUTHN_ORIGIN": "https://app.pesaguard.co.ke",
        "PESAGUARD_CORS_ALLOWED_ORIGINS": (
            "https://www.pesaguard.co.ke,https://app.pesaguard.co.ke,"
            "https://developers.pesaguard.co.ke,https://status.pesaguard.co.ke"
        ),
        "PESAGUARD_COOKIE_DOMAIN": ".pesaguard.co.ke",
        "DATABASE_URL": "postgresql+psycopg://api:password@postgres:5432/pesaguard?sslmode=verify-full",
        "REDIS_URL": "rediss://redis:6379/0",
        "KAFKA_BOOTSTRAP_SERVERS": "redpanda:9092",
        "OTP_HMAC_SECRET": "otp-hmac-secret-for-isolated-test-only",
        "PESAGUARD_EMAIL_DELIVERY_ENCRYPTION_KEY": base64.b64encode(b"e" * 32).decode(),
        "PESAGUARD_EMAIL_DELIVERY_KEY_VERSION": "1",
        "DARAJA_BASE_URL": "https://api.safaricom.co.ke",
        "DARAJA_OAUTH_URL": (
            "https://api.safaricom.co.ke/oauth/v1/generate"
            "?grant_type=client_credentials"
        ),
    }
    for name, value in values.items():
        monkeypatch.setenv(name, value)


def test_production_url_environment_requires_explicit_secure_origins(monkeypatch):
    _set_valid_production_url_environment(monkeypatch)
    environment.validate_production_url_environment()

    required = (
        "PESAGUARD_API_AUTH_REQUIRED",
        "PESAGUARD_API_URL",
        "PESAGUARD_PUBLIC_API_BASE_URL",
        "PESAGUARD_APP_URL",
        "PESAGUARD_WEBAUTHN_ORIGIN",
        "PESAGUARD_CORS_ALLOWED_ORIGINS",
        "PESAGUARD_COOKIE_DOMAIN",
        "DATABASE_URL",
        "REDIS_URL",
        "KAFKA_BOOTSTRAP_SERVERS",
        "OTP_HMAC_SECRET",
        "PESAGUARD_EMAIL_DELIVERY_ENCRYPTION_KEY",
        "DARAJA_BASE_URL",
    )
    for name in required:
        monkeypatch.delenv(name)
        with pytest.raises(RuntimeError, match=name):
            environment.validate_production_url_environment()
        _set_valid_production_url_environment(monkeypatch)


@pytest.mark.parametrize(
    ("database_url", "message"),
    [
        ("postgresql+psycopg://api:password@postgres:5432/pesaguard", "sslmode=require"),
        ("postgresql+psycopg://api:password@postgres:5432/pesaguard?sslmode=disable", "sslmode=require"),
    ],
)
def test_production_database_connections_require_tls(monkeypatch, database_url, message):
    _set_valid_production_url_environment(monkeypatch)
    monkeypatch.setenv("DATABASE_URL", database_url)

    with pytest.raises(RuntimeError, match=message):
        environment.validate_production_url_environment()


def test_production_database_connections_accept_explicit_tls(monkeypatch):
    _set_valid_production_url_environment(monkeypatch)
    monkeypatch.setenv(
        "DATABASE_URL",
        "postgresql+psycopg://api:password@postgres:5432/pesaguard?sslmode=verify-full",
    )

    environment.validate_production_url_environment()


@pytest.mark.parametrize(
    ("name", "value", "message"),
    [
        ("PESAGUARD_API_URL", "http://api.pesaguard.co.ke", "HTTPS origin"),
        ("PESAGUARD_CORS_ALLOWED_ORIGINS", "http://app.pesaguard.co.ke", "HTTPS origins"),
        ("DARAJA_BASE_URL", "https://sandbox.safaricom.co.ke", "live HTTPS Daraja"),
        (
            "DARAJA_OAUTH_URL",
            "https://sandbox.safaricom.co.ke/oauth/v1/generate?grant_type=client_credentials",
            "live Daraja OAuth",
        ),
    ],
)
def test_production_url_environment_rejects_nonproduction_urls(
    monkeypatch, name, value, message
):
    _set_valid_production_url_environment(monkeypatch)
    monkeypatch.setenv(name, value)

    with pytest.raises(RuntimeError, match=message):
        environment.validate_production_url_environment()


def test_production_url_environment_never_echoes_url_credentials(monkeypatch):
    _set_valid_production_url_environment(monkeypatch)
    secret = "url-password-secret-sentinel"
    monkeypatch.setenv(
        "PESAGUARD_APP_URL",
        f"https://operator:{secret}@app.pesaguard.co.ke",
    )

    with pytest.raises(RuntimeError) as error:
        environment.validate_production_url_environment()

    assert secret not in str(error.value)


def test_api_production_template_has_required_keys_and_no_sms_settings():
    root = Path(__file__).resolve().parents[2]
    template = root / ".env.production.example"
    text = template.read_text(encoding="utf-8")
    values = {
        match.group(1): match.group(2).strip().strip('"\'')
        for line in text.splitlines()
        if (match := re.match(r"\s*([A-Z][A-Z0-9_]*)=(.*)", line))
    }
    keys = {
        name
        for name in values
    }
    required = {
        "PESAGUARD_ENVIRONMENT",
        "PESAGUARD_API_AUTH_REQUIRED",
        "PESAGUARD_API_URL",
        "PESAGUARD_PUBLIC_API_BASE_URL",
        "PESAGUARD_APP_URL",
        "PESAGUARD_WEBAUTHN_ORIGIN",
        "PESAGUARD_CORS_ALLOWED_ORIGINS",
        "PESAGUARD_COOKIE_DOMAIN",
        "DATABASE_URL_DOCKER",
        "REDIS_URL_DOCKER",
        "KAFKA_BOOTSTRAP_SERVERS_DOCKER",
        "JWT_SECRET_KEY",
        "OTP_HMAC_SECRET",
        "PESAGUARD_EMAIL_DELIVERY_ENCRYPTION_KEY",
        "GOOGLE_CLIENT_ID",
        "GOOGLE_CLIENT_SECRET",
        "GOOGLE_REDIRECT_URI",
        "MPESA_CREDENTIALS_ENCRYPTION_KEY",
        "PESAGUARD_PAYLOAD_ENCRYPTION_KEY",
        "PROVIDER_ENCRYPTION_KEY",
        "DARAJA_BASE_URL",
        "DARAJA_ALLOWED_IPS",
        "PESAGUARD_TRUSTED_PROXY_COUNT",
        "PESAGUARD_TRUSTED_PROXY_CIDRS",
        "PESAGUARD_TRUSTED_FORWARDED_PROXY_CIDRS",
        "PESAGUARD_EMAIL_PROVIDER",
        "RESEND_API_KEY",
        "SMTP_HOST",
        "SMTP_USERNAME",
        "SMTP_PASSWORD",
    }
    assert required <= keys
    assert not any("SMS" in key or "TEXTBEE" in key for key in keys)
    assert values["DARAJA_BASE_URL"] == "https://api.safaricom.co.ke"
    assert values["DARAJA_OAUTH_URL"].startswith(
        "https://api.safaricom.co.ke/oauth/v1/generate?"
    )
    assert not any(name.startswith("DARAJA_SANDBOX_") for name in keys)
    for name in (
        "JWT_SECRET_KEY",
        "OTP_HMAC_SECRET",
        "GOOGLE_CLIENT_SECRET",
        "RESEND_API_KEY",
        "SMTP_PASSWORD",
        "MPESA_CREDENTIALS_ENCRYPTION_KEY",
        "PESAGUARD_PAYLOAD_ENCRYPTION_KEY",
        "PROVIDER_ENCRYPTION_KEY",
    ):
        assert not values[name]


def test_daraja_config_ignores_misspelled_legacy_environment_names(monkeypatch, caplog):
    from shared.daraja.config import DarajaConfig

    for name in (
        "DARAJA_CONSUMER_KEY",
        "DARAJA_CONSUMER_SECRET",
        "DARAJA_BASE_URL",
        "ISOLATED_TEST_DARAJA_CONSUMER_KEY",
        "ISOLATED_TEST_DARAJA_CONSUMER_SECRET",
        "ISOLATED_TEST_DARAJA_BASE_URL",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("DARJA_CONSUMER_KEY", "legacy-key-secret-sentinel")
    monkeypatch.setenv("DARJA_CONSUMER_SECRET", "legacy-secret-sentinel")

    config = DarajaConfig(tenant_id="isolated-test")

    assert not config.is_configured
    assert "legacy-key-secret-sentinel" not in caplog.text
    assert "legacy-secret-sentinel" not in caplog.text


def test_no_embedded_database_credentials():
    backend = Path(__file__).resolve().parents[1]
    forbidden = "postgresql://" + "pesaguard:pesaguard@"
    for path in backend.rglob("*.py"):
        if "tests" not in path.parts:
            assert forbidden not in path.read_text(encoding="utf-8"), str(path)
