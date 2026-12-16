"""Compatibility imports for centralized PesaGuard configuration."""

import os
import sys
from pathlib import Path

_SRC_ROOT = Path(__file__).resolve().parents[1] / "src"
if str(_SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(_SRC_ROOT))

from pesaguard.core.config import environment as _environment

DEFAULT_ENV_FILE = Path(__file__).resolve().parents[1] / ".env"
_ENVIRONMENT_VARIABLES = _environment._ENVIRONMENT_VARIABLES

load_backend_env = _environment.load_backend_env
required_env = _environment.required_env
runtime_environment = _environment.runtime_environment
validate_cloudflare_r2_environment = _environment.validate_cloudflare_r2_environment
validate_daraja_callback_environment = _environment.validate_daraja_callback_environment
validate_google_oidc_environment = _environment.validate_google_oidc_environment
google_sign_in_enabled = _environment.google_sign_in_enabled
validate_ip_network_environment = _environment.validate_ip_network_environment
validate_mpesa_credentials_environment = _environment.validate_mpesa_credentials_environment
validate_payload_encryption_environment = _environment.validate_payload_encryption_environment
validate_production_email_environment = _environment.validate_production_email_environment
validate_production_url_environment = _environment.validate_production_url_environment
validate_provider_encryption_environment = _environment.validate_provider_encryption_environment
validate_trusted_proxy_environment = _environment.validate_trusted_proxy_environment


def _compat_load_backend_env(env_path=None):
    if os.getenv("PYTHON_DOTENV_DISABLED", "").lower() in {"1", "true", "yes", "on"}:
        return False
    _environment.DEFAULT_ENV_FILE = DEFAULT_ENV_FILE
    return _environment.load_backend_env(env_path)


load_backend_env = _compat_load_backend_env

__all__ = [
    "load_backend_env",
    "required_env",
    "runtime_environment",
    "validate_cloudflare_r2_environment",
    "validate_daraja_callback_environment",
    "validate_google_oidc_environment",
    "google_sign_in_enabled",
    "validate_ip_network_environment",
    "validate_mpesa_credentials_environment",
    "validate_payload_encryption_environment",
    "validate_production_email_environment",
    "validate_production_url_environment",
    "validate_provider_encryption_environment",
    "validate_trusted_proxy_environment",
]
