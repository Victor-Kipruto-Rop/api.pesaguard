import importlib.util
from pathlib import Path
import pytest

spec = importlib.util.spec_from_file_location("local_admin_bootstrap", Path(__file__).resolve().parents[2] / "scripts/bootstrap_local_admin.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

BASE = {"PESAGUARD_ENVIRONMENT": "development", "DATABASE_URL": "postgresql://local:local@postgres/pesaguard", "PESAGUARD_APP_URL": "http://127.0.0.1:3200"}


def test_accepts_local_development_target():
    module.validate_local_environment(BASE)


@pytest.mark.parametrize("override", [
    {"PESAGUARD_ENVIRONMENT": "production"}, {"APP_ENV": "staging"},
    {"DATABASE_URL": "postgresql://local:local@remote.example/pesaguard"},
    {"PESAGUARD_APP_URL": "https://app.pesaguard.co.ke"},
    {"PESAGUARD_DEV_AUTH_BYPASS": "true"}, {"RESEND_API_KEY": "test-key"}, {"SMTP_HOST": "smtp.example"},
])
def test_rejects_unsafe_target(override):
    with pytest.raises(ValueError):
        module.validate_local_environment(BASE | override)
