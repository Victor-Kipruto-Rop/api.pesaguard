import os
from types import SimpleNamespace
import uuid

import pytest

_DEPLOYMENT_ENV_PREFIXES = (
    "PESAGUARD_",
    "JWT_",
    "DATABASE_URL",
    "POSTGRES_",
    "REDIS_",
    "KAFKA_",
    "RESEND_",
    "SMTP_",
    "DARAJA_",
    "AFRICASTALKING_",
    "SENTRY_",
    "OTEL_",
)
_DEPLOYMENT_ENV_NAMES = {
    "APP_ENV",
    "ENVIRONMENT",
    "FLASK_ENV",
    "ENABLE_REDIS_RATE_LIMITING",
}
for name in tuple(os.environ):
    if name in _DEPLOYMENT_ENV_NAMES or name.startswith(_DEPLOYMENT_ENV_PREFIXES):
        os.environ.pop(name, None)

os.environ["PYTHON_DOTENV_DISABLED"] = "1"
os.environ["ENABLE_REDIS_RATE_LIMITING"] = "0"
os.environ["PESAGUARD_ENABLE_REDIS_RATE_LIMIT"] = "0"
os.environ["PESAGUARD_API_URL"] = "http://localhost:5001"
os.environ["JWT_SECRET_KEY"] = "test-secret-key-with-at-least-32-bytes"
os.environ["DATABASE_URL"] = "sqlite:///:memory:"
os.environ["OTP_HMAC_SECRET"] = "test-only-otp-hmac-secret"
os.environ["RESEND_API_KEY"] = "re_test_pesaguard_unit_suite"
os.environ["RESEND_FROM_EMAIL"] = "PesaGuard <support@pesaguard.co.ke>"
os.environ["RESEND_REPLY_TO"] = "support@pesaguard.co.ke"


@pytest.fixture(autouse=True)
def stub_resend_requests(monkeypatch):
    import requests

    post = requests.post

    def fake_resend(endpoint, *args, **kwargs):
        if endpoint == "https://api.resend.com/emails":
            return SimpleNamespace(
                status_code=200,
                json=lambda: {"id": f"test-resend-message-{uuid.uuid4().hex}"},
            )
        return post(endpoint, *args, **kwargs)

    monkeypatch.setattr(requests, "post", fake_resend)
