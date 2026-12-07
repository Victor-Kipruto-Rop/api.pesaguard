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
_INTEGRATION_SETTINGS = {
    "PESAGUARD_RUN_POSTGRES_INTEGRATION": ("PESAGUARD_POSTGRES_TEST_URL",),
    "PESAGUARD_RUN_REDIS_INTEGRATION": ("REDIS_URL",),
    "PESAGUARD_RUN_KAFKA_INTEGRATION": ("PESAGUARD_LIVE_KAFKA_BOOTSTRAP",),
}
_integration_env = {
    name: os.environ[name]
    for opt_in, settings in _INTEGRATION_SETTINGS.items()
    if os.environ.get(opt_in) == "1"
    for name in (opt_in, *settings)
    if name in os.environ
}
for name in tuple(os.environ):
    if name in _DEPLOYMENT_ENV_NAMES or name.startswith(_DEPLOYMENT_ENV_PREFIXES):
        os.environ.pop(name, None)
os.environ.update(_integration_env)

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


def pytest_addoption(parser):
    parser.addoption("--require-integration-tests", action="store_true", help="Fail on skipped selected tests.")


def pytest_sessionfinish(session, exitstatus):
    if exitstatus == pytest.ExitCode.OK and session.config.getoption("--require-integration-tests"):
        reporter = session.config.pluginmanager.get_plugin("terminalreporter")
        if reporter.stats.get("skipped"):
            session.exitstatus = pytest.ExitCode.TESTS_FAILED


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
