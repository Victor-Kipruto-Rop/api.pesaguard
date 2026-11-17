import importlib
import logging
import os
from pathlib import Path


def test_init_sentry_handles_missing_dsn(monkeypatch):
    monkeypatch.delenv("SENTRY_DSN", raising=False)
    obs = importlib.import_module("pesaguard_backend_pipeline.observability")
    assert obs.init_sentry() is False


def test_init_sentry_handles_existing_sdk_path(monkeypatch):
    monkeypatch.setenv("SENTRY_DSN", "https://examplePublicKey@o0.ingest.sentry.io/0")
    obs = importlib.import_module("pesaguard_backend_pipeline.observability")
    if obs.sentry_sdk is not None:
        monkeypatch.setattr(obs.sentry_sdk, "init", lambda **kwargs: None)
        assert obs.init_sentry() is True
    else:
        assert obs.init_sentry() is False


def test_load_dotenv_file_populates_sentry_settings(monkeypatch, tmp_path):
    monkeypatch.delenv("PYTHON_DOTENV_DISABLED", raising=False)
    obs = importlib.import_module("pesaguard_backend_pipeline.observability")
    monkeypatch.delenv("SENTRY_DSN", raising=False)
    monkeypatch.delenv("SENTRY_ENVIRONMENT", raising=False)
    env_file = tmp_path / ".env"
    env_file.write_text(
        "SENTRY_DSN=https://examplePublicKey@o0.ingest.sentry.io/0\n"
        "SENTRY_ENVIRONMENT=development\n"
        "SENTRY_RELEASE=pesaguard@local\n"
        "SENTRY_TRACES_SAMPLE_RATE=0.1\n"
        "SENTRY_PROFILES_SAMPLE_RATE=0.0\n"
        "SENTRY_SEND_DEFAULT_PII=false\n",
        encoding="utf-8",
    )

    obs._load_dotenv_file(env_file)

    assert os.getenv("SENTRY_DSN") == "https://examplePublicKey@o0.ingest.sentry.io/0"
    assert os.getenv("SENTRY_ENVIRONMENT") == "development"
    assert os.getenv("SENTRY_RELEASE") == "pesaguard@local"



def test_init_sentry_skips_blank_or_malformed_dsn(monkeypatch):
    obs = importlib.import_module("pesaguard_backend_pipeline.observability")
    for dsn in ("", "   ", "not-a-valid-dsn", "ftp://example.com/project"):
        monkeypatch.setenv("SENTRY_DSN", dsn)
        if obs.sentry_sdk is not None:
            monkeypatch.setattr(
                obs.sentry_sdk,
                "init",
                lambda **kwargs: (_ for _ in ()).throw(AssertionError("Sentry must not initialize with an invalid DSN")),
            )
        assert obs.init_sentry() is False


def test_sentry_status_reports_malformed_dsn_without_echoing_it(monkeypatch, caplog):
    obs = importlib.import_module("pesaguard_backend_pipeline.observability")
    secret_dsn = "https://private-key@collector.example.invalid/project?token=private"
    monkeypatch.setenv("SENTRY_DSN", secret_dsn)
    calls = []
    if obs.sentry_sdk is not None:
        monkeypatch.setattr(obs.sentry_sdk, "init", lambda **kwargs: calls.append(kwargs))

    with caplog.at_level(logging.WARNING, logger="pesaguard.observability"):
        assert obs.init_sentry() is False

    assert calls == []
    assert obs.sentry_status()["classification"] == "failed"
    assert secret_dsn not in caplog.text


def test_sentry_status_marks_missing_dsn_not_configured(monkeypatch):
    obs = importlib.import_module("pesaguard_backend_pipeline.observability")
    monkeypatch.delenv("SENTRY_DSN", raising=False)

    assert obs.init_sentry() is False
    assert obs.sentry_status()["classification"] == "not_configured"


def test_sentry_initialization_does_not_log_exception_contents(monkeypatch, caplog):
    obs = importlib.import_module("pesaguard_backend_pipeline.observability")
    secret = "sentry-secret-value"
    monkeypatch.setenv("SENTRY_DSN", "https://examplePublicKey@o0.ingest.sentry.io/123")
    if obs.sentry_sdk is None:
        return
    monkeypatch.setattr(
        obs.sentry_sdk,
        "init",
        lambda **kwargs: (_ for _ in ()).throw(RuntimeError(secret)),
    )

    with caplog.at_level(logging.WARNING, logger="pesaguard.observability"):
        assert obs.init_sentry() is False

    assert secret not in caplog.text
    assert obs.sentry_status()["classification"] == "failed"


def test_sentry_uses_canonical_environment_and_build_revision(monkeypatch):
    obs = importlib.import_module("pesaguard_backend_pipeline.observability")
    monkeypatch.delenv("SENTRY_ENVIRONMENT", raising=False)
    monkeypatch.delenv("FLASK_ENV", raising=False)
    monkeypatch.delenv("SENTRY_RELEASE", raising=False)
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    monkeypatch.setenv("PESAGUARD_BUILD_REVISION", "revision-123")
    monkeypatch.setenv("SENTRY_DSN", "https://examplePublicKey@o0.ingest.sentry.io/123")
    if obs.sentry_sdk is None:
        return
    captured = {}
    monkeypatch.setattr(obs.sentry_sdk, "init", lambda **kwargs: captured.update(kwargs))

    assert obs.init_sentry() is True

    assert captured["environment"] == "production"
    assert captured["release"] == "revision-123"
