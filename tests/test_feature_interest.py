from importlib import import_module
from uuid import uuid4

import pytest
import sqlalchemy as sa
from alembic.migration import MigrationContext
from alembic.operations import Operations
from flask import Flask
from sqlalchemy.orm import sessionmaker

from pesaguard.modules.support import feature_interest
from pesaguard.modules.support.models import FeatureInterestEntry

migration = import_module("pesaguard_backend_pipeline.alembic.versions.20261288_feature_interest")
PATH = feature_interest.FEATURE_INTEREST_PATH


@pytest.fixture
def client(monkeypatch):
    engine = sa.create_engine("sqlite://")
    with engine.begin() as connection, Operations.context(MigrationContext.configure(connection)):
        migration.upgrade()
    sessions = sessionmaker(engine)
    monkeypatch.setattr(feature_interest, "rate_limit", lambda **kwargs: lambda view: view)
    app = Flask(__name__)
    app.register_blueprint(feature_interest.create_feature_interest_blueprint(sessions))
    yield app.test_client(), sessions
    engine.dispose()


def payload(**updates):
    return {
        "request_id": str(uuid4()), "feature": "scheduled-reports",
        "answers": {"frequency": "weekly"}, "email": None, "consent": False, **updates,
    }


@pytest.mark.parametrize(("feature", "answers"), [
    ("bank-imports", {"bank": "kcb", "format": "csv"}),
    ("whatsapp-alerts", {"alert": "unmatched"}),
    ("scheduled-reports", {"frequency": "weekly"}),
])
def test_persists_each_feature_and_retry_does_not_repeat(client, feature, answers):
    browser, sessions = client
    entry = payload(feature=feature, answers=answers)
    first = browser.post(PATH, json=entry)
    assert first.json == browser.post(PATH, json=entry).json == {"status": "saved"}
    assert first.headers["Cache-Control"] == "no-store"
    assert browser.get(PATH).status_code == 405
    with sessions() as session:
        saved = session.scalars(sa.select(FeatureInterestEntry)).one()
        assert (saved.feature, saved.answers, saved.follow_up_email) == (feature, answers, None)


def test_opt_in_and_conflicting_replay(client):
    browser, sessions = client
    entry = payload(email="Person@EXAMPLE.COM", consent=True)
    assert browser.post(PATH, json=entry).status_code == 200
    assert browser.post(PATH, json={**entry, "answers": {"frequency": "daily"}}).status_code == 409
    with sessions() as session:
        saved = session.get(FeatureInterestEntry, entry["request_id"])
        assert saved.follow_up_email == "person@example.com"
        assert saved.consent_version == feature_interest.CONSENT_VERSION
        assert saved.answers == {"frequency": "weekly"}


@pytest.mark.parametrize("updates", [
    {"email": "person@example.com"},
    {"consent": True},
    {"feature": "unsupported"},
    {"answers": {"frequency": "weekly", "account": "not allowed"}},
    {"answers": {"frequency": ["weekly"]}},
    {"request_id": "not-a-uuid"},
])
def test_invalid_submissions_are_rejected(client, updates):
    browser, sessions = client
    assert browser.post(PATH, json=payload(**updates)).status_code == 400
    with sessions() as session:
        assert session.scalars(sa.select(FeatureInterestEntry)).first() is None


def test_large_body_and_storage_failure(client, monkeypatch):
    browser, _ = client
    assert browser.post(PATH, json=payload(feature="x" * 3000)).status_code == 413
    monkeypatch.setattr(feature_interest, "rate_limit", lambda **kwargs: lambda view: view)

    def unavailable():
        raise sa.exc.SQLAlchemyError("database error")

    app = Flask(__name__)
    app.register_blueprint(feature_interest.create_feature_interest_blueprint(unavailable))
    response = app.test_client().post(PATH, json=payload())
    assert response.status_code == 503
    assert response.json == {"error": "feature_interest_unavailable"}
