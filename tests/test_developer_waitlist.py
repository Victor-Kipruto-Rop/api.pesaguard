from importlib import import_module

import pytest
import sqlalchemy as sa
from alembic.migration import MigrationContext
from alembic.operations import Operations
from flask import Flask
from sqlalchemy.orm import sessionmaker

from pesaguard.modules.support import developer_waitlist as waitlist
from pesaguard.modules.support.models import DeveloperWaitlistEntry

migration = import_module(
    "pesaguard_backend_pipeline.alembic.versions.20261287_developer_waitlist"
)


@pytest.fixture
def client(monkeypatch):
    engine = sa.create_engine("sqlite://")
    with engine.begin() as connection, Operations.context(MigrationContext.configure(connection)):
        migration.upgrade()
    sessions = sessionmaker(engine)
    # Isolate storage/HTTP contract from Core's existing Redis limiter.
    monkeypatch.setattr(waitlist, "rate_limit", lambda **kwargs: lambda view: view)
    app = Flask(__name__)
    app.register_blueprint(waitlist.create_developer_waitlist_blueprint(sessions))
    yield app.test_client(), sessions
    engine.dispose()


def test_signup_persists_only_once_and_does_not_disclose_membership(client):
    browser, sessions = client
    first = browser.post(waitlist.WAITLIST_PATH, json={"email": " A@example.com ", "consent": True})
    second = browser.post(waitlist.WAITLIST_PATH, json={"email": "a@EXAMPLE.COM", "consent": True})
    assert first.status_code == second.status_code == 200
    assert first.json == second.json == {"status": "joined"}
    assert first.headers["Cache-Control"] == "no-store"
    with sessions() as session:
        record = session.scalars(sa.select(DeveloperWaitlistEntry)).one()
        assert record.email == "a@example.com"
        assert record.joined_at is not None
        assert record.consent_version == waitlist.CONSENT_VERSION
    assert browser.get(waitlist.WAITLIST_PATH).status_code == 405


@pytest.mark.parametrize(("payload", "code"), [
    ({"email": "bad@", "consent": True}, 400),
    ({"email": "a@example.com", "consent": "true"}, 400),
    ({"email": "a@example.com"}, 400),
    ({"email": "a@example.com", "consent": True, "extra": 1}, 400),
    ({"email": "x" * 2200, "consent": True}, 413),
])
def test_invalid_signup_does_not_persist(client, payload, code):
    browser, sessions = client
    assert browser.post(waitlist.WAITLIST_PATH, json=payload).status_code == code
    with sessions() as session:
        assert session.get(DeveloperWaitlistEntry, "a@example.com") is None


def test_no_success_if_storage_unavailable(monkeypatch):
    monkeypatch.setattr(waitlist, "rate_limit", lambda **kwargs: lambda view: view)

    def failed_session():
        raise sa.exc.SQLAlchemyError("database unavailable")

    app = Flask(__name__)
    app.register_blueprint(waitlist.create_developer_waitlist_blueprint(failed_session))
    result = app.test_client().post(
        waitlist.WAITLIST_PATH, json={"email": "a@example.com", "consent": True}
    )
    assert result.status_code == 503
    assert result.json == {"error": "waitlist_unavailable"}
