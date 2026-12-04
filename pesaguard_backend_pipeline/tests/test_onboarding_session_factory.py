import pytest
from flask import Flask

from pesaguard.modules.onboarding import workflow_routes


def test_onboarding_session_factory_comes_from_host_application():
    app = Flask(__name__)

    def session_factory():
        return object()

    workflow_routes.configure_onboarding_session_factory(app, session_factory)

    with app.app_context():
        assert workflow_routes._session_factory() is session_factory


def test_onboarding_session_factory_fails_when_not_configured():
    app = Flask(__name__)

    with app.app_context(), pytest.raises(RuntimeError, match="not configured"):
        workflow_routes._session_factory()


def test_onboarding_session_factory_requires_application_context():
    with pytest.raises(RuntimeError, match="application context"):
        workflow_routes._session_factory()
