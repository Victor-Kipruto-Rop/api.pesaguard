from types import SimpleNamespace

from flask import Flask

import kra_verification_routes


class RecordingVerificationService:
    def __init__(self, enabled=True, ready=True):
        self.submission = None
        self.enabled = enabled
        self.ready = ready

    def submit_verification(self, **submission):
        self.submission = submission
        return {"status": "pending_review"}

    @property
    def provider(self):
        return SimpleNamespace(config=SimpleNamespace(
            as_redacted_dict=lambda: {
                "enabled": self.enabled,
                "environment": "sandbox",
            },
            is_ready=lambda: self.ready,
        ))


def _client(monkeypatch, principal, service):
    monkeypatch.setattr(
        kra_verification_routes,
        "require_auth",
        lambda *_args, **_kwargs: lambda handler: handler,
    )
    monkeypatch.setattr(kra_verification_routes, "get_current_user", lambda: principal)
    app = Flask(__name__)
    app.register_blueprint(kra_verification_routes.create_kra_verification_blueprint(service))
    return app.test_client()


def test_kra_submission_rejects_client_selected_tenant(monkeypatch):
    service = RecordingVerificationService()
    client = _client(
        monkeypatch,
        SimpleNamespace(tenant_id="tenant-authenticated", organization_id="org-authenticated"),
        service,
    )

    response = client.post("/api/v1/kra/verification", json={
        "pin": "123456789",
        "legal_name": "Example Limited",
        "tenant_id": "tenant-other",
        "organization_id": "org-other",
    })

    assert response.status_code == 403
    assert service.submission is None


def test_kra_submission_uses_authenticated_tenant_and_organization(monkeypatch):
    service = RecordingVerificationService()
    client = _client(
        monkeypatch,
        SimpleNamespace(tenant_id="tenant-authenticated", organization_id="org-authenticated"),
        service,
    )

    response = client.post("/api/v1/kra/verification", json={
        "pin": "123456789",
        "legal_name": "Example Limited",
    })

    assert response.status_code == 200
    assert service.submission == {
        "pin": "123456789",
        "declared_legal_name": "Example Limited",
        "tenant_id": "tenant-authenticated",
        "organization_id": "org-authenticated",
    }


def test_provider_status_does_not_call_enabled_but_unready_config_available(monkeypatch):
    service = RecordingVerificationService(enabled=True, ready=False)
    client = _client(
        monkeypatch,
        SimpleNamespace(tenant_id="tenant-authenticated", organization_id="org-authenticated"),
        service,
    )

    response = client.get("/api/v1/kra/provider-status")

    assert response.status_code == 200
    assert response.get_json()["ready"] is False
    assert response.get_json()["status"] == "not_ready"
