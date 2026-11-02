"""Canonical ASGI routing contract tests."""

from types import SimpleNamespace

from fastapi.testclient import TestClient

from pesaguard_backend_pipeline.fastapi_app import app
from pesaguard_backend_pipeline import app as webhook_gateway


def test_canonical_asgi_app_mounts_daraja_webhook_gateway():
    mounts = {
        route.path
        for route in app.routes
        if getattr(route, "path", None) is not None
    }
    assert "/webhook" in mounts



def test_canonical_asgi_app_dispatches_daraja_confirmation(monkeypatch):
    monkeypatch.setattr(webhook_gateway.event_store, "_ensure_ready", lambda: None)
    monkeypatch.setattr(webhook_gateway, "resolve_daraja_tenant", lambda _factory, _shortcode: "tenant-a")
    monkeypatch.setattr(webhook_gateway, "is_payload_within_limit", lambda *_args, **_kwargs: True)
    monkeypatch.setattr(webhook_gateway, "is_allowed_source", lambda *_args, **_kwargs: True)
    monkeypatch.setattr(webhook_gateway.webhook_rate_limiter, "is_allowed", lambda *_args, **_kwargs: (True, {}))
    monkeypatch.setattr(webhook_gateway, "record_pipeline_event", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(webhook_gateway, "record_business_metric", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(
        webhook_gateway.ingestion_service,
        "ingest",
        lambda *_args, **_kwargs: SimpleNamespace(
            envelope=SimpleNamespace(external_reference="receipt-1", idempotency_key="mpesa:receipt-1"),
            result=webhook_gateway.ProcessResult.DUPLICATE,
        ),
    )

    response = TestClient(app).post(
        "/webhook/mpesa/confirmation",
        json={
            "BusinessShortCode": "600001",
            "TransID": "receipt-1",
            "TransAmount": "100.00",
            "BillRefNumber": "member-1",
        },
    )

    assert response.status_code == 200, response.text
    assert response.json()["ResultCode"] == 0
