import json

import pytest

from pesaguard_backend_pipeline import registry_datasource


class _Response:
    status = 200
    headers = {"Content-Type": "application/json"}

    def __init__(self, payload):
        self.payload = json.dumps(payload).encode("utf-8")

    def read(self, size):
        return self.payload[:size]

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


def test_lookup_registration_returns_only_review_safe_fields(monkeypatch):
    monkeypatch.setenv("PESAGUARD_REGISTRY_DATASOURCE_URL", "http://registry-api:8000")
    monkeypatch.setenv("PESAGUARD_REGISTRY_DATASOURCE_API_KEY", "local-service-key-" + "x" * 32)
    monkeypatch.setattr(registry_datasource, "runtime_environment", lambda: "development")
    captured = {}
    payload = {
        "found": True,
        "organization": {
            "legal_name": "Example Limited",
            "registration_number": "CPR-123",
            "tax_pin": "A001234567B",
            "registry_payload": {"tax_pin": "A001234567B"},
            "status": "active",
            "data_quality_status": "unverified",
        },
        "source": "internal_registry",
        "last_imported_at": "2026-10-24T10:00:00+00:00",
    }

    class _Opener:
        def open(self, request, timeout):
            captured["request"] = request
            captured["timeout"] = timeout
            return _Response(payload)

    monkeypatch.setattr(registry_datasource, "build_opener", lambda *_handlers: _Opener())

    result = registry_datasource.lookup_registration("CPR-123")

    assert captured["request"].full_url.endswith("/api/v1/registry/lookup?reg_no=CPR-123")
    assert captured["request"].get_header("X-api-key") == "local-service-key-" + "x" * 32
    assert captured["timeout"] > 0
    assert result["found"] is True
    assert result["organization"] == {
        "legal_name": "Example Limited",
        "registration_number": "CPR-123",
        "registry_record_status": "active",
        "data_quality_status": "unverified",
    }
    assert "tax_pin" not in json.dumps(result)
    assert "registry_payload" not in json.dumps(result)


def test_lookup_registration_preserves_not_found_without_claiming_invalidity(monkeypatch):
    monkeypatch.setenv("PESAGUARD_REGISTRY_DATASOURCE_URL", "http://registry-api:8000")
    monkeypatch.setenv("PESAGUARD_REGISTRY_DATASOURCE_API_KEY", "local-service-key-" + "x" * 32)
    monkeypatch.setattr(registry_datasource, "runtime_environment", lambda: "development")

    class _Opener:
        def open(self, _request, timeout):
            return _Response({
                "found": False,
                "organization": None,
                "source": "internal_registry",
            })

    monkeypatch.setattr(registry_datasource, "build_opener", lambda *_handlers: _Opener())

    result = registry_datasource.lookup_registration("CPR-MISSING")

    assert result["found"] is False
    assert result["organization"] is None


def test_lookup_registration_fails_closed_for_missing_configuration(monkeypatch):
    monkeypatch.delenv("PESAGUARD_REGISTRY_DATASOURCE_URL", raising=False)
    monkeypatch.delenv("PESAGUARD_REGISTRY_DATASOURCE_API_KEY", raising=False)

    with pytest.raises(registry_datasource.RegistryDatasourceError):
        registry_datasource.lookup_registration("CPR-123")


def test_lookup_registration_rejects_insecure_nonlocal_url(monkeypatch):
    monkeypatch.setenv("PESAGUARD_REGISTRY_DATASOURCE_URL", "http://registry-api:8000")
    monkeypatch.setenv("PESAGUARD_REGISTRY_DATASOURCE_API_KEY", "local-service-key-" + "x" * 32)
    monkeypatch.setattr(registry_datasource, "runtime_environment", lambda: "production")

    with pytest.raises(registry_datasource.RegistryDatasourceError):
        registry_datasource.lookup_registration("CPR-123")
