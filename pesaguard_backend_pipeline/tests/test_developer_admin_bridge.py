"""The admin browser never receives a developer operator credential."""

import base64
import hashlib
import hmac
import io
import json

import pytest
from fastapi import HTTPException

from pesaguard.modules.platform_admin import developer_bridge
from pesaguard_backend_pipeline.auth_rbac import User


def _admin():
    return User(
        user_id="f33722fa-5ce5-41a1-9a9d-ccfe5d8f3298",
        username="test-operator",
        tenant_id="platform",
        roles=["super-admin"],
        permissions=["manage:all_tenants"],
    )


def test_directory_bridge_uses_one_capability_and_returns_bounded_data(monkeypatch):
    key = b"a" * 32
    monkeypatch.setenv("PESAGUARD_DEVELOPER_OPERATOR_HMAC_KEY", base64.b64encode(key).decode())
    seen = {}

    class Response:
        status_code = 200
        headers = {"Content-Length": "62"}
        class Raw:
            buffer = io.BytesIO(json.dumps({"data": {"items": [], "page": 0,
                                                    "pageSize": 25, "totalElements": 0,
                                                    "totalPages": 0}}).encode())

            def read(self, size, decode_content=False):
                return self.buffer.read(size)

        raw = Raw()

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

    class Session:
        trust_env = True

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

        def get(self, url, **kwargs):
            seen.update(url=url, trust_env=self.trust_env, **kwargs)
            return Response()

    monkeypatch.setattr(developer_bridge.requests, "Session", Session)
    data = developer_bridge.read_developer_resource(_admin(), "credentials", 0, 25)
    assert data["items"] == []
    assert seen["url"] == "http://developer-api:8080/internal/credentials"
    assert seen["allow_redirects"] is False
    assert seen["trust_env"] is False
    token = seen["headers"]["Authorization"].removeprefix("Bearer pgop_")
    encoded, signature = token.split(".")
    payload = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
    assert payload.endswith(b"\nCREDENTIALS_READ,")
    assert hmac.compare_digest(signature, hmac.new(key, payload, hashlib.sha256).hexdigest())
    assert "Authorization" not in data


def test_directory_bridge_rejects_unknown_and_unconfigured_requests(monkeypatch):
    with pytest.raises(HTTPException) as unknown:
        developer_bridge.read_developer_resource(_admin(), "secrets", 0, 25)
    assert unknown.value.status_code == 404
    monkeypatch.delenv("PESAGUARD_DEVELOPER_OPERATOR_HMAC_KEY", raising=False)
    with pytest.raises(HTTPException) as unavailable:
        developer_bridge.read_developer_resource(_admin(), "organizations", 0, 25)
    assert unavailable.value.status_code == 503


def test_ticket_resolution_requires_reason_and_separate_write_capability(monkeypatch):
    key = b"b" * 32
    monkeypatch.setenv("PESAGUARD_DEVELOPER_OPERATOR_HMAC_KEY", base64.b64encode(key).decode())
    captured = {}

    class Response:
        status_code = 200
        class Raw:
            def read(self, *_args, **_kwargs):
                return b'{"data":{"id":"SUP-0123456789ABCDEF","status":"RESOLVED"}}'
        raw = Raw()
        def __enter__(self):
            return self
        def __exit__(self, *_args):
            return False

    class Session:
        trust_env = True
        def __enter__(self):
            return self
        def __exit__(self, *_args):
            return False
        def post(self, url, **kwargs):
            captured.update(url=url, trust_env=self.trust_env, **kwargs)
            return Response()

    monkeypatch.setattr(developer_bridge.requests, "Session", Session)
    with pytest.raises(HTTPException) as invalid:
        developer_bridge.resolve_developer_ticket(_admin(), "../../internal/credentials", "done", "why")
    assert invalid.value.status_code == 422
    with pytest.raises(HTTPException) as invalid_reason:
        developer_bridge.resolve_developer_ticket(_admin(), "SUP-0123456789ABCDEF", "done", "why\r\nInjected: yes")
    assert invalid_reason.value.status_code == 422
    result = developer_bridge.resolve_developer_ticket(
        _admin(), "SUP-0123456789ABCDEF", "Resolved with evidence", "Verified the issue")
    assert result["status"] == "RESOLVED"
    assert captured["trust_env"] is False
    assert captured["url"] == "http://developer-api:8080/internal/support/tickets/SUP-0123456789ABCDEF/resolve"
    assert captured["json"] == {"note": "Resolved with evidence"}
    assert captured["headers"]["X-Operator-Reason"] == "Verified the issue"
    encoded = captured["headers"]["Authorization"].removeprefix("Bearer pgop_").split(".")[0]
    assert base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)).endswith(b"\nSUPPORT_RESOLVE,")
