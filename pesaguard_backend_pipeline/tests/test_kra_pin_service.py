from kra_pin_service import KraPinResult, _interpret_pin_response


def test_active_pin_response_is_verified():
    result = _interpret_pin_response({"PINDATA": {"StatusOfPIN": "Active"}})
    assert result == KraPinResult("verified", "KRA confirmed that this PIN is active.")


def test_unknown_pin_response_requires_manual_review():
    result = _interpret_pin_response({"Status": "OK", "Message": "Success"})
    assert result.status == "pending_review"


def test_non_active_pin_is_not_verified():
    result = _interpret_pin_response({"PINDATA": {"StatusOfPIN": "Cancelled"}})
    assert result.status == "invalid"


def test_kra_client_requests_token_then_checks_pin(monkeypatch):
    import kra_pin_service

    monkeypatch.setenv("KRA_API_BASE_URL", "https://sbx.kra.go.ke")
    monkeypatch.setenv("KRA_CONSUMER_KEY", "sandbox-key")
    monkeypatch.setenv("KRA_CONSUMER_SECRET", "sandbox-secret")
    seen = []

    class Response:
        status_code = 200
        def __init__(self, payload):
            self.payload = payload
        def json(self):
            return self.payload

    def fake_get(url, **kwargs):
        seen.append(("GET", url, kwargs))
        return Response({"access_token": "sandbox-token"})

    def fake_post(url, **kwargs):
        seen.append(("POST", url, kwargs))
        return Response({"PINDATA": {"StatusOfPIN": "Active"}})

    monkeypatch.setattr(kra_pin_service.requests, "get", fake_get)
    monkeypatch.setattr(kra_pin_service.requests, "post", fake_post)
    result = kra_pin_service.verify_kra_pin("P123456789A")

    assert result.status == "verified"
    assert seen[0][1].endswith("/v1/token/generate")
    assert seen[0][2]["auth"] == ("sandbox-key", "sandbox-secret")
    assert seen[0][2]["params"] == {"grant_type": "client_credentials"}
    assert seen[1][1].endswith("/checker/v1/pinbypin")
    assert seen[1][2]["json"] == {"KRAPIN": "P123456789A"}
    assert seen[1][2]["headers"]["Authorization"] == "Bearer sandbox-token"


def test_kra_client_unknown_response_is_not_accepted_as_verified(monkeypatch):
    import kra_pin_service

    monkeypatch.setenv("KRA_API_BASE_URL", "https://sbx.kra.go.ke")
    monkeypatch.setenv("KRA_CONSUMER_KEY", "sandbox-key")
    monkeypatch.setenv("KRA_CONSUMER_SECRET", "sandbox-secret")

    class Response:
        status_code = 200
        def json(self):
            return {"Status": "OK", "Message": "Success"}

    monkeypatch.setattr(kra_pin_service.requests, "get", lambda *a, **k: Response())
    monkeypatch.setattr(kra_pin_service.requests, "post", lambda *a, **k: Response())
    assert kra_pin_service.verify_kra_pin("P123456789A").status == "pending_review"
