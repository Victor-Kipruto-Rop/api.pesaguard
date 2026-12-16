from types import SimpleNamespace
import uuid

import app_4_advanced_features as core
from fastapi.testclient import TestClient
from pesaguard_backend_pipeline.fastapi_app import app


def test_verified_browser_cookie_refresh_and_onboarding(monkeypatch):
    provider_stub = lambda **_: SimpleNamespace(ok=True, message_id="fixture-mail", error_code=None)
    monkeypatch.setattr(core, "send_verification_otp_email", provider_stub)
    monkeypatch.setattr(core, "send_new_login_detected_email", provider_stub)
    monkeypatch.setenv("PESAGUARD_ALLOWED_ORIGINS", "https://app.pesaguard.co.ke")
    monkeypatch.setenv("PESAGUARD_COOKIE_DOMAIN", ".pesaguard.co.ke")
    monkeypatch.setenv("PESAGUARD_REFRESH_COOKIE_SECURE", "true")
    email = f"auth-transport-{uuid.uuid4().hex}@example.test"
    password = "Quartz-Elm-194!Cedar"
    origin = "https://app.pesaguard.co.ke"
    headers = {"Origin": origin}
    with TestClient(app, base_url="https://api.pesaguard.co.ke") as client:
        registered = client.post("/api/v1/auth/register", json={"email":email,"username":email,"password":password}, headers=headers)
        assert registered.status_code == 201
        challenge = registered.json()
        endpoint = "/api/v1/auth/verify-email"
        preflight = client.options(endpoint, headers={**headers, "Access-Control-Request-Method":"POST","Access-Control-Request-Headers":"content-type,x-request-id,x-correlation-id"})
        assert preflight.status_code == 200
        assert preflight.headers.get_list("access-control-allow-origin") == [origin]
        verified = client.post(endpoint, json={"email":email,"token":challenge["verification_token"],"tenant_id":"default","verification_session_id":challenge["verificationSessionId"]}, headers=headers)
        assert verified.status_code == 200
        assert verified.headers.get_list("access-control-allow-origin") == [origin]
        assert verified.headers.get_list("access-control-allow-credentials") == ["true"]
        assert int(verified.headers["content-length"]) == len(verified.content)
        assert verified.json()["redirectTo"] == "/onboarding"
        assert "refresh_token" not in verified.json()
        assert any("pesaguard_refresh_token=" in h and "HttpOnly" in h and "Secure" in h and "SameSite=Lax" in h and "Domain=pesaguard.co.ke" in h and "Path=/" in h for h in verified.headers.get_list("set-cookie"))
        refreshed = client.post("/api/v1/auth/refresh", json={}, headers=headers)
        assert refreshed.status_code == 200
        onboarding = client.get("/api/v1/auth/onboarding", headers={**headers,"Authorization":f"Bearer {refreshed.json()['access_token']}"})
        assert onboarding.status_code == 200
        assert onboarding.json()["current_step"] == "welcome"
        client.cookies.clear()
        logged_in = client.post("/api/v1/auth/login", json={"email":email,"password":password,"tenant_id":"default"}, headers=headers)
        assert logged_in.status_code == 200
        assert logged_in.headers.get_list("access-control-allow-origin") == [origin]
        assert int(logged_in.headers["content-length"]) == len(logged_in.content)
        assert client.cookies.get("pesaguard_refresh_token")
