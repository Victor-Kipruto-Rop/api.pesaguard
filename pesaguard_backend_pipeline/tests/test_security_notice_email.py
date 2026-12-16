"""Request observation and generated notification evidence. No network I/O."""

from datetime import UTC, datetime
from types import SimpleNamespace

from flask import Flask, request
import pytest

from pesaguard_backend_pipeline import app_4_advanced_features as advanced
from pesaguard_backend_pipeline.communications import mailer
from pesaguard_backend_pipeline.communications.core.exceptions import TransientCommunicationError
from pesaguard_backend_pipeline.communications.security_notice import SecurityNoticeObservation


@pytest.mark.parametrize(
    ("agent", "reported"),
    [
        ("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Version/17.0 Mobile Safari/604.1", "Safari on iOS"),
        ("Mozilla/5.0 (X11; Linux x86_64) Firefox/124.0", "Firefox on Linux"),
        ("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) CriOS/13.0 Mobile Safari/604.1", "Chrome on iOS"),
        ("Mozilla/5.0 (Android 14) Chrome/124.0 Mobile EdgA/125.0", "Edge on Android"),
        ("curl/8.0 <script>private-external-host</script>", None),
        ("Mozilla/5.0 (Windows NT 10.0) somethingChrome/124.0", None),
        ("Mozilla/5.0 (Windows NT 10.0) Chrome/124.0\r\nFake Device", None),
        (None, None),
    ],
)
def test_reducer_whitelists_client_reported_labels(agent, reported):
    observation = SecurityNoticeObservation.from_request_values(resolved_ip="192.0.2.15", user_agent=agent)
    assert observation.public_network_address is None
    assert observation.reported_client == reported


def test_shared_signin_alert_only_uses_resolved_socket_or_valid_proxy_chain(monkeypatch):
    app = Flask(__name__)
    captured = []
    monkeypatch.setattr(advanced, "send_new_login_detected_email", lambda **payload: captured.append(payload) or SimpleNamespace(ok=True))
    monkeypatch.setenv("PESAGUARD_TRUSTED_PROXY_COUNT", "1")
    monkeypatch.setenv("PESAGUARD_TRUSTED_PROXY_CIDRS", "10.0.0.0/8")
    monkeypatch.setenv("PESAGUARD_TRUST_GEO_HEADERS", "1")
    hdrs = {
        "X-Forwarded-For": "8.8.4.4",
        "X-Real-IP": "9.9.9.9",
        "CF-Connecting-IP": "1.1.1.1",
        "CF-IPCountry": "KE",
        "X-Geo-Country": "ZZ",
        "X-Geo-Latitude": "-1.29",
    }
    for peer, usable_headers in (("1.0.0.1", hdrs), ("10.1.2.3", hdrs), ("10.1.2.3", {**hdrs, "X-Forwarded-For": "invalid"})):
        with app.test_request_context("/", headers=usable_headers, environ_base={"REMOTE_ADDR": peer}):
            assert request.remote_addr == peer
            advanced._send_login_detected_alert_for_email("user", "test@example.test", "session")

    assert [call["observation"].public_network_address for call in captured] == ["1.0.0.1", "8.8.4.4", None]
    assert all("country" not in call and "location" not in call for call in captured)
    assert all(call["occurred_at"].tzinfo is not None for call in captured)


def test_signin_render_omits_unverified_values_and_fallback_transports_match(monkeypatch):
    sent = []
    def deliver_resend(notification):
        sent.append(notification)
        raise TransientCommunicationError("Synthetic unavailable", code="PROVIDER_UNAVAILABLE")

    def deliver_smtp(notification):
        sent.append(notification)
        return SimpleNamespace(provider_message_id="synthetic")

    monkeypatch.setenv("RESEND_API_KEY", "test-resend")
    monkeypatch.setattr(mailer, "build_resend_email_provider", lambda **kwargs: SimpleNamespace(send=deliver_resend))
    monkeypatch.setattr(mailer, "build_smtp_email_provider", lambda: SimpleNamespace(send=deliver_smtp))
    result = mailer.send_new_login_detected_email(
        to="user@example.test",
        user_id="user",
        login_event_id="session",
        observation=SecurityNoticeObservation("127.0.0.1", "FAKE Workstation <attachment.pdf>"),
    )
    assert result.ok and result.fallback_used
    assert len(sent) == 2 and sent[0] is sent[1]
    notification = sent[0]
    assert notification.idempotency_key == "login-alert/user/session"
    assert "attachments" not in notification.variables
    for body in (notification.message, notification.variables["html"]):
        for forbidden in ("127.0.0.1", "FAKE", "Workstation", "attachment.pdf", "Unknown", "UTC", "Country", "not previously recorded"):
            assert forbidden not in body
        assert "A sign-in to your PesaGuard account was completed." in body


def test_catalog_security_alert_rejects_attachments_or_unverified_location(monkeypatch):
    monkeypatch.setattr(mailer, "_send", lambda **kwargs: pytest.fail("No delivery for invalid input"))
    payload = {
        "template": "security_alert", "to": "user@example.test",
        "user_id": "user", "event_id": "event", "alert_type": "new_sign_in",
    }
    for fields in ({"attachments": ["private-file.pdf"]}, {"country": "KE"}, {"device": "Mock device"}):
        with pytest.raises(ValueError, match="unsupported fields"):
            mailer.dispatch_email_template({**payload, **fields})
