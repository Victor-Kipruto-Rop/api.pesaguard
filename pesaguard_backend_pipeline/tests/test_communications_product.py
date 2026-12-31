from datetime import datetime, timezone
from types import SimpleNamespace

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from pesaguard_backend_pipeline.communications.product_routes import create_product_blueprint
from pesaguard_backend_pipeline.communications.operations_routes import create_operations_blueprint
from pesaguard_backend_pipeline.communications.core.enums import CommunicationChannel
from pesaguard_backend_pipeline.communications.domain import approve_template, create_template, is_allowed_now, issue_otp, render_template, set_consent, verify_otp
from pesaguard_backend_pipeline.communications.models import (
    CommunicationIncident,
    CommunicationNotification,
    CommunicationOutboxEntry,
    CommunicationPreference,
)
from pesaguard_backend_pipeline.communications.providers.router import ProviderRouter
from pesaguard_backend_pipeline.models import Base
from pesaguard_backend_pipeline.communications.core.exceptions import TransientCommunicationError
from pesaguard_backend_pipeline.communications.core.interfaces import ProviderMessage
from pesaguard_backend_pipeline.models import UserIdentity
from pesaguard_backend_pipeline.communications import product_routes


class Provider:
    def __init__(self, name, failures=0):
        self.name = name
        self.supported_channels = frozenset({CommunicationChannel.SMS})
        self.failures = failures

    def send(self, request):
        if self.failures:
            self.failures -= 1
            raise TransientCommunicationError("temporary outage")
        return ProviderMessage(self.name, f"{self.name}-1", "accepted")

    def validate_recipient(self, channel, recipient):
        return recipient


def session():
    engine = create_engine("sqlite://")
    import pesaguard_backend_pipeline.communications.models  # noqa: F401
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine)()


def test_template_approval_rendering_and_consent_are_tenant_scoped():
    db = session()
    template = create_template(db, tenant_id="tenant-a", slug="payment", channel=CommunicationChannel.SMS, body="Paid {amount} {currency}", variables=["amount", "currency"])
    assert render_template(template, {"amount": 12, "currency": "KES"}) == "Paid 12 KES"
    approve_template(db, template, "operator-1")
    consent = set_consent(db, tenant_id="tenant-a", recipient="+254700000001", channel=CommunicationChannel.SMS, purpose="transactional", granted=True)
    db.commit()
    assert template.status == "approved"
    assert consent.granted == 1


def test_quiet_hours_and_otp_attempt_limits():
    db = session()
    preference = CommunicationPreference(id="p1", tenant_id="tenant-a", recipient="+254700000001", quiet_hours_start="22:00", quiet_hours_end="06:00", timezone="UTC")
    assert not is_allowed_now(preference, now=datetime(2026, 9, 8, 23, 0, tzinfo=timezone.utc))
    assert is_allowed_now(preference, now=datetime(2026, 9, 8, 12, 0, tzinfo=timezone.utc))
    challenge, code = issue_otp(db, tenant_id="tenant-a", recipient="+254700000001", purpose="login")
    assert verify_otp(db, challenge, "000000") is False
    assert verify_otp(db, challenge, code) is True
    assert verify_otp(db, challenge, code) is False


def test_provider_router_fails_over_after_transient_error():
    primary, backup = Provider("primary", failures=3), Provider("backup")
    router = ProviderRouter({"primary": primary, "backup": backup}, {CommunicationChannel.SMS: ["primary", "backup"]}, failure_threshold=3)
    from pesaguard_backend_pipeline.communications.core.interfaces import NotificationRequest
    request = NotificationRequest(tenant_id="tenant-a", recipient="+254700000001", message="hello", idempotency_key="k")
    result = router.send(request)
    assert result.provider == "backup"


def test_email_preference_route_normalizes_email_and_rejects_unsupported_channels():
    from flask import Flask

    engine = create_engine("sqlite://")
    import pesaguard_backend_pipeline.communications.models  # noqa: F401
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)

    def require_auth(_permission):
        return lambda handler: handler

    app = Flask(__name__)
    app.register_blueprint(create_product_blueprint(
        factory,
        require_auth,
        lambda: SimpleNamespace(tenant_id="tenant-email"),
    ))
    client = app.test_client()

    response = client.put(
        "/api/v1/communications/preferences/Owner%40Example.com",
        json={"channels": ["email"]},
    )
    assert response.status_code == 200
    assert response.get_json()["recipient"] == "owner@example.com"
    assert response.get_json()["channels"] == ["email"]

    invalid = client.put(
        "/api/v1/communications/preferences/owner%40example.com",
        json={"channels": ["sms"]},
    )
    assert invalid.status_code == 400
    assert invalid.get_json()["error"] == "channels must contain only email or push"


def test_email_studio_catalog_and_preview_use_the_shared_safe_renderer():
    from flask import Flask

    engine = create_engine("sqlite://")
    import pesaguard_backend_pipeline.communications.models  # noqa: F401
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    user = SimpleNamespace(
        user_id="studio-user",
        username="studio@example.test",
        tenant_id="tenant-studio",
        principal_type="user",
    )

    def require_auth(_permission):
        return lambda handler: handler

    app = Flask(__name__)
    app.register_blueprint(create_product_blueprint(factory, require_auth, lambda: user))
    client = app.test_client()

    catalog = client.get("/api/v1/communications/email-studio/catalog")
    assert catalog.status_code == 200
    assert catalog.headers["Cache-Control"] == "no-store"
    assert len(catalog.get_json()["templates"]) == 94
    assert catalog.get_json()["recipient_verified"] is False

    preview = client.post(
        "/api/v1/communications/email-studio/preview",
        json={"key": "report_generation_completed"},
    )
    assert preview.status_code == 200
    assert "<!doctype html>" in preview.get_json()["html"]
    assert preview.get_json()["sender_event"] == "SYSTEM_ALERT"

    secure_preview = client.post(
        "/api/v1/communications/email-studio/preview",
        json={"key": "password_reset"},
    )
    assert secure_preview.status_code == 400
    assert secure_preview.get_json()["error"] == "email_preview_unavailable"

    invalid_preview = client.post(
        "/api/v1/communications/email-studio/preview",
        json={"key": "report_generation_completed", "recipient_email": "attacker@example.test"},
    )
    assert invalid_preview.status_code == 400


def test_email_studio_test_sends_only_to_verified_identity_and_are_idempotent(monkeypatch):
    from flask import Flask

    engine = create_engine("sqlite://")
    import pesaguard_backend_pipeline.communications.models  # noqa: F401
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    db = factory()
    identity = UserIdentity(
        user_id="studio-user",
        tenant_id="tenant-studio",
        external_id="studio-user",
        email="owner@example.test",
        email_verified=False,
        status="ACTIVE",
        display_name="Studio Owner",
    )
    db.add(identity)
    db.commit()
    db.close()
    user = SimpleNamespace(
        user_id="studio-user",
        username="studio@example.test",
        tenant_id="tenant-studio",
        principal_type="user",
    )
    queued_calls = []

    def queue(_session, **kwargs):
        queued_calls.append(kwargs)
        return SimpleNamespace(id="queued-notification")

    monkeypatch.setattr(product_routes, "queue_catalog_email", queue)

    def require_auth(_permission):
        return lambda handler: handler

    app = Flask(__name__)
    app.register_blueprint(create_product_blueprint(factory, require_auth, lambda: user))
    client = app.test_client()

    headers = {"Idempotency-Key": "email-studio-test-1234"}
    denied = client.post(
        "/api/v1/communications/email-studio/test-send",
        json={"key": "password_changed"},
        headers=headers,
    )
    assert denied.status_code == 403
    assert denied.get_json()["error"] == "verified_account_email_required"
    assert not queued_calls

    db = factory()
    identity = db.query(UserIdentity).filter_by(user_id="studio-user").one()
    identity.email_verified = True
    db.commit()
    db.close()

    invalid = client.post(
        "/api/v1/communications/email-studio/test-send",
        json={"key": "password_changed", "recipient": "other@example.test"},
        headers=headers,
    )
    assert invalid.status_code == 400
    assert not queued_calls

    for _ in range(2):
        response = client.post(
            "/api/v1/communications/email-studio/test-send",
            json={"key": "password_changed"},
            headers=headers,
        )
        assert response.status_code == 202
        assert response.get_json()["status"] == "queued"
    assert len(queued_calls) == 2
    assert queued_calls[0]["recipient_user_id"] == "studio-user"
    assert queued_calls[0]["tenant_id"] == "tenant-studio"
    assert queued_calls[0]["event_id"] == queued_calls[1]["event_id"]
    assert queued_calls[0]["test_mode"] is True

    for key in ("password_reset", "invoice_issued"):
        blocked = client.post(
            "/api/v1/communications/email-studio/test-send",
            json={"key": key},
            headers=headers,
        )
        assert blocked.status_code == 409
    assert len(queued_calls) == 2


def test_communication_incident_details_are_tenant_scoped():
    from flask import Flask

    engine = create_engine("sqlite://")
    import pesaguard_backend_pipeline.communications.models  # noqa: F401
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    now = datetime.now(timezone.utc)
    db = factory()
    db.add_all([
        CommunicationIncident(
            id="incident-own",
            reference="INC-OWN",
            tenant_id="tenant-a",
            title="Tenant A provider issue",
            category="provider",
            fingerprint="fingerprint-own",
            summary="Provider latency increased",
            opened_at=now,
            last_seen_at=now,
        ),
        CommunicationIncident(
            id="incident-other",
            reference="INC-OTHER",
            tenant_id="tenant-b",
            title="Tenant B provider issue",
            category="provider",
            fingerprint="fingerprint-other",
            opened_at=now,
            last_seen_at=now,
        ),
    ])
    db.commit()
    db.close()

    def require_auth(_permission):
        return lambda handler: handler

    user = SimpleNamespace(tenant_id="tenant-a", user_id="user-a")
    app = Flask(__name__)
    app.register_blueprint(create_operations_blueprint(factory, require_auth, lambda: user))
    client = app.test_client()

    own = client.get("/api/v1/communications/incidents/incident-own")
    assert own.status_code == 200
    assert own.get_json()["id"] == "incident-own"
    assert own.get_json()["summary"] == "Provider latency increased"

    cross_tenant = client.get("/api/v1/communications/incidents/incident-other")
    assert cross_tenant.status_code == 404


def test_unknown_provider_outcome_is_visible_but_cannot_be_blindly_replayed():
    from flask import Flask

    engine = create_engine("sqlite://")
    import pesaguard_backend_pipeline.communications.models  # noqa: F401
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    with factory() as db:
        notification = CommunicationNotification(
            id="unknown-reminder",
            tenant_id="tenant-a",
            channel="email",
            recipient="person@example.com",
            message="Reminder email",
            template_id="email.secure.verification_reminder",
            priority="high",
            status="dead_letter",
            idempotency_key="reminder-key",
            provider="resend",
            provider_outcome="outcome_unknown",
        )
        db.add(notification)
        db.flush()
        db.add(CommunicationOutboxEntry(
            id="unknown-reminder-outbox",
            notification_id=notification.id,
            tenant_id="tenant-a",
            status="dead_letter",
            attempt_count=1,
            max_attempts=5,
            available_at=datetime.now(timezone.utc),
        ))
        db.commit()

    def require_auth(_permission):
        return lambda handler: handler

    app = Flask(__name__)
    app.register_blueprint(create_operations_blueprint(
        factory,
        require_auth,
        lambda: SimpleNamespace(tenant_id="tenant-a", user_id="admin-a"),
    ))
    client = app.test_client()

    listing = client.get("/api/v1/communications/dead-letters")
    assert listing.status_code == 200
    item = listing.get_json()[0]
    assert item["provider_outcome"] == "outcome_unknown"
    assert item["notification_id"] == "unknown-reminder"

    replay = client.post(
        "/api/v1/communications/dead-letters/unknown-reminder-outbox/replay"
    )
    assert replay.status_code == 409
    assert replay.get_json()["error"]["code"] == "OUTCOME_UNKNOWN"


def test_internal_catalog_messages_are_hidden_from_tenant_analysts():
    from flask import Flask

    engine = create_engine("sqlite://")
    import pesaguard_backend_pipeline.communications.models  # noqa: F401
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    with factory() as db:
        db.add(CommunicationNotification(
            id="internal-admin-message",
            tenant_id="tenant-a",
            channel="email",
            recipient="security@example.test",
            message="Private platform security event details",
            template_id="email.catalog.platform_security_alert",
            priority="high",
            status="queued",
            idempotency_key="internal-admin-event",
        ))
        db.add(CommunicationNotification(
            id="customer-message",
            tenant_id="tenant-a",
            channel="email",
            recipient="customer@example.test",
            message="Your request was received",
            template_id="email.catalog.assisted_onboarding_confirmation",
            priority="normal",
            status="queued",
            idempotency_key="customer-event",
        ))
        db.commit()

    def require_auth(_permission):
        return lambda handler: handler

    user = SimpleNamespace(tenant_id="tenant-a", user_id="analyst-a", roles=["analyst"])
    app = Flask(__name__)
    app.register_blueprint(create_operations_blueprint(factory, require_auth, lambda: user))
    client = app.test_client()

    listing = client.get("/api/v1/communications/messages")
    assert listing.status_code == 200
    assert [item["id"] for item in listing.get_json()["messages"]] == ["customer-message"]
    assert client.get("/api/v1/communications/messages/internal-admin-message").status_code == 404

    user.roles = ["super-admin"]
    admin_listing = client.get("/api/v1/communications/messages")
    assert {item["id"] for item in admin_listing.get_json()["messages"]} == {
        "internal-admin-message", "customer-message",
    }
    admin_detail = client.get("/api/v1/communications/messages/internal-admin-message")
    assert admin_detail.status_code == 200
    assert admin_detail.get_json()["message"] == "Private platform security event details"


def test_manual_provider_resolution_requires_evidence_and_is_idempotent():
    from flask import Flask

    engine = create_engine("sqlite://")
    import pesaguard_backend_pipeline.communications.models  # noqa: F401
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    with factory() as db:
        notification = CommunicationNotification(
            id="resolution-reminder",
            tenant_id="tenant-platform",
            channel="email",
            recipient="masked-owner@example.com",
            message="Reminder",
            template_id="email.secure.invitation_expiring",
            priority="high",
            status="dead_letter",
            idempotency_key="resolution-reminder-key",
            provider="resend",
            provider_message_id="resend-resolution-message",
            provider_outcome="outcome_unknown",
        )
        db.add(notification)
        db.commit()

    route_permissions = {}

    def require_auth(permission):
        def decorate(handler):
            route_permissions[handler.__name__] = permission
            return handler
        return decorate

    operator = SimpleNamespace(
        tenant_id="platform-system",
        user_id="founder-operator",
        roles=["platform-admin"],
    )
    app = Flask(__name__)
    app.register_blueprint(create_operations_blueprint(
        factory,
        require_auth,
        lambda: operator,
    ))
    assert route_permissions["unresolved_provider_outcomes_route"] == "manage:all_tenants"
    assert route_permissions["resolve_provider_outcome_route"] == "manage:all_tenants"
    client = app.test_client()

    unresolved = client.get("/api/v1/communications/provider-outcomes/unresolved")
    assert unresolved.status_code == 200
    item = unresolved.get_json()["items"][0]
    assert "masked-owner" not in item["recipient"]
    assert item["provider_message_id"] == "resend-resolution-message"

    missing_evidence = client.post(
        "/api/v1/communications/provider-outcomes/resolution-reminder/resolve",
        json={
            "action": "confirm_delivered",
            "reason": "Verified Resend delivery event.",
            "idempotency_key": "resolution-1",
            "provider_message_id": "resend-resolution-message",
            "confirm": True,
        },
    )
    assert missing_evidence.status_code == 400

    payload = {
        "action": "confirm_delivered",
        "reason": "Verified signed delivery webhook.",
        "evidence_reference": "svix:evt_resolution_123",
        "idempotency_key": "resolution-1",
        "provider_message_id": "resend-resolution-message",
        "confirm": True,
    }
    resolved = client.post(
        "/api/v1/communications/provider-outcomes/resolution-reminder/resolve",
        json=payload,
    )
    assert resolved.status_code == 200
    assert resolved.get_json()["new_provider_outcome"] == "delivered"

    duplicate = client.post(
        "/api/v1/communications/provider-outcomes/resolution-reminder/resolve",
        json=payload,
    )
    assert duplicate.status_code == 200
    assert duplicate.get_json()["status"] == "already_resolved"

    history = client.get(
        "/api/v1/communications/provider-outcomes/resolution-reminder/history"
    )
    assert history.status_code == 200
    assert history.get_json()["items"][0]["evidence_reference"].startswith("svix:")


def test_communications_export_is_tenant_scoped_bounded_and_audited(monkeypatch):
    from flask import Flask
    from pesaguard_backend_pipeline.action_audit import ActionAuditEntry

    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    user = SimpleNamespace(
        user_id="communications-admin",
        tenant_id="tenant-communications",
    )
    permissions = []

    def require_auth(permission):
        permissions.append(permission)
        return lambda handler: handler

    app = Flask(__name__)
    app.register_blueprint(
        create_product_blueprint(factory, require_auth, lambda: user)
    )
    with factory() as db:
        db.add_all([
            CommunicationNotification(
                id="communication-own",
                tenant_id="tenant-communications",
                channel="email",
                recipient="=SUM(1,1)@example.test",
                message="private message",
                idempotency_key="communication-own-key",
                status="sent",
            ),
            CommunicationNotification(
                id="communication-other",
                tenant_id="tenant-other",
                channel="email",
                recipient="other@example.test",
                message="other tenant message",
                idempotency_key="communication-other-key",
                status="sent",
            ),
        ])
        db.commit()

    client = app.test_client()
    response = client.get("/api/v1/communications/export")
    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "private, no-store"
    assert "communication-own" in response.get_data(as_text=True)
    assert "'=SUM(1,1)@example.test" in response.get_data(as_text=True)
    assert "communication-other" not in response.get_data(as_text=True)
    assert "export:communications" in permissions

    with factory() as db:
        audit = db.query(ActionAuditEntry).filter_by(
            tenant_id="tenant-communications",
            resource_type="communications_export",
            action="report.export_generated",
        ).one()
        assert audit.actor_id == "communications-admin"
        assert audit.details["row_count"] == 1

    with factory() as db:
        db.add(CommunicationNotification(
            id="communication-own-2",
            tenant_id="tenant-communications",
            channel="email",
            recipient="second@example.test",
            message="second private message",
            idempotency_key="communication-own-2-key",
            status="sent",
        ))
        db.commit()
    monkeypatch.setattr(product_routes, "MAX_COMMUNICATION_EXPORT_ROWS", 1)
    limited = client.get("/api/v1/communications/export")
    assert limited.status_code == 413


def test_only_platform_operators_can_reconcile_unassigned_resend_events():
    from flask import Flask
    from pesaguard_backend_pipeline.communications.models import CommunicationWebhookEvent
    from pesaguard_backend_pipeline.communications.webhooks import process_resend_delivery_event

    db = session()
    factory = sessionmaker(bind=db.get_bind())
    pending = process_resend_delivery_event(
        db, provider_event_id="msg_unassigned", event_type="email.delivered",
        payload={"type": "email.delivered", "data": {"email_id": "late"}}, raw_body=b"fixture",
    )
    db.commit()
    app = Flask(__name__)
    user = SimpleNamespace(tenant_id="tenant-a", roles=["admin"])
    app.register_blueprint(create_operations_blueprint(factory, lambda _: lambda fn: fn, lambda: user))
    client = app.test_client()
    inbox = "/api/v1/communications/webhook-events"
    path = f"{inbox}/{pending['event_id']}"
    assert client.get(inbox).get_json() == []
    assert client.post(path + "/replay").status_code == 404
    assert client.post(path + "/ignore").status_code == 404
    user.roles = ["super-admin"]
    assert client.get(inbox).get_json()[0]["id"] == pending["event_id"]
    assert client.post(path + "/ignore").status_code == 200
    assert client.post(path + "/replay").status_code == 400
    assert db.get(CommunicationWebhookEvent, pending["event_id"]).processing_status == "ignored"
    db.close()
