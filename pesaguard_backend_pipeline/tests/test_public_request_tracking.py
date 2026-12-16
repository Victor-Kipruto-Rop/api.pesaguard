import io
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from communications.mailer import MailResult
from communications.models import CommunicationOtpChallenge, CommunicationOutboxEntry
from communications.providers.resend import ResendEmailProvider
from flask import Flask
from models import (
    Base,
    PublicContactEnquiry,
    PublicContactInternalNote,
    PublicContactMessage,
    PublicContactStatusHistory,
    RequestAttachment,
    PublicRequestNotificationRead,
    PublicRequestTrackingSession,
)
from pesaguard.modules.support.attachment_scanning import AttachmentMalwareDetected
from public_contact_lifecycle import record_initial_status, record_status_transition
from public_request_tracking import (
    _session_token_hash,
    create_public_request_tracking_blueprint,
)
from rate_limiter import RateLimiter
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool


def test_legacy_request_tracking_import_is_canonical_module_alias():
    import public_request_tracking as legacy
    from pesaguard.modules.support import public_request_tracking as canonical

    assert legacy is canonical


@pytest.fixture()
def request_tracking_client_factory(monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "test")
    monkeypatch.setenv("OTP_HMAC_SECRET", "test-only-request-tracking-secret")
    monkeypatch.setenv("PESAGUARD_CONTACT_RECIPIENT", "team@example.com")

    import rate_limiter

    monkeypatch.setattr(
        rate_limiter,
        "_memory_limiter",
        rate_limiter.TokenBucketRateLimiter(default_max_per_minute=30),
    )
    monkeypatch.setattr(rate_limiter, "ENABLE_REDIS_RATE_LIMITING", True)

    class AllowedRedisLimiter:
        def is_allowed(self, *_args, **_kwargs):
            return True, {}

    monkeypatch.setattr(rate_limiter, "_redis_limiter", AllowedRedisLimiter())
    engines = []

    def create_client(*, attachment_scanner=...):
        engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        engines.append(engine)
        Base.metadata.create_all(engine)
        session_factory = sessionmaker(bind=engine, expire_on_commit=False)
        app = Flask(__name__)
        app.config["TESTING"] = True
        blueprint_options = {"email_provider": ResendEmailProvider()}
        if attachment_scanner is not ...:
            blueprint_options["attachment_scanner"] = attachment_scanner
        app.register_blueprint(
            create_public_request_tracking_blueprint(
                session_factory,
                **blueprint_options,
            )
        )
        return app.test_client(), session_factory

    yield create_client
    for engine in engines:
        engine.dispose()


@pytest.fixture()
def request_tracking_client(request_tracking_client_factory):
    def clean_scan(stream):
        stream.read()
        stream.seek(0)

    return request_tracking_client_factory(attachment_scanner=clean_scan)


def _create_request(session_factory, *, email="customer@example.com"):
    request_id = str(uuid.uuid4())
    reference = "PG-2026-" + uuid.uuid4().hex[:12].upper()
    session = session_factory()
    enquiry = PublicContactEnquiry(
        id=request_id,
        reference_number=reference,
        idempotency_key=str(uuid.uuid4()),
        payload_fingerprint="a" * 64,
        enquiry_type="contact",
        details_json={},
        full_name="Test Customer",
        work_email=email,
        organization="Example Ltd",
        subject="General enquiry",
        message="Please help us understand the reconciliation process.",
        status="open",
        priority="normal",
    )
    session.add(enquiry)
    record_initial_status(session, enquiry, actor_type="customer")
    session.add(
        PublicContactMessage(
            id=str(uuid.uuid4()),
            enquiry_id=request_id,
            idempotency_key=str(uuid.uuid4()),
            sender_type="customer",
            message=enquiry.message,
            direction="inbound",
            message_type="initial",
        )
    )
    session.add(
        PublicContactInternalNote(
            id=str(uuid.uuid4()),
            enquiry_id=request_id,
            administrator_id="staff-secret",
            note="Private investigation detail",
        )
    )
    session.commit()
    session.close()
    return request_id, reference


def _create_tracking_token(session_factory, enquiry_id):
    token = f"verified-request-token-{uuid.uuid4()}"
    with session_factory() as session:
        session.add(PublicRequestTrackingSession(
            id=str(uuid.uuid4()),
            enquiry_id=enquiry_id,
            token_hash=_session_token_hash(token),
            created_at=datetime.now(UTC),
            expires_at=datetime.now(UTC) + timedelta(minutes=15),
        ))
        session.commit()
    return token


def test_guest_tracking_requires_email_otp_and_never_returns_internal_notes(
    request_tracking_client, monkeypatch
):
    client, session_factory = request_tracking_client
    request_id, reference = _create_request(session_factory)
    _, other_reference = _create_request(session_factory)
    sent = []

    def fake_send(**values):
        sent.append(values)
        return MailResult(True, message_id="provider-accepted")

    monkeypatch.setattr(
        "public_request_tracking.send_request_tracking_otp_email",
        fake_send,
    )

    invalid = client.post(
        "/api/v1/public/requests/track/verification",
        json={"reference": "PG-2026-AAAAAAAAAAAA", "email": "customer@example.com"},
    )
    valid = client.post(
        "/api/v1/public/requests/track/verification",
        json={"reference": reference.lower(), "email": " CUSTOMER@EXAMPLE.COM "},
    )
    assert invalid.status_code == valid.status_code == 202
    assert invalid.json == valid.json
    assert len(sent) == 1
    cooldown_resend = client.post(
        "/api/v1/public/requests/track/verification",
        json={"reference": reference, "email": "customer@example.com"},
    )
    assert cooldown_resend.status_code == 202
    assert cooldown_resend.json == valid.json
    assert len(sent) == 1
    code = sent[0]["code"]

    session = session_factory()
    challenges = session.query(CommunicationOtpChallenge).all()
    assert len(challenges) == 1
    challenge = challenges[0]
    assert challenge.code_hash != code
    assert code not in challenge.code_hash
    session.close()

    cross_request_confirmation = client.post(
        "/api/v1/public/requests/track/confirmation",
        json={
            "reference": other_reference,
            "email": "customer@example.com",
            "code": code,
        },
    )
    assert cross_request_confirmation.status_code == 401
    confirmation = client.post(
        "/api/v1/public/requests/track/confirmation",
        json={
            "reference": reference,
            "email": "customer@example.com",
            "code": code,
        },
    )
    assert confirmation.status_code == 200
    token = confirmation.json["trackingToken"]

    session = session_factory()
    tracking_session = session.query(PublicRequestTrackingSession).one()
    assert tracking_session.enquiry_id == request_id
    assert tracking_session.token_hash != token
    session.close()

    details = client.get(
        "/api/v1/public/requests/track/request",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert details.status_code == 200
    assert details.json["reference"] == reference
    assert details.json["status"] == "received"
    assert details.json["statusHistory"][0]["toStatus"] == "received"
    assert details.json["description"] == "Please help us understand the reconciliation process."
    assert "Private investigation detail" not in str(details.json)
    assert "staff-secret" not in str(details.json)
    assert details.headers["Cache-Control"] == "private, no-store"
    revoked = client.delete(
        "/api/v1/public/requests/track/session",
        headers={"Authorization": f"Bearer {token}"},
    )
    after_revoke = client.get(
        "/api/v1/public/requests/track/request",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert revoked.status_code == 200
    assert after_revoke.status_code == 401


def test_tracking_messages_are_idempotent_and_queued_for_staff(
    request_tracking_client, monkeypatch
):
    client, session_factory = request_tracking_client
    _, reference = _create_request(session_factory)
    captured = {}

    def fake_send(**values):
        captured.update(values)
        return MailResult(True, message_id="provider-accepted")

    monkeypatch.setattr(
        "public_request_tracking.send_request_tracking_otp_email",
        fake_send,
    )
    client.post(
        "/api/v1/public/requests/track/verification",
        json={"reference": reference, "email": "customer@example.com"},
    )
    code = captured["code"]
    confirmation = client.post(
        "/api/v1/public/requests/track/confirmation",
        json={
            "reference": reference,
            "email": "customer@example.com",
            "code": code,
        },
    )
    token = confirmation.json["trackingToken"]
    key = str(uuid.uuid4())
    headers = {
        "Authorization": f"Bearer {token}",
        "Idempotency-Key": key,
    }
    payload = {"message": "Here is the additional information you requested."}

    first = client.post(
        "/api/v1/public/requests/track/messages",
        json=payload,
        headers=headers,
    )
    duplicate = client.post(
        "/api/v1/public/requests/track/messages",
        json=payload,
        headers=headers,
    )

    assert first.status_code == 201
    assert duplicate.status_code == 200
    session = session_factory()
    customer_messages = (
        session.query(PublicContactMessage)
        .filter_by(sender_type="customer", message=payload["message"])
        .all()
    )
    assert len(customer_messages) == 1
    assert session.query(CommunicationOutboxEntry).count() >= 1
    session.close()


def test_customer_can_reopen_resolved_request_and_history_is_exposed(
    request_tracking_client, monkeypatch
):
    client, session_factory = request_tracking_client
    request_id, reference = _create_request(session_factory)
    session = session_factory()
    enquiry = session.query(PublicContactEnquiry).filter_by(id=request_id).one()
    record_status_transition(
        session,
        enquiry,
        "resolved",
        actor_type="administrator",
        actor_id="staff-id",
    )
    session.commit()
    session.close()

    sent = {}

    def fake_send(**values):
        sent.update(values)
        return MailResult(True, message_id="provider-accepted")

    monkeypatch.setattr("public_request_tracking.send_request_tracking_otp_email", fake_send)
    client.post(
        "/api/v1/public/requests/track/verification",
        json={"reference": reference, "email": "customer@example.com"},
    )
    confirmation = client.post(
        "/api/v1/public/requests/track/confirmation",
        json={
            "reference": reference,
            "email": "customer@example.com",
            "code": sent["code"],
        },
    )
    token = confirmation.json["trackingToken"]

    reopened = client.post(
        "/api/v1/public/requests/track/reopen",
        headers={"Authorization": f"Bearer {token}"},
    )
    repeated = client.post(
        "/api/v1/public/requests/track/reopen",
        headers={"Authorization": f"Bearer {token}"},
    )
    details = client.get(
        "/api/v1/public/requests/track/request",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert reopened.status_code == repeated.status_code == 200
    assert details.json["status"] == "reopened"
    assert [item["toStatus"] for item in details.json["statusHistory"]] == [
        "received",
        "resolved",
        "reopened",
    ]
    assert details.json["statusHistory"][-1]["updatedBy"] == "you"

    session = session_factory()
    assert session.query(PublicContactStatusHistory).filter_by(
        enquiry_id=request_id,
        to_status="reopened",
    ).count() == 1
    session.close()


def test_request_notifications_are_owned_paginated_and_readable(request_tracking_client):
    client, session_factory = request_tracking_client
    request_id, reference = _create_request(session_factory)
    _, other_reference = _create_request(session_factory, email="other@example.com")
    with session_factory() as session:
        enquiry = session.query(PublicContactEnquiry).filter_by(id=request_id).one()
        record_status_transition(
            session,
            enquiry,
            "under_review",
            actor_type="administrator",
            actor_id="staff-private-id",
        )
        session.add(PublicContactMessage(
            id=str(uuid.uuid4()),
            enquiry_id=request_id,
            idempotency_key=str(uuid.uuid4()),
            sender_type="administrator",
            sender_id="staff-private-id",
            message="Please provide the reconciliation period.",
            direction="outbound",
            message_type="reply",
        ))
        session.commit()
    token = _create_tracking_token(session_factory, request_id)
    headers = {"Authorization": f"Bearer {token}"}

    unauthorized = client.get("/api/v1/public/requests/track/notifications")
    listing = client.get(
        "/api/v1/public/requests/track/notifications?limit=2&offset=0",
        headers=headers,
    )
    assert unauthorized.status_code == 401
    assert listing.status_code == 200
    assert listing.json["total"] == 3
    assert listing.json["unread_count"] == 3
    assert len(listing.json["items"]) == 2
    assert all("staff-private-id" not in str(item) for item in listing.json["items"])
    assert all(other_reference not in str(item) for item in listing.json["items"])

    event_id = listing.json["items"][0]["id"]
    marked = client.post(
        "/api/v1/public/requests/track/notifications/read",
        json={"event_id": event_id},
        headers=headers,
    )
    after_one = client.get(
        "/api/v1/public/requests/track/notifications",
        headers=headers,
    )
    assert marked.status_code == 200
    assert after_one.json["unread_count"] == 2
    assert next(item for item in after_one.json["items"] if item["id"] == event_id)["read_at"]

    cross_request = client.post(
        "/api/v1/public/requests/track/notifications/read",
        json={"event_id": f"status:{uuid.uuid4()}"},
        headers=headers,
    )
    read_all = client.post(
        "/api/v1/public/requests/track/notifications/read",
        json={"all": True},
        headers=headers,
    )
    after_all = client.get(
        "/api/v1/public/requests/track/notifications",
        headers=headers,
    )
    assert cross_request.status_code == 404
    assert read_all.status_code == 200
    assert after_all.json["unread_count"] == 0
    with session_factory() as session:
        assert session.query(PublicRequestNotificationRead).filter_by(enquiry_id=request_id).count() == 3


def test_request_documents_are_streamed_private_and_request_scoped(
    request_tracking_client,
    monkeypatch,
):
    client, session_factory = request_tracking_client
    request_id, reference = _create_request(session_factory)
    _, other_reference = _create_request(session_factory, email="other@example.com")
    token = _create_tracking_token(session_factory, request_id)

    class MemoryR2:
        objects = {}

        def put_stream(self, key, stream, _content_type):
            self.objects[key] = stream.read()

        def open_stream(self, key):
            return io.BytesIO(self.objects[key])

        def delete(self, key):
            self.objects.pop(key, None)

    monkeypatch.setattr("public_request_tracking.R2ObjectStore", MemoryR2)
    headers = {"Authorization": f"Bearer {token}"}
    upload_id = str(uuid.uuid4())
    upload = client.post(
        "/api/v1/public/requests/track/documents",
        data={
            "upload_id": upload_id,
            "file": (io.BytesIO(b"%PDF-1.7 safe sample"), "organization.pdf"),
        },
        headers=headers,
        content_type="multipart/form-data",
    )
    repeated = client.post(
        "/api/v1/public/requests/track/documents",
        data={
            "upload_id": upload_id,
            "file": (io.BytesIO(b"%PDF-1.7 safe sample"), "organization.pdf"),
        },
        headers=headers,
        content_type="multipart/form-data",
    )
    listed = client.get("/api/v1/public/requests/track/documents", headers=headers)
    document_id = upload.json["attachment"]["id"]
    downloaded = client.get(
        f"/api/v1/public/requests/track/documents/{document_id}",
        headers=headers,
    )
    third_request_id, _ = _create_request(session_factory, email="third@example.com")
    other_token = _create_tracking_token(session_factory, third_request_id)
    not_found = client.get(
        f"/api/v1/public/requests/track/documents/{document_id}",
        headers={"Authorization": f"Bearer {other_token}"},
    )

    assert upload.status_code == 201
    assert upload.json["notification_queued"] is True
    assert repeated.status_code == 200
    assert listed.status_code == 200
    assert len(listed.json["items"]) == 1
    assert listed.json["items"][0]["review_status"] == "pending_review"
    assert downloaded.status_code == 200
    assert downloaded.data == b"%PDF-1.7 safe sample"
    assert downloaded.headers["Cache-Control"] == "private, no-store"
    assert not_found.status_code == 404
    with session_factory() as session:
        assert session.query(PublicContactMessage).filter_by(
            enquiry_id=request_id,
            message_type="document_event",
        ).count() == 1
        assert session.query(CommunicationOutboxEntry).count() == 1
    assert reference != other_reference


def test_document_upload_fails_closed_when_malware_scanner_is_unavailable(
    request_tracking_client_factory,
    monkeypatch,
):
    client, session_factory = request_tracking_client_factory()
    request_id, reference = _create_request(session_factory)
    token = _create_tracking_token(session_factory, request_id)

    class MemoryR2:
        objects = {}

        def put_stream(self, key, stream, _content_type):
            self.objects[key] = stream.read()

        def delete(self, key):
            self.objects.pop(key, None)

    monkeypatch.setattr("public_request_tracking.R2ObjectStore", MemoryR2)
    response = client.post(
        "/api/v1/public/requests/track/documents",
        data={
            "upload_id": str(uuid.uuid4()),
            "file": (io.BytesIO(b"%PDF-1.7 safe sample"), "organization.pdf"),
        },
        headers={"Authorization": f"Bearer {token}"},
        content_type="multipart/form-data",
    )

    assert response.status_code == 503
    assert response.json["error"] == "attachment_scan_unavailable"
    assert MemoryR2.objects == {}
    with session_factory() as session:
        assert session.query(RequestAttachment).filter_by(request_id=request_id).count() == 0


def test_document_upload_rejects_malware_before_storage(
    request_tracking_client_factory,
    monkeypatch,
):
    def reject_scan(_stream):
        raise AttachmentMalwareDetected("private scanner signature")

    client, session_factory = request_tracking_client_factory(
        attachment_scanner=reject_scan,
    )
    request_id, _ = _create_request(session_factory)
    token = _create_tracking_token(session_factory, request_id)

    class MemoryR2:
        objects = {}

        def put_stream(self, key, stream, _content_type):
            self.objects[key] = stream.read()

        def delete(self, key):
            self.objects.pop(key, None)

    monkeypatch.setattr("public_request_tracking.R2ObjectStore", MemoryR2)
    response = client.post(
        "/api/v1/public/requests/track/documents",
        data={
            "upload_id": str(uuid.uuid4()),
            "file": (io.BytesIO(b"%PDF-1.7 infected sample"), "organization.pdf"),
        },
        headers={"Authorization": f"Bearer {token}"},
        content_type="multipart/form-data",
    )

    assert response.status_code == 422
    assert response.json["error"] == "attachment_rejected"
    assert "private scanner signature" not in response.get_data(as_text=True)
    assert MemoryR2.objects == {}
    with session_factory() as session:
        assert session.query(RequestAttachment).filter_by(request_id=request_id).count() == 0
        assert session.query(PublicContactMessage).filter_by(
            enquiry_id=request_id,
            message_type="document_event",
        ).count() == 0


@pytest.mark.parametrize(
    ("decision", "expected_status"),
    [("confirmed", "closed"), ("requested_review", "reopened")],
)
def test_customer_resolution_decision_can_be_replayed(
    request_tracking_client,
    decision,
    expected_status,
):
    client, session_factory = request_tracking_client
    request_id, _ = _create_request(session_factory)
    with session_factory() as session:
        enquiry = session.query(PublicContactEnquiry).filter_by(id=request_id).one()
        record_status_transition(session, enquiry, "resolved", actor_type="administrator")
        session.commit()
    token = _create_tracking_token(session_factory, request_id)
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
    }

    first = client.post(
        "/api/v1/public/requests/track/confirm-resolution",
        json={"decision": decision},
        headers=headers,
    )
    replay = client.post(
        "/api/v1/public/requests/track/confirm-resolution",
        json={"decision": decision},
        headers=headers,
    )

    assert first.status_code == 200
    assert replay.status_code == 200
    assert replay.json == first.json
    with session_factory() as session:
        enquiry = session.query(PublicContactEnquiry).filter_by(id=request_id).one()
        assert enquiry.status == expected_status
        assert session.query(PublicContactStatusHistory).filter_by(
            enquiry_id=request_id,
            to_status=expected_status,
        ).count() == 1
        assert session.query(CommunicationOutboxEntry).count() == 1
