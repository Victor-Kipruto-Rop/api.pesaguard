"""Opt-in, loopback-only API fixture for the Public request-tracking browser suite.

Runs the actual request-tracking blueprint, persisted OTP challenges, session
authorization and document routes. Email egress and object storage are replaced
with process-local sinks. Never import or mount this app in a deployment.
"""

from __future__ import annotations

import hmac
import io
import os
import re
import secrets
import uuid

REFERENCE = "PG-2026-ABCDEF123456"
CUSTOMER = "request-tracking-e2e@example.test"


def main() -> None:
    if os.environ.get("REQUEST_TRACKING_E2E") != "1" or os.environ.get("PESAGUARD_ENVIRONMENT") != "test":
        raise SystemExit("This fixture requires explicit request-tracking E2E test mode.")
    mailbox_key = os.environ.get("REQUEST_TRACKING_E2E_MAILBOX_KEY", "")
    if len(mailbox_key) < 32:
        raise SystemExit("The browser runner must supply a fresh local mailbox key.")
    port = int(os.environ.get("REQUEST_TRACKING_E2E_PORT", "18991"))
    if not 1024 <= port <= 65535:
        raise SystemExit("Choose an unprivileged loopback fixture port.")
    os.environ["PYTHON_DOTENV_DISABLED"] = "1"
    os.environ["JWT_SECRET_KEY"] = secrets.token_hex(32)
    os.environ["DATABASE_URL"] = "sqlite://"
    os.environ["PESAGUARD_API_URL"] = f"http://127.0.0.1:{port}"
    os.environ["PESAGUARD_CONTACT_RECIPIENT"] = "request-tracking-operations@example.test"

    from pesaguard_backend_pipeline import models, public_request_tracking as tracking
    import rate_limiter
    from communications import mailer
    from communications.models import CommunicationNotification, CommunicationOtpChallenge
    from communications.core.enums import CommunicationChannel
    from flask import Flask, abort, jsonify, request
    from public_contact_lifecycle import record_initial_status
    from r2_storage import R2StorageError
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool
    from werkzeug.serving import make_server

    class LocalLimiter:
        """Keep endpoint budgets without a Redis dependency or network access."""

        def __init__(self):
            self.bucket = rate_limiter.TokenBucketRateLimiter()

        def is_allowed(self, client_id, endpoint, max_per_minute, tokens_required=1):
            self.bucket.set_limits(max_per_minute)
            return self.bucket.is_allowed(client_id, endpoint, tokens_required)

    class QueuedMailSink:
        name = "smtp"  # Required adapter kind; send() below rejects all delivery.
        supported_channels = frozenset({CommunicationChannel.EMAIL})

        def validate_recipient(self, channel, recipient):
            if channel != CommunicationChannel.EMAIL or not recipient.endswith("@example.test"):
                raise AssertionError("Only reserved synthetic email addresses are accepted.")
            return recipient

        def send(self, _request):
            raise AssertionError("This local fixture does not dispatch queued mail.")

    objects: dict[str, bytes] = {}

    class LocalObjectStore:
        def put_stream(self, key, content, _content_type):
            objects[key] = content.read()

        def open_stream(self, key):
            if key not in objects:
                raise R2StorageError("No such document in the local fixture.")
            return io.BytesIO(objects[key])

        def delete(self, key):
            objects.pop(key, None)

    mailbox: dict[str, str] = {}

    def capture_rendered_mail(*, to, text, markup, purpose, **_kwargs):
        if to != CUSTOMER or purpose != mailer.EmailEvent.REQUEST_TRACKING_OTP:
            raise AssertionError("Only the local request-tracking OTP email may be captured.")
        match = re.search(r"access request " + REFERENCE + r": (\d{6})(?!\d)", text)
        if match is None or match[1] not in markup:
            raise AssertionError("The fixture rendered an incorrect OTP email.")
        mailbox[REFERENCE] = match[1]
        return mailer.MailResult(True, message_id="local-request-tracking-otp")

    # Stop before any real email or object-storage transport can initialize.
    mailer._send = capture_rendered_mail
    tracking.R2ObjectStore = LocalObjectStore
    rate_limiter.ENABLE_REDIS_RATE_LIMITING = True
    rate_limiter._redis_limiter = LocalLimiter()
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool,
    )
    models.Base.metadata.create_all(engine)
    CommunicationNotification.metadata.create_all(engine)
    CommunicationOtpChallenge.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, expire_on_commit=False)
    with session_factory() as session:
        enquiry = models.PublicContactEnquiry(
            id=str(uuid.uuid4()),
            reference_number=REFERENCE,
            idempotency_key=str(uuid.uuid4()),
            payload_fingerprint="a" * 64,
            enquiry_type="contact",
            details_json={},
            full_name="Browser Journey Fixture",
            work_email=CUSTOMER,
            subject="Browser journey account access",
            message="This request belongs only to the local browser suite.",
            status="open",
            priority="normal",
        )
        session.add(enquiry)
        record_initial_status(session, enquiry, actor_type="customer")
        session.add(models.PublicContactInternalNote(
            id=str(uuid.uuid4()), enquiry_id=enquiry.id,
            administrator_id="local-test-admin", note="Private fixture staff note",
        ))
        session.commit()

    app = Flask(__name__)
    app.register_blueprint(tracking.create_public_request_tracking_blueprint(session_factory, QueuedMailSink()))

    @app.get("/__test/health")
    def health():
        response = jsonify({"ready": True})
        response.headers["x-pesaguard-request-tracking-test"] = "enabled"
        return response

    @app.get("/__test/mailbox")
    def read_mailbox():
        supplied = request.headers.get("X-Tracking-Fixture-Key", "")
        if not hmac.compare_digest(supplied.encode("utf-8"), mailbox_key.encode("utf-8")):
            abort(404)
        code = mailbox.get(request.args.get("reference", ""))
        if code is None:
            abort(404)
        response = jsonify({"code": code})
        response.headers["Cache-Control"] = "private, no-store"
        return response

    # Single-threaded + in-memory database and storage: no race between fixtures,
    # and an interrupted process does not leave a local database/cache behind.
    server = make_server("127.0.0.1", port, app)
    try:
        server.serve_forever()
    finally:
        server.server_close()
        engine.dispose()


if __name__ == "__main__":
    main()
