"""Loopback-only test server for the public request-tracking browser journey."""

from __future__ import annotations

import io
import os
import sys
import uuid
from datetime import UTC, datetime

API_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, API_ROOT)
sys.path.insert(0, os.path.join(API_ROOT, "src"))
sys.path.insert(0, os.path.join(API_ROOT, "pesaguard_backend_pipeline"))

os.environ["PESAGUARD_ENVIRONMENT"] = "test"
for conflicting_environment in ("PESAGUARD_ENV", "APP_ENV", "ENVIRONMENT", "FLASK_ENV"):
    os.environ.pop(conflicting_environment, None)
os.environ["PYTHON_DOTENV_DISABLED"] = "1"
os.environ["OTP_HMAC_SECRET"] = "request-tracking-browser-test-only-secret"
os.environ["JWT_SECRET_KEY"] = "request-tracking-browser-test-jwt-secret"
os.environ["DATABASE_URL"] = "sqlite:///:memory:"
os.environ["PESAGUARD_REQUEST_TRACKING_E2E_TEST"] = "1"
os.environ["PESAGUARD_CONTACT_RECIPIENT"] = "support@example.test"
os.environ["PESAGUARD_SUPPORT_RECIPIENT"] = "support@example.test"
os.environ["ENABLE_REDIS_RATE_LIMITING"] = "0"
os.environ["PESAGUARD_ENABLE_REDIS_RATE_LIMIT"] = "0"

from flask import Flask, abort, jsonify, request  # noqa: E402
from sqlalchemy import create_engine  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402
from sqlalchemy.pool import StaticPool  # noqa: E402
from werkzeug.serving import make_server  # noqa: E402

from communications.mailer import MailResult  # noqa: E402
from models import Base, PublicContactEnquiry, PublicContactMessage  # noqa: E402
from pesaguard.modules.support import public_request_tracking  # noqa: E402
from pesaguard.modules.support.lifecycle import record_initial_status  # noqa: E402
import rate_limiter  # noqa: E402


REFERENCE = "PG-2026-ABCDEF123456"
EMAIL = "request-tracking-e2e@example.test"
MAILBOX: dict[str, str] = {}


class AllowLocalTestRateLimit:
    def is_allowed(self, *_args, **_kwargs):
        return True, {}


rate_limiter.ENABLE_REDIS_RATE_LIMITING = True
rate_limiter._redis_limiter = AllowLocalTestRateLimit()


class MemoryR2:
    objects: dict[str, bytes] = {}

    def put_stream(self, key: str, stream, _content_type: str) -> None:
        self.objects[key] = stream.read()

    def open_stream(self, key: str):
        return io.BytesIO(self.objects[key])

    def delete(self, key: str) -> None:
        self.objects.pop(key, None)


def _capture_test_email(*, reference: str, code: str, **_values) -> MailResult:
    MAILBOX[reference] = code
    return MailResult(True, message_id="local-request-tracking-test-sink")


def _clean_test_scan(stream) -> None:
    stream.seek(0)
    while stream.read(64 * 1024):
        pass
    stream.seek(0)


def _build_app() -> Flask:
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, expire_on_commit=False)

    with session_factory() as session:
        enquiry = PublicContactEnquiry(
            id=str(uuid.uuid4()),
            reference_number=REFERENCE,
            idempotency_key=str(uuid.uuid4()),
            payload_fingerprint="e" * 64,
            enquiry_type="support",
            details_json={},
            full_name="Request Tracking Browser Test",
            work_email=EMAIL,
            organization="PesaGuard Test",
            subject="Browser journey account access",
            message="Please help with this isolated browser-test request.",
            status="open",
            priority="normal",
            created_at=datetime.now(UTC),
            updated_at=datetime.now(UTC),
        )
        session.add(enquiry)
        record_initial_status(session, enquiry, actor_type="customer")
        session.add(
            PublicContactMessage(
                id=str(uuid.uuid4()),
                enquiry_id=enquiry.id,
                idempotency_key=str(uuid.uuid4()),
                sender_type="customer",
                message=enquiry.message,
                direction="inbound",
                message_type="initial",
            )
        )
        session.commit()

    public_request_tracking.send_request_tracking_otp_email = _capture_test_email
    public_request_tracking.R2ObjectStore = MemoryR2

    app = Flask(__name__)
    app.config["TESTING"] = True
    app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024 + 65_536
    app.register_blueprint(
        public_request_tracking.create_public_request_tracking_blueprint(
            session_factory,
            attachment_scanner=_clean_test_scan,
        )
    )

    @app.get("/__test/health")
    def test_health():
        if os.getenv("PESAGUARD_REQUEST_TRACKING_E2E_TEST") != "1":
            abort(404)
        response = jsonify({"status": "ready"})
        response.headers["X-PesaGuard-Request-Tracking-Test"] = "enabled"
        return response

    @app.get("/__test/mailbox")
    def test_mailbox():
        if (
            os.getenv("PESAGUARD_REQUEST_TRACKING_E2E_TEST") != "1"
            or request.remote_addr not in {"127.0.0.1", "::1"}
        ):
            abort(404)
        if request.args.get("reference") != REFERENCE:
            abort(404)
        code = MAILBOX.get(REFERENCE)
        if code is None:
            abort(404)
        return jsonify({"code": code})

    return app


if __name__ == "__main__":
    port = int(os.getenv("REQUEST_TRACKING_E2E_PORT", "18991"))
    application = _build_app()
    make_server("127.0.0.1", port, application, threaded=True).serve_forever()
