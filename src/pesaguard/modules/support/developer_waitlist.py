"""Public write-only registration for Developer Platform early access."""

import re
from collections.abc import Callable

from flask import Blueprint, current_app, jsonify, request
from sqlalchemy.dialects.postgresql import insert as postgres_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from werkzeug.exceptions import RequestEntityTooLarge

from pesaguard.infrastructure.cache.rate_limiter import rate_limit
from pesaguard.modules.support.models import DeveloperWaitlistEntry

WAITLIST_PATH = "/public/developer-waitlist"
CONSENT_VERSION = "developer-early-access-v1"
BODY_LIMIT = 2048
ATOM = r"[a-z0-9!#$%&'*+/=?^_`{|}~-]+"
DOMAIN_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
EMAIL = re.compile(rf"{ATOM}(?:\.{ATOM})*@(?:{DOMAIN_LABEL}\.)+{DOMAIN_LABEL}", re.ASCII)


def _normalized_email(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    value = value.strip()
    if not value.isascii() or len(value) > 254:
        return None
    email = value.lower()
    if len(email.partition("@")[0]) > 64 or not EMAIL.fullmatch(email):
        return None
    return email


def create_developer_waitlist_blueprint(session_factory: Callable[[], Session]) -> Blueprint:
    blueprint = Blueprint("developer_waitlist", __name__)

    @blueprint.after_request
    def prevent_caching(response):
        response.headers["Cache-Control"] = "no-store"
        return response

    @blueprint.post(WAITLIST_PATH)
    @rate_limit(max_requests_per_minute=6, endpoint_name="developer_waitlist", fail_closed=True)
    def join_waitlist():
        if not request.is_json:
            return jsonify(error="unsupported_media_type"), 415
        if (request.content_length or 0) > BODY_LIMIT:
            return jsonify(error="request_too_large"), 413
        # Limit streamed requests as well as requests declaring Content-Length.
        request.max_content_length = BODY_LIMIT
        try:
            payload = request.get_json(silent=True)
        except RequestEntityTooLarge:
            return jsonify(error="request_too_large"), 413
        if not isinstance(payload, dict) or set(payload) != {"email", "consent"}:
            return jsonify(error="invalid_submission"), 400
        email = _normalized_email(payload["email"])
        if email is None or payload["consent"] is not True:
            return jsonify(error="invalid_submission"), 400

        try:
            with session_factory() as session:
                table = DeveloperWaitlistEntry.__table__
                dialect = session.get_bind(mapper=DeveloperWaitlistEntry).dialect.name
                if dialect not in {"postgresql", "sqlite"}:
                    raise SQLAlchemyError("Unsupported waitlist database")
                insert = postgres_insert if dialect == "postgresql" else sqlite_insert
                session.execute(
                    insert(table)
                    .values(email=email, consent_version=CONSENT_VERSION)
                    .on_conflict_do_nothing(index_elements=[table.c.email]),
                    bind_arguments={"mapper": DeveloperWaitlistEntry},
                )
                session.commit()
        except SQLAlchemyError:
            current_app.logger.warning("Developer waitlist storage unavailable.")
            return jsonify(error="waitlist_unavailable"), 503

        # An identical receipt for new and duplicate records prevents address enumeration.
        return jsonify(status="joined"), 200

    return blueprint
