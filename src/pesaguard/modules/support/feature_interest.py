"""Write-only submission endpoint for public product concepts."""

from collections.abc import Callable
from uuid import UUID

from flask import Blueprint, current_app, jsonify, request
from sqlalchemy.dialects.postgresql import insert as postgres_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from werkzeug.exceptions import RequestEntityTooLarge

from pesaguard.infrastructure.cache.rate_limiter import rate_limit
from pesaguard.modules.support.developer_waitlist import _normalized_email
from pesaguard.modules.support.models import FeatureInterestEntry

FEATURE_INTEREST_PATH = "/public/feature-interest"
CONSENT_VERSION = "feature-follow-up-v1"
MAX_BODY = 2048
CHOICES = {
    "bank-imports": {
        "bank": frozenset({"equity", "kcb", "co-op", "ncba", "absa", "other"}),
        "format": frozenset({"csv", "xlsx", "pdf", "other"}),
    },
    "whatsapp-alerts": {
        "alert": frozenset({"unmatched", "unusual", "digest"}),
    },
    "scheduled-reports": {
        "frequency": frozenset({"daily", "weekly", "month-end"}),
    },
}


def _entry(payload: object) -> dict | None:
    if not isinstance(payload, dict) or set(payload) != {"request_id", "feature", "answers", "email", "consent"}:
        return None
    try:
        request_id = UUID(payload["request_id"])
        if request_id.version != 4 or str(request_id) != payload["request_id"]:
            return None
    except (ValueError, TypeError, AttributeError):
        return None
    feature = payload["feature"]
    if not isinstance(feature, str) or feature not in CHOICES:
        return None
    fields = CHOICES[feature]
    answers = payload["answers"]
    if not isinstance(answers, dict) or answers.keys() != fields.keys():
        return None
    if any(not isinstance(value, str) or value not in fields[key] for key, value in answers.items()):
        return None
    email = None
    if payload["consent"] is True:
        email = _normalized_email(payload["email"])
        if email is None:
            return None
    elif payload["consent"] is not False or payload["email"] is not None:
        return None
    return {
        "request_id": str(request_id),
        "feature": feature,
        "answers": answers,
        "follow_up_email": email,
        "consent_version": CONSENT_VERSION if email else None,
    }


def create_feature_interest_blueprint(session_factory: Callable[[], Session]) -> Blueprint:
    blueprint = Blueprint("feature_interest", __name__)

    @blueprint.after_request
    def prevent_caching(response):
        response.headers["Cache-Control"] = "no-store"
        return response

    @blueprint.post(FEATURE_INTEREST_PATH)
    @rate_limit(max_requests_per_minute=6, endpoint_name="feature_interest", fail_closed=True)
    def submit_interest():
        if not request.is_json:
            return jsonify(error="unsupported_media_type"), 415
        if (request.content_length or 0) > MAX_BODY:
            return jsonify(error="request_too_large"), 413
        request.max_content_length = MAX_BODY
        try:
            entry = _entry(request.get_json(silent=True))
        except RequestEntityTooLarge:
            return jsonify(error="request_too_large"), 413
        if entry is None:
            return jsonify(error="invalid_submission"), 400

        try:
            with session_factory() as session:
                table = FeatureInterestEntry.__table__
                dialect = session.get_bind(mapper=FeatureInterestEntry).dialect.name
                if dialect not in {"postgresql", "sqlite"}:
                    raise SQLAlchemyError("Unsupported feature-interest database")
                insert = postgres_insert if dialect == "postgresql" else sqlite_insert
                result = session.execute(
                    insert(table).values(**entry)
                    .on_conflict_do_nothing(index_elements=[table.c.request_id])
                    .returning(table.c.request_id),
                    bind_arguments={"mapper": FeatureInterestEntry},
                ).scalar_one_or_none()
                if result is None:
                    recorded = session.get(FeatureInterestEntry, entry["request_id"])
                    if recorded is None or any(getattr(recorded, key) != value for key, value in entry.items()):
                        return jsonify(error="request_conflict"), 409
                session.commit()
        except SQLAlchemyError:
            current_app.logger.warning("Feature-interest storage unavailable.")
            return jsonify(error="feature_interest_unavailable"), 503
        return jsonify(status="saved")

    return blueprint
