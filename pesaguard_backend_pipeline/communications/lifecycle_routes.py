"""Authenticated consent and a separate signed, login-free unsubscribe endpoint."""
from __future__ import annotations

import re
from datetime import datetime, timezone

from flask import Blueprint, Response, g, jsonify, request

from pesaguard_backend_pipeline.models import UserAccount
from .lifecycle import UNSUBSCRIBE_PATH, change_preference, subscribed, unsubscribe_matches


def create_lifecycle_blueprint(session_factory, require_auth):
    blueprint = Blueprint("lifecycle_email", __name__)

    @blueprint.route("/auth/email/preferences", methods=["GET", "PATCH"])
    @require_auth()
    def preferences():
        principal = g.user
        if getattr(principal, "principal_type", None) != "user" or not getattr(principal, "session_id", None):
            return jsonify({"error": "user_session_required"}), 403
        body = request.get_json(silent=True) if request.method == "PATCH" else None
        if request.method == "PATCH" and (
            not isinstance(body, dict) or set(body) != {"marketing_email"} or type(body["marketing_email"]) is not bool
        ):
            return jsonify({"error": "invalid_email_preference"}), 400
        with session_factory() as session:
            query = session.query(UserAccount).filter_by(id=principal.user_id, tenant_id=principal.tenant_id, status="active")
            account = (query.with_for_update() if body is not None else query).one_or_none()
            if account is None:
                return jsonify({"error": "user_session_required"}), 403
            if body is not None:
                if body["marketing_email"] and not (isinstance(account.attributes, dict) and account.attributes.get("email_verified") is True):
                    return jsonify({"error": "email_verification_required"}), 403
                change_preference(account, body["marketing_email"], datetime.now(timezone.utc))
                session.commit()
            response = jsonify({"marketing_email": subscribed(account)})
            response.headers["Cache-Control"] = "no-store"
            return response

    def notice(markup: str, status: int = 200):
        response = Response(
            '<!doctype html><html lang="en"><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            '<title>PesaGuard email preferences</title><main><h1>PesaGuard email preferences</h1>'
            + markup + '</main></html>',
            status=status, mimetype="text/html",
        )
        response.headers.update({
            "Cache-Control": "no-store",
            "Referrer-Policy": "no-referrer",
            "Content-Security-Policy": "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        })
        return response

    @blueprint.route(UNSUBSCRIBE_PATH, methods=["GET", "POST"])
    def unsubscribe():
        account_id = request.args.get("account", "")
        token = request.args.get("token", "")
        if (
            set(request.args) != {"account", "token"}
            or len(request.args.getlist("account")) != 1 or len(request.args.getlist("token")) != 1
            or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", account_id)
            or not re.fullmatch(r"[a-f0-9]{64}", token)
        ):
            return notice("<p>This unsubscribe link is invalid.</p>", 400)
        if request.method == "GET":
            # Mailbox link scanners must not mutate preferences merely by opening the link.
            return notice(
                '<p>Stop optional product tips and check-ins. Account and security emails will continue.</p>'
                '<form method="post"><button type="submit" name="List-Unsubscribe" value="One-Click">'
                'Unsubscribe</button></form>'
            )
        if request.content_length is not None and request.content_length > 4096:
            return notice("<p>This request could not be processed.</p>", 413)
        if set(request.form) != {"List-Unsubscribe"} or request.form.getlist("List-Unsubscribe") != ["One-Click"]:
            return notice("<p>This request could not be processed.</p>", 400)
        with session_factory() as session:
            account = session.query(UserAccount).filter_by(id=account_id).with_for_update().one_or_none()
            if account is not None and unsubscribe_matches(account, token):
                change_preference(account, False, datetime.now(timezone.utc))
                session.commit()
        return notice("<p>If this link matched your current subscription, optional emails are now turned off.</p>")

    return blueprint
