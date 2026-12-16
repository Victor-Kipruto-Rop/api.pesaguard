"""Opt-in, versioned evidence for account signup, not workspace agreements or consent."""
from __future__ import annotations

import os
import re
from datetime import datetime
from typing import Any, Mapping
from urllib.parse import unquote, urlsplit


PENDING_SIGNUP_AGREEMENT = "_pending_signup_agreement"
SIGNUP_AGREEMENT_AUDIT_ACTION = "registration.signup_agreements_recorded"
_FLAG = "PESAGUARD_REQUIRE_SIGNUP_AGREEMENTS"
_FALSE = {"", "0", "false", "no", "off"}
_TRUE = {"1", "true", "yes", "on"}
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}")
_PUBLIC_SITE_HOSTS = {"pesaguard.co.ke", "www.pesaguard.co.ke"}
_DOCUMENT_HOSTS = _PUBLIC_SITE_HOSTS | {"app.pesaguard.co.ke", "docs.pesaguard.co.ke"}
_GENERIC_WEBSITE_PATHS = {"/terms", "/privacy", "/cookies"}
_UPDATE_FIELDS = {
    "terms_version",
    "privacy_notice_acknowledged",
    "privacy_notice_version",
}


class SignupAgreementError(Exception):
    def __init__(self, code: str, message: str, status: int):
        super().__init__(message)
        self.code = code
        self.status = status

    def public_payload(self) -> dict[str, str]:
        return {"error": self.code, "message": str(self)}


def _unavailable() -> SignupAgreementError:
    return SignupAgreementError(
        "signup_agreements_unavailable",
        "Account signup agreements are temporarily unavailable. Please try again later.",
        503,
    )


def _required() -> SignupAgreementError:
    return SignupAgreementError(
        "signup_agreements_required",
        "Review the Account Terms and acknowledge the Privacy Notice before continuing.",
        400,
    )


def signup_agreements_enforced() -> bool:
    # An invalid nonempty flag is a configuration error, not a route around enforcement.
    return os.getenv(_FLAG, "").strip().lower() not in _FALSE


def _document(prefix: str) -> dict[str, str]:
    version = os.getenv(f"{prefix}_VERSION", "").strip()
    url = os.getenv(f"{prefix}_URL", "").strip()
    try:
        parsed = urlsplit(url)
        usable_url = (
            0 < len(url) <= 400
            and not re.search(r"[\s\\]", url)
            and parsed.scheme == "https"
            and parsed.hostname in _DOCUMENT_HOSTS
            and not (
                parsed.hostname in _PUBLIC_SITE_HOSTS
                and unquote(parsed.path).rstrip("/").lower() in _GENERIC_WEBSITE_PATHS
            )
            and parsed.username is None
            and parsed.password is None
            and parsed.port is None
            and not parsed.fragment
            and not parsed.query
        )
    except ValueError:
        usable_url = False
    if not _VERSION.fullmatch(version) or not usable_url:
        raise _unavailable()
    return {"version": version, "url": url}


def signup_agreement_disclosure() -> dict[str, Any]:
    flag = os.getenv(_FLAG, "").strip().lower()
    if flag in _FALSE:
        return {"required": False, "terms": None, "privacy_notice": None}
    if flag not in _TRUE:
        raise _unavailable()
    return {
        "required": True,
        "terms": _document("PESAGUARD_ACCOUNT_TERMS"),
        "privacy_notice": _document("PESAGUARD_ACCOUNT_PRIVACY_NOTICE"),
    }


def validate_signup_agreements(data: Mapping[str, Any], *, now: datetime) -> dict[str, Any] | None:
    disclosure = signup_agreement_disclosure()
    if not disclosure["required"]:
        # A caller using a stale, formerly required policy must refresh rather than
        # interpreting legacy account creation as evidence being recorded.
        if _UPDATE_FIELDS.intersection(data):
            raise _unavailable()
        return None
    if (
        data.get("terms_accepted") is not True
        or data.get("privacy_notice_acknowledged") is not True
        or not isinstance(data.get("terms_version"), str)
        or not data["terms_version"]
        or not isinstance(data.get("privacy_notice_version"), str)
        or not data["privacy_notice_version"]
    ):
        raise _required()
    if (
        data["terms_version"] != disclosure["terms"]["version"]
        or data["privacy_notice_version"] != disclosure["privacy_notice"]["version"]
    ):
        raise SignupAgreementError(
            "signup_agreements_stale",
            "The Account Terms or Privacy Notice changed. Refresh the registration page and review the current versions.",
            409,
        )
    return {
        "schema_version": 1,
        "submitted_at": now.isoformat(),
        "terms": {**disclosure["terms"], "accepted": True},
        "privacy_notice": {**disclosure["privacy_notice"], "acknowledged": True},
    }


def set_pending_signup_agreement(account, agreement: dict[str, Any] | None) -> None:
    """Keep evidence provisional until the registrant proves control of their email."""
    attributes = dict(account.attributes or {})
    if agreement is None:
        attributes.pop(PENDING_SIGNUP_AGREEMENT, None)
    else:
        attributes[PENDING_SIGNUP_AGREEMENT] = {**agreement, "user_id": account.id}
    account.attributes = attributes


def take_verified_signup_agreement(account) -> dict[str, Any] | None:
    """Call only within the transaction that accepts a valid, account-bound OTP."""
    attributes = dict(account.attributes or {})
    pending = attributes.get(PENDING_SIGNUP_AGREEMENT)
    if pending is None:
        if signup_agreements_enforced():
            # Match the public registration error code, but guide an account that
            # arrived here through an older challenge back to the registration step.
            raise SignupAgreementError(
                "signup_agreements_required",
                "Return to registration and review the Account Terms and Privacy Notice before verifying your email.",
                400,
            )
        return None
    if (
        not isinstance(pending, dict)
        or pending.get("user_id") != account.id
        or pending.get("schema_version") != 1
        or not isinstance(pending.get("submitted_at"), str)
        or not isinstance(pending.get("terms"), dict)
        or pending["terms"].get("accepted") is not True
        or not isinstance(pending.get("privacy_notice"), dict)
        or pending["privacy_notice"].get("acknowledged") is not True
    ):
        raise _unavailable()
    attributes.pop(PENDING_SIGNUP_AGREEMENT)
    account.attributes = attributes
    return pending
